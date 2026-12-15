"""Every connector retries a 2xx whose body does not parse, rather than failing.

An xdr_alerts run failed on a 200 whose body stopped mid-string; the next run
succeeded. Every connector decodes its body inside the function it hands to
with_retries, through common.http.decode_json, so a truncated body is a
RetryableResponse there. Parametrised across connectors because a fix that is
the same line in nine places is exactly the shape that gets applied to eight.
"""

from __future__ import annotations

import time
from functools import partial
from typing import Any

import pytest

httpx = pytest.importorskip("httpx", reason="needs the 'http' extra")

from secops_ingest.common.http import RetryableResponse  # noqa: E402
from secops_ingest.sources import _cortex  # noqa: E402
from secops_ingest.sources._ksat import KsatClient, KsatCreds, KsatError  # noqa: E402

MARKER = "record-text-that-must-not-leak"
TRUNCATED = b'{"reply": {"alerts": [{"description": "' + MARKER.encode()


def _cut(url: str, **_: Any) -> httpx.Response:
    return httpx.Response(200, content=TRUNCATED,
                          headers={"content-type": "application/json"},
                          request=httpx.Request("POST", url))


def _assert_retryable_without_body(call: Any) -> None:
    with pytest.raises(RetryableResponse) as info:
        call()
    assert f"{len(TRUNCATED)} bytes" in str(info.value)
    assert MARKER not in str(info.value)
    assert info.value.__cause__ is None and info.value.__suppress_context__


@pytest.mark.parametrize("modname,clsname", [
    ("xdr", "XdrSource"),
    ("xdr_alerts", "XdrAlertsSource"),
    ("xdr_endpoints", "XdrEndpointsSource"),
    ("xsoar", "XsoarSource"),
])
def test_every_cortex_connector_treats_a_truncated_200_as_retryable(
    modname: str, clsname: str, monkeypatch: pytest.MonkeyPatch,
) -> None:
    import importlib

    mod = importlib.import_module(f"secops_ingest.sources.{modname}")
    monkeypatch.setattr(
        mod, "resolve",
        lambda secret, path: _cortex.CortexCreds(
            key="k", key_id="1", base=f"https://api-tenant.example.com{path}"))
    monkeypatch.setattr(httpx, "post", _cut)
    src = getattr(mod, clsname)()
    creds = src.authenticate()
    _assert_retryable_without_body(lambda: src._post(creds, {"request_data": {}}))


def test_wazuh_treats_a_truncated_200_as_retryable(monkeypatch: pytest.MonkeyPatch) -> None:
    from secops_ingest.sources.wazuh import WazuhSource

    monkeypatch.setenv("SECOPS_WAZUH_URL", "https://wazuh.example.com:9200")
    monkeypatch.setattr(httpx, "post", _cut)
    src = WazuhSource()
    src._verify = True
    _assert_retryable_without_body(lambda: src._search(("u", "p"), {"size": 2}))


def test_defectdojo_treats_a_truncated_200_as_retryable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from secops_ingest.sources.defectdojo import DefectDojoSource

    monkeypatch.setenv("SECOPS_DEFECTDOJO_URL", "https://dojo.example.com")
    monkeypatch.setattr(httpx, "get", _cut)
    src = DefectDojoSource()
    src._tls_verify = lambda: True  # type: ignore[method-assign]
    _assert_retryable_without_body(lambda: src._get({}, {"limit": 2}))


def test_snyk_treats_a_truncated_200_as_retryable_on_both_calls(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from secops_ingest.sources import snyk as snyk_mod

    class _Provider:
        values = {"snyk.url": "https://api.example.com/rest", "snyk.client_id": "cid",
                  "snyk.client_secret": "csecret", "snyk.org_id": "org"}

        def get(self, name: str) -> str:
            return self.values[name]

    monkeypatch.setattr(snyk_mod, "get_provider", lambda: _Provider())
    monkeypatch.setattr(httpx, "post", _cut)
    monkeypatch.setattr(httpx, "get", _cut)
    src = snyk_mod.SnykSource()
    src.authenticate()
    _assert_retryable_without_body(src._post_token)
    src._token, src._token_expires = "tok", time.monotonic() + 3600
    _assert_retryable_without_body(
        partial(src._get, "https://api.example.com/rest/orgs/org/issues", None))


def _ksat(bodies: list[bytes], attempts: int = 3) -> tuple[KsatClient, list[int]]:
    calls: list[int] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(1)
        body = bodies.pop(0) if len(bodies) > 1 else bodies[0]
        return httpx.Response(200, content=body,
                              headers={"content-type": "application/json"})

    client = KsatClient(page_size=10, transport=httpx.MockTransport(handler),
                        sleep=lambda _: None, attempts=attempts)
    return client, calls


KSAT = KsatCreds(api_key="key", endpoint="https://ksat.example.com/graphql")


def test_ksat_retries_a_truncated_200_and_gets_the_answer() -> None:
    """KSAT used to raise KsatError("invalid JSON") on the first bad body."""
    client, calls = _ksat([TRUNCATED, b'{"data": {"ok": true}}'])
    assert client.call_graphql(KSAT, "query { ok }", {}) == {"data": {"ok": True}}
    assert len(calls) == 2


def test_ksat_still_ends_as_a_ksat_error_when_every_body_is_truncated() -> None:
    client, calls = _ksat([TRUNCATED], attempts=3)
    with pytest.raises(KsatError, match="failed after 3 attempts") as info:
        client.call_graphql(KSAT, "query { ok }", {})
    assert len(calls) == 3
    assert MARKER not in str(info.value)
