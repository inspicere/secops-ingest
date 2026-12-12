"""decode_json: a 2xx body that does not parse is retried, and never quoted.

A Cortex XDR run failed on a 200 whose body stopped mid-string. The next run
succeeded: it was a dropped connection that happened to carry a status line,
and should have been retried like one rather than failing the run.
"""

from __future__ import annotations

import json
import traceback

import pytest

httpx = pytest.importorskip("httpx", reason="needs the 'http' extra")

from secops_ingest.common.http import (  # noqa: E402
    RetryableResponse,
    RetryBudgetExhausted,
    decode_json,
    with_retries,
)

SECRET = "tenant-and-alert-text-that-must-not-leak"


def _response(body: bytes, content_type: str | None = "application/json") -> httpx.Response:
    headers = {"content-type": content_type} if content_type else {}
    return httpx.Response(200, content=body, headers=headers,
                          request=httpx.Request("POST", "https://api.example.com/x"))


def test_a_good_body_decodes() -> None:
    assert decode_json(_response(b'{"reply": {"alerts": []}}')) == {"reply": {"alerts": []}}


def test_a_truncated_body_is_retryable_and_names_only_length_and_position() -> None:
    body = json.dumps({"reply": {"note": SECRET}}).encode()
    cut = body[: body.index(SECRET.encode()) + 5]
    with pytest.raises(RetryableResponse) as info:
        decode_json(_response(cut))

    msg = str(info.value)
    assert msg == (
        f"undecodable JSON body ({len(cut)} bytes, application/json): "
        f"Unterminated string starting at (char {cut.index(SECRET[:5].encode()) - 1})"
    )
    # JSONDecodeError keeps the whole document on .doc; it must not ride along
    # as the cause or context.
    assert info.value.__cause__ is None
    assert info.value.__suppress_context__
    assert SECRET[:5] not in "".join(traceback.format_exception(info.value))


def test_an_html_200_is_retryable_too_and_says_it_was_html() -> None:
    """A proxy or maintenance page: bounded retries, then the same failure."""
    with pytest.raises(RetryableResponse, match=r"text/html"):
        decode_json(_response(b"<html>" + SECRET.encode() + b"</html>",
                              "text/html; charset=utf-8"))


def test_an_odd_content_type_is_not_echoed() -> None:
    with pytest.raises(RetryableResponse) as info:
        decode_json(_response(b"nope", f"x/{SECRET} <script>"))
    assert SECRET not in str(info.value)
    assert "unrecognised" in str(info.value)


def test_bytes_that_are_not_text_are_retryable() -> None:
    with pytest.raises(RetryableResponse, match=r"UnicodeDecodeError"):
        decode_json(_response(b"{\x80\x81}"))


def test_a_truncated_body_is_retried_then_succeeds() -> None:
    bodies = [b'{"reply": {"alerts": [{"id"', b'{"reply": {"alerts": [{"id": 1}]}}']
    slept: list[float] = []

    def call() -> object:
        return decode_json(_response(bodies.pop(0)))

    assert with_retries(call, sleep=slept.append) == {"reply": {"alerts": [{"id": 1}]}}
    assert len(slept) == 1


def test_a_body_truncated_every_time_exhausts_the_configured_budget() -> None:
    calls = 0

    def call() -> object:
        nonlocal calls
        calls += 1
        return decode_json(_response(b'{"note": "' + SECRET.encode()))

    with pytest.raises(RetryBudgetExhausted) as info:
        with_retries(call, attempts=3, sleep=lambda _: None)
    assert calls == 3
    assert SECRET not in "".join(traceback.format_exception(info.value))
