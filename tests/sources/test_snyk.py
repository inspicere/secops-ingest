"""Offline tests for the Snyk connector.

No network: httpx.get and httpx.post are routed to a fake Snyk that serves
issues and projects in the shapes of REST version 2026-09-09, as published in
Snyk's OpenAPI spec and measured against a live org on 2026-12-02.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest

httpx = pytest.importorskip("httpx", reason="needs the 'http' extra")

from secops_ingest.common import context  # noqa: E402
from secops_ingest.sources import snyk as snyk_mod  # noqa: E402
from secops_ingest.sources.snyk import SnykSource, api_host  # noqa: E402

HOST = "https://api.example.com"
ORG = "11111111-2222-3333-4444-555555555555"
SECRETS = {
    "snyk.url": HOST + "/rest",
    "snyk.client_id": "client-id-value",
    "snyk.client_secret": "client-secret-value",
    "snyk.org_id": ORG,
}


def issue(iid: str, updated: str, project: str = "p1", status: str = "open") -> dict[str, Any]:
    return {
        "id": iid,
        "type": "issue",
        "attributes": {
            "created_at": "2026-12-01T10:00:00Z",
            "updated_at": updated,
            "status": status,
            "type": "package_vulnerability",
            "effective_severity_level": "high",
            "ignored": False,
            "title": "Prototype Pollution",
        },
        "relationships": {"scan_item": {"data": {"id": project, "type": "project"}}},
    }


class FakeSnyk:
    """Serves issues in pages of two, projects in one page, and a token."""

    def __init__(self, issues: list[dict[str, Any]]) -> None:
        self.issues = issues
        self.calls: list[tuple[str, str, dict[str, list[str]]]] = []
        self.tokens = 0
        self.fail_next_with: int | None = None

    def post(self, url: str, data: dict[str, Any], timeout: float) -> Any:
        self.calls.append(("POST", urlsplit(url).path, {}))
        assert url == HOST + "/oauth2/token"
        assert data == {"grant_type": "client_credentials", "client_id": "client-id-value",
                        "client_secret": "client-secret-value"}
        self.tokens += 1
        return httpx.Response(200, json={"access_token": f"tok{self.tokens}",
                                         "expires_in": 3599, "token_type": "bearer"},
                              request=httpx.Request("POST", url))

    def get(self, url: str, params: Any, headers: dict[str, str], timeout: float) -> Any:
        parts = urlsplit(url)
        query = parse_qs(parts.query)
        for k, v in (params or {}).items():
            query[k] = [str(v)]
        self.calls.append(("GET", parts.path, query))
        req = httpx.Request("GET", url)
        if self.fail_next_with:
            status, self.fail_next_with = self.fail_next_with, None
            return httpx.Response(status, json={}, request=req)
        assert headers["Authorization"].startswith("bearer tok")
        if parts.path.endswith("/projects"):
            data = [{"id": "p1", "type": "project",
                     "attributes": {"name": "org/repo:package.json", "origin": "azure-repos",
                                    "type": "npm", "target_reference": "main",
                                    "target_file": "package.json", "status": "active"}}]
            return httpx.Response(200, json={"data": data, "links": {}}, request=req)
        start = int(query.get("starting_after", ["0"])[0])
        page = self.issues[start:start + 2]
        links: dict[str, Any] = {}
        if start + 2 < len(self.issues):
            links["next"] = (f"/orgs/{ORG}/issues?version=2026-09-09&limit=100"
                             f"&starting_after={start + 2}")
        return httpx.Response(200, json={"data": page, "links": links}, request=req)


class Provider:
    def get(self, name: str) -> str:
        return SECRETS[name]


@pytest.fixture
def fake(monkeypatch: pytest.MonkeyPatch) -> FakeSnyk:
    f = FakeSnyk([issue("a", "2026-12-02T01:00:00Z"), issue("b", "2026-12-02T02:00:00Z"),
                  issue("c", "2026-12-02T03:00:00Z", project="gone")])
    monkeypatch.setattr(httpx, "post", f.post)
    monkeypatch.setattr(httpx, "get", f.get)
    monkeypatch.setattr(snyk_mod, "get_provider", lambda: Provider())
    return f


def source(hour: int = 12) -> SnykSource:
    s = SnykSource()
    s._now = lambda: datetime(2026, 12, 3, hour, 0, tzinfo=UTC)  # type: ignore[method-assign]
    return s


def issue_queries(fake: FakeSnyk) -> list[dict[str, list[str]]]:
    return [q for m, p, q in fake.calls if m == "GET" and p.endswith("/issues")]


def test_reads_every_page_and_attaches_the_project(fake: FakeSnyk) -> None:
    s = source()
    records = list(s.fetch(s.authenticate(), None))
    assert [r["id"] for r in records] == ["a", "b", "c"]
    assert records[0]["_project"]["name"] == "org/repo:package.json"
    assert records[0]["_project"]["target_reference"] == "main"
    assert records[2]["_project"] is None  # a project no longer listed
    paths = [p for _, p, _ in fake.calls]
    assert paths[0] == "/oauth2/token"
    assert all(p.startswith("/rest/orgs/") for p in paths[1:])


def test_both_statuses_are_asked_for_as_one_comma_separated_value(fake: FakeSnyk) -> None:
    s = source()
    list(s.fetch(s.authenticate(), None))
    first = issue_queries(fake)[0]
    assert first["status"] == ["open,resolved"]
    assert first["version"] == ["2026-09-09"] and first["limit"] == ["100"]


def test_the_first_run_reads_everything(fake: FakeSnyk) -> None:
    s = source()
    list(s.fetch(s.authenticate(), None))
    assert "updated_after" not in issue_queries(fake)[0]


def test_an_incremental_run_reads_from_the_cursor_less_the_lag(
    fake: FakeSnyk, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SECOPS_SNYK_LAG_SECONDS", "900")
    s = source(hour=12)
    list(s.fetch(s.authenticate(), "2026-12-02T03:00:00Z"))
    assert issue_queries(fake)[0]["updated_after"] == ["2026-12-02T02:45:00Z"]


# Whether ignoring an issue moves its updated_at is not documented, so one run
# a day reads everything and the upsert corrects what an incremental read missed.
def test_the_full_read_hour_ignores_the_cursor(
    fake: FakeSnyk, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SECOPS_SNYK_FULL_READ_HOUR", "3")
    s = source(hour=3)
    list(s.fetch(s.authenticate(), "2026-12-02T03:00:00Z"))
    assert "updated_after" not in issue_queries(fake)[0]


def test_the_watermark_is_capped_at_the_scan_start_less_the_skew(fake: FakeSnyk) -> None:
    ctx = context.RunContext(source="snyk", run_id=1)
    with context.running(ctx):
        s = source(hour=12)
        list(s.fetch(s.authenticate(), None))
    assert ctx.watermark_ceiling == "2026-12-03T11:55:00+00:00"


def test_a_401_refreshes_the_token_once_and_retries(fake: FakeSnyk) -> None:
    s = source()
    creds = s.authenticate()
    fake.fail_next_with = 401
    assert len(list(s.fetch(creds, None))) == 3
    assert fake.tokens == 2


def test_the_token_is_reused_within_its_lifetime(fake: FakeSnyk) -> None:
    s = source()
    list(s.fetch(s.authenticate(), None))
    assert fake.tokens == 1


def test_the_row_partitions_on_created_at_and_marks_on_updated_at(fake: FakeSnyk) -> None:
    s = source()
    rec = issue("a", "2026-12-02T01:00:00Z")
    row = s.to_row(rec, 7)
    assert row[0] == "a" and row[2] == "2026-12-01T10:00:00Z" and row[3] == 7
    assert s.watermark_of(rec) == "2026-12-02T01:00:00Z"
    assert s.fetch_order_is_watermark_order is False


def test_the_secret_host_and_org_are_registered_for_redaction(fake: FakeSnyk) -> None:
    from secops_ingest import redaction

    redaction._REGISTRY.clear()
    source().authenticate()
    text = redaction.scrub(f"x client-secret-value {ORG} api.example.com y")
    assert "client-secret-value" not in text and ORG not in text and "api.example.com" not in text
    redaction._REGISTRY.clear()


@pytest.mark.parametrize("url, host", [
    ("https://api.snyk.example.com/rest", "https://api.snyk.example.com"),
    ("https://api.snyk.example.com", "https://api.snyk.example.com"),
    ("api.eu.snyk.example.com", "https://api.eu.snyk.example.com"),
])
def test_the_host_is_taken_with_or_without_rest(url: str, host: str) -> None:
    assert api_host(url) == host


def test_http_is_refused() -> None:
    with pytest.raises(ValueError, match="https"):
        api_host("http://api.snyk.example.com")


@pytest.mark.parametrize("name, value", [
    ("SECOPS_SNYK_FULL_READ_HOUR", "24"),
    ("SECOPS_SNYK_LAG_SECONDS", "0"),
    ("SECOPS_SNYK_TIMEOUT_SEC", "x"),
])
def test_bad_configuration_is_refused_at_construction(
    monkeypatch: pytest.MonkeyPatch, name: str, value: str
) -> None:
    monkeypatch.setenv(name, value)
    with pytest.raises(ValueError, match=name):
        SnykSource()
