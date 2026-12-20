"""Offline tests for the Avanan connector.

No network: httpx.get and httpx.post are routed to a fake SmartAPI that checks
every request's signature and serves events in the shapes measured against a
live tenant on 2026-12-17: 100 a page in life (3 here), the same scrollId on
every page, and content fields the connector must not land.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlsplit

import pytest

httpx = pytest.importorskip("httpx", reason="needs the 'http' extra")

from secops_ingest.common import context  # noqa: E402
from secops_ingest.sources import avanan as avanan_mod  # noqa: E402
from secops_ingest.sources.avanan import (  # noqa: E402
    AvananSource,
    api_base,
    av_date,
    keep,
    signature,
)

HOST = "smart-api.example.com"
CLIENT = "client-id-value"
KEY = "api-key-value"
SECRETS = {"avanan.base_url": HOST, "avanan.client_id": CLIENT, "avanan.api_key": KEY}
NOW = datetime(2026, 12, 17, 12, 0, tzinfo=UTC)
PAGE = 3


def event(eid: str, created: datetime, kind: str = "phishing",
          state: str = "remediated") -> dict[str, Any]:
    return {
        "eventId": eid,
        "customerId": "tenant",
        "saas": "office365_emails",
        "entityId": f"entity-{eid}",
        "entityLink": "https://portal.example.com/entity",
        "state": state,
        "type": kind,
        "severity": "3",
        "confidenceIndicator": "malicious",
        "eventCreated": created.isoformat(),
        "description": "Phishing sent by someone@example.com: Subject line",
        "data": {"subject": "Subject line"},
        "senderAddress": "someone@example.com",
        "availableEventActions": [{"actionName": "quarantine"}],
        "actions": [{"actionType": "quarantine", "createTime": created.isoformat(),
                     "relatedEntityId": f"entity-{eid}", "actionParams": {"x": 1}}],
    }


class FakeAvanan:
    """Signs nothing and checks everything: every request's signature, date
    form and uniqueness. Events are filtered by window and type, as the API
    does, and served PAGE at a time behind one constant scrollId."""

    def __init__(self, events: list[dict[str, Any]]) -> None:
        self.events = events
        self.queries: list[dict[str, Any]] = []
        self.req_ids: list[str] = []
        self.tokens = 0
        self.auth_status = 200
        self.query_401s = 0
        self.repeat_pages = False
        self.offsets: dict[tuple[Any, ...], int] = {}
        self.overcount = 0

    def _check(self, headers: dict[str, str], path: str) -> None:
        rid, date = headers["x-av-req-id"], headers["x-av-date"]
        assert rid not in self.req_ids, "a request id was reused: a replay"
        self.req_ids.append(rid)
        datetime.strptime(date, "%Y-%m-%dT%H:%M:%S.%f")
        assert headers["x-av-app-id"] == CLIENT
        assert headers["x-av-sig"] == signature(rid, CLIENT, date, KEY, path)

    def get(self, url: str, headers: dict[str, str], timeout: float) -> Any:
        assert url == f"https://{HOST}/v1.0/auth"
        assert "x-av-token" not in headers
        self._check(headers, "")
        req = httpx.Request("GET", url)
        if self.auth_status != 200:
            return httpx.Response(self.auth_status, json={"message": "x"}, request=req)
        self.tokens += 1
        return httpx.Response(200, text=f'"h.tok{self.tokens}.s"', request=req)

    def post(self, url: str, json: dict[str, Any], headers: dict[str, str],
             timeout: float) -> Any:
        path = urlsplit(url).path
        assert path == "/v1.0/event/query"
        self._check(headers, path)
        req = httpx.Request("POST", url)
        if self.query_401s:
            self.query_401s -= 1
            return httpx.Response(401, json={}, request=req)
        assert headers["x-av-token"] == f"h.tok{self.tokens}.s"
        rd = json["requestData"]
        self.queries.append(rd)
        start = datetime.fromisoformat(rd["startDate"]).replace(tzinfo=UTC)
        end = datetime.fromisoformat(rd["endDate"]).replace(tzinfo=UTC)
        types = rd.get("eventTypes")
        match = [e for e in self.events
                 if start <= datetime.fromisoformat(e["eventCreated"]) < end
                 and (types is None or e["type"] in types)]
        key = (rd["startDate"], rd["endDate"], tuple(types or ()))
        if "scrollId" not in rd or self.repeat_pages:
            self.offsets[key] = 0
        offset = self.offsets[key]
        page = match[offset:offset + PAGE]
        self.offsets[key] = offset + len(page)
        return httpx.Response(200, json={
            "responseEnvelope": {"recordsNumber": len(match) + self.overcount,
                                 "scrollId": "same-every-page"},
            "responseData": [dict(e) for e in page],
        }, request=req)


class Provider:
    def get(self, name: str) -> str:
        return SECRETS[name]


@pytest.fixture
def fake(monkeypatch: pytest.MonkeyPatch) -> FakeAvanan:
    f = FakeAvanan([])
    monkeypatch.setattr(httpx, "get", f.get)
    monkeypatch.setattr(httpx, "post", f.post)
    monkeypatch.setattr(avanan_mod, "get_provider", lambda: Provider())
    return f


def source(now: datetime = NOW) -> AvananSource:
    s = AvananSource()
    s._now = lambda: now  # type: ignore[method-assign]
    return s


def run(s: AvananSource, cursor: str | None) -> list[dict[str, Any]]:
    return list(s.fetch(s.authenticate(), cursor))


# -- the protocol ---------------------------------------------------------------


def test_the_signature_reproduces_the_guides_worked_example() -> None:
    assert signature("d290f1ee-6c54-4b01-90e6", "US:myapp29", "2021-04-10T00:00:00.000Z",
                     "my_avanan_secret") == (
        "2462b23346ab0642b65d7d094aca5fb4c29fd96d0468deceae2704d258e81497")


def test_the_date_always_carries_microseconds_and_no_zone() -> None:
    """isoformat() drops a zero fraction; the live API wants it."""
    assert av_date(datetime(2026, 12, 17, 3, 12, 45, tzinfo=UTC)) == "2026-12-17T03:12:45.000000"
    assert av_date(datetime(2026, 12, 17, 3, 12, 45, 123456, tzinfo=UTC)) == (
        "2026-12-17T03:12:45.123456")


@pytest.mark.parametrize("value", [HOST, f"https://{HOST}", f"https://{HOST}/", f" {HOST} "])
def test_the_base_is_taken_with_or_without_a_scheme(value: str) -> None:
    assert api_base(value) == f"https://{HOST}"


def test_http_is_refused() -> None:
    with pytest.raises(ValueError, match="https"):
        api_base(f"http://{HOST}")


def test_paging_stops_at_records_number_despite_a_constant_scroll_id(fake: FakeAvanan) -> None:
    fake.events = [event(f"e{i}", NOW - timedelta(hours=5, minutes=i)) for i in range(7)]
    got = run(source(), (NOW - timedelta(hours=1)).isoformat())
    assert sorted(e["eventId"] for e in got) == [f"e{i}" for i in range(7)]
    assert len(fake.queries) <= 3 + 2, "three pages for the window, no runaway scroll"


def test_a_scroll_that_repeats_itself_is_reported_not_looped(
    fake: FakeAvanan, caplog: pytest.LogCaptureFixture
) -> None:
    fake.repeat_pages = True
    fake.events = [event(f"e{i}", NOW - timedelta(hours=5, minutes=i)) for i in range(7)]
    ctx = context.RunContext(source="avanan", run_id=1)
    with context.running(ctx):
        got = run(source(), (NOW - timedelta(hours=1)).isoformat())
    assert len(got) == PAGE
    assert ctx.partial and "read 3 of 7" in ctx.partial[0]


def test_a_count_one_ahead_of_a_scroll_that_ends_is_complete(fake: FakeAvanan) -> None:
    """Measured: recordsNumber 4,664, then 4,663 events and an empty page."""
    fake.overcount = 1
    fake.events = [event(f"e{i}", NOW - timedelta(hours=40, minutes=i)) for i in range(7)]
    ctx = context.RunContext(source="avanan", run_id=1)
    s = source()
    with context.running(ctx):
        got = run(s, (NOW - timedelta(hours=1)).isoformat())
    assert len(got) == 7 and not ctx.partial
    assert max(s.watermark_of(e) for e in got) == (NOW - timedelta(hours=48)).isoformat()


def test_a_scroll_that_ends_far_below_its_count_is_incomplete(fake: FakeAvanan) -> None:
    fake.overcount = 50
    fake.events = [event(f"e{i}", NOW - timedelta(hours=5, minutes=i)) for i in range(7)]
    ctx = context.RunContext(source="avanan", run_id=1)
    with context.running(ctx):
        run(source(), (NOW - timedelta(hours=1)).isoformat())
    assert any("read 7 of 57" in p for p in ctx.partial)


def test_an_unrecognised_client_fails_at_once_without_retrying(fake: FakeAvanan) -> None:
    fake.auth_status = 500
    with pytest.raises(RuntimeError, match="not recognised"):
        run(source(), None)
    assert len(fake.req_ids) == 1


def test_a_401_fetches_a_new_token_once(fake: FakeAvanan) -> None:
    fake.events = [event("e1", NOW - timedelta(hours=2))]
    fake.query_401s = 1
    got = run(source(), (NOW - timedelta(hours=1)).isoformat())
    assert [e["eventId"] for e in got] == ["e1"]
    assert fake.tokens == 2


def test_the_token_is_requested_once_per_run(fake: FakeAvanan) -> None:
    run(source(), None)
    assert fake.tokens == 1


# -- what is read -----------------------------------------------------------------


def test_the_first_run_backfills_every_type_in_one_day_windows(fake: FakeAvanan) -> None:
    s = source()
    windows = s.plan(None)
    assert len(windows) == 90
    assert windows[0][0] == NOW - timedelta(days=90) and windows[-1][1] == NOW
    assert not any(threats for _, _, threats in windows)
    assert all(b - a <= timedelta(days=1) for a, b, _ in windows)


def test_a_normal_run_rereads_the_look_back(fake: FakeAvanan) -> None:
    windows = source().plan((NOW - timedelta(minutes=50)).isoformat())
    assert windows[0][0] == NOW - timedelta(hours=48)
    assert len(windows) == 2 and not any(t for _, _, t in windows)


def test_a_host_that_was_down_catches_up_from_the_cursor(fake: FakeAvanan) -> None:
    windows = source().plan((NOW - timedelta(days=7)).isoformat())
    assert windows[0][0] == NOW - timedelta(days=7) and len(windows) == 7


def test_the_full_read_hour_adds_the_threat_re_read(fake: FakeAvanan) -> None:
    at = NOW.replace(hour=2)
    fake.events = [event("old-threat", at - timedelta(days=10), kind="anomaly", state="new"),
                   event("old-spam", at - timedelta(days=10), kind="spam"),
                   event("new-spam", at - timedelta(hours=3), kind="spam")]
    s = source(at)
    windows = s.plan((at - timedelta(hours=1)).isoformat())
    threat = [w for w in windows if w[2]]
    assert threat[0][0] == at - timedelta(days=30) and threat[-1][1] == at - timedelta(hours=48)
    got = {e["eventId"] for e in run(s, (at - timedelta(hours=1)).isoformat())}
    assert got == {"old-threat", "new-spam"}, "old graymail and spam are not re-read"
    assert all(q.get("eventTypes") for q in fake.queries
               if datetime.fromisoformat(q["startDate"]).replace(tzinfo=UTC)
               < at - timedelta(hours=48))


def test_outside_the_full_read_hour_there_is_no_threat_re_read(fake: FakeAvanan) -> None:
    assert not any(t for _, _, t in source().plan((NOW - timedelta(hours=1)).isoformat()))


# -- the cursor -------------------------------------------------------------------


def test_marks_never_go_down_so_a_stopped_backfill_resumes(fake: FakeAvanan) -> None:
    s = source()
    fake.events = [event(f"e{d}", NOW - timedelta(days=d, hours=1)) for d in range(1, 90, 7)]
    got = run(s, None)
    marks = [datetime.fromisoformat(s.watermark_of(e)) for e in got]
    assert marks == sorted(marks)
    assert all(m <= datetime.fromisoformat(e["eventCreated"]) for m, e in zip(marks, got))


def test_a_window_that_ends_short_holds_the_cursor(fake: FakeAvanan) -> None:
    s = source()
    fake.events = [event(f"a{i}", NOW - timedelta(hours=40, minutes=i)) for i in range(5)]
    fake.events += [event("later", NOW - timedelta(hours=2))]
    fake.repeat_pages = True
    ctx = context.RunContext(source="avanan", run_id=1)
    with context.running(ctx):
        got = run(s, (NOW - timedelta(hours=1)).isoformat())
    short_start = (NOW - timedelta(hours=48)).isoformat()
    assert {s.watermark_of(e) for e in got} == {short_start}
    assert ctx.partial


def test_threat_re_read_records_carry_the_cursor_they_started_from(fake: FakeAvanan) -> None:
    at = NOW.replace(hour=2)
    cursor = (at - timedelta(hours=1)).isoformat()
    fake.events = [event("old", at - timedelta(days=10), kind="anomaly", state="new")]
    s = source(at)
    got = run(s, cursor)
    assert [s.watermark_of(e) for e in got] == [cursor]


# -- landing ----------------------------------------------------------------------


def test_no_content_is_landed(fake: FakeAvanan) -> None:
    s = source()
    raw = event("e1", NOW - timedelta(hours=2))
    raw[avanan_mod.WINDOW_KEY] = NOW.isoformat()
    raw["somethingNewFromTheVendor"] = "someone@example.com"
    source_id, payload, event_time, run_id = s.to_row(raw, 7)
    landed = json.loads(payload)
    assert (source_id, event_time, run_id) == ("e1", raw["eventCreated"], 7)
    assert "example.com" not in payload and "Subject" not in payload
    assert set(landed) == set(avanan_mod.KEPT_FIELDS) | {"actions"}
    assert landed["actions"] == [{"actionType": "quarantine",
                                  "createTime": raw["eventCreated"],
                                  "relatedEntityId": "entity-e1"}]


def test_keep_tolerates_missing_actions() -> None:
    assert keep({"eventId": "x", "actions": None})["actions"] == []


def test_a_new_event_type_is_logged_once(
    fake: FakeAvanan, caplog: pytest.LogCaptureFixture
) -> None:
    fake.events = [event(f"e{i}", NOW - timedelta(hours=2, minutes=i), kind="brand_new")
                   for i in range(4)]
    run(source(), (NOW - timedelta(hours=1)).isoformat())
    assert sum("'brand_new' is new" in r.getMessage() for r in caplog.records) == 1


def test_the_secret_host_and_client_are_registered_for_redaction(
    fake: FakeAvanan, monkeypatch: pytest.MonkeyPatch
) -> None:
    registered: list[str] = []
    monkeypatch.setattr(avanan_mod, "register_secret", registered.append)
    run(source(), (NOW - timedelta(hours=1)).isoformat())
    assert {KEY, HOST, CLIENT, "h.tok1.s"} <= set(registered)


@pytest.mark.parametrize("name, value", [
    ("SECOPS_AVANAN_FULL_READ_HOUR", "24"),
    ("SECOPS_AVANAN_LOOKBACK_HOURS", "0"),
    ("SECOPS_AVANAN_BACKFILL_DAYS", "many"),
])
def test_bad_configuration_is_refused_at_construction(
    monkeypatch: pytest.MonkeyPatch, name: str, value: str
) -> None:
    monkeypatch.setenv(name, value)
    with pytest.raises(ValueError, match=name):
        AvananSource()
