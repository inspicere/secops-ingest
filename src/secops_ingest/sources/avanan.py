"""Avanan connector -- email and collaboration security events (Check Point
Harmony Email & Collaboration), from the SmartAPI.

    python -m secops_ingest avanan

An event is one detection on one message or file: phishing, malware, DLP, an
anomaly, graymail, spam. It is created when Avanan detects it and then MUTATES
as it is handled (new -> remediated, dismissed or exception).

WHAT THE API GIVES, AND WHAT IT DOES NOT (measured 2026-12-17; the vendor's
SmartAPI guide v1.40 is from 2022 and wrong where noted):

  * `POST /v1.0/event/query` filters on creation time (`startDate`, `endDate`)
    and on type, state, severity and SaaS. There is no "changed since", so a
    state change is only seen by reading the event again.
  * 100 events a page. The envelope's `scrollId` is the SAME on every page, so
    it cannot mark the end: paging stops when the events read reach
    `recordsNumber`, or at an empty page. A page that brings nothing new also
    stops it, and the window is reported incomplete rather than looped on.
  * `recordsNumber` can run a little ahead of what the scroll delivers.
    Measured 2026-12-20: one day's window said 4,664 and delivered 4,663
    distinct events, then an empty page, identically on two passes. So a scroll
    that ENDS (an empty page) within SHORTFALL_TOLERANCE of the count is
    complete, and logged; only a scroll cut short (a repeated page, the page
    cap, no scrollId) or one far below its count is reported incomplete. That
    matters because an incomplete window holds the cursor, and a window the
    API will never fill would hold it there for good.
  * `x-av-date` must be naive UTC with microseconds and no `Z`
    (`2026-12-17T03:12:45.123456`), as XSOAR's own Check Point HEC integration
    sends it. The guide's `...000Z` form is answered with HTTP 500, which is
    also how /auth answers an unknown client: 500 there means "not recognised",
    and is not retried.
  * Every request is signed and carries a fresh request id and date: a reused
    pair is a replay. So a retry is a new request, built from scratch.

WHAT IS READ:

  * 99% of events are graymail and spam, and almost every threat is remediated
    at delivery (p99 under a minute). What changes later are the few events
    left for a person to review, mostly anomalies.
  * So every run reads every event created in the last
    SECOPS_AVANAN_LOOKBACK_HOURS (48), and the run in
    SECOPS_AVANAN_FULL_READ_HOUR also re-reads the threat types (not graymail or
    spam) back SECOPS_AVANAN_THREAT_LOOKBACK_DAYS (30), to catch an anomaly
    reviewed days later.
  * The first run reads every event back SECOPS_AVANAN_BACKFILL_DAYS (90).

Reads are cut into windows of one day at most, oldest first: a window is about
6,000 events, 60 pages, and no single scroll grows without bound.

THE CURSOR MEANS "EVERY WINDOW BEFORE THIS WAS READ IN FULL". A record's mark
is the start of the window it was read in, so marks never go down and the
source is declared ordered: a 90-day backfill (about 30 minutes) that meets the
run's deadline keeps the window it reached, and the next run continues from
there instead of starting again. Each run reads all types from the cursor or
the look-back, whichever is older, so a host that was down a week catches up.
Records from the daily threat re-read carry the cursor they started from, which
the run had already vouched for.

NO MESSAGE CONTENT IS LANDED. An event's description, data, sender address and
links name people and messages; the dashboards need counts, types, states and
timings. Only the fields in KEPT_FIELDS are written, so a field the vendor adds
later is dropped until someone decides to keep it.

Credentials, one secret with three fields, read as `<secret>.<field>`:

    base_url   the regional SmartAPI host (smart-api-production-1-us.avanan.net);
               the scheme is optional and must be https if given
    client_id  the app client id
    api_key    the client secret: it signs every request and is never sent

Configuration:
    SECOPS_AVANAN_SECRET                secret name (default avanan)
    SECOPS_AVANAN_LOOKBACK_HOURS        all-types re-read window (default 48)
    SECOPS_AVANAN_THREAT_LOOKBACK_DAYS  daily threat re-read window (default 30)
    SECOPS_AVANAN_BACKFILL_DAYS         first-run window (default 90)
    SECOPS_AVANAN_FULL_READ_HOUR        UTC hour of the threat re-read, 0-23 (default 2)
    SECOPS_AVANAN_TIMEOUT_SEC           per-request timeout (default 60)
"""

from __future__ import annotations

import base64
import hashlib
import logging
import os
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from functools import partial
from typing import Any
from urllib.parse import urlsplit

from ..common import context
from ..common.http import decode_json, report_auth_failure, with_retries
from ..common.payload import to_json
from ..common.watermark import comparable
from ..redaction import register_secret
from ..secrets import get_provider

log = logging.getLogger(__name__)

API_VERSION = "v1.0"
DEFAULT_LOOKBACK_HOURS = 48
DEFAULT_THREAT_LOOKBACK_DAYS = 30
DEFAULT_BACKFILL_DAYS = 90
DEFAULT_FULL_READ_HOUR = 2
DEFAULT_TIMEOUT_SEC = 60
#: The longest window one scroll walks.
WINDOW = timedelta(days=1)
#: Pages one window may take: 100 a page, about 60 a day measured.
PAGE_CAP = 1000
#: How far below recordsNumber a scroll that ends naturally may finish and
#: still be complete: the larger of these. See the module docstring.
SHORTFALL_EVENTS = 5
SHORTFALL_FRACTION = 0.005

#: Everything that is not graymail or spam. The API takes an allow-list only,
#: so a type it adds later is still read every run inside the look-back, just
#: not re-read for the threat window; `fetch` logs any it has not seen before.
#: `suspicious_phishing` is live but not in the guide.
THREAT_TYPES = (
    "phishing", "suspicious_phishing", "malware", "suspicious_malware", "dlp",
    "anomaly", "shadow_it", "malicious_url_click", "malicious_url", "alert",
)
KNOWN_TYPES = frozenset(THREAT_TYPES) | {"graymail", "spam"}

#: The fields landed. Not description, data, senderAddress, entityLink or
#: availableEventActions: see the module docstring.
KEPT_FIELDS = (
    "eventId", "customerId", "saas", "entityId", "state", "type", "severity",
    "confidenceIndicator", "eventCreated",
)
KEPT_ACTION_FIELDS = ("actionType", "createTime", "relatedEntityId")

#: Attached at fetch time, read by watermark_of, never landed.
WINDOW_KEY = "_window_mark"


def _env_int(name: str, default: int, *, low: int = 1, high: int | None = None) -> int:
    raw = os.environ.get(name)
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise ValueError(f"{name} must be an integer, got {raw!r}") from exc
    if value < low or (high is not None and value > high):
        bound = f"between {low} and {high}" if high is not None else f">= {low}"
        raise ValueError(f"{name} must be {bound}, got {value}")
    return value


def api_base(value: str) -> str:
    """https://<host> from the stored base_url, which may have no scheme.

    Refuses anything but https: the requests are signed with the client secret
    and carry the token.
    """
    parts = urlsplit(value.strip() if "://" in value else f"https://{value.strip()}")
    if parts.scheme.lower() != "https" or not parts.netloc:
        raise ValueError(
            f"avanan base_url must be an https host, got scheme {parts.scheme or 'none'!r}"
        )
    return f"https://{parts.netloc}"


def av_date(when: datetime) -> str:
    """The date form the live API accepts: naive UTC, always with microseconds.

    Not isoformat(), which drops the fraction when it is zero.
    """
    return when.astimezone(UTC).replace(tzinfo=None).strftime("%Y-%m-%dT%H:%M:%S.%f")


def signature(req_id: str, client_id: str, date: str, secret: str, path: str = "") -> str:
    """x-av-sig: sha256 hex of base64(req_id + client_id + date + path + secret).

    `path` is the request path (`/v1.0/event/query`), and is empty for /auth.
    """
    raw = f"{req_id}{client_id}{date}{path}{secret}".encode()
    return hashlib.sha256(base64.b64encode(raw)).hexdigest()


def keep(event: dict[str, Any]) -> dict[str, Any]:
    """The landed form of an event: KEPT_FIELDS, and actions reduced likewise."""
    out = {k: event[k] for k in KEPT_FIELDS if k in event}
    out["actions"] = [
        {k: a[k] for k in KEPT_ACTION_FIELDS if k in a}
        for a in event.get("actions") or []
        if isinstance(a, dict)
    ]
    return out


class AvananSource:
    name = "avanan"
    table = "raw_avanan.events"

    #: A record's mark is the start of the window it was read in, and windows
    #: are read oldest first, so marks never go down: see the module docstring.
    fetch_order_is_watermark_order = True

    def __init__(self) -> None:
        self.secret = os.environ.get("SECOPS_AVANAN_SECRET", "avanan")
        self.lookback = timedelta(
            hours=_env_int("SECOPS_AVANAN_LOOKBACK_HOURS", DEFAULT_LOOKBACK_HOURS))
        self.threat_lookback = timedelta(days=_env_int(
            "SECOPS_AVANAN_THREAT_LOOKBACK_DAYS", DEFAULT_THREAT_LOOKBACK_DAYS))
        self.backfill = timedelta(
            days=_env_int("SECOPS_AVANAN_BACKFILL_DAYS", DEFAULT_BACKFILL_DAYS))
        self.full_read_hour = _env_int("SECOPS_AVANAN_FULL_READ_HOUR",
                                       DEFAULT_FULL_READ_HOUR, low=0, high=23)
        self.timeout_sec = _env_int("SECOPS_AVANAN_TIMEOUT_SEC", DEFAULT_TIMEOUT_SEC)

    # -- credentials --------------------------------------------------------

    def authenticate(self) -> Any:
        provider = get_provider()
        base = api_base(provider.get(f"{self.secret}.base_url"))
        client_id = provider.get(f"{self.secret}.client_id").strip()
        api_key = provider.get(f"{self.secret}.api_key").strip()
        register_secret(api_key)
        # The host and the client id name the tenant; httpx logs full URLs at
        # INFO, and the id is a header on every request.
        register_secret(urlsplit(base).netloc)
        register_secret(client_id)
        self._base = base
        self._client_id = client_id
        self._api_key = api_key
        self._token: str | None = None
        return {"base": base}

    def _headers(self, path: str, *, auth: bool = False) -> dict[str, str]:
        """A fresh id, date and signature: built per request, retries included."""
        req_id = str(uuid.uuid4())
        date = av_date(self._now())
        headers = {
            "x-av-req-id": req_id,
            "x-av-app-id": self._client_id,
            "x-av-date": date,
            "x-av-sig": signature(req_id, self._client_id, date, self._api_key,
                                  "" if auth else path),
            "Accept": "application/json",
        }
        if not auth:
            headers["x-av-token"] = self._bearer()
        return headers

    def _bearer(self, *, force: bool = False) -> str:
        if self._token and not force:
            return self._token
        token = with_retries(self._get_token)
        register_secret(token)
        self._token = token
        return token

    def _get_token(self) -> str:
        """One token request. A 24-hour JWT: one per run is enough."""
        import httpx

        path = f"/{API_VERSION}/auth"
        resp = httpx.get(self._base + path, headers=self._headers(path, auth=True),
                         timeout=float(self.timeout_sec))
        if resp.status_code == 500:
            # Measured: an unknown client id and a malformed date both get a
            # bare 500. Retrying cannot fix either.
            report_auth_failure(500)
            raise RuntimeError(
                "avanan /auth answered 500: the client id or secret is not recognised "
                "by this regional host, or the request date was malformed"
            )
        resp.raise_for_status()
        token = resp.text.strip().strip('"')
        if token.count(".") != 2:
            raise RuntimeError("avanan /auth returned something that is not a token")
        return token

    # -- reading ------------------------------------------------------------

    def _post(self, path: str, body: dict[str, Any]) -> dict[str, Any]:
        """One signed POST, with a new token once after a 401."""
        import httpx

        for attempt in (0, 1):
            if attempt:
                self._bearer(force=True)
            resp = httpx.post(self._base + path, json=body, headers=self._headers(path),
                              timeout=float(self.timeout_sec))
            if resp.status_code == 401 and attempt == 0:
                continue
            resp.raise_for_status()
            return dict(decode_json(resp))
        raise AssertionError("unreachable")  # pragma: no cover

    def _window(self, start: datetime, end: datetime, types: tuple[str, ...] | None,
                short: list[str]) -> Iterator[dict[str, Any]]:
        """Every event created in [start, end), all pages, each once.

        A window that ends short of `recordsNumber` is reported to the run and
        appended to `short`.
        """
        path = f"/{API_VERSION}/event/query"
        request: dict[str, Any] = {"startDate": av_date(start), "endDate": av_date(end)}
        if types:
            request["eventTypes"] = list(types)
        seen: set[str] = set()
        total: int | None = None
        ended = False   # the API said there is no more: an empty page
        for _ in range(PAGE_CAP):
            context.raise_if_stopping()
            body = with_retries(partial(self._post, path, {"requestData": request}))
            envelope = body.get("responseEnvelope") or {}
            data = body.get("responseData") or []
            if total is None:
                total = int(envelope.get("recordsNumber") or 0)
            fresh = [e for e in data if str(e.get("eventId")) not in seen]
            if data and not fresh:
                break   # the scroll repeated itself; reported below
            for event in fresh:
                seen.add(str(event.get("eventId")))
                yield event
            if not data:
                ended = True
                break
            scroll_id = envelope.get("scrollId")
            if not scroll_id or len(seen) >= total:
                break
            request = {**request, "scrollId": scroll_id}
        if total is None or len(seen) >= total:
            return
        missing = total - len(seen)
        reason = (f"window {av_date(start)} to {av_date(end)}: read {len(seen)} of "
                  f"{total} events")
        if ended and missing <= max(SHORTFALL_EVENTS, int(total * SHORTFALL_FRACTION)):
            log.info("%s; the scroll ended, so the count is taken to be the API's", reason)
            return
        context.report_partial(reason)
        short.append(reason)

    def _now(self) -> datetime:
        """Separated so tests can freeze the clock."""
        return datetime.now(UTC)

    def plan(self, cursor: str | None) -> list[tuple[datetime, datetime, bool]]:
        """The windows a run reads, oldest first, as (start, end, threats_only).

        All types from the cursor or the look-back, whichever is older (the
        backfill when there is no cursor). In the full-read hour, the threat
        types alone over the threat look-back, up to where the all-types read
        begins.
        """
        now = self._now()
        if cursor is None:
            all_from = now - self.backfill
        else:
            all_from = min(comparable(cursor).astimezone(UTC), now - self.lookback)
        spans: list[tuple[datetime, datetime, bool]] = []
        if cursor is not None and now.hour == self.full_read_hour:
            threat_from = now - self.threat_lookback
            if threat_from < all_from:
                spans.append((threat_from, all_from, True))
        spans.append((all_from, now, False))
        windows = []
        for start, end, threats in spans:
            while start < end:
                stop = min(start + WINDOW, end)
                windows.append((start, stop, threats))
                start = stop
        return windows

    def fetch(self, creds: Any, cursor: str | None) -> Iterator[dict[str, Any]]:
        windows = self.plan(cursor)
        threat_windows = sum(1 for w in windows if w[2])
        log.info("reading %d window(s) from %s%s", len(windows), av_date(windows[0][0]),
                 f", {threat_windows} of them threats only" if threat_windows else "")
        unknown: set[str] = set()
        short: list[str] = []
        held: str | None = None
        count = 0
        for start, end, threats in windows:
            # An all-types window vouches for its own start: everything before
            # it was read in full. The threat re-read vouches for nothing new,
            # so its records carry the cursor the run began from. Once a window
            # ends short, every later record carries that window's start, so
            # the cursor cannot pass it and the next run reads it again.
            if threats:
                mark = cursor
            elif held is not None:
                mark = held
            else:
                mark = start.isoformat()
            before = len(short)
            for event in self._window(start, end, THREAT_TYPES if threats else None, short):
                kind = event.get("type")
                if isinstance(kind, str) and kind not in KNOWN_TYPES and kind not in unknown:
                    unknown.add(kind)
                    log.warning("avanan event type %r is new: it is read in the "
                                "look-back window but not in the threat re-read", kind)
                event[WINDOW_KEY] = mark
                count += 1
                yield event
            if len(short) > before and not threats and held is None:
                held = start.isoformat()
        log.info("%d events read", count)

    # -- landing ------------------------------------------------------------

    def to_row(self, record: dict[str, Any], run_id: int) -> tuple[Any, ...]:
        """eventCreated partitions the row: it never changes. Only KEPT_FIELDS
        are written."""
        event_id = str(record["eventId"])
        return (
            event_id,
            to_json(keep(record), identifier=event_id),
            record["eventCreated"],
            run_id or None,
        )

    def watermark_of(self, record: dict[str, Any]) -> Any:
        return record[WINDOW_KEY]


SOURCE = AvananSource()
