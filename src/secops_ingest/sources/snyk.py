"""Snyk connector -- pulls application-security issues for one Snyk org.

    python -m secops_ingest snyk

Snyk issues are open-source dependency vulnerabilities and licence issues,
static-analysis (Snyk Code) findings, and infrastructure-as-code
misconfigurations. They come from repositories, not endpoints.

They MUTATE, like DefectDojo's findings: an issue is created once and then
fixed, reopened, ignored and re-scored. So the cursor is the modification time
(`updated_at`), never `created_at`, which would read each issue on the day it
appears and never see it resolved.

WHAT THE API GIVES, AND WHAT IT DOES NOT (REST version pinned below):

  * `GET /rest/orgs/{org}/issues` with `updated_after`: a real server-side
    filter on the modification axis, which DefectDojo lacks. A run reads what
    changed, not the collection.
  * Cursor pagination (`links.next`), at most 100 per page. Snyk documents it as
    consistent while the collection changes, which offset paging is not.
  * Pages come in INSERTION ORDER, not `updated_at` order, and Snyk documents
    that a `sort` voids the consistency guarantee. So this source is declared
    unordered: the watermark moves only when a run completes, to the highest
    `updated_at` read, capped at the scan's start (see `fetch`).
  * `status` is a comma-separated list (`explode: false` in the spec). Both
    statuses are asked for explicitly, so a resolved issue is collected whatever
    the default listing does.

AUTHENTICATION: OAuth 2.0 client credentials, a Snyk service account's id and
secret, at `{host}/oauth2/token`. Measured 2026-12-02: a token lives one hour
and no refresh token is issued, so a new one is requested when the current one
is near expiry, or once after a 401.

PROJECTS: each issue names its project by id only. The project list is read
once per run and each issue lands with `_project` attached (name, origin,
target reference and file), so the mart can say which repository an issue is
in without a second source or table.

IGNORES: `ignored` is an issue attribute. Whether ignoring an issue moves its
`updated_at` is not documented, and could not be measured on an org with no
ignored issues. So one run a day, in SECOPS_SNYK_FULL_READ_HOUR, reads every
issue without `updated_after`: anything an incremental read missed is corrected
within a day, and an upsert absorbs the rest.

Credentials, one secret with four fields, read as `<secret>.<field>`:

    url            the API host for the account's region (api.snyk.io,
                   api.eu.snyk.io, ...), with https://; a trailing /rest is fine
    client_id      the service account's OAuth client id
    client_secret  its client secret
    org_id         the org to read

Configuration:
    SECOPS_SNYK_SECRET          secret name (default snyk)
    SECOPS_SNYK_API_VERSION     REST version (default 2026-09-09)
    SECOPS_SNYK_LAG_SECONDS     re-read window below the cursor (default 900)
    SECOPS_SNYK_FULL_READ_HOUR  UTC hour of the daily full read, 0-23 (default 3)
    SECOPS_SNYK_TIMEOUT_SEC     per-request timeout (default 60)
    SECOPS_SNYK_CLOCK_SKEW_SEC  how far this host's clock may lead Snyk's (default 300)
"""

from __future__ import annotations

import logging
import os
import time
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from functools import partial
from typing import Any
from urllib.parse import urlsplit

from ..common import context
from ..common.http import decode_json, with_retries
from ..common.payload import to_json
from ..common.watermark import comparable
from ..redaction import register_secret
from ..secrets import get_provider

log = logging.getLogger(__name__)

API_VERSION = "2026-09-09"
PAGE_LIMIT = 100          # the API's maximum
DEFAULT_LAG_SECONDS = 900
DEFAULT_FULL_READ_HOUR = 3
DEFAULT_TIMEOUT_SEC = 60
DEFAULT_CLOCK_SKEW_SEC = 300
#: Replace a token this long before it expires.
TOKEN_MARGIN_SEC = 300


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


def api_host(url: str) -> str:
    """https://<host> from the stored url, which may carry a /rest suffix.

    Refuses anything but https://: the client secret is POSTed to it.
    """
    parts = urlsplit(url if "://" in url else f"https://{url}")
    if parts.scheme.lower() != "https" or not parts.netloc:
        raise ValueError(
            f"snyk url must be an https:// API host, got scheme {parts.scheme or 'none'!r}"
        )
    return f"https://{parts.netloc}"


class SnykSource:
    name = "snyk"
    table = "raw_snyk.issues"

    #: Snyk pages in insertion order, not by updated_at, and documents that a
    #: sort voids its consistent-pagination guarantee. A stopped run therefore
    #: cannot vouch for any mark below the highest it read, and keeps none.
    fetch_order_is_watermark_order = False

    def __init__(self) -> None:
        self.secret = os.environ.get("SECOPS_SNYK_SECRET", "snyk")
        self.version = os.environ.get("SECOPS_SNYK_API_VERSION") or API_VERSION
        self.lag_seconds = _env_int("SECOPS_SNYK_LAG_SECONDS", DEFAULT_LAG_SECONDS)
        self.full_read_hour = _env_int("SECOPS_SNYK_FULL_READ_HOUR", DEFAULT_FULL_READ_HOUR,
                                       low=0, high=23)
        self.timeout_sec = _env_int("SECOPS_SNYK_TIMEOUT_SEC", DEFAULT_TIMEOUT_SEC)
        self.clock_skew_sec = _env_int("SECOPS_SNYK_CLOCK_SKEW_SEC", DEFAULT_CLOCK_SKEW_SEC)

    # -- credentials --------------------------------------------------------

    def authenticate(self) -> Any:
        provider = get_provider()
        host = api_host(provider.get(f"{self.secret}.url"))
        client_id = provider.get(f"{self.secret}.client_id")
        client_secret = provider.get(f"{self.secret}.client_secret")
        org_id = provider.get(f"{self.secret}.org_id")
        register_secret(client_secret)
        # The host and org name the tenant, as the Cortex FQDN does; httpx logs
        # full URLs at INFO, so both are registered for redaction.
        register_secret(urlsplit(host).netloc)
        register_secret(org_id)
        self._host = host
        self._client_id = client_id
        self._client_secret = client_secret
        self._token: str | None = None
        self._token_expires = 0.0
        return {"host": host, "org_id": org_id}

    def _bearer(self, *, force: bool = False) -> str:
        if not force and self._token and time.monotonic() < self._token_expires:
            return self._token
        body = with_retries(partial(self._post_token))
        token = body.get("access_token")
        if not isinstance(token, str) or not token:
            raise RuntimeError("snyk token endpoint returned no access_token")
        register_secret(token)
        lifetime = float(body.get("expires_in") or 0)
        self._token = token
        self._token_expires = time.monotonic() + max(lifetime - TOKEN_MARGIN_SEC, 0.0)
        return token

    def _post_token(self) -> dict[str, Any]:
        """One token request. Separated so tests can drive the source offline."""
        import httpx

        resp = httpx.post(
            f"{self._host}/oauth2/token",
            data={"grant_type": "client_credentials", "client_id": self._client_id,
                  "client_secret": self._client_secret},
            timeout=float(self.timeout_sec),
        )
        resp.raise_for_status()
        return dict(decode_json(resp))

    # -- reading ------------------------------------------------------------

    def _get(self, url: str, params: dict[str, Any] | None) -> dict[str, Any]:
        """One authenticated GET, refreshing the token once on a 401."""
        import httpx

        for attempt in (0, 1):
            resp = httpx.get(
                url, params=params,
                headers={"Authorization": f"bearer {self._bearer(force=attempt == 1)}",
                         "Accept": "application/vnd.api+json"},
                timeout=float(self.timeout_sec),
            )
            if resp.status_code == 401 and attempt == 0:
                continue
            resp.raise_for_status()
            return dict(decode_json(resp))
        raise AssertionError("unreachable")  # pragma: no cover

    def _pages(self, creds: Any, path: str, params: dict[str, Any]) -> Iterator[dict[str, Any]]:
        """Every item of a paginated collection, following links.next."""
        url: str | None = f"{creds['host']}/rest{path}"
        query: dict[str, Any] | None = {"version": self.version, "limit": PAGE_LIMIT, **params}
        while url:
            body = with_retries(partial(self._get, url, query))
            yield from body.get("data") or []
            nxt = (body.get("links") or {}).get("next")
            href = nxt.get("href") if isinstance(nxt, dict) else nxt
            # links.next is a path that already carries version, limit and the
            # cursor; it may or may not start with /rest.
            if href:
                if href.startswith("http"):
                    url = href
                else:
                    url = creds["host"] + (href if href.startswith("/rest") else "/rest" + href)
            else:
                url = None
            query = None

    def _projects(self, creds: Any) -> dict[str, dict[str, Any]]:
        out: dict[str, dict[str, Any]] = {}
        for item in self._pages(creds, f"/orgs/{creds['org_id']}/projects", {}):
            a = item.get("attributes") or {}
            out[str(item.get("id"))] = {
                "name": a.get("name"),
                "origin": a.get("origin"),
                "type": a.get("type"),
                "target_reference": a.get("target_reference"),
                "target_file": a.get("target_file"),
                "status": a.get("status"),
            }
        return out

    def _now(self) -> datetime:
        """Separated so tests can freeze the clock."""
        return datetime.now(UTC)

    def fetch(self, creds: Any, cursor: str | None) -> Iterator[dict[str, Any]]:
        """Yield issues changed since the cursor, less the lag window.

        THE WATERMARK IS CAPPED AT THE SCAN'S START, as in the DefectDojo
        connector. Pages are not a snapshot: an issue on a page already read can
        change while the run continues, and its new updated_at may be below the
        highest mark this run sees later. Every change before the scan started
        is in what the scan reads, so the start, less the clock skew to Snyk,
        is the highest mark this run can vouch for.
        """
        now = self._now()
        context.cap_watermark((now - timedelta(seconds=self.clock_skew_sec)).isoformat())

        params: dict[str, Any] = {"status": "open,resolved"}
        full = cursor is None or now.hour == self.full_read_hour
        if not full and cursor is not None:
            since = comparable(cursor) - timedelta(seconds=self.lag_seconds)
            params["updated_after"] = since.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        log.info("reading %s issues%s", "every" if full else "changed",
                 "" if full else f" since {params['updated_after']}")

        projects = self._projects(creds)
        log.info("%d projects", len(projects))
        count = 0
        for item in self._pages(creds, f"/orgs/{creds['org_id']}/issues", params):
            rel = ((item.get("relationships") or {}).get("scan_item") or {}).get("data") or {}
            item["_project"] = projects.get(str(rel.get("id")))
            count += 1
            yield item
        log.info("%d issues read (%s)", count, "full read" if full else "incremental")

    # -- landing ------------------------------------------------------------

    def to_row(self, record: dict[str, Any], run_id: int) -> tuple[Any, ...]:
        """created_at partitions the row: it never changes. updated_at is the
        watermark, which changes whenever the issue does."""
        a = record.get("attributes") or {}
        return (
            str(record["id"]),
            to_json(record, identifier=str(record["id"])),
            a.get("created_at") or a.get("updated_at"),
            run_id or None,
        )

    def watermark_of(self, record: dict[str, Any]) -> Any:
        a = record.get("attributes") or {}
        return a.get("updated_at") or a.get("created_at")


SOURCE = SnykSource()
