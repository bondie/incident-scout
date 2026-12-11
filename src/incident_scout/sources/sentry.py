from __future__ import annotations

import re
from collections.abc import Sequence
from types import TracebackType
from typing import Any

import httpx

from ..models import Alert, Series
from .base import SourceError

URL = "https://sentry.io"
PAGE = 100
MAX_PAGES = 10
MEASURES = ("events", "users")
_NEXT = re.compile(r'<([^>]+)>;\s*rel="next";\s*results="true"')


class SentryTelemetry:
    """Issues of one Sentry organization from its REST API: new, regressed or escalating
    errors, each issue one series whose value is its events (or users) in the window."""

    def __init__(
        self,
        org: str,
        token: str,
        url: str = URL,
        projects: Sequence[str] = (),
        environments: Sequence[str] = (),
        timeout: float = 30,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.org = org
        self.url = url.rstrip("/")
        self.projects = tuple(projects)
        self.environments = tuple(environments)
        self._project_ids: list[str] | None = None
        headers = {"Authorization": f"Bearer {token}"}
        self._client = httpx.AsyncClient(headers=headers, timeout=timeout, transport=transport)

    async def __aenter__(self) -> SentryTelemetry:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await self._client.aclose()

    async def issues(
        self, query: str, since_seconds: int, now: float, measure: str = "events"
    ) -> list[Series]:
        """Issues matching the Sentry search `query` that had events in the last
        `since_seconds`, with their events or affected users in that window as the value."""
        if measure not in MEASURES:
            raise SourceError(f"Unknown Sentry measure {measure!r}, expected events or users")
        params: dict[str, Any] = {
            "query": query,
            "statsPeriod": f"{since_seconds}s",
            "limit": PAGE,
        }
        if self.environments:
            params["environment"] = list(self.environments)
        if self.projects:
            params["project"] = await self._ids()
        issues = await self._pages(f"/api/0/organizations/{self.org}/issues/", params)
        return [_series(issue, measure, now) for issue in issues]

    async def query(self, promql: str, at: float | None = None) -> list[Series]:
        raise _unsupported("promql")

    async def query_range(self, promql: str, start: float, end: float, step: int) -> list[Series]:
        raise _unsupported("promql")

    async def logs(self, logql: str, since: str) -> list[Series]:
        raise _unsupported("logql")

    async def alerts(self) -> list[Alert]:
        raise _unsupported("alertmanager")

    async def _ids(self) -> list[str]:
        """Project slugs resolved to IDs once, so a typo fails loudly instead of matching
        nothing."""
        if self._project_ids is None:
            found = await self._pages(f"/api/0/organizations/{self.org}/projects/", {})
            by_slug = {str(p.get("slug")): str(p.get("id")) for p in found}
            missing = [slug for slug in self.projects if slug not in by_slug]
            if missing:
                raise SourceError(
                    f"Sentry projects not found, or the token cannot read them: "
                    f"{', '.join(missing)}"
                )
            self._project_ids = [by_slug[slug] for slug in self.projects]
        return self._project_ids

    async def _pages(self, path: str, params: dict[str, Any]) -> list[dict[str, Any]]:
        url = self.url + path
        found: list[dict[str, Any]] = []
        for page in range(MAX_PAGES):
            response = await self._get(url, params if page == 0 else None)
            payload = _json(response, url)
            if not isinstance(payload, list):
                raise SourceError(f"{url}: HTTP {response.status_code}, unexpected reply")
            found += [item for item in payload if isinstance(item, dict)]
            following = _next(response.headers.get("Link", ""))
            if following is None:
                return found
            url = following
        raise SourceError(f"{path}: more than {MAX_PAGES} pages of results, narrow the query")

    async def _get(self, url: str, params: dict[str, Any] | None) -> httpx.Response:
        try:
            response = await self._client.get(url, params=params)
        except httpx.HTTPError as error:
            raise SourceError(f"{url}: {error}") from error
        if response.is_error:
            detail = ""
            try:
                payload = response.json()
                if isinstance(payload, dict):
                    detail = str(payload.get("detail") or "")
            except ValueError:
                pass
            raise SourceError(f"{url}: HTTP {response.status_code} {detail}".rstrip())
        return response


def _json(response: httpx.Response, url: str) -> Any:
    try:
        return response.json()
    except ValueError as error:
        raise SourceError(f"{url}: HTTP {response.status_code}, not JSON") from error


def _next(link: str) -> str | None:
    match = _NEXT.search(link)
    return match.group(1) if match else None


def _series(issue: dict[str, Any], measure: str, now: float) -> Series:
    project = issue.get("project") or {}
    events = _number(issue.get("count"))
    users = _number(issue.get("userCount"))
    labels = {
        "issue": str(issue.get("shortId") or issue.get("id") or ""),
        "project": str(project.get("slug") or "") if isinstance(project, dict) else "",
        "title": str(issue.get("title") or ""),
        "culprit": str(issue.get("culprit") or ""),
        "level": str(issue.get("level") or ""),
        "status": str(issue.get("substatus") or issue.get("status") or ""),
        "first_seen": str(issue.get("firstSeen") or ""),
        "events": f"{events:g}",
        "users": f"{users:g}",
        "link": str(issue.get("permalink") or ""),
    }
    return Series(labels, [(now, users if measure == "users" else events)])


def _number(value: Any) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0


def _unsupported(kind: str) -> SourceError:
    return SourceError(f"A sentry source has no {kind}; use sentry or tls rules")
