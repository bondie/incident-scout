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
_SHORT_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]*$")
_EMAIL = re.compile(r"[\w.+-]+(@|%40)[\w-]+(\.[\w-]+)+", re.IGNORECASE)
_QUERY = re.compile(r"((?:\w+://|(?:^|(?<=[\s\"'`(]))/)[^\s?#\"'<>`]*)\?[^\s\"'<>`]*")
_WORDS = re.compile(r"^[a-z]+([-_][a-z]+)*$")
FRAMES = 8
VALUE_CHARS = 600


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

    async def latest_event(self, short_id: str, frames: int = FRAMES) -> list[str]:
        """What a person reads first on the issue page: the exception, the innermost stack
        frames (`*` marks the application's own code) and the request route. Personal data
        (user, cookies, headers, breadcrumbs) is never read; e-mail addresses in the message
        and token-like path segments are masked."""
        if not _SHORT_ID.match(short_id):
            raise SourceError(f"Invalid Sentry issue {short_id!r}")
        base = f"{self.url}/api/0/organizations/{self.org}"
        found = await self._object(f"{base}/shortids/{short_id}/")
        group = found.get("groupId")
        if not group:
            raise SourceError(f"Sentry issue {short_id} not found")
        return _event_lines(await self._object(f"{base}/issues/{group}/events/latest/"), frames)

    async def _object(self, url: str) -> dict[str, Any]:
        response = await self._get(url, None)
        payload = _json(response, url)
        if not isinstance(payload, dict):
            raise SourceError(f"{url}: HTTP {response.status_code}, unexpected reply")
        return payload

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


def _event_lines(event: dict[str, Any], frames: int) -> list[str]:
    """The exception first, so it can seed a precedent search."""
    entries = {e.get("type"): e.get("data") or {} for e in event.get("entries") or []}
    values = (entries.get("exception") or {}).get("values") or []
    lines = [f"message: {_masked(str(event.get('title') or ''))}"]
    if values:
        raised, *causes = list(reversed(values))
        lines = [f"exception: {_exception(raised)}"]
        lines += [f"  {line}" for line in _frames(raised, frames)]
        lines += [f"caused by: {_exception(cause)}" for cause in causes]
    request = entries.get("request") or {}
    if request.get("url"):
        lines.append(
            f"request: {request.get('method') or ''} {_route(str(request['url']))}".strip()
        )
    lines.append(f"latest event: {event.get('dateCreated') or '?'}")
    return lines


def _exception(value: dict[str, Any]) -> str:
    return f"{value.get('type') or '?'}: {_masked(str(value.get('value') or ''))}"


def _frames(value: dict[str, Any], limit: int) -> list[str]:
    """Innermost first: the three frames where it broke, then the application's own frames
    (`*`), which a vendor-heavy stack would otherwise push out."""
    stack = list(reversed((value.get("stacktrace") or {}).get("frames") or []))
    chosen = stack[:3] + [f for f in stack[3:] if f.get("inApp")]
    return [_frame(f) for f in chosen[:limit]]


def _frame(frame: dict[str, Any]) -> str:
    mark = "*" if frame.get("inApp") else " "
    line = frame.get("lineNo")
    where = f"{frame.get('filename') or frame.get('module') or '?'}:{'?' if line is None else line}"
    return f"{mark} {where} in {frame.get('function') or '?'}"


def _route(url: str) -> str:
    """The URL without credentials and query; e-mails and token-like path segments masked,
    route names (`product-variants`) kept."""
    scheme, _, rest = url.split("?", 1)[0].split("#", 1)[0].rpartition("://")
    host, _, path = rest.partition("/")
    host = host.rpartition("@")[2]
    segments = "/".join(_segment(part) for part in path.split("/"))
    return f"{scheme}://{host}/{segments}" if scheme else f"{host}/{segments}"


def _segment(part: str) -> str:
    if _EMAIL.search(part):
        return "<email>"
    if len(part) < 8 or (_WORDS.match(part) and (len(part) < 20 or "-" in part or "_" in part)):
        return part
    mixed = part != part.lower() and part != part.upper()
    if any(c.isdigit() for c in part) or mixed or len(part) >= 20:
        return "<id>"
    return part


def _masked(text: str) -> str:
    """Exception messages and titles: e-mails masked, URL query strings cut."""
    return _EMAIL.sub("<email>", _QUERY.sub(r"\1?<query>", text))[:VALUE_CHARS]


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
