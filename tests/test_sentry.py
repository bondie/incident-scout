from __future__ import annotations

import asyncio
from collections.abc import Coroutine
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, TypeVar

import httpx
import pytest

from incident_scout.config import ConfigError, build_telemetry, load_config
from incident_scout.engine import backtest
from incident_scout.rules import Rule, evaluate
from incident_scout.sources.base import SourceError
from incident_scout.sources.sentry import SentryTelemetry

from .conftest import FakeTelemetry

T = TypeVar("T")
NOW = datetime(2026, 12, 11, 12, 0, tzinfo=UTC).timestamp()
PROJECTS = [{"id": "11", "slug": "shop-a-server"}, {"id": "12", "slug": "shop-b-server"}]


def run(coroutine: Coroutine[Any, Any, T]) -> T:
    return asyncio.run(coroutine)


def issue(
    short_id: str, count: str = "3", users: int = 0, culprit: str = "/src/A.php"
) -> dict[str, Any]:
    return {
        "id": short_id.lower(),
        "shortId": short_id,
        "title": f"RuntimeException in {short_id}",
        "culprit": culprit,
        "level": "error",
        "status": "unresolved",
        "substatus": "new",
        "firstSeen": "2026-12-11T11:30:00Z",
        "count": count,
        "userCount": users,
        "permalink": f"https://sentry.example/issues/{short_id}/",
        "project": {"id": "11", "slug": "shop-a-server"},
    }


def sentry(
    pages: list[list[dict[str, Any]]],
    status: int = 200,
    known: list[dict[str, Any]] | None = None,
    **options: Any,
) -> tuple[SentryTelemetry, list[httpx.Request]]:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        if request.url.path.endswith("/projects/"):
            return httpx.Response(200, json=PROJECTS if known is None else known)
        page = int(request.url.params.get("cursor", "0"))
        base = "https://sentry.example/api/0/organizations/acme/issues/?project=11&cursor="
        more = "true" if page + 1 < len(pages) else "false"
        headers = {
            "Link": f'<{base}{page - 1}>; rel="previous"; results="{str(page > 0).lower()}"; '
            f'cursor="{page - 1}", <{base}{page + 1}>; rel="next"; results="{more}"; '
            f'cursor="{page + 1}"'
        }
        body: Any = pages[page] if status < 400 else {"detail": "You do not have permission"}
        return httpx.Response(status, json=body, headers=headers)

    transport = httpx.MockTransport(handler)
    telemetry = SentryTelemetry(
        "acme", "secret", url="https://sentry.example/", transport=transport, **options
    )
    return telemetry, requests


def test_issues_become_series_with_events_in_the_window():
    telemetry, requests = sentry([[issue("SHOP-A-1", count="7", users=2)]])
    found = run(telemetry.issues("is:unresolved firstSeen:-24h", 86400, NOW))
    assert len(found) == 1
    assert found[0].points == [(NOW, 7.0)]
    assert found[0].labels == {
        "issue": "SHOP-A-1",
        "project": "shop-a-server",
        "title": "RuntimeException in SHOP-A-1",
        "culprit": "/src/A.php",
        "level": "error",
        "status": "new",
        "first_seen": "2026-12-11T11:30:00Z",
        "events": "7",
        "users": "2",
        "link": "https://sentry.example/issues/SHOP-A-1/",
    }
    request = requests[0]
    assert request.url.path == "/api/0/organizations/acme/issues/"
    assert request.headers["Authorization"] == "Bearer secret"
    assert request.url.params["query"] == "is:unresolved firstSeen:-24h"
    assert request.url.params["statsPeriod"] == "86400s"
    assert "project" not in request.url.params


def test_users_can_be_the_value():
    telemetry, _ = sentry([[issue("SHOP-A-1", count="7", users=2)]])
    assert run(telemetry.issues("", 3600, NOW, "users"))[0].last == 2.0
    with pytest.raises(SourceError, match="Unknown Sentry measure"):
        run(telemetry.issues("", 3600, NOW, "sessions"))


def test_projects_are_resolved_to_ids_once_and_environments_are_passed():
    telemetry, requests = sentry([[]], projects=["shop-b-server"], environments=["prod"])
    run(telemetry.issues("", 3600, NOW))
    run(telemetry.issues("", 3600, NOW))
    paths = [r.url.path for r in requests]
    assert paths.count("/api/0/organizations/acme/projects/") == 1
    issues = [r for r in requests if r.url.path.endswith("/issues/")]
    assert issues[0].url.params.get_list("project") == ["12"]
    assert issues[0].url.params.get_list("environment") == ["prod"]


def test_an_unknown_project_fails_instead_of_matching_nothing():
    telemetry, _ = sentry([[]], projects=["shop-c-server"])
    with pytest.raises(SourceError, match="shop-c-server"):
        run(telemetry.issues("", 3600, NOW))


def test_pages_are_followed_until_the_last_one():
    pages = [[issue("SHOP-A-1")], [issue("SHOP-A-2")], [issue("SHOP-A-3")]]
    telemetry, requests = sentry(pages, projects=["shop-a-server"])
    found = run(telemetry.issues("", 3600, NOW))
    assert [s.labels["issue"] for s in found] == ["SHOP-A-1", "SHOP-A-2", "SHOP-A-3"]
    issues = [r for r in requests if r.url.path.endswith("/issues/")]
    assert len(issues) == 3
    assert [r.url.params.get_list("project") for r in issues] == [["11"]] * 3
    assert [r.url.params.get("cursor") for r in issues] == [None, "1", "2"]


def test_too_many_pages_fail_rather_than_report_a_partial_list():
    telemetry, _ = sentry([[issue(f"SHOP-A-{n}")] for n in range(11)])
    with pytest.raises(SourceError, match="more than 10 pages"):
        run(telemetry.issues("", 3600, NOW))


def test_http_errors_become_source_errors():
    telemetry, _ = sentry([[]], status=403)
    with pytest.raises(SourceError, match="HTTP 403 You do not have permission"):
        run(telemetry.issues("", 3600, NOW))


def test_sentry_rules_apply_threshold_and_match_and_need_their_source():
    rule = Rule(
        "sentry-new",
        "sentry",
        query="is:unresolved firstSeen:-24h",
        since="24h",
        above=1,
        key_labels=("issue",),
        match={"culprit": r"(?!.*bin/console).*"},
        summary="{project}: {title} ({value:.0f}x)",
        url="{link}",
    )
    pages = [
        [
            issue("SHOP-A-1", count="5"),
            issue("SHOP-A-2", count="1"),
            issue("SHOP-A-3", count="9", culprit="bin/console app:import"),
        ]
    ]
    telemetry, _ = sentry(pages)
    findings = run(evaluate(rule, telemetry, now=NOW))
    assert [(f.key, f.summary, f.url) for f in findings] == [
        (
            "issue=SHOP-A-1",
            "shop-a-server: RuntimeException in SHOP-A-1 (5x)",
            "https://sentry.example/issues/SHOP-A-1/",
        )
    ]
    with pytest.raises(SourceError, match="sentry source"):
        run(evaluate(rule, FakeTelemetry(), now=NOW))
    with pytest.raises(ValueError, match="cannot be replayed"):
        run(backtest(rule, telemetry, 0, 1, 60))


def test_other_sources_refuse_prometheus_queries():
    telemetry, _ = sentry([[]])
    with pytest.raises(SourceError, match="no promql"):
        run(telemetry.query("up"))


CONFIG = """
state_path: {state}
source: {{type: http, prometheus_url: "http://prom"}}
sources:
  errors:
    type: sentry
    org: acme
    token: secret
    projects: [shop-a-server, shop-b-server]
    environments: prod
rules:
  - name: sentry-new
    kind: sentry
    source: errors
    query: 'firstSeen:-24h'
    since: 24h
    above: 1
    match: {{culprit: '(?!.*bin/console).*'}}
  - name: sentry-new-users
    kind: sentry
    source: errors
    query: 'firstSeen:-24h times_seen:1'
    measure: users
    above: 0
"""


def test_config_reads_sentry_sources_and_rules(tmp_path: Path):
    path = tmp_path / "config.yaml"
    path.write_text(CONFIG.format(state=tmp_path / "state.db"))
    config = load_config(path)
    rules = {rule.name: rule for rule in config.rules}
    new = rules["sentry-new"]
    assert (new.since, new.above, new.measure, new.key_labels) == ("24h", 1, "events", ("issue",))
    users = rules["sentry-new-users"]
    assert (users.since, users.measure) == ("5m", "users")
    telemetry = build_telemetry(config.source_options("errors"))
    assert isinstance(telemetry, SentryTelemetry)
    assert (telemetry.org, telemetry.projects, telemetry.environments) == (
        "acme",
        ("shop-a-server", "shop-b-server"),
        ("prod",),
    )


@pytest.mark.parametrize(
    ("snippet", "message"),
    [
        ("rules: [{name: x, kind: sentry, query: 'is:regressed'}]", "above or below"),
        (
            "rules: [{name: x, kind: sentry, query: 'a', above: 0, measure: sessions}]",
            "measure must be one of",
        ),
        (
            "rules: [{name: x, kind: sentry, query: 'a', above: 0, match: {culprit: '(['}}]",
            "match.culprit",
        ),
        (
            "rules: [{name: x, kind: sentry, query: 'a', above: 0, match: [culprit]}]",
            "must map labels to regexes",
        ),
        (
            "rules: [{name: x, kind: promql, query: 'up', measure: users}]",
            "only applies to sentry",
        ),
    ],
)
def test_sentry_config_errors(tmp_path: Path, snippet: str, message: str):
    path = tmp_path / "config.yaml"
    path.write_text(f"state_path: {tmp_path / 'state.db'}\nsource: {{type: http}}\n{snippet}\n")
    with pytest.raises(ConfigError, match=message):
        load_config(path)


def test_a_sentry_source_needs_org_and_token():
    with pytest.raises(ConfigError, match="org and source"):
        build_telemetry({"type": "sentry", "org": "acme"})


def test_match_values_are_kept_as_text(tmp_path: Path):
    path = tmp_path / "config.yaml"
    rule = "{name: x, kind: sentry, query: 'a', above: 0, match: {users: 0}}"
    path.write_text(
        f"state_path: {tmp_path / 'state.db'}\nsource: {{type: http}}\nrules: [{rule}]\n"
    )
    assert load_config(path).rules[0].match == {"users": "0"}


def frame(name: str, in_app: bool = False) -> dict[str, Any]:
    return {"filename": f"/src/{name}.php", "function": name, "lineNo": 10, "inApp": in_app}


EVENT = {
    "dateCreated": "2026-12-11T11:50:00Z",
    "title": "fallback title",
    "user": {"email": "someone@example.com", "ip_address": "10.0.0.1"},
    "entries": [
        {
            "type": "exception",
            "data": {
                "values": [
                    {"type": "PDOException", "value": "constraint fails"},
                    {
                        "type": "RuntimeException",
                        "value": "Order of jane.doe@example.com failed",
                        "stacktrace": {
                            "frames": [
                                frame("index", in_app=True),
                                frame("Kernel"),
                                frame("Handler", in_app=True),
                                frame("Vendor1"),
                                frame("Vendor2"),
                                frame("Vendor3"),
                            ]
                        },
                    },
                ]
            },
        },
        {
            "type": "request",
            "data": {
                "method": "POST",
                "url": "https://edge-shop-a.example/api/v2/shop/orders/aB3-~xY9zz/items?token=s3cr3t",
                "headers": [["Cookie", "session=abc"]],
            },
        },
        {"type": "breadcrumbs", "data": {"values": [{"message": "user typed a password"}]}},
    ],
}


def event_source(event: Any = EVENT, found: bool = True) -> tuple[SentryTelemetry, list[str]]:
    paths: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        paths.append(request.url.path)
        if "/shortids/" in request.url.path:
            if not found:
                return httpx.Response(404, json={"detail": "Not found"})
            return httpx.Response(200, json={"groupId": "4242", "shortId": "SHOP-A-1"})
        return httpx.Response(200, json=event)

    return SentryTelemetry("acme", "secret", transport=httpx.MockTransport(handler)), paths


def test_the_latest_event_shows_exception_frames_and_route_without_personal_data():
    telemetry, paths = event_source()
    lines = run(telemetry.latest_event("SHOP-A-1"))
    assert paths == [
        "/api/0/organizations/acme/shortids/SHOP-A-1/",
        "/api/0/organizations/acme/issues/4242/events/latest/",
    ]
    assert lines == [
        "exception: RuntimeException: Order of <email> failed",
        "    /src/Vendor3.php:10 in Vendor3",
        "    /src/Vendor2.php:10 in Vendor2",
        "    /src/Vendor1.php:10 in Vendor1",
        "  * /src/Handler.php:10 in Handler",
        "  * /src/index.php:10 in index",
        "caused by: PDOException: constraint fails",
        "request: POST https://edge-shop-a.example/api/v2/shop/orders/<id>/items",
        "latest event: 2026-12-11T11:50:00Z",
    ]
    text = "\n".join(lines)
    for private in ("jane.doe", "someone@", "10.0.0.1", "session=abc", "password", "s3cr3t"):
        assert private not in text


def test_an_event_without_an_exception_shows_its_title():
    telemetry, _ = event_source({"title": "Slow DB Query", "entries": []})
    assert run(telemetry.latest_event("SHOP-A-1")) == [
        "message: Slow DB Query",
        "latest event: ?",
    ]


def test_a_bad_or_unknown_issue_fails_cleanly():
    telemetry, paths = event_source()
    with pytest.raises(SourceError, match="Invalid Sentry issue"):
        run(telemetry.latest_event("../projects"))
    assert paths == []
    telemetry, _ = event_source(found=False)
    with pytest.raises(SourceError, match="HTTP 404 Not found"):
        run(telemetry.latest_event("SHOP-A-9"))


def test_sentry_event_evidence_fills_the_issue_label():
    from incident_scout.evidence import EvidenceQuery, collect

    telemetry, paths = event_source()
    query = EvidenceQuery("Sentry event", "sentry_event", "$issue", limit=2, source="errors")
    pack = run(
        collect(telemetry, [query], "sentry-new", "warning", "s", {"issue": "SHOP-A-1"}, NOW)
    )
    assert pack.sections[0].name == "Sentry event"
    assert pack.sections[0].lines[:3] == [
        "exception: RuntimeException: Order of <email> failed",
        "    /src/Vendor3.php:10 in Vendor3",
        "    /src/Vendor2.php:10 in Vendor2",
    ]
    assert "/shortids/SHOP-A-1/" in paths[0]


@pytest.mark.parametrize(
    ("url", "shown"),
    [
        (
            "https://s.example/customers/jane@example.com/orders",
            "https://s.example/customers/<email>/orders",
        ),
        ("https://user:pw@shop.example/a/b", "https://shop.example/a/b"),
        (
            "https://shop.example/api/v2/shop/orders/aBcDeFgHiJ",
            "https://shop.example/api/v2/shop/orders/<id>",
        ),
        (
            "https://shop.example/reset/abcdefghijklmnopqrstuvwxyz",
            "https://shop.example/reset/<id>",
        ),
        (
            "https://shop.example/api/v2/shop/product-variants/7/shipping-methods",
            "https://shop.example/api/v2/shop/product-variants/7/shipping-methods",
        ),
        (
            "https://shop.example/admin/payment_methods/red-t-shirt",
            "https://shop.example/admin/payment_methods/red-t-shirt",
        ),
        (
            "https://shop.example/payments/363971/capture?token=x#top",
            "https://shop.example/payments/363971/capture",
        ),
        ("http://[::1]:8080/a", "http://[::1]:8080/a"),
        ("shop.example/api", "shop.example/api"),
    ],
)
def test_request_routes_keep_names_and_hide_personal_data(url: str, shown: str):
    from incident_scout.sources.sentry import _route

    assert _route(url) == shown


def test_messages_lose_query_strings_and_encoded_emails():
    from incident_scout.sources.sentry import _frame, _masked

    text = "Client error: GET https://api.example/v1?token=s3cr3tvalue&email=a%40b.cz 401"
    assert _masked(text) == "Client error: GET https://api.example/v1?<query> 401"
    assert _masked("for a%40b.cz") == "for <email>"
    assert _masked("GET /api/v1?token=s3cr3t failed") == "GET /api/v1?<query> failed"
    assert (
        _masked("`https://x.example/v1?a=1` resulted") == "`https://x.example/v1?<query>` resulted"
    )
    assert _masked("why? because") == "why? because"
    assert _frame({"filename": "/src/a.php", "function": "f"}) == "  /src/a.php:? in f"


def test_the_exception_line_seeds_the_precedent_search():
    from incident_scout.evidence import _seed

    assert _seed("exception: RuntimeException: boom") == "RuntimeException: boom"
    assert _seed("message: Slow DB Query") == "Slow DB Query"
