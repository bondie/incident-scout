from __future__ import annotations

import json
import plistlib
import sys
import threading
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from http.server import ThreadingHTTPServer
from pathlib import Path
from typing import Any

import httpx
import pytest

from incident_scout import cli, launchd, server, status, teams, triage
from incident_scout.config import ConfigError, load_config
from incident_scout.investigator import InvestigationError, OllamaInvestigator
from incident_scout.models import Event, Finding
from incident_scout.proposal import Proposal, brief, draft, parse_proposal
from incident_scout.state import Store

from .conftest import T0, FakeTelemetry, series
from .test_cli_investigator import DIAGNOSIS, FakeInvestigator
from .test_history import PACK

ANSWER: dict[str, Any] = {
    "recommendation": "create_ticket",
    "existing_ticket": "",
    "reason": "Disk fills up again every day.",
    "title": "Shop A: disk runs full",
    "priority": "high",
    "description": "h3. What happens\n* Disk at 95%",
}
PROPOSAL = Proposal(**ANSWER, model="tiny", seconds=3.0)
DISK = Finding("disk", "shop=a", "warning", "a: 95% full", 0.95, url="https://grafana/disk")
CONFIG = """
state_path: {state}
source: {{type: http, prometheus_url: "http://prom"}}
notify: {{desktop: false}}
investigator: {{model: tiny, language: Czech}}
tickets: {{teams_url: "https://teams.example/hook", after_minutes: 30, recurring: 3,
          max_per_hour: 2, port: 8766}}
rules:
  - {{name: disk, kind: promql, query: 'disk > 0.9'}}
"""


@pytest.fixture
def config_path(tmp_path: Path) -> Path:
    path = tmp_path / "config.yaml"
    path.write_text(CONFIG.format(state=tmp_path / "state.db"))
    return path


class Calls:
    def __init__(self) -> None:
        self.drafts: list[str] = []
        self.posts: list[dict[str, Any]] = []


@pytest.fixture
def calls(monkeypatch: pytest.MonkeyPatch) -> Calls:
    """Fake model and Teams: drafting records the brief, posting records the card."""
    seen = Calls()

    def fake_draft(
        _investigator: object, incident: Any, history: Any, now: Any, shop: str = ""
    ) -> Proposal:
        seen.drafts.append(brief(incident, history, now, shop))
        return PROPOSAL

    monkeypatch.setattr(cli, "draft", fake_draft)
    monkeypatch.setattr(teams, "post", lambda _url, payload: seen.posts.append(payload))
    return seen


def opened(store: Store, minutes_ago: float, now: Any = T0) -> int:
    return store.open(DISK, now - timedelta(minutes=minutes_ago))


def test_parse_proposal_is_lenient_about_enums_and_trims():
    data = {
        **ANSWER,
        "recommendation": ["Existing_Ticket"],
        "existing_ticket": " DB-7 ",
        "title": "x" * 200,
    }
    proposal = parse_proposal(json.dumps(data), "m", 2.44)
    assert proposal.recommendation == "existing_ticket"
    assert proposal.existing_ticket == "DB-7"
    assert len(proposal.title) == 120
    assert proposal.seconds == 2.4
    assert Proposal.from_json(proposal.to_json()) == proposal
    with pytest.raises(InvestigationError, match="left out"):
        parse_proposal('{"title": "x"}', "m")


def test_the_brief_holds_history_diagnosis_and_evidence(tmp_path: Path):
    store = Store(tmp_path / "state.db")
    for days_ago in (3, 2):
        earlier = store.open(DISK, T0 - timedelta(days=days_ago))
        store.resolve(earlier, T0 - timedelta(days=days_ago) + timedelta(minutes=40))
    current = opened(store, 20)
    store.save_diagnosis(current, DIAGNOSIS.to_json(), T0)
    store.save_evidence(current, PACK.to_json())
    incident = store.incident(current)
    assert incident is not None
    text = brief(incident, store.same_problem(DISK.fingerprint, T0 - timedelta(days=7)), T0)
    assert "open for 20 min" in text
    assert "40 min: a: 95% full" in text
    assert "total: 3 incidents including this one" in text
    assert "likely cause: MySQL refuses connections." in text
    assert "No space left on device" in text


def test_a_wrong_review_replaces_the_diagnosis_in_the_brief(tmp_path: Path):
    store = Store(tmp_path / "state.db")
    current = opened(store, 20)
    store.save_diagnosis(current, DIAGNOSIS.to_json(), T0)
    review: dict[str, Any] = {
        "verdict": "wrong",
        "cause": "Logs filled the disk.",
        "category": "resources",
        "scope": "single_shop",
        "keywords": [],
        "note": "rotation was off",
        "model": "tiny",
    }
    store.save_review(current, json.dumps(review), T0)
    incident = store.incident(current)
    assert incident is not None
    text = brief(incident, [], T0)
    assert "real cause: Logs filled the disk." in text
    assert "note: rotation was off" in text
    assert "MySQL refuses connections." not in text


def test_a_partial_review_comes_with_the_diagnosis(tmp_path: Path):
    store = Store(tmp_path / "state.db")
    current = opened(store, 20)
    store.save_diagnosis(current, DIAGNOSIS.to_json(), T0)
    review: dict[str, Any] = {
        "verdict": "partial",
        "cause": "MySQL refused connections after a full disk.",
        "category": "resources",
        "scope": "single_shop",
        "keywords": [],
        "note": None,
    }
    store.save_review(current, json.dumps(review), T0)
    incident = store.incident(current)
    assert incident is not None
    text = brief(incident, [], T0)
    assert "verdict on the diagnosis: partial" in text
    assert "likely cause: MySQL refuses connections." in text
    assert "note:" not in text


def test_draft_asks_the_model_with_the_proposal_schema(tmp_path: Path):
    requests: list[dict[str, Any]] = []

    def reply(request: httpx.Request) -> httpx.Response:
        requests.append(json.loads(request.content))
        return httpx.Response(200, json={"message": {"content": json.dumps(ANSWER)}})

    store = Store(tmp_path / "state.db")
    incident = store.incident(opened(store, 5))
    assert incident is not None
    model = OllamaInvestigator("tiny", language="Czech", transport=httpx.MockTransport(reply))
    proposal = draft(model, incident, [incident], T0)
    assert proposal.title == "Shop A: disk runs full"
    assert requests[0]["format"]["properties"]["recommendation"]["enum"][0] == "create_ticket"
    assert "Czech" in requests[0]["messages"][0]["content"]
    assert "(no earlier incidents)" in requests[0]["messages"][1]["content"]


def actions(content: dict[str, Any]) -> list[dict[str, Any]]:
    (action_set,) = [item for item in content["body"] if item["type"] == "ActionSet"]
    buttons: list[dict[str, Any]] = action_set["actions"]
    return buttons


def test_proposals_wait_for_lasting_or_recurring_problems(config_path: Path, calls: Calls):
    config = load_config(config_path)
    store = Store(config.state_path)
    fresh = opened(store, 10)
    cli._propose_due(config, store, T0)
    assert calls.drafts == []

    store.touch(fresh, DISK, T0 + timedelta(minutes=10))
    cli._propose_due(config, store, T0 + timedelta(minutes=25))
    assert calls.drafts == []  # open for 35 min, but seen for only 20

    store.touch(fresh, DISK, T0 + timedelta(minutes=25))
    cli._propose_due(config, store, T0 + timedelta(minutes=25))
    incident = store.incident(fresh)
    assert incident is not None
    assert Proposal.from_json(incident["proposal"]) == PROPOSAL
    (card,) = calls.posts
    content = card["attachments"][0]["content"]
    assert content["body"][0]["columns"][0]["items"][0]["text"].startswith(
        "[Shop A: disk runs full](http://127.0.0.1:8766/incidents/"
    )
    buttons_at = next(
        index for index, item in enumerate(content["body"]) if item.get("type") == "ActionSet"
    )
    recommendation = content["body"][buttons_at - 1]
    assert recommendation["text"] == "Navrhuji založit ticket"
    assert recommendation["color"] == "Accent"
    buttons = actions(content)
    approve = buttons[0]["url"]
    assert (
        approve == f"http://127.0.0.1:8766/incidents/{fresh}/approve?t={incident['proposal_token']}"
    )
    assert buttons[-2]["url"] == "https://grafana/disk"
    assert [row["kind"] for row in store.timeline(incident)] == ["proposed"]

    cli._propose_due(config, store, T0 + timedelta(minutes=60))
    assert len(calls.drafts) == 1  # once per incident


def test_a_recurring_problem_is_proposed_once(config_path: Path, calls: Calls):
    config = load_config(config_path)
    store = Store(config.state_path)
    for days_ago in (2, 1):
        earlier = store.open(DISK, T0 - timedelta(days=days_ago))
        store.resolve(earlier, T0 - timedelta(days=days_ago, minutes=-5))
    third = opened(store, 1)
    cli._propose_due(config, store, T0)
    assert len(calls.drafts) == 1
    assert "total: 3 incidents" in calls.drafts[0]

    store.resolve(third, T0)
    opened(store, 1, now=T0 + timedelta(hours=1))
    cli._propose_due(config, store, T0 + timedelta(hours=1))
    assert len(calls.drafts) == 1  # the same problem already has a proposal


def test_the_hourly_budget_and_failures_never_break_a_check(
    config_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
):
    config = load_config(config_path)
    store = Store(config.state_path)
    for key in ("a", "b", "c"):
        finding = Finding("disk", f"shop={key}", "warning", key, 1.0)
        store.touch(store.open(finding, T0 - timedelta(hours=1)), finding, T0)
    posts: list[object] = []
    monkeypatch.setattr(cli, "draft", lambda *_: PROPOSAL)
    monkeypatch.setattr(teams, "post", lambda _url, payload: posts.append(payload))
    cli._propose_due(config, store, T0)
    assert len(posts) == 2
    assert "hourly budget" in capsys.readouterr().err

    def broken(*_: object) -> Proposal:
        raise InvestigationError("model crashed")

    monkeypatch.setattr(cli, "draft", broken)
    cli._propose_due(config, store, T0 + timedelta(hours=2))
    assert "proposal for #3 failed: model crashed" in capsys.readouterr().err


def test_teams_post_reports_rejected_payloads():
    seen: list[dict[str, Any]] = []

    def accept(request: httpx.Request) -> httpx.Response:
        seen.append(json.loads(request.content))
        return httpx.Response(202)

    teams.post("https://hook", {"type": "message"}, transport=httpx.MockTransport(accept))
    assert seen == [{"type": "message"}]
    refuse = httpx.MockTransport(lambda _request: httpx.Response(400, text="bad card"))
    with pytest.raises(RuntimeError, match="400: bad card"):
        teams.post("https://hook", {}, transport=refuse)


def test_cards_name_an_existing_ticket_and_fall_back_to_english(tmp_path: Path):
    store = Store(tmp_path / "state.db")
    incident = store.incident(store.open(Finding("disk", "shop=a", "warning", "a", 1.0), T0))
    assert incident is not None
    existing = Proposal(
        **{**ANSWER, "recommendation": "existing_ticket", "existing_ticket": "DB-7"}
    )
    links = server.links("http://127.0.0.1:1", 1, "tok")
    reach = teams.scope(incident, [incident], T0)
    header = teams.Header("Shop A", "disk")
    card = teams.proposal_card(incident, existing, header, reach, 7, links, "Klingon")
    content = card["attachments"][0]["content"]
    assert content["body"][1]["text"] == "Already in a ticket: DB-7"
    assert [action["title"] for action in actions(content)] == ["Detail"]
    created = teams.proposal_card(incident, PROPOSAL, header, reach, 7, links, "Klingon")
    assert [action["title"] for action in actions(created["attachments"][0]["content"])] == [
        "Approve the ticket",
        "Reject with a reason",
        "Detail",
        "For the bot",
    ]
    assert actions(created["attachments"][0]["content"])[1]["url"] == (
        "http://127.0.0.1:1/incidents/1?t=tok#reject"
    )


@pytest.fixture
def page_server(tmp_path: Path) -> Iterator[tuple[str, Store]]:
    store = Store(tmp_path / "state.db")
    started: list[ThreadingHTTPServer] = []
    ready = threading.Event()

    def on_ready(running: ThreadingHTTPServer) -> None:
        started.append(running)
        ready.set()

    thread = threading.Thread(
        target=server.serve,
        args=(tmp_path / "state.db", "Czech", 0),
        kwargs={"ready": on_ready},
        daemon=True,
    )
    thread.start()
    ready.wait(5)
    yield f"http://127.0.0.1:{started[0].server_port}", store
    started[0].shutdown()


def test_the_page_records_decisions_behind_a_token(page_server: tuple[str, Store]):
    base, store = page_server
    incident_id = opened(store, 40)
    store.save_diagnosis(incident_id, DIAGNOSIS.to_json(), T0)
    store.save_proposal(incident_id, PROPOSAL.to_json(), "secret-token", T0)
    root = f"{base}/incidents/{incident_id}"

    detail = httpx.get(f"{root}?t=secret-token")
    assert detail.status_code == 200
    assert "Čeká na tvoje rozhodnutí" in detail.text
    assert "h3. What happens" in detail.text
    assert "MySQL refuses connections." in detail.text
    assert f"{root}/approve?t=secret-token" in detail.text

    assert httpx.get(f"{root}/approve?t=guess").status_code == 403
    assert httpx.get(f"{base}/incidents/999?t=x").status_code == 404
    assert httpx.get(f"{base}/elsewhere").status_code == 404

    approved = httpx.get(f"{root}/approve?t=secret-token")
    assert "Schváleno" in approved.text
    incident = store.incident(incident_id)
    assert incident is not None
    assert incident["decision"] == "approved"
    assert httpx.get(f"{root}/reject?t=secret-token").status_code == 200
    incident = store.incident(incident_id)
    assert incident is not None
    assert incident["decision"] == "rejected"
    assert [row["kind"] for row in store.timeline(incident)] == ["approved", "rejected"]


def scout(config_path: Path, *args: str) -> int:
    return cli.main(["--config", str(config_path), *args])


def test_propose_decide_show_and_history_commands(
    config_path: Path, calls: Calls, capsys: pytest.CaptureFixture[str]
):
    store = Store(load_config(config_path).state_path)
    incident_id = opened(store, 5)
    assert scout(config_path, "propose", str(incident_id), "--no-send") == 0
    assert calls.posts == []
    assert "🎫 create_ticket (high): Shop A: disk runs full" in capsys.readouterr().out

    assert scout(config_path, "decide", str(incident_id), "approve") == 0
    assert scout(config_path, "show", str(incident_id)) == 0
    shown = capsys.readouterr().out
    assert "decision: approved" in shown
    assert scout(config_path, "history", "--since", "30d") == 0
    assert "ticket approved" in capsys.readouterr().out

    assert scout(config_path, "decide", "999", "reject") == 1
    assert scout(config_path, "propose", "999") == 1


def test_serve_and_install_follow_the_tickets_config(
    config_path: Path, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
):
    served: list[tuple[Any, ...]] = []
    monkeypatch.setattr(server, "serve", lambda *args, **_options: served.append(args))
    assert scout(config_path, "serve") == 0
    assert served[0][1:] == ("Czech", 8766)

    monkeypatch.setattr("pathlib.Path.home", lambda: tmp_path)
    monkeypatch.setattr("shutil.which", lambda _: "/opt/homebrew/bin/uv")
    launched: list[list[str]] = []
    monkeypatch.setattr("subprocess.run", lambda args, **_: launched.append(args))
    assert scout(config_path, "install") == 0
    assert [args[1] for args in launched] == ["bootout", "bootstrap"] * 2
    page = plistlib.loads(launchd.plist_path(launchd.SERVER_LABEL).read_bytes())
    assert page["KeepAlive"] is True
    assert "StartInterval" not in page
    assert page["ProgramArguments"][-1] == "serve"
    assert scout(config_path, "uninstall") == 0
    assert not launchd.plist_path(launchd.SERVER_LABEL).exists()


def test_tickets_need_the_investigator(tmp_path: Path):
    path = tmp_path / "config.yaml"
    path.write_text("tickets: {after_minutes: 5}\n")
    with pytest.raises(ConfigError, match="investigator"):
        load_config(path)
    path.write_text("rules: []\n")
    with pytest.raises(ConfigError, match="tickets"):
        cli._tickets(load_config(path))
    assert triage  # the investigator factory the commands use


def test_a_decision_keeps_its_reason_and_ticket(
    config_path: Path, calls: Calls, capsys: pytest.CaptureFixture[str]
):
    store = Store(load_config(config_path).state_path)
    incident_id = opened(store, 5)
    store.save_proposal(incident_id, PROPOSAL.to_json(), "tok", T0)
    decide = ["decide", str(incident_id), "reject"]
    assert scout(config_path, *decide, "--reason", "Known problem", "--ticket", "SHOP-12") == 0
    assert scout(config_path, *decide) == 0
    assert scout(config_path, "show", str(incident_id)) == 0
    shown = capsys.readouterr().out
    assert "decision: rejected\n  ticket: SHOP-12\n  reason: Known problem\n" in shown
    assert "Shop A: disk runs full · ticket SHOP-12 · Known problem" in shown
    store.save_proposal(incident_id, PROPOSAL.to_json(), "tok", T0)
    incident = store.incident(incident_id)
    assert incident is not None
    assert (incident["decision_reason"], incident["decision_ticket"]) == (None, None)


@pytest.fixture
def pushed(monkeypatch: pytest.MonkeyPatch) -> list[Event]:
    """A check sees the disk problem again; pushed notifications are recorded."""
    events: list[Event] = []
    telemetry = FakeTelemetry(metrics={"disk > 0.9": [series(0.95, shop="a")]})
    monkeypatch.setattr(cli, "build_telemetry", lambda _source: telemetry)
    monkeypatch.setattr(cli, "_incident_pack", lambda _config, _row: PACK)
    monkeypatch.setattr(triage, "investigator", lambda _c, _m=None: FakeInvestigator())
    monkeypatch.setattr(cli, "dispatch", lambda _notifiers, found, *_: events.extend(found))
    return events


def rejected_yesterday(store: Store, reason: str | None = None, ticket: str | None = None) -> None:
    day_ago = datetime.now(UTC) - timedelta(days=1)
    earlier = store.open(DISK, day_ago)
    store.save_proposal(earlier, PROPOSAL.to_json(), "tok", day_ago)
    store.decide(earlier, "rejected", day_ago, reason, ticket)
    store.resolve(earlier, day_ago + timedelta(hours=1))


def test_a_problem_covered_by_a_decision_is_an_incident_without_a_new_proposal(
    config_path: Path, calls: Calls, pushed: list[Event], capsys: pytest.CaptureFixture[str]
):
    config = load_config(config_path)
    store = Store(config.state_path)
    rejected_yesterday(store, reason="Known since spring", ticket="SHOP-12")
    assert scout(config_path, "check") == 0
    incident = store.open_incident(DISK.fingerprint)
    assert incident is not None
    cli._propose_due(config, store, datetime.now(UTC) + timedelta(minutes=40))
    assert calls.drafts == []
    assert calls.posts == []
    assert [event.kind for event in pushed] == ["opened", "diagnosed"]
    covered = [row["message"] for row in store.timeline(incident) if row["kind"] == "covered"]
    assert covered == ["covered by SHOP-12"]
    assert "covered by SHOP-12" in capsys.readouterr().out


def test_a_rejection_without_reason_or_ticket_still_blocks_a_new_proposal(
    config_path: Path, calls: Calls, pushed: list[Event]
):
    config = load_config(config_path)
    store = Store(config.state_path)
    rejected_yesterday(store)
    assert scout(config_path, "check") == 0
    incident = store.open_incident(DISK.fingerprint)
    assert incident is not None
    cli._propose_due(config, store, datetime.now(UTC) + timedelta(minutes=40))
    assert calls.drafts == []
    assert [event.kind for event in pushed] == ["opened", "diagnosed"]
    assert not store.has_event(incident["id"], "covered")


def test_check_and_decisions_keep_a_status_file_for_a_viewer(
    config_path: Path, calls: Calls, capsys: pytest.CaptureFixture[str]
):
    store = Store(load_config(config_path).state_path)
    incident_id = opened(store, 5)
    assert scout(config_path, "propose", str(incident_id), "--no-send") == 0
    capsys.readouterr()

    assert scout(config_path, "status", "--json") == 0
    shown = json.loads(capsys.readouterr().out)
    assert [row["id"] for row in shown["open"]] == [f"SCOUT-{incident_id}"]
    proposal = shown["proposals"][0]["proposal"]
    assert proposal["title"] == "Shop A: disk runs full"
    assert proposal["reason"]
    assert "diagnosis" in shown["proposals"][0]
    assert proposal["page"].startswith(f"http://127.0.0.1:8766/incidents/{incident_id}?t=")

    assert scout(config_path, "decide", str(incident_id), "reject") == 0
    written = json.loads((config_path.parent / "status.json").read_text(encoding="utf-8"))
    assert written["proposals"] == []
    assert written["open"][0]["proposal"]["decision"] == "rejected"
    assert written["health"]["blind_since"] is None


def test_a_rule_fanned_out_over_sources_names_its_project():
    assert status.project("aws-5xx@shop-a") == "shop-a"
    assert status.project("http-5xx") is None


def test_the_status_keeps_the_verdict_of_a_diagnosis_without_bookkeeping():
    text = json.dumps(
        {
            "summary": "Disk runs full",
            "likely_cause": "logs",
            "category": "infrastructure",
            "scope": "single_shop",
            "confidence": "high",
            "next_steps": ["rotate logs"],
            "key_evidence": "not a list",
            "model": "m",
            "seconds": 3.0,
        }
    )

    assert status.diagnosis(text) == {
        "summary": "Disk runs full",
        "likely_cause": "logs",
        "category": "infrastructure",
        "scope": "single_shop",
        "confidence": "high",
        "next_steps": ["rotate logs"],
        "key_evidence": [],
    }
    assert status.diagnosis(None) is None
    assert status.diagnosis("[1]") is None


def gathered(store: Store, key: str, problem: str, at: datetime, held: bool = False) -> int:
    finding = Finding("disk", f"shop={key}", "warning", key, 1.0)
    incident_id = store.open(finding, at, held=held, problems={problem: {"R1": "t"}})
    store.touch(incident_id, finding, at + timedelta(hours=1))
    return incident_id


def test_a_decision_covers_only_the_problems_it_was_about(config_path: Path, calls: Calls):
    config = load_config(config_path)
    store = Store(config.state_path)
    earlier = gathered(store, "a", "number exists", T0 - timedelta(days=1))
    store.save_proposal(earlier, PROPOSAL.to_json(), "tok", T0 - timedelta(days=1))
    store.decide(earlier, "rejected", T0 - timedelta(days=1), "data in the ERP", None)
    store.resolve(earlier, T0 - timedelta(hours=20))

    same = gathered(store, "a", "number exists", T0 - timedelta(hours=2))
    cli._propose_due(config, store, T0)
    assert calls.drafts == []
    assert store.has_event(same, "covered")

    store.resolve(same, T0)
    other = gathered(store, "a", "price missing", T0)
    cli._propose_due(config, store, T0 + timedelta(hours=1))
    assert len(calls.drafts) == 1
    assert not store.has_event(other, "covered")


def test_held_incidents_wait_and_unrelated_problems_do_not_recur(config_path: Path, calls: Calls):
    config = load_config(config_path)
    store = Store(config.state_path)
    gathered(store, "a", "number exists", T0 - timedelta(hours=3), held=True)
    cli._propose_due(config, store, T0)
    assert calls.drafts == []

    store = Store(config.state_path.with_name("other.db"))
    for days_ago, problem in ((3, "code exists"), (2, "price missing")):
        at = T0 - timedelta(days=days_ago)
        store.resolve(store.open(DISK, at, problems={problem: {}}), at + timedelta(minutes=5))
    brief_one = store.open(DISK, T0 - timedelta(minutes=5), problems={"number exists": {}})
    cli._propose_due(config, store, T0)
    assert calls.drafts == []

    store.resolve(brief_one, T0)
    store.open(DISK, T0, problems={"code exists": {}, "price missing": {}})
    cli._propose_due(config, store, T0 + timedelta(minutes=5))
    assert len(calls.drafts) == 1


def test_status_tells_a_gathering_incident_apart(
    config_path: Path, capsys: pytest.CaptureFixture[str]
):
    store = Store(load_config(config_path).state_path)
    gathered(store, "b", "number exists", T0, held=True)
    told = opened(store, 5)
    assert scout(config_path, "status") == 0
    out = capsys.readouterr().out
    assert "(gathering, not told yet) b" in out
    assert "(gathering, not told yet) a: 95%" not in out

    assert scout(config_path, "status", "--json") == 0
    shown = {row["id"]: row for row in json.loads(capsys.readouterr().out)["open"]}
    assert shown[f"SCOUT-{told}"]["announced_at"]
    assert [row["announced_at"] for row in shown.values()].count(None) == 1


def test_a_proposal_for_an_existing_ticket_stays_off_teams(
    config_path: Path, calls: Calls, monkeypatch: pytest.MonkeyPatch
):
    config = load_config(config_path)
    store = Store(config.state_path)
    existing = Proposal(
        **{**ANSWER, "recommendation": "existing_ticket", "existing_ticket": "DB-7"},
        model="tiny",
        seconds=1.0,
    )
    monkeypatch.setattr(cli, "draft", lambda *_args, **_kwargs: existing)
    incident_id = opened(store, 40)
    store.touch(incident_id, DISK, T0)
    cli._propose_due(config, store, T0)
    incident = store.incident(incident_id)
    assert incident is not None
    assert incident["decision"] == "rejected"
    assert incident["decision_ticket"] == "DB-7"
    assert calls.posts == []


def ticket_config(tmp_path: Path) -> Path:
    path = tmp_path / "config.yaml"
    path.write_text(
        CONFIG.format(state=tmp_path / "state.db").replace(
            "port: 8766}", "port: 8766, ticket_command: [tp, show], ticket_days: 90}"
        )
    )
    return path


@pytest.mark.parametrize(("ticket_is_open", "covered"), [(True, True), (False, False)])
def test_a_decision_with_an_open_ticket_covers_beyond_the_recurring_window(
    tmp_path: Path,
    calls: Calls,
    monkeypatch: pytest.MonkeyPatch,
    ticket_is_open: bool,
    covered: bool,
):
    config = load_config(ticket_config(tmp_path))
    assert config.tickets is not None
    assert config.tickets.ticket_command == ("tp", "show")
    asked: list[tuple[tuple[str, ...], str]] = []

    def lookup(command: tuple[str, ...], key: str, closed: tuple[str, ...]) -> bool:
        assert closed == ("Done", "Closed", "Resolved")
        asked.append((command, key))
        return ticket_is_open

    monkeypatch.setattr(triage, "ticket_open", lookup)
    store = Store(config.state_path)
    month_ago = T0 - timedelta(days=30)
    earlier = store.open(DISK, month_ago)
    store.save_proposal(earlier, PROPOSAL.to_json(), "tok", month_ago)
    store.decide(earlier, "rejected", month_ago, "data in the ERP", "SHOP-12")
    store.resolve(earlier, month_ago + timedelta(hours=1))

    now = opened(store, 40)
    store.touch(now, DISK, T0)
    cli._propose_due(config, store, T0)
    assert asked == [(("tp", "show"), "SHOP-12")]
    assert store.has_event(now, "covered") is covered
    assert len(calls.drafts) == (0 if covered else 1)


def test_ticket_open_reads_the_resolution_and_treats_failures_as_closed(tmp_path: Path):
    script = tmp_path / "show.py"
    script.write_text(
        "import json, sys\n"
        "key = sys.argv[1]\n"
        "if key == 'BAD-1':\n"
        "    sys.exit(2)\n"
        "status = {'DONE-1': 'Done', 'BILLED-1': 'Invoiced'}.get(key, 'Production')\n"
        "resolution = 'Fixed' if key == 'FIXED-1' else ''\n"
        "print(json.dumps({'key': key, 'status': status, 'resolution': resolution}))\n"
    )
    command = (sys.executable, "-I", str(script))
    closed = ("done", "Invoiced")
    assert triage.ticket_open(command, "OPEN-1", closed) is True
    assert triage.ticket_open(command, "DONE-1", closed) is False
    assert triage.ticket_open(command, "BILLED-1", closed) is False
    assert triage.ticket_open(command, "FIXED-1", closed) is False
    assert triage.ticket_open(command, "BAD-1") is False
    assert triage.ticket_open(("/nonexistent/tp",), "OPEN-1") is False
