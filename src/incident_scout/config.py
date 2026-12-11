from __future__ import annotations

import inspect
import json
import os
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, time, timedelta
from pathlib import Path
from string import Template
from typing import Any, cast, get_args

import yaml

from .evidence import EvidenceKind, EvidenceQuery
from .models import EVENT_KINDS, SEVERITIES
from .rules import Rule, RuleKind
from .sources.base import parse_duration
from .sources.cloudflare import CloudflareTelemetry
from .sources.cloudwatch import CloudWatchTelemetry
from .sources.elasticsearch import ElasticsearchTelemetry
from .sources.http import HttpTelemetry
from .sources.mcp import McpTelemetry, McpTools
from .sources.sentry import MEASURES, SentryTelemetry
from .sources.tls import parse_targets

_ENV = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")
CLOUDWATCH_KINDS = ("cloudwatch", "logs_insights")
WINDOW_KINDS = (*CLOUDWATCH_KINDS, "elasticsearch", "cloudflare", "sentry")
THRESHOLD_KINDS = ("elasticsearch", "cloudflare", "sentry", "tls")
ELASTICSEARCH_OPTIONS = ("index", "time_field")
GROUP_BY_KINDS = ("elasticsearch", "cloudflare")
DEFAULT = "default"


class ConfigError(ValueError):
    pass


@dataclass(frozen=True)
class NotifyConfig:
    desktop: bool = True
    ntfy_url: str | None = None
    ntfy_topic: str | None = None
    ntfy_token: str | None = None
    max_per_run: int = 5
    teams_url: str | None = None
    teams_kinds: tuple[str, ...] = ("opened", "resolved")


@dataclass(frozen=True)
class InvestigatorConfig:
    model: str
    url: str = "http://localhost:11434"
    language: str = "English"
    think: bool | str | None = None
    before_minutes: int = 30
    after_minutes: int = 10
    max_per_hour: int = 4
    timeout_seconds: int = 300
    precedents_command: tuple[str, ...] = ()
    precedents_from: tuple[str, ...] = ()
    evidence: tuple[EvidenceQuery, ...] = ()


@dataclass(frozen=True)
class TicketsConfig:
    """When to propose a ticket for the PM, and where to send the proposal."""

    teams_url: str | None = None
    after_minutes: int = 30
    recurring: int = 3
    recurring_days: int = 7
    max_per_hour: int = 4
    port: int = 8765
    ticket_command: tuple[str, ...] = ()
    ticket_days: int = 90
    ticket_closed: tuple[str, ...] = ("Done", "Closed", "Resolved")


@dataclass(frozen=True)
class QuietHours:
    """A daily window, possibly across midnight, in which checks run less often."""

    start: time
    end: time
    interval_minutes: int = 60

    def active(self, moment: datetime) -> bool:
        clock = moment.astimezone().time()
        if self.start <= self.end:
            return self.start <= clock < self.end
        return clock >= self.start or clock < self.end

    def resting(self, now: datetime, last_run: datetime | None) -> bool:
        """True when this check should be skipped; a minute of slack absorbs launchd jitter."""
        if last_run is None or not self.active(now):
            return False
        return now - last_run < timedelta(minutes=self.interval_minutes - 1)


@dataclass(frozen=True)
class Config:
    source: Mapping[str, Any]
    rules: list[Rule]
    sources: Mapping[str, Mapping[str, Any]] = field(default_factory=dict)
    notify: NotifyConfig = field(default_factory=NotifyConfig)
    state_path: Path = field(default_factory=lambda: data_dir() / "state.db")
    interval_minutes: int = 5
    blind_after: int = 3
    resolve_after: int = 2
    timeout_seconds: int = 120
    quiet_hours: QuietHours | None = None
    investigator: InvestigatorConfig | None = None
    tickets: TicketsConfig | None = None
    logos: Mapping[str, str] = field(default_factory=dict)
    shop_titles: Mapping[str, str] = field(default_factory=dict)
    shop_aliases: Mapping[str, str] = field(default_factory=dict)
    jira_projects: Mapping[str, str] = field(default_factory=dict)

    def rule(self, name: str) -> Rule:
        for rule in self.rules:
            if rule.name == name:
                return rule
        raise ConfigError(f"Unknown rule {name!r}; known: {', '.join(r.name for r in self.rules)}")

    def source_options(self, name: str = DEFAULT) -> Mapping[str, Any]:
        if name == DEFAULT:
            return self.source
        if name not in self.sources:
            raise ConfigError(f"Unknown source {name!r}")
        return self.sources[name]


def config_dir() -> Path:
    base = os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config"
    return Path(base) / "incident-scout"


def data_dir() -> Path:
    base = os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share"
    return Path(base) / "incident-scout"


def default_config_path() -> Path:
    override = os.environ.get("INCIDENT_SCOUT_CONFIG")
    return Path(override) if override else config_dir() / "config.yaml"


def load_config(path: Path | None = None) -> Config:
    path = path or default_config_path()
    if not path.exists():
        raise ConfigError(f"No config at {path}; start from config.example.yaml")
    raw = yaml.safe_load(path.read_text()) or {}
    env = _environment(path.parent, raw.get("env_files") or [])
    raw = _expand(raw, env)
    variables = {str(k): str(v) for k, v in (raw.get("vars") or {}).items()}
    sources = _sources(raw)
    rules = [rule for item in raw.get("rules") or [] for rule in _rules(item, variables, sources)]
    names = [rule.name for rule in rules]
    if len(names) != len(set(names)):
        raise ConfigError("Rule names must be unique")
    notify = _notify(raw.get("notify") or {})
    options: dict[str, Any] = {
        key: int(raw[key])
        for key in ("interval_minutes", "blind_after", "resolve_after", "timeout_seconds")
        if key in raw
    }
    if raw.get("state_path"):
        options["state_path"] = Path(raw["state_path"]).expanduser()
    if raw.get("quiet_hours"):
        options["quiet_hours"] = _quiet_hours(raw["quiet_hours"])
    if raw.get("investigator"):
        options["investigator"] = _investigator(raw["investigator"], variables, sources)
    if raw.get("tickets"):
        if "investigator" not in options:
            raise ConfigError("tickets need the investigator section, which runs the model")
        tickets = dict(raw["tickets"])
        tickets["ticket_command"] = _command(tickets.get("ticket_command") or ())
        if "ticket_closed" in tickets:
            tickets["ticket_closed"] = tuple(map(str, tickets["ticket_closed"] or ()))
        options["tickets"] = _build(TicketsConfig, tickets, "tickets")
    if raw.get("logos"):
        if not isinstance(raw["logos"], Mapping):
            raise ConfigError("logos must map a shop to a png/jpg file or an https URL")
        options["logos"] = {str(shop): str(logo) for shop, logo in raw["logos"].items()}
    if raw.get("shop_titles"):
        if not isinstance(raw["shop_titles"], Mapping):
            raise ConfigError("shop_titles must map a shop to the name shown on Teams cards")
        options["shop_titles"] = {str(shop): str(name) for shop, name in raw["shop_titles"].items()}
    if raw.get("shop_aliases"):
        if not isinstance(raw["shop_aliases"], Mapping):
            raise ConfigError("shop_aliases must map a name found by shop_pattern to a shop")
        options["shop_aliases"] = {
            str(name): str(shop) for name, shop in raw["shop_aliases"].items()
        }
    if raw.get("jira_projects"):
        if not isinstance(raw["jira_projects"], Mapping):
            raise ConfigError("jira_projects must map a shop to the key of its JIRA project")
        options["jira_projects"] = {
            str(shop): str(key) for shop, key in raw["jira_projects"].items()
        }
    named = {name: value for name, value in sources.items() if name != DEFAULT}
    return Config(source=sources[DEFAULT], rules=rules, sources=named, notify=notify, **options)


def _sources(raw: Mapping[str, Any]) -> dict[str, Mapping[str, Any]]:
    sources: dict[str, Mapping[str, Any]] = {DEFAULT: raw.get("source") or {}}
    for name, options in (raw.get("sources") or {}).items():
        if name == DEFAULT:
            raise ConfigError("`default` is reserved for the `source` section")
        sources[str(name)] = dict(options or {})
    return sources


def _targets(item: dict[str, Any], where: str) -> list[str | None]:
    """`sources: [a, b]` repeats an item for every source; None keeps a single item as it is."""
    targets = item.pop("sources", None)
    if targets is None:
        return [None]
    if isinstance(targets, str) or not targets:
        raise ConfigError(f"{where}.sources must be a list of source names")
    return [str(target) for target in targets]


def _variables(
    variables: Mapping[str, str], sources: Mapping[str, Mapping[str, Any]], name: str
) -> dict[str, str]:
    if name not in sources:
        raise ConfigError(f"Unknown source {name!r}; known: {', '.join(sources)}")
    own = {
        str(key): Template(str(value)).safe_substitute(variables)
        for key, value in (sources[name].get("vars") or {}).items()
    }
    return {**variables, "source": name, **own}


def _rules(
    item: Mapping[str, Any],
    variables: Mapping[str, str],
    sources: Mapping[str, Mapping[str, Any]],
) -> list[Rule]:
    data = dict(item)
    rules = []
    for target in _targets(data, f"rules.{data.get('name') or '?'}"):
        copy = dict(data)
        if target is not None:
            copy |= {"name": f"{data.get('name')}@{target}", "source": target}
        rules.append(_rule(copy, _variables(variables, sources, copy.get("source", DEFAULT))))
    return rules


def _notify(value: Mapping[str, Any]) -> NotifyConfig:
    data = dict(value)
    if "teams_kinds" in data:
        data["teams_kinds"] = _teams_kinds(data["teams_kinds"])
    return cast(NotifyConfig, _build(NotifyConfig, data, "notify"))


def _teams_kinds(kinds: Any) -> tuple[str, ...]:
    if isinstance(kinds, str) or not isinstance(kinds, list) or not kinds:
        raise ConfigError(
            "notify.teams_kinds must be a list of event kinds, e.g. [opened, resolved]"
        )
    names = tuple(str(kind) for kind in kinds)
    if "diagnosed" in names:
        raise ConfigError("notify.teams_kinds: diagnosed is never posted alone, it joins `opened`")
    unknown = sorted(set(names) - set(EVENT_KINDS))
    if unknown:
        known = ", ".join(EVENT_KINDS)
        raise ConfigError(f"notify.teams_kinds: unknown {', '.join(unknown)}; known: {known}")
    return names


def _investigator(
    value: Mapping[str, Any],
    variables: Mapping[str, str],
    sources: Mapping[str, Mapping[str, Any]],
) -> InvestigatorConfig:
    data = dict(value)
    if not data.get("model"):
        raise ConfigError("investigator.model is required, e.g. qwen3.8:27b")
    queries = []
    for item in data.pop("evidence", None) or []:
        query = dict(item)
        if query.get("kind") not in get_args(EvidenceKind):
            raise ConfigError(f"investigator.evidence kind must be one of {get_args(EvidenceKind)}")
        for target in _targets(query, "investigator.evidence"):
            copy = dict(query) | ({"source": target} if target else {})
            known = _variables(variables, sources, copy.get("source", DEFAULT))
            copy["query"] = Template(str(copy.get("query", ""))).safe_substitute(known)
            copy["log_groups"] = _substituted(copy.get("log_groups") or (), known)
            queries.append(
                cast(EvidenceQuery, _build(EvidenceQuery, copy, "investigator.evidence"))
            )
    data["evidence"] = tuple(queries)
    named = data.get("precedents_from") or ()
    data["precedents_from"] = (named,) if isinstance(named, str) else tuple(map(str, named))
    data["precedents_command"] = _command(data.get("precedents_command") or ())
    return cast(InvestigatorConfig, _build(InvestigatorConfig, data, "investigator"))


def _quiet_hours(value: Mapping[str, Any]) -> QuietHours:
    quiet = dict(value)
    for key in ("start", "end"):
        if key not in quiet:
            raise ConfigError(f"quiet_hours.{key} is required, e.g. '22:00'")
        quiet[key] = _clock(quiet[key], f"quiet_hours.{key}")
    return cast(QuietHours, _build(QuietHours, quiet, "quiet_hours"))


def _check_shop_pattern(data: Mapping[str, Any], name: str) -> None:
    if not data["shop_pattern"]:
        return
    if not data["shop_label"]:
        raise ConfigError(f"rules.{name}.shop_pattern needs shop_label, the label it reads")
    try:
        pattern = re.compile(str(data["shop_pattern"]))
    except re.error as error:
        raise ConfigError(f"rules.{name}.shop_pattern is not a regex: {error}") from error
    if "shop" not in pattern.groupindex:
        raise ConfigError(f"rules.{name}.shop_pattern needs a named group (?P<shop>...)")


def _clock(value: Any, where: str) -> time:
    if isinstance(value, int):  # YAML 1.1 reads an unquoted 22:00 as sexagesimal 1320
        return time(value // 60 % 24, value % 60)
    try:
        hours, minutes = str(value).split(":")
        return time(int(hours), int(minutes))
    except ValueError as error:
        raise ConfigError(f"{where} must look like '22:00', got {value!r}") from error


def build_telemetry(
    source: Mapping[str, Any],
) -> (
    McpTelemetry
    | HttpTelemetry
    | CloudWatchTelemetry
    | ElasticsearchTelemetry
    | CloudflareTelemetry
    | SentryTelemetry
):
    options = dict(source)
    options.pop("vars", None)
    kind = options.pop("type", "mcp")
    if kind == "http":
        return cast(HttpTelemetry, _build(HttpTelemetry, options, "source"))
    if kind == "elasticsearch":
        if not options.get("url"):
            raise ConfigError("source.url is required for an elasticsearch source")
        return cast(ElasticsearchTelemetry, _build(ElasticsearchTelemetry, options, "source"))
    if kind == "cloudflare":
        if not options.get("zone") or not options.get("token"):
            raise ConfigError("source.zone and source.token are required for a cloudflare source")
        return cast(CloudflareTelemetry, _build(CloudflareTelemetry, options, "source"))
    if kind == "sentry":
        if not options.get("org") or not options.get("token"):
            raise ConfigError("source.org and source.token are required for a sentry source")
        for key in ("projects", "environments"):
            if isinstance(options.get(key), str):
                options[key] = [options[key]]
        return cast(SentryTelemetry, _build(SentryTelemetry, options, "source"))
    if kind == "cloudwatch":
        allowed = {
            key: options[key] for key in ("profile", "region", "query_timeout") if key in options
        }
        if set(options) - set(allowed):
            raise ConfigError(
                f"source: unknown option(s) {', '.join(sorted(set(options) - set(allowed)))}"
            )
        return CloudWatchTelemetry(**allowed)
    if kind != "mcp":
        raise ConfigError(
            f"Unknown source type {kind!r}, expected mcp, http, cloudwatch, elasticsearch,"
            " cloudflare or sentry"
        )
    tools = _build(McpTools, options.pop("tools", None) or {}, "source.tools")
    server = options.pop("claude_mcp_server", None)
    if server:
        options = {**claude_mcp_server(str(server), options.pop("claude_config", None)), **options}
    if not options.get("url"):
        raise ConfigError("source.url or source.claude_mcp_server is required")
    return McpTelemetry(
        url=str(options["url"]),
        headers=dict(options.get("headers") or {}),
        tools=tools,
        timeout=float(options.get("timeout", 60)),
    )


def claude_mcp_server(name: str, claude_config: str | None = None) -> dict[str, Any]:
    """URL and headers of an MCP server registered in Claude Code (user scope), so the
    credentials stay where they already are instead of being copied into this config."""
    path = Path(claude_config).expanduser() if claude_config else Path.home() / ".claude.json"
    try:
        servers = json.loads(path.read_text()).get("mcpServers") or {}
    except (OSError, ValueError) as error:
        raise ConfigError(f"Cannot read {path}: {error}") from error
    server = servers.get(name)
    if not server or not server.get("url"):
        raise ConfigError(f"No HTTP MCP server {name!r} in {path}")
    headers = _expand(dict(server.get("headers") or {}), dict(os.environ))
    return {"url": server["url"], "headers": headers}


def _rule(item: Mapping[str, Any], variables: Mapping[str, str]) -> Rule:
    data = dict(item)
    name = data.get("name") or "?"
    if data.get("kind") not in get_args(RuleKind):
        raise ConfigError(f"rules.{name}.kind must be one of {get_args(RuleKind)}")
    if data.get("severity", "warning") not in SEVERITIES:
        raise ConfigError(f"rules.{name}.severity must be one of {SEVERITIES}")
    for key in ("query", "summary", "url", "title", "index", "group_by"):
        if isinstance(data.get(key), str):
            data[key] = Template(data[key]).safe_substitute(variables)
    for key in ("shop", "shop_title", "shop_label", "shop_pattern"):
        data.setdefault(key, variables.get(key, ""))
    _check_shop_pattern(data, name)
    for key in ("key_labels", "record_labels", "problem_labels"):
        if key in data:
            data[key] = tuple(data[key])
    if data.get("hold"):
        try:
            parse_duration(str(data["hold"]))
        except ValueError as error:
            raise ConfigError(f"rules.{name}.hold must be a duration like 2h: {error}") from error
        data["hold"] = str(data["hold"])
    if "log_groups" in data:
        data["log_groups"] = _substituted(data["log_groups"], variables)
    if "rewrite" in data:
        data["rewrite"] = _rewrite(data["rewrite"], f"rules.{name}.rewrite")
    if data["kind"] != "alertmanager" and not data.get("query"):
        raise ConfigError(f"rules.{name}.query is required")
    if data["kind"] == "elasticsearch":
        data["query"] = _json_query(data["query"], variables, f"rules.{name}.query")
    if data["kind"] == "cloudflare":
        data["query"] = _json_query(data["query"], variables, f"rules.{name}.query", "filter")
        if not isinstance(data.get("group_by", ""), str):
            data["group_by"] = ",".join(_substituted(data["group_by"], variables))
    if data["kind"] == "sentry":
        data.setdefault("key_labels", ("issue",))
        if data.setdefault("measure", "events") not in MEASURES:
            raise ConfigError(f"rules.{name}.measure must be one of {MEASURES}")
        data["match"] = _match(data.get("match"), f"rules.{name}.match")
    elif "measure" in data:
        raise ConfigError(f"rules.{name}: measure only applies to sentry rules")
    if data["kind"] == "tls":
        data["query"] = _tls_targets(data["query"], variables, f"rules.{name}.query")
        data.setdefault("key_labels", ("target",))
    if data["kind"] != "elasticsearch" and any(key in data for key in ELASTICSEARCH_OPTIONS):
        used = ", ".join(key for key in ELASTICSEARCH_OPTIONS if key in data)
        raise ConfigError(f"rules.{name}: {used} only apply to elasticsearch rules")
    if data["kind"] not in GROUP_BY_KINDS and "group_by" in data:
        raise ConfigError(f"rules.{name}: group_by only applies to elasticsearch and cloudflare")
    if data["kind"] in THRESHOLD_KINDS and data.get("above") is None and data.get("below") is None:
        raise ConfigError(f"rules.{name} needs above or below, or every series is a problem")
    if data["kind"] in WINDOW_KINDS:
        data.setdefault("since", "5m")
        try:
            parse_duration(str(data["since"]))
        except ValueError as error:
            raise ConfigError(f"rules.{name}.since: {error}") from error
    if data["kind"] == "logs_insights" and not data.get("log_groups"):
        raise ConfigError(f"rules.{name}.log_groups is required for logs_insights")
    return cast(Rule, _build(Rule, data, f"rules.{name}"))


def _match(value: Any, where: str) -> dict[str, str]:
    if value is None:
        return {}
    if not isinstance(value, Mapping):
        raise ConfigError(f"{where} must map labels to regexes")
    patterns = {str(label): str(pattern) for label, pattern in value.items()}
    for label, pattern in patterns.items():
        try:
            re.compile(pattern)
        except re.error as error:
            raise ConfigError(f"{where}.{label}: {error}") from error
    return patterns


def _json_query(value: Any, variables: Mapping[str, str], where: str, what: str = "query") -> str:
    """A mapping or JSON text, kept as JSON; $vars fill a mapping's strings before it is
    serialized, so a value with quotes cannot break the JSON."""
    query = value
    if isinstance(value, str):
        try:
            query = json.loads(value)
        except ValueError as error:
            raise ConfigError(f"{where} is not valid JSON: {error}") from error
    if not isinstance(query, Mapping) or not query:
        example = "{bool: ...}" if what == "query" else "{edgeResponseStatus: 403}"
        raise ConfigError(f"{where} must be a {what} object, e.g. {example}")
    if isinstance(value, str):
        return json.dumps(query)
    return json.dumps(_filled(query, variables))


def _filled(value: Any, variables: Mapping[str, str]) -> Any:
    if isinstance(value, str):
        return Template(value).safe_substitute(variables)
    if isinstance(value, Mapping):
        return {str(key): _filled(item, variables) for key, item in value.items()}
    if isinstance(value, list):
        return [_filled(item, variables) for item in value]
    return value


def _tls_targets(value: Any, variables: Mapping[str, str], where: str) -> str:
    if not isinstance(value, str | list):
        raise ConfigError(f"{where} must be a list of host:port targets")
    items = value if isinstance(value, str) else _substituted(value, variables)
    try:
        targets = parse_targets(items)
    except ValueError as error:
        raise ConfigError(f"{where}: {error}") from error
    if not targets:
        raise ConfigError(f"{where} must name at least one host:port target")
    return ", ".join(targets)


def _rewrite(value: Any, where: str) -> dict[str, tuple[tuple[str, str], ...]]:
    if not isinstance(value, Mapping):
        raise ConfigError(f"{where} must map a label to a list of [regex, replacement] pairs")
    return {str(label): _rewrite_steps(steps, f"{where}.{label}") for label, steps in value.items()}


def _rewrite_steps(steps: Any, where: str) -> tuple[tuple[str, str], ...]:
    if not isinstance(steps, list) or not all(
        isinstance(step, list) and len(step) == 2 for step in steps
    ):
        raise ConfigError(f"{where} must be a list of [regex, replacement] pairs")
    pairs = tuple((str(pattern), str(replacement or "")) for pattern, replacement in steps)
    for pattern, replacement in pairs:
        try:
            re.compile(pattern).sub(replacement, "")  # also checks group references
        except (re.error, IndexError) as error:
            raise ConfigError(f"{where}: invalid regex {pattern!r}: {error}") from error
    return pairs


def _substituted(values: Any, variables: Mapping[str, str]) -> tuple[str, ...]:
    items = [values] if isinstance(values, str) else list(values)
    return tuple(Template(str(item)).safe_substitute(variables) for item in items)


def _command(parts: Sequence[str]) -> tuple[str, ...]:
    return tuple(
        str(Path(part).expanduser()) if part.startswith("~") else str(part) for part in parts
    )


def _build(cls: Any, values: Mapping[str, Any], where: str) -> Any:
    known = set(inspect.signature(cls).parameters)
    unknown = set(values) - known
    if unknown:
        raise ConfigError(f"{where}: unknown option(s) {', '.join(sorted(unknown))}")
    return cls(**values)


def _environment(config_dir: Path, env_files: list[str]) -> dict[str, str]:
    env: dict[str, str] = {}
    for name in env_files:
        env.update(read_dotenv(Path(name).expanduser()))
    env.update(read_dotenv(config_dir / ".env"))
    env.update(os.environ)
    return env


def read_dotenv(path: Path) -> dict[str, str]:
    if not path.exists():
        return {}
    values = {}
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.removeprefix("export ").partition("=")
        values[key.strip()] = value.strip().strip("'\"")
    return values


def _expand(value: Any, env: Mapping[str, str]) -> Any:
    if isinstance(value, str):

        def replace(match: re.Match[str]) -> str:
            if match.group(1) not in env:
                raise ConfigError(f"Environment variable {match.group(1)} is not set")
            return env[match.group(1)]

        return _ENV.sub(replace, value)
    if isinstance(value, Mapping):
        return {key: _expand(item, env) for key, item in value.items()}
    if isinstance(value, list):
        return [_expand(item, env) for item in value]
    return value
