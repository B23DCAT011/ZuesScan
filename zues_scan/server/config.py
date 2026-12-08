"""The service's configuration (`service.toml`), checked before anything starts.

The one rule that keeps the service from becoming a scanning proxy: **only targets
listed here can be scanned** — by the scheduler or through the API. A request names a
target by its `name`; it never brings its own address, scope file or options.

    [service]
    db = "/data/zues.db"
    cve_cache = "/data/zues-cve.db"    # optional: NVD data for the CVE stage
    nuclei_templates = "/opt/nuclei-templates"   # optional (the image sets it already)
    subfinder_config = "/config/subfinder.yaml"  # optional: API keys of subfinder's sources
    dns_wordlist = "/config/words.txt"   # optional: dnsx's wordlist (default: ZuesScan's)
    redis_url = "redis://redis:6379/0"
    redis_password_file = "/secrets/redis.pass"   # optional: Redis's password, from a file
    queue = "zues"
    scope_approval = false         # true: a scope change in the dashboard needs a 2nd admin

    [[tokens]]                     # who may use the API; `name` is recorded as operator
    name = "alice"
    sha256 = "9f86d08..."          # of the token (zues token), never the token
    role = "operator"              # "viewer": read only; "scanner": + scan requests (an
                                   # agent's); "operator": + decisions; "admin": + settings
    expires = 2027-06-30           # optional: not accepted after that day (UTC)
    targets = ["acme-*"]           # optional: only these targets (name patterns); not admins
    scans_per_hour = 6             # optional: scan requests it may make in any hour (1-1000)

    [[targets]]
    name = "office-lan"
    target = "10.0.0.0/24"
    scope = "/config/scope-office.txt"
    profile = "full"
    every = "24h"                  # optional: scheduled scan (m, h or d)
    # or: cron = "0 2 * * sat Asia/Ho_Chi_Minh"   (at fixed times; not both)
    engagement = "PT-2026-014"
    nuclei = false                 # or: checks = ["nuclei"] (plugin names: zues plugins)
    discover_limit = 1000          # with discover = true: names considered at most

    [notify]
    webhook = "https://hooks.example.com/..."   # optional; Slack-compatible {"text": ...}
    min_priority = "P2"                          # new findings at least this urgent
    secret = "..."             # optional: sign each alert (HMAC-SHA256), at least 16 chars
    previous_secret = "..."    # while receivers move to a new secret: signed with both
    failed_scans = 3           # alert when a target's scans fail this many times in a row
    keep_days = 90             # alerts are deleted this long after delivery (7-3650)

    [[plugins]]                # a third-party plugin the service may load (G25); without
    name = "exposed-git"       # one, only the built-in plugins load. All five come from
    package = "zues-exposed-git"   # `zues plugins --pin exposed-git`, after reviewing it.
    version = "0.1.0"
    sha256 = "..."             # of the files the package installed, checked before loading
    activity = "active"        # what YOU judged it does: the scope gate uses this
"""

from __future__ import annotations

import json
import os
import re
import tomllib
from dataclasses import dataclass, field, replace
from datetime import UTC, date, datetime, time, timedelta
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any

from zues_scan.plugins.registry import (
    PINS_ENV,
    PluginError,
    Policy,
    pin_from_table,
    pins_from_text,
    unique_pins,
)
from zues_scan.priority import ThresholdError, Thresholds
from zues_scan.priority import configure as configure_priority
from zues_scan.server.cron import Cron, CronError

ROLES = ("viewer", "scanner", "operator", "admin")
# What each role may do includes what the roles before it may: an admin is an operator too.
# viewer: read. scanner: + request scans of its targets (what an AI agent or a script
# needs: no decision about a finding, no setting). operator: + decisions (fixed, accepted
# risk...). admin: + the dashboard's settings.
RANK = {role: i for i, role in enumerate(ROLES)}
FILE, DASHBOARD = "file", "dashboard"  # where a target, scope or token is defined


NAME = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")  # of a target or a dashboard scope


class ConfigError(Exception):
    """The service configuration is invalid: the service must not start."""


@dataclass(frozen=True, slots=True)
class Token:
    name: str
    sha256: str
    role: str
    source: str = FILE
    expires_at: datetime | None = None  # not accepted from then on (None: never)
    # Who last saw this token's value (made or rotated it): a dashboard token's admin, or
    # its own name once its holder rotated it. None: from service.toml (nobody in ZuesScan).
    issued_by: str | None = None
    # The targets this token may see and act on (name patterns, e.g. "acme-*"); None: all.
    targets: tuple[str, ...] | None = None
    # Scan requests it may make in any hour (an agent, a script, a leaked token: none can
    # keep a target under scan); None: no limit. The scheduler's scans do not count.
    scans_per_hour: int | None = None

    def expired(self, at: datetime) -> bool:
        return self.expires_at is not None and at >= self.expires_at

    def sees(self, target_name: str | None) -> bool:
        """Whether this token may see a run or target of that configured name."""
        return self.targets is None or (
            target_name is not None and any(fnmatchcase(target_name, p) for p in self.targets)
        )


TARGET_PATTERN = re.compile(r"[a-z0-9*?_-][a-z0-9*?_-]{0,63}")
MAX_SCANS_PER_HOUR = 1000


def scan_quota(value: object, role: str, where: str) -> int | None:
    """A token's `scans_per_hour`: 1 to 1000, or None (no limit); a viewer cannot scan."""
    if value is None:
        return None
    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or not 1 <= value <= MAX_SCANS_PER_HOUR
    ):
        raise ConfigError(f"{where}: scans_per_hour must be a whole number from 1 to 1000")
    if role == "viewer":
        raise ConfigError(f"{where}: a viewer cannot request scans: no scans_per_hour for it")
    return value


def target_patterns(value: object, where: str) -> tuple[str, ...] | None:
    """A token's `targets`: a non-empty list of target names or patterns (* and ?)."""
    if value is None:
        return None
    if (
        not isinstance(value, (list, tuple))
        or not value
        or len(value) > 50
        or not all(isinstance(v, str) and TARGET_PATTERN.fullmatch(v) for v in value)
    ):
        raise ConfigError(
            f"{where}: targets must be 1 to 50 target names or patterns "
            '(lowercase letters, digits, - and _, with * and ?), e.g. ["acme-*"]'
        )
    return tuple(dict.fromkeys(value))


@dataclass(frozen=True, slots=True)
class Target:
    name: str
    target: str
    scope: str
    profile: str = "standard"
    config: str | None = None  # TOML with more profiles
    every: timedelta | None = None
    cron: Cron | None = None  # at fixed times instead of `every`
    engagement: str | None = None
    nuclei: bool = False
    discover: bool = False
    scanners: tuple[str, ...] = ()  # plugin names (zues plugins); empty: nmap
    checks: tuple[str, ...] = ()
    discoverers: tuple[str, ...] = ()
    credentials: str | None = None
    ipv4_only: bool = False
    discover_limit: int | None = None
    source: str = FILE  # FILE: service.toml; DASHBOARD: edited in the dashboard
    # A dashboard target's scope is a scope edited in the dashboard: `scope` is its name
    # and this its text. A file target's scope is the file at `scope`.
    scope_text: str | None = None


# What an alert can be (Alert.kind), for a route's `kinds`.
ALERT_KINDS = (
    "run",
    "scan_failed",
    "scan_recovered",
    "not_started",
    "job_failed",
    "locked_out",
    "token_expiring",
    "config_changed",
    "test",
)


@dataclass(frozen=True, slots=True)
class Route:
    """One more place alerts go ([[notify.routes]]), besides the main webhook: e.g. P1
    findings to the on-call channel, one customer's targets to that customer's channel."""

    name: str
    webhook: str
    min_priority: str | None = None  # new findings from this one; None: [notify]'s
    targets: tuple[str, ...] | None = None  # name patterns; None: every target, and the
    # alerts about no target (sign-in lock-outs, tokens, settings)
    kinds: tuple[str, ...] | None = None  # alert kinds; None: all


@dataclass(frozen=True, slots=True)
class Notify:
    webhook: str | None = None
    min_priority: str = "P2"
    secret: str | None = None  # signs every alert (X-ZuesScan-Signature), when set
    # The secret being replaced: while set, each alert carries both signatures, so that
    # receivers can move to the new one one by one. Removed once they all have.
    previous_secret: str | None = None

    def secrets(self) -> tuple[str, ...]:
        """The secrets to sign with: the current one first."""
        return tuple(s for s in (self.secret, self.previous_secret) if s)

    failed_scans: int = 3  # failed runs in a row that raise an alert
    # Days an alert is kept once it is over (sent, given up) or, never delivered, since
    # it was raised; then the scheduler deletes it.
    keep_days: int = 90
    routes: tuple[Route, ...] = ()

    def sends(self) -> bool:
        """Does any alert have somewhere to go?"""
        return bool(self.webhook or self.routes)

    def route(self, name: str) -> Route | None:
        return next((r for r in self.routes if r.name == name), None)


@dataclass(frozen=True)
class ServiceConfig:
    path: str
    db: str
    redis_url: str = "redis://localhost:6379/0"
    # Redis's password, read from this file when connecting (not kept in the URL, the
    # environment or the configuration: a plugin's process gets none of them, D19).
    redis_password_file: str | None = None
    queue: str = "zues"
    cve_cache: str | None = None
    nuclei_templates: str | None = None
    subfinder_config: str | None = None
    dns_wordlist: str | None = None
    tokens: tuple[Token, ...] = ()
    targets: dict[str, Target] = field(default_factory=dict)
    notify: Notify = Notify()
    scopes: dict[str, str] = field(default_factory=dict)  # dashboard scopes: name -> text
    # Dashboard entries left out (e.g. a name service.toml took since): shown to admins.
    problems: tuple[str, ...] = ()
    managed_version: int = 0  # of the dashboard's configuration, when it was read
    # Two people for a scope change in the dashboard (G30): set by whoever runs the server
    # (service.toml or ZUES_SCOPE_APPROVAL), never from the dashboard itself.
    scope_approval: bool = False
    # The third-party plugins it may load ([[plugins]] or ZUES_PLUGINS); none: built-ins.
    plugins: Policy = Policy()
    # Where P2 and P3 start ([priority], else ZUES_PRIORITY_*): applied to the process that
    # loads this configuration, so the dashboard, the alerts and the CLI rank alike.
    priority: Thresholds = field(default_factory=Thresholds)

    def target(self, name: str) -> Target:
        try:
            return self.targets[name]
        except KeyError:
            raise ConfigError(f"no target named {name!r} in {self.path}") from None


def parse_every(text: str) -> timedelta:
    """ "30m", "6h", "1d" -> a timedelta; at least 5 minutes."""
    match = re.fullmatch(r"(\d+)\s*([mhd])", text.strip().lower())
    if match is None:
        raise ConfigError(f"every = {text!r}: write it like 30m, 6h or 1d")
    amount, unit = int(match.group(1)), match.group(2)
    delta = {
        "m": timedelta(minutes=amount),
        "h": timedelta(hours=amount),
        "d": timedelta(days=amount),
    }[unit]
    if delta < timedelta(minutes=5):
        raise ConfigError(f"every = {text!r}: at least 5 minutes between scheduled scans")
    return delta


ENVIRONMENT = "(environment)"  # the "path" of a configuration read from the environment


def config_path(given: str | None) -> str:
    """The configuration to use: `--config`, else $ZUES_CONFIG, else the environment."""
    return given or os.environ.get("ZUES_CONFIG") or ENVIRONMENT


def from_environment() -> ServiceConfig:
    """A service without service.toml: its settings from ZUES_* variables (the Docker
    image sets them), its targets, scopes and tokens from the dashboard (`zues user add`
    makes the first admin)."""
    env = os.environ
    notify = _notify(
        {
            "webhook": env.get("ZUES_WEBHOOK") or None,
            # Empty counts as unset: compose passes every variable, set or not.
            "min_priority": env.get("ZUES_NOTIFY_MIN_PRIORITY") or "P2",
            "secret": env.get("ZUES_WEBHOOK_SECRET") or None,
            "previous_secret": env.get("ZUES_WEBHOOK_SECRET_PREVIOUS") or None,
            "failed_scans": env.get("ZUES_NOTIFY_FAILED_SCANS") or "3",
            "keep_days": env.get("ZUES_NOTIFY_KEEP_DAYS") or "90",
            "routes": _env_routes(env.get("ZUES_NOTIFY_ROUTES") or ""),
        },
        "environment: ZUES_",
    )
    config = ServiceConfig(
        path=ENVIRONMENT,
        db=env.get("ZUES_DB") or "zues.db",
        redis_url=env.get("ZUES_REDIS_URL") or "redis://localhost:6379/0",
        redis_password_file=env.get("ZUES_REDIS_PASSWORD_FILE") or None,
        queue=env.get("ZUES_QUEUE") or "zues",
        cve_cache=env.get("ZUES_CVE_CACHE") or None,
        notify=notify,
        scope_approval=_switch(env.get("ZUES_SCOPE_APPROVAL"), "ZUES_SCOPE_APPROVAL"),
        plugins=_env_plugins(env.get(PINS_ENV) or ""),
        priority=_env_priority(),
    )
    return with_dashboard(config)


def _env_priority() -> Thresholds:
    try:
        limits = Thresholds.from_environment()
    except ThresholdError as exc:
        raise ConfigError(str(exc)) from None
    configure_priority(limits)
    return limits


def _env_plugins(text: str) -> Policy:
    try:
        return Policy(pins_from_text(text), PINS_ENV)
    except PluginError as exc:
        raise ConfigError(str(exc)) from None


def load_config(path: str | Path | None = None) -> ServiceConfig:
    """service.toml at `path` (plus the dashboard's configuration); without a path, or
    with $ZUES_CONFIG's, see `config_path`; ENVIRONMENT: `from_environment()`."""
    path = config_path(str(path) if path is not None else None)
    if path == ENVIRONMENT:
        return from_environment()
    try:
        with Path(path).open("rb") as handle:
            data = tomllib.load(handle)
    except FileNotFoundError:
        raise ConfigError(f"service config not found: {path}") from None
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise ConfigError(f"cannot read service config {path}: {exc}") from None
    _only(data, {"service", "tokens", "targets", "notify", "plugins", "priority"}, str(path))
    service = data.get("service") or {}
    _only(
        service,
        {
            "db",
            "cve_cache",
            "redis_url",
            "redis_password_file",
            "queue",
            "nuclei_templates",
            "subfinder_config",
            "dns_wordlist",
            "scope_approval",
        },
        "[service]",
    )
    approval = service.get("scope_approval", False)
    if not isinstance(approval, bool):
        raise ConfigError("[service] scope_approval must be true or false")
    if "db" not in service:
        raise ConfigError(f"{path}: [service] needs db = <path of the database>")
    tokens = tuple(_token(t, i) for i, t in enumerate(data.get("tokens", []), start=1))
    if len({t.name for t in tokens}) != len(tokens):
        raise ConfigError(f"{path}: two tokens have the same name")
    targets: dict[str, Target] = {}
    for i, raw in enumerate(data.get("targets", []), start=1):
        target = _target(raw, i)
        if target.name in targets:
            raise ConfigError(f"{path}: two targets are named {target.name!r}")
        targets[target.name] = target
    notify_table = data.get("notify") or {}
    _only(
        notify_table,
        {
            "webhook",
            "min_priority",
            "secret",
            "previous_secret",
            "failed_scans",
            "keep_days",
            "routes",
        },
        "[notify]",
    )
    notify = _notify(notify_table, "[notify] ")
    tables = data.get("plugins", [])
    if not isinstance(tables, list):
        raise ConfigError(f"{path}: write each plugin as a [[plugins]] table")
    try:
        pins = unique_pins(
            (pin_from_table(t, f"[[plugins]] #{i}") for i, t in enumerate(tables, start=1)),
            str(path),
        )
    except PluginError as exc:
        raise ConfigError(str(exc)) from None
    table = data.get("priority")
    try:
        # Unset here: the environment's, as for every command of this machine.
        limits = (
            Thresholds.from_table(table) if table is not None else Thresholds.from_environment()
        )
    except ThresholdError as exc:
        raise ConfigError(f"{path}: {exc}") from None
    config = ServiceConfig(
        path=str(path),
        db=str(service["db"]),
        redis_url=str(service.get("redis_url", "redis://localhost:6379/0")),
        # Unset here: the environment's (compose sets it for every container).
        redis_password_file=service.get("redis_password_file")
        or os.environ.get("ZUES_REDIS_PASSWORD_FILE")
        or None,
        queue=str(service.get("queue", "zues")),
        cve_cache=service.get("cve_cache"),
        nuclei_templates=service.get("nuclei_templates"),
        subfinder_config=service.get("subfinder_config"),
        dns_wordlist=service.get("dns_wordlist"),
        tokens=tokens,
        targets=targets,
        notify=notify,
        scope_approval=approval,
        plugins=Policy(pins, f"{path} ([[plugins]])"),
        priority=limits,
    )
    configure_priority(limits)
    return with_dashboard(config)


def _switch(value: str | None, name: str) -> bool:
    """An on/off environment variable; empty or unset: off."""
    text = (value or "").strip().lower()
    if text in ("", "0", "off", "false", "no"):
        return False
    if text in ("1", "on", "true", "yes"):
        return True
    raise ConfigError(f"{name} must be on or off")


def _notify(raw: dict[str, Any], where: str) -> Notify:
    """[notify] (or the ZUES_ variables), checked. `where` prefixes each message."""
    names = {
        "webhook": "webhook",
        "min_priority": "min_priority",
        "secret": "secret",
        "previous_secret": "previous_secret",
        "failed_scans": "failed_scans",
        "keep_days": "keep_days",
    }
    if where.startswith("environment"):
        names = {
            "webhook": "WEBHOOK",
            "min_priority": "NOTIFY_MIN_PRIORITY",
            "secret": "WEBHOOK_SECRET",
            "previous_secret": "WEBHOOK_SECRET_PREVIOUS",
            "failed_scans": "NOTIFY_FAILED_SCANS",
            "keep_days": "NOTIFY_KEEP_DAYS",
        }
        where = "ZUES_"
    min_priority = str(raw.get("min_priority") or "P2")
    if min_priority not in ("P1", "P2", "P3", "P4"):
        raise ConfigError(f"{where}{names['min_priority']} must be P1, P2, P3 or P4")
    webhook = raw.get("webhook")
    if webhook is not None and not str(webhook).startswith(("https://", "http://")):
        raise ConfigError(f"{where}{names['webhook']} must be an http(s) URL")
    secret = raw.get("secret")
    if secret is not None and (not isinstance(secret, str) or len(secret) < 16):
        raise ConfigError(f"{where}{names['secret']} must be at least 16 characters")
    previous = raw.get("previous_secret")
    if previous is not None:
        if not isinstance(previous, str) or len(previous) < 16:
            raise ConfigError(f"{where}{names['previous_secret']} must be at least 16 characters")
        if secret is None:
            raise ConfigError(
                f"{where}{names['previous_secret']} is the secret being replaced: "
                f"set the new one in {where}{names['secret']}"
            )
        if previous == secret:
            raise ConfigError(f"{where}{names['previous_secret']} is the same as the secret")
    failed = raw.get("failed_scans", 3)
    try:
        failed_scans = int(failed)
    except (TypeError, ValueError):
        failed_scans = 0
    if isinstance(failed, bool) or failed_scans < 1:
        raise ConfigError(f"{where}{names['failed_scans']} must be a whole number of at least 1")
    keep = raw.get("keep_days", KEEP_DAYS)
    try:
        keep_days = int(keep)
    except (TypeError, ValueError):
        keep_days = 0
    if isinstance(keep, bool) or not MIN_KEEP_DAYS <= keep_days <= MAX_KEEP_DAYS:
        raise ConfigError(
            f"{where}{names['keep_days']} must be a whole number of days "
            f"from {MIN_KEEP_DAYS} to {MAX_KEEP_DAYS}"
        )
    tables = raw.get("routes") or []
    if not isinstance(tables, list):
        raise ConfigError(f"{where}routes: write each route as a [[notify.routes]] table")
    routes = tuple(_route(t, f"{where}routes #{i}") for i, t in enumerate(tables, start=1))
    if len({r.name for r in routes}) != len(routes):
        raise ConfigError(f"{where}routes: two routes have the same name")
    return Notify(
        webhook=str(webhook) if webhook else None,
        min_priority=min_priority,
        secret=secret,
        previous_secret=previous,
        failed_scans=failed_scans,
        keep_days=keep_days,
        routes=routes,
    )


def _route(raw: object, where: str) -> Route:
    if not isinstance(raw, dict):
        raise ConfigError(f"{where}: a table with name and webhook")
    _only(raw, {"name", "webhook", "min_priority", "targets", "kinds"}, where)
    name = raw.get("name")
    if not isinstance(name, str) or not NAME.fullmatch(name):
        raise ConfigError(f"{where}: name must be lowercase letters, digits, - and _")
    webhook = raw.get("webhook")
    if not isinstance(webhook, str) or not webhook.startswith(("https://", "http://")):
        raise ConfigError(f"{where} ({name}): webhook must be an http(s) URL")
    priority = raw.get("min_priority")
    if priority is not None and priority not in ("P1", "P2", "P3", "P4"):
        raise ConfigError(f"{where} ({name}): min_priority must be P1, P2, P3 or P4")
    targets = target_patterns(raw.get("targets"), f"{where} ({name}): targets")
    kinds = raw.get("kinds")
    if kinds is not None:
        if not isinstance(kinds, list) or not kinds or any(k not in ALERT_KINDS for k in kinds):
            raise ConfigError(
                f"{where} ({name}): kinds must be a list of: {', '.join(ALERT_KINDS)}"
            )
        kinds = tuple(dict.fromkeys(kinds))
    return Route(name, webhook, priority, targets, kinds)


def _env_routes(text: str) -> list[Any]:
    """ZUES_NOTIFY_ROUTES: the routes as a JSON list of objects (the same keys)."""
    if not text.strip():
        return []
    try:
        value = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ConfigError(f"ZUES_NOTIFY_ROUTES must be a JSON list of routes: {exc}") from None
    if not isinstance(value, list):
        raise ConfigError("ZUES_NOTIFY_ROUTES must be a JSON list of routes")
    return value


# How long alerts are kept. At least a week: longer than any alert's deduplication window
# (a day) and its delivery attempts (24 hours), so pruning never lets an alert repeat.
KEEP_DAYS = 90
MIN_KEEP_DAYS = 7
MAX_KEEP_DAYS = 3650


def with_dashboard(config: ServiceConfig) -> ServiceConfig:
    """`config` plus the scopes, targets and tokens edited in the dashboard (stored in its
    database). service.toml wins a name both define; a dashboard entry that is no longer
    valid is left out and reported in `problems`, never fatal: the file decides whether
    the service starts."""
    if not Path(config.db).is_file():
        return config  # nothing edited yet (the database comes with the first scan)
    from zues_scan.storage import Storage, StorageError

    try:
        with Storage(config.db) as store:
            scopes = {row["name"]: row["content"] for row in store.managed_scopes()}
            target_rows = store.managed_targets()
            token_rows = store.managed_tokens()
            version = store.managed_version()
    except StorageError as exc:
        raise ConfigError(
            f"cannot read the dashboard's configuration in {config.db}: {exc}"
        ) from None
    problems: list[str] = []
    targets = dict(config.targets)
    for row in target_rows:
        name = row["name"]
        if name in targets:
            problems.append(f"dashboard target {name!r} left out: service.toml defines {name!r}")
            continue
        try:
            targets[name] = dashboard_target(name, json.loads(row["settings"]), scopes)
        except (ConfigError, ValueError) as exc:
            problems.append(f"dashboard target {name!r} left out: {exc}")
    tokens = list(config.tokens)
    taken = {t.name for t in tokens}
    for row in token_rows:
        if row["name"] in taken or row["role"] not in ROLES:
            problems.append(f"dashboard token {row['name']!r} left out: name taken or bad role")
            continue
        expires = row["expires_at"]
        tokens.append(
            Token(
                row["name"],
                row["sha256"],
                row["role"],
                source=DASHBOARD,
                expires_at=datetime.fromisoformat(expires) if expires else None,
                issued_by=row["rotated_by"] or row["created_by"],
                targets=tuple(json.loads(row["targets"])) if row["targets"] else None,
                scans_per_hour=row["scans_per_hour"],
            )
        )
    return replace(
        config,
        targets=targets,
        tokens=tuple(tokens),
        scopes=scopes,
        problems=tuple(problems),
        managed_version=version,
    )


# The settings a dashboard target may have: no server file paths (credentials, profile
# files), which only the person who runs the server should point at.
DASHBOARD_KEYS = (
    "target",
    "scope",
    "profile",
    "every",
    "cron",
    "engagement",
    "scanners",
    "checks",
    "discoverers",
    "discover",
    "discover_limit",
    "ipv4_only",
)


def dashboard_target(name: str, settings: dict[str, Any], scopes: dict[str, str]) -> Target:
    """A target edited in the dashboard, checked like one in service.toml."""
    if not isinstance(settings, dict):
        raise ConfigError("settings must be a table")
    _only(settings, set(DASHBOARD_KEYS), f"target {name!r}")
    return _target({"name": name, **settings}, 0, dashboard_scopes=scopes)


def _only(table: dict[str, Any], allowed: set[str], where: str) -> None:
    unknown = set(table) - allowed
    if unknown:
        raise ConfigError(f"{where}: unknown key(s) {', '.join(sorted(unknown))}")


def _token(raw: dict[str, Any], i: int) -> Token:
    where = f"[[tokens]] #{i}"
    if "token" in raw or "secret" in raw:
        # Checked first: the helpful message, not just "unknown key".
        raise ConfigError(f"{where}: store the token's sha256, never the token")
    _only(raw, {"name", "sha256", "role", "expires", "targets", "scans_per_hour"}, where)
    try:
        name, digest, role = (
            str(raw["name"]),
            str(raw["sha256"]).lower(),
            str(raw.get("role", "viewer")),
        )
    except KeyError as exc:
        raise ConfigError(f"{where}: missing {exc}") from None
    if not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise ConfigError(f"{where}: sha256 must be 64 hex characters")
    if role not in ROLES:
        raise ConfigError(f"{where}: role must be one of {', '.join(ROLES)}")
    targets = target_patterns(raw.get("targets"), where)
    if targets is not None and role == "admin":
        raise ConfigError(f"{where}: an admin token sees every target: no targets for it")
    return Token(
        name,
        digest,
        role,
        expires_at=_expires(raw.get("expires"), where),
        targets=targets,
        scans_per_hour=scan_quota(raw.get("scans_per_hour"), role, where),
    )


def _expires(value: object, where: str) -> datetime | None:
    """`expires = 2027-06-30` (TOML date or text): valid through that day, UTC."""
    if value is None:
        return None
    if isinstance(value, datetime):
        value = value.date()
    if isinstance(value, str):
        try:
            value = date.fromisoformat(value.strip())
        except ValueError:
            raise ConfigError(f"{where}: expires must be a date, e.g. 2027-06-30") from None
    if not isinstance(value, date):
        raise ConfigError(f"{where}: expires must be a date, e.g. 2027-06-30")
    return datetime.combine(value + timedelta(days=1), time(0), tzinfo=UTC)


def _target(raw: dict[str, Any], i: int, dashboard_scopes: dict[str, str] | None = None) -> Target:
    where = f"[[targets]] #{i}" if dashboard_scopes is None else "target"
    allowed = {
        "name",
        "target",
        "scope",
        "profile",
        "config",
        "every",
        "cron",
        "engagement",
        "nuclei",
        "discover",
        "scanners",
        "checks",
        "discoverers",
        "credentials",
        "ipv4_only",
        "discover_limit",
    }
    _only(raw, allowed, where)
    try:
        name, target, scope = str(raw["name"]), str(raw["target"]), str(raw["scope"])
    except KeyError as exc:
        raise ConfigError(f"{where}: missing {exc}") from None
    if not NAME.fullmatch(name):
        raise ConfigError(f"{where}: name {name!r}: lowercase letters, digits, - and _")
    if not target.strip():
        raise ConfigError(f"{where} ({name}): target is empty")
    if dashboard_scopes is None:
        if not Path(scope).is_file():
            raise ConfigError(f"{where} ({name}): scope file not found: {scope}")
        source, scope_text = FILE, None
    else:
        if scope not in dashboard_scopes:
            raise ConfigError(f"{where} ({name}): no scope named {scope!r}")
        source, scope_text = DASHBOARD, dashboard_scopes[scope]
    engagement = raw.get("engagement")
    if engagement is not None and not isinstance(engagement, str):
        raise ConfigError(f"{where} ({name}): engagement must be text")
    if raw.get("every") and raw.get("cron"):
        raise ConfigError(f"{where} ({name}): every or cron, not both")
    cron = None
    if raw.get("cron"):
        try:
            cron = Cron.parse(str(raw["cron"]))
        except CronError as exc:
            raise ConfigError(f"{where} ({name}): {exc}") from None
    return Target(
        name=name,
        target=target,
        scope=scope,
        profile=str(raw.get("profile", "standard")),
        config=raw.get("config"),
        every=parse_every(raw["every"]) if raw.get("every") else None,
        cron=cron,
        engagement=raw.get("engagement"),
        nuclei=bool(raw.get("nuclei", False)),
        discover=bool(raw.get("discover", False)),
        scanners=_names(raw.get("scanners"), f"{where} ({name}) scanners"),
        checks=_names(raw.get("checks"), f"{where} ({name}) checks"),
        discoverers=_names(raw.get("discoverers"), f"{where} ({name}) discoverers"),
        credentials=raw.get("credentials"),
        ipv4_only=bool(raw.get("ipv4_only", False)),
        discover_limit=_positive(raw.get("discover_limit"), f"{where} ({name}) discover_limit"),
        source=source,
        scope_text=scope_text,
    )


def _names(value: object, what: str) -> tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, list) or not all(isinstance(v, str) and v for v in value):
        raise ConfigError(f'{what} must be a list of plugin names, e.g. ["nuclei"]')
    return tuple(value)


def _positive(value: object, what: str) -> int | None:
    if value is None:
        return None
    if not isinstance(value, int) or isinstance(value, bool) or value < 1:
        raise ConfigError(f"{what} must be a whole number of at least 1")
    return value
