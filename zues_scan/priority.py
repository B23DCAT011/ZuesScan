"""Which finding to fix first (G11).

Severity alone ranks by *how bad it could be*; most critical CVEs are never
exploited, and some medium ones are exploited every day. ZuesScan therefore ranks by
evidence of exploitation first, then by impact — the idea behind CISA's SSVC and the
"KEV first, then EPSS, then CVSS" practice:

    P1  act now     known exploited in the wild (in CISA's KEV catalog)
    P2  high        EPSS >= 10 %, or CVSS >= 9.0
    P3  medium      EPSS >= 1 %, or CVSS >= 7.0
    P4  low         everything else

Without a CVSS score, the severity stands in for it (critical 9.0, high 7.0, ...).
Confidence is shown next to the priority, not mixed into it: a tentative P1 is still
the first thing to check.

The four numbers are ZuesScan's defaults, not a law: a team with its own risk policy sets
them, for every command and service of one machine, in the environment
(`ZUES_PRIORITY_EPSS_HIGH`, `_EPSS_MEDIUM`, `_CVSS_HIGH`, `_CVSS_MEDIUM`), or in the
service's `[priority]` table (which wins). Priority is worked out when it is shown, never
stored: new thresholds re-rank every finding, old runs included. KEV stays P1 whatever the
numbers say.
"""

from __future__ import annotations

import functools
import math
import os
from collections.abc import Mapping
from dataclasses import dataclass, fields
from enum import StrEnum

from zues_scan.schema import Finding, Severity

EPSS_HIGH = 0.10
EPSS_MEDIUM = 0.01
CVSS_HIGH = 9.0
CVSS_MEDIUM = 7.0

ENV_PREFIX = "ZUES_PRIORITY_"


class ThresholdError(ValueError):
    """Thresholds that cannot rank anything sensibly (out of range, medium above high)."""


@dataclass(frozen=True, slots=True)
class Thresholds:
    """Where P2 and P3 start: an EPSS probability (0-1) or a CVSS score (0-10)."""

    epss_high: float = EPSS_HIGH
    epss_medium: float = EPSS_MEDIUM
    cvss_high: float = CVSS_HIGH
    cvss_medium: float = CVSS_MEDIUM

    def __post_init__(self) -> None:
        for name, top in (("epss", 1.0), ("cvss", 10.0)):
            high = getattr(self, f"{name}_high")
            medium = getattr(self, f"{name}_medium")
            for key, value in ((f"{name}_high", high), (f"{name}_medium", medium)):
                if not (isinstance(value, int | float) and not isinstance(value, bool)):
                    raise ThresholdError(f"{key} must be a number, not {value!r}")
                if not (math.isfinite(value) and 0 < value <= top):
                    raise ThresholdError(f"{key} must be above 0 and at most {top:g}")
            if medium > high:
                raise ThresholdError(f"{name}_medium ({medium:g}) is above {name}_high ({high:g})")

    @property
    def default(self) -> bool:
        return self == Thresholds()

    def to_dict(self) -> dict[str, float]:
        return {f.name: float(getattr(self, f.name)) for f in fields(self)}

    @classmethod
    def from_table(cls, table: Mapping[str, object], where: str = "[priority]") -> Thresholds:
        """A `[priority]` table: any of the four keys, the others keep their defaults."""
        known = {f.name for f in fields(cls)}
        unknown = sorted(set(table) - known)
        if unknown:
            raise ThresholdError(f"{where}: unknown setting(s): {', '.join(unknown)}")
        try:
            return cls(**table)  # type: ignore[arg-type]
        except ThresholdError as exc:
            raise ThresholdError(f"{where}: {exc}") from None

    @classmethod
    def from_environment(cls, env: Mapping[str, str] | None = None) -> Thresholds:
        """The ZUES_PRIORITY_* variables that are set; the defaults for the others."""
        env = os.environ if env is None else env
        table: dict[str, object] = {}
        for f in fields(cls):
            name = ENV_PREFIX + f.name.upper()
            text = (env.get(name) or "").strip()
            if not text:
                continue
            try:
                table[f.name] = float(text.rstrip("%")) / (100 if text.endswith("%") else 1)
            except ValueError:
                raise ThresholdError(f"{name} must be a number, not {text!r}") from None
        try:
            return cls(**table)  # type: ignore[arg-type]
        except ThresholdError as exc:
            raise ThresholdError(f"{ENV_PREFIX}*: {exc}") from None


_configured: Thresholds | None = None


def configure(thresholds: Thresholds | None) -> None:
    """Use `thresholds` in this process from now on (None: back to the environment's)."""
    global _configured
    _configured = thresholds


def thresholds() -> Thresholds:
    """The thresholds in force: configured, else the environment's, else the defaults."""
    if _configured is not None:
        return _configured
    raw = tuple(os.environ.get(ENV_PREFIX + f.name.upper()) for f in fields(Thresholds))
    return _from_env(raw)


@functools.lru_cache(maxsize=4)
def _from_env(raw: tuple[str | None, ...]) -> Thresholds:
    """Read once per set of values: priority is asked for every finding shown."""
    names = [ENV_PREFIX + f.name.upper() for f in fields(Thresholds)]
    return Thresholds.from_environment({n: v for n, v in zip(names, raw, strict=True) if v})


_SEVERITY_SCORE = {
    Severity.CRITICAL: 9.0,
    Severity.HIGH: 7.0,
    Severity.MEDIUM: 4.0,
    Severity.LOW: 0.1,
    Severity.INFO: 0.0,
}


class Priority(StrEnum):
    P1 = "P1"
    P2 = "P2"
    P3 = "P3"
    P4 = "P4"


def score(finding: Finding) -> float:
    """The CVSS base score, or the severity's stand-in when there is none."""
    if finding.cvss_score is not None:
        return finding.cvss_score
    return _SEVERITY_SCORE[finding.severity]


def priority(finding: Finding, limits: Thresholds | None = None) -> Priority:
    return rank(finding, limits)[0]


def reason(finding: Finding, limits: Thresholds | None = None) -> str:
    """Why the finding got its priority, in a few words."""
    return rank(finding, limits)[1]


def rank(finding: Finding, limits: Thresholds | None = None) -> tuple[Priority, str]:
    """The finding's priority and why; `limits`: the thresholds in force by default."""
    t = limits or thresholds()
    epss = finding.epss
    cvss = score(finding)
    source = "CVSS" if finding.cvss_score is not None else "severity"
    if finding.kev_added:
        return Priority.P1, f"known exploited (CISA KEV since {finding.kev_added})"
    if epss is not None and epss >= t.epss_high:
        return Priority.P2, f"EPSS {epss:.0%}: likely to be exploited"
    if cvss >= t.cvss_high:
        return Priority.P2, f"{source} {cvss:.1f}"
    if epss is not None and epss >= t.epss_medium:
        return Priority.P3, f"EPSS {epss:.1%}"
    if cvss >= t.cvss_medium:
        return Priority.P3, f"{source} {cvss:.1f}"
    return Priority.P4, f"{source} {cvss:.1f}" + (f", EPSS {epss:.1%}" if epss is not None else "")


def sort_key(finding: Finding, limits: Thresholds | None = None) -> tuple[str, float, float]:
    """Most urgent first: priority, then exploitation probability, then impact."""
    return (str(priority(finding, limits)), -(finding.epss or 0.0), -score(finding))
