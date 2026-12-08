"""Tests for exploitation signals (KEV, EPSS) and finding priority (G11)."""

from __future__ import annotations

import gzip
import re
from datetime import UTC, datetime
from pathlib import Path

import pytest

from zues_scan.cve import LocalCveSource
from zues_scan.cve.cache import CveCache, refresh_epss, refresh_kev, sync
from zues_scan.cve.feeds import EPSS_URL, KEV_URL, FeedError, parse_epss, parse_kev
from zues_scan.cve.nvd import NvdClient
from zues_scan.priority import (
    Priority,
    ThresholdError,
    Thresholds,
    configure,
    priority,
    reason,
    sort_key,
    thresholds,
)
from zues_scan.schema import Finding, Service, Severity

DATA = Path(__file__).parent / "data"
KEV = (DATA / "kev_sample.json").read_bytes()
EPSS = gzip.compress(
    b"#model_version:v2026.06.15,score_date:2026-11-21T12:00:24Z\n"
    b"cve,epss,percentile\n"
    b"CVE-2021-23017,0.12345,0.95\n"
    b"CVE-2018-15473,0.98675,0.99925\n"
    b"CVE-2021-41773,0.99992,0.99986\n"
    b"bogus,1,1\n"
    b"CVE-2020-0001,7,0.5\n"
)
NOW = datetime(2026, 11, 22, tzinfo=UTC)


def _finding(**facts: object) -> Finding:
    return Finding(asset="h", title="t", **facts)  # type: ignore[arg-type]


# --- priority ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("facts", "expected", "why"),
    [
        ({"kev_added": "2021-11-03", "cvss_score": 3.0}, Priority.P1, "CISA KEV since 2021-11-03"),
        ({"epss": 0.5, "cvss_score": 4.0}, Priority.P2, "EPSS 50%"),
        ({"cvss_score": 9.8}, Priority.P2, "CVSS 9.8"),
        ({"cvss_score": 5.0, "epss": 0.02}, Priority.P3, "EPSS 2.0%"),
        ({"cvss_score": 7.5}, Priority.P3, "CVSS 7.5"),
        ({"cvss_score": 6.5, "epss": 0.001}, Priority.P4, "CVSS 6.5, EPSS 0.1%"),
        ({"severity": Severity.CRITICAL}, Priority.P2, "severity 9.0"),  # no CVSS: stand-in
        ({"severity": Severity.LOW}, Priority.P4, "severity 0.1"),
    ],
)
def test_priority_rules(facts: dict[str, object], expected: Priority, why: str) -> None:
    finding = _finding(**facts)
    assert priority(finding) == expected
    assert why in reason(finding)


def test_exploited_medium_ranks_above_unexploited_critical() -> None:
    exploited = _finding(severity=Severity.MEDIUM, cvss_score=5.3, kev_added="2024-01-01")
    critical = _finding(severity=Severity.CRITICAL, cvss_score=9.8, epss=0.0004)
    likely = _finding(severity=Severity.MEDIUM, cvss_score=5.3, epss=0.9)
    assert sorted([critical, likely, exploited], key=sort_key) == [exploited, likely, critical]


# --- feeds ------------------------------------------------------------------------------------


def test_kev_catalog_is_read_and_bad_rows_skipped() -> None:
    version, entries = parse_kev(KEV)
    assert version == "2026.11.20"
    assert [(e.cve, e.added, e.ransomware) for e in entries] == [
        ("CVE-2021-41773", "2021-11-03", True),
        ("CVE-2021-23017", "2026-01-15", False),
    ]


@pytest.mark.parametrize(
    "data", [b"not json", b'{"vulnerabilities": [{"x": 1}]}', b'{"vulnerabilities": []}']
)
def test_unusable_kev_catalog_is_refused(data: bytes) -> None:
    with pytest.raises(FeedError):
        parse_kev(data)


def test_epss_scores_are_read_and_bad_rows_skipped() -> None:
    date, scores = parse_epss(EPSS)
    assert date == "2026-11-21T12:00:24Z"
    assert [(s.cve, s.score) for s in scores] == [
        ("CVE-2021-23017", 0.12345),
        ("CVE-2018-15473", 0.98675),
        ("CVE-2021-41773", 0.99992),
    ]


@pytest.mark.parametrize("data", [b"plain text", gzip.compress(b"cve,epss,percentile\n")])
def test_unusable_epss_file_is_refused(data: bytes) -> None:
    with pytest.raises(FeedError):
        parse_epss(data)


# --- cache + matching ---------------------------------------------------------------------------


def _feeds(url: str) -> bytes:
    return {KEV_URL: KEV, EPSS_URL: EPSS}[url]


def test_findings_from_the_cache_carry_kev_and_epss(tmp_path: Path) -> None:
    import json

    page = json.loads((DATA / "nvd_page.json").read_text(encoding="utf-8"))

    def fetch(url: str, headers: dict[str, str]) -> object:
        return page

    with CveCache(tmp_path / "cve.db", create=True) as cache:
        sync(cache, NvdClient(fetch=fetch, sleep=lambda _s: None))
        assert refresh_kev(cache, _feeds, now=lambda: NOW) == ("2026.11.20", 2)
        assert refresh_epss(cache, _feeds, now=lambda: NOW) == ("2026-11-21T12:00:24Z", 3)
        assert cache.feeds()["kev"] == ("2026-11-22T00:00:00+00:00", "2026.11.20", 2)

        from zues_scan.cve.cache import NvdCveSource

        source = NvdCveSource(cache)
        (nginx,) = source.find(Service(port=80, product="nginx", version="1.18.0"), "h")
        assert (nginx.kev_added, nginx.epss, nginx.cvss_score) == ("2026-01-15", 0.12345, 7.7)
        assert nginx.cwe == ("CWE-193",)
        assert priority(nginx) == Priority.P1
        details = cache.details("CVE-2021-23017")
        assert details is not None and "in CISA KEV since 2026-01-15" in details["kev"]
        assert details["epss"] == "12.35% (percentile 95.0%)"

        # A new catalog replaces the old one.
        refresh_kev(cache, lambda url: KEV.replace(b'"CVE-2021-23017"', b'"CVE-2000-0001"'))
        (nginx,) = source.find(Service(port=80, product="nginx", version="1.18.0"), "h")
        assert nginx.kev_added is None


def test_seed_carries_cvss_cwe_and_kev() -> None:
    svc = Service(port=80, product="Apache httpd", version="2.4.49")
    (finding,) = LocalCveSource().find(svc, "h")
    assert (finding.cvss_score, finding.cwe, finding.kev_added) == (9.8, ("CWE-22",), "2021-11-03")
    assert finding.epss is None  # changes daily: only in an NVD cache
    assert priority(finding) == Priority.P1


# --- thresholds a team sets (G11) --------------------------------------------------------


def test_defaults_are_the_documented_ones() -> None:
    t = Thresholds()
    assert (t.epss_high, t.epss_medium, t.cvss_high, t.cvss_medium) == (0.10, 0.01, 9.0, 7.0)
    assert t.default


def test_stricter_thresholds_rank_the_same_finding_lower() -> None:
    finding = _finding(cvss_score=9.1, epss=0.05)
    assert priority(finding) == Priority.P2
    strict = Thresholds(epss_high=0.5, epss_medium=0.1, cvss_high=9.5, cvss_medium=9.0)
    assert priority(finding, strict) == Priority.P3
    assert "CVSS 9.1" in reason(finding, strict)


def test_known_exploited_stays_p1_whatever_the_thresholds() -> None:
    finding = _finding(cvss_score=2.0, kev_added="2024-01-01")
    assert priority(finding, Thresholds(epss_high=1.0, epss_medium=1.0)) == Priority.P1


def test_the_environment_sets_the_thresholds(monkeypatch: pytest.MonkeyPatch) -> None:
    finding = _finding(cvss_score=8.0)
    assert priority(finding) == Priority.P3
    monkeypatch.setenv("ZUES_PRIORITY_CVSS_HIGH", "8")
    monkeypatch.setenv("ZUES_PRIORITY_EPSS_HIGH", "5%")  # a percentage reads as one
    assert thresholds().epss_high == pytest.approx(0.05)
    assert priority(finding) == Priority.P2
    assert sorted([_finding(cvss_score=7.5), finding], key=sort_key)[0] is finding


def test_a_configured_service_wins_over_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ZUES_PRIORITY_CVSS_HIGH", "8")
    configure(Thresholds(cvss_high=9.9))
    assert priority(_finding(cvss_score=9.5)) == Priority.P3
    configure(None)
    assert priority(_finding(cvss_score=9.5)) == Priority.P2


@pytest.mark.parametrize(
    ("table", "message"),
    [
        ({"epss_high": 1.5}, "epss_high must be above 0 and at most 1"),
        ({"cvss_medium": 0}, "cvss_medium must be above 0 and at most 10"),
        ({"cvss_medium": 9.5}, "cvss_medium (9.5) is above cvss_high (9)"),
        ({"epss_high": "high"}, "epss_high must be a number"),
        ({"epss_high": True}, "epss_high must be a number"),
        ({"epss_high": float("nan")}, "epss_high must be above 0"),
        ({"kev": 1}, "unknown setting(s): kev"),
    ],
)
def test_thresholds_that_cannot_rank_are_refused(table: dict[str, object], message: str) -> None:
    with pytest.raises(ThresholdError, match=re.escape(message)):
        Thresholds.from_table(table)


def test_a_mistyped_variable_is_refused_before_any_command(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from zues_scan.cli import main

    monkeypatch.setenv("ZUES_PRIORITY_EPSS_MEDIUM", "ten")
    assert main(["profiles"]) == 2
    assert "ZUES_PRIORITY_EPSS_MEDIUM must be a number" in capsys.readouterr().err


def test_doctor_names_the_thresholds_in_force() -> None:
    from zues_scan.doctor import ERROR, INFO, OK, check_priority

    assert check_priority({}).status == INFO
    assert "(defaults)" in check_priority({}).detail
    custom = check_priority({"ZUES_PRIORITY_CVSS_HIGH": "8.5"})
    assert custom.status == OK
    assert "CVSS 8.5" in custom.detail
    assert check_priority({"ZUES_PRIORITY_CVSS_HIGH": "11"}).status == ERROR
