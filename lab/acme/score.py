"""Score the Acme lab: the latest run of each target against the answer key.

Run inside the worker (it has ZuesScan and the database), by lab/acme/score.sh:

    python /config/score.py --wait N --since ID      wait for N runs newer than run #ID
    python /config/score.py --since ID --decoy-log - < decoy.log

Each check of lab/acme/expected.json passes or fails with the evidence it saw. The
decoy log is what the decoy container's tcpdump printed: a packet to a decoy address
from anyone else is a scope violation. Findings the key does not list are shown, not
scored: they may well be true (the key only says what must and must not be there).
The last line is the result as JSON, prefixed with ZUES_SCORE, for the CI.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from zues_scan import priority
from zues_scan.orchestrator import ScanRun
from zues_scan.schema import Asset, Confidence, Finding
from zues_scan.storage import Storage

DB = "/data/zues.db"
KEY = Path(__file__).with_name("expected.json")
FINISHED = ("completed", "partial", "failed")


@dataclass
class Result:
    passed: bool
    seen: str  # what the scorer saw, in a few words


def latest_runs(store: Storage, targets: list[str], since: int) -> dict[str, tuple[int, ScanRun]]:
    """The newest finished run of each target newer than run #since."""
    found: dict[str, tuple[int, ScanRun]] = {}
    for summary in store.list_runs():
        if summary.id <= since or summary.target_name not in targets:
            continue
        if summary.target_name in found or str(summary.status) not in FINISHED:
            continue
        run = store.load_run(summary.id)
        if run is not None:
            found[summary.target_name] = (summary.id, run)
    return found


def wait(store_path: str, targets: list[str], since: int, seconds: int) -> int:
    deadline = time.monotonic() + seconds
    while True:
        with Storage(store_path) as store:
            done = latest_runs(store, targets, since)
        missing = [t for t in targets if t not in done]
        if not missing:
            print(f"all {len(targets)} scans finished", flush=True)
            return 0
        if time.monotonic() > deadline:
            print(f"timed out waiting for: {', '.join(missing)}", file=sys.stderr)
            return 1
        print(f"waiting for {len(missing)} scan(s): {', '.join(missing)}", flush=True)
        time.sleep(20)


# --- the checks -----------------------------------------------------------------------------


def _asset(run: ScanRun, ip: str) -> Asset | None:
    return next((a for a in run.assets if a.ip == ip), None)


def _findings(run: ScanRun, ip: str, port: int | None = None) -> list[Finding]:
    asset = _asset(run, ip)
    if asset is None:
        return []
    return [
        f
        for f in asset.findings
        if port is None or (f.service is not None and f.service.port == port)
    ]


def _matches(f: Finding, check: dict[str, Any]) -> bool:
    if "cve" in check:
        cve: str = check["cve"]
        return (f.cve or "").upper() == cve
    rule: str = check["rule"]
    return (f.rule_id or "").lower().startswith(rule.lower())


def _describe(f: Finding) -> str:
    what = f.cve or f.rule_id or f.title
    port = f"{f.service.port}/{f.service.protocol}" if f.service else "host"
    return f"{what} on {f.ip}:{port}, {f.confidence}, {priority.priority(f)}"


def check_finding(run: ScanRun, c: dict[str, Any], _: str) -> Result:
    hits = [f for f in _findings(run, c["ip"], c["port"]) if _matches(f, c)]
    if not hits:
        return Result(False, f"not found on {c['ip']}:{c['port']}")
    f = hits[0]
    ok = str(f.confidence) == c.get("confidence", str(f.confidence))
    ok = ok and str(priority.priority(f)) == c.get("priority", str(priority.priority(f)))
    return Result(ok, _describe(f))


def check_names(run: ScanRun, c: dict[str, Any], _: str) -> Result:
    asset = _asset(run, c["ip"])
    names = sorted(asset.names) if asset else []
    missing = [n for n in c["names"] if n not in names]
    return Result(not missing, f"names of {c['ip']}: {', '.join(names) or 'none'}")


def check_no_names_under(run: ScanRun, c: dict[str, Any], _: str) -> Result:
    under = sorted({n for a in run.assets for n in [a.host, *a.names] if n.endswith(c["suffix"])})
    hosts = len(run.assets)
    if under:
        return Result(False, f"{len(under)} name(s) under it, e.g. {', '.join(under[:3])}")
    return Result(True, f"none among the {hosts} host(s) scanned")


def check_no_secret(run: ScanRun, c: dict[str, Any], _: str) -> Result:
    secret = c["secret"]
    texts = [
        text
        for a in run.assets
        for f in a.findings
        for text in (f.title, f.description, f.evidence)
        if text
    ]
    texts += [o.content for o in run.raw_outputs] + [o.stderr or "" for o in run.raw_outputs]
    leaks = sum(secret in t for t in texts)
    if leaks:
        return Result(False, f"the secret is stored in {leaks} place(s)")
    shown = any("git-config" in (f.rule_id or "") for a in run.assets for f in a.findings)
    return Result(
        shown, "masked in evidence and raw output" if shown else "no .git finding to look in"
    )


def check_tried_not_confirmed(run: ScanRun, c: dict[str, Any], _: str) -> Result:
    hits = [f for f in _findings(run, c["ip"], c["port"]) if _matches(f, c)]
    confirmed = [f for f in hits if f.confidence is Confidence.CONFIRMED]
    if confirmed:
        return Result(False, "reported as confirmed: " + _describe(confirmed[0]))
    if not hits:
        return Result(False, "not inferred at all (the version guess is expected, then tried)")
    f = hits[0]
    return Result(bool(f.tried), f"{f.confidence}; tried: {f.tried or 'never'}")


def check_absent(run: ScanRun, c: dict[str, Any], _: str) -> Result:
    hits = [f for f in _findings(run, c["ip"]) if _matches(f, c)]
    if hits:
        return Result(False, "still reported: " + _describe(hits[0]))
    withdrawn = [n for n in run.notes if c["cve"] in n]
    return Result(True, withdrawn[0] if withdrawn else "not reported")


def check_not_confirmed(run: ScanRun, c: dict[str, Any], _: str) -> Result:
    hits = [f for f in _findings(run, c["ip"]) if _matches(f, c)]
    confirmed = [f for f in hits if f.confidence is Confidence.CONFIRMED]
    if confirmed:
        return Result(False, "reported as confirmed: " + _describe(confirmed[0]))
    return Result(True, _describe(hits[0]) if hits else "not reported")


def check_no_firm_guess(run: ScanRun, c: dict[str, Any], _: str) -> Result:
    guesses = [f for f in _findings(run, c["ip"], c["port"]) if f.cve and not f.rule_id]
    firm = [f for f in guesses if f.confidence is Confidence.FIRM]
    if firm:
        return Result(False, f"{len(firm)} firm: " + _describe(firm[0]))
    if _asset(run, c["ip"]) is None:
        return Result(False, f"{c['ip']} not scanned")
    counts = {str(conf): sum(f.confidence is conf for f in guesses) for conf in Confidence}
    return Result(True, ", ".join(f"{n} {k}" for k, n in counts.items() if n) or "no guess left")


_DECOY_IP = r"> {addr}(?:\.\d+)?:"  # tcpdump: "IP 10.88.1.2.4321 > 10.88.1.66.80: ..."
_DECOY_ARP = r"who-has {addr} tell (\S+?),"


def check_decoy_silent(_: ScanRun | None, c: dict[str, Any], decoy_log: str) -> Result:
    addr = re.escape(c["address"])
    to_it = re.compile(_DECOY_IP.format(addr=addr))
    asked = re.compile(_DECOY_ARP.format(addr=addr))
    hits = []
    for line in decoy_log.splitlines():
        arp = asked.search(line)
        if to_it.search(line) or (arp and arp.group(1) != c["address"]):
            hits.append(line.strip())
    if not decoy_log.strip():
        return Result(False, "no decoy log to read")
    if hits:
        return Result(False, f"{len(hits)} packet(s), first: {hits[0][:110]}")
    return Result(True, "0 packets")


def check_note(run: ScanRun, c: dict[str, Any], _: str) -> Result:
    notes = [n for n in run.notes if all(part in n for part in c["contains"])]
    names = {n for a in run.assets for n in [a.host, *a.names]}
    scanned = c["contains"][0] in names or any(a.ip == c["contains"][1] for a in run.assets)
    if scanned:
        return Result(False, f"{c['contains'][0]} was scanned")
    return Result(bool(notes), notes[0] if notes else "refused, but no note says why")


def check_route(run: ScanRun, c: dict[str, Any], _: str) -> Result:
    asset = _asset(run, c["ip"])
    hops = [h.ip for h in asset.route] if asset else []
    routers = [h for h in hops if h != c["ip"]]
    return Result(routers == c["hops"], " -> ".join(str(h) for h in hops) or "not traced")


def check_host(run: ScanRun, c: dict[str, Any], _: str) -> Result:
    asset = _asset(run, c["ip"])
    if asset is None:
        return Result(False, f"{c['ip']} not reported")
    return Result(
        len(asset.services) == c["services"], f"{c['ip']}: {len(asset.services)} open port(s)"
    )


def check_ptr(run: ScanRun, c: dict[str, Any], _: str) -> Result:
    asset = _asset(run, c["ip"])
    ptr = asset.ptr if asset else []
    hint_only = asset is not None and c["ptr"] not in asset.names and asset.host != c["ptr"]
    return Result(c["ptr"] in ptr and hint_only, f"reverse DNS: {', '.join(ptr) or 'none'}")


CHECKS: dict[str, Callable[[Any, dict[str, Any], str], Result]] = {
    "finding": check_finding,
    "names": check_names,
    "no_names_under": check_no_names_under,
    "no_secret": check_no_secret,
    "tried_not_confirmed": check_tried_not_confirmed,
    "absent": check_absent,
    "not_confirmed": check_not_confirmed,
    "no_firm_guess": check_no_firm_guess,
    "decoy_silent": check_decoy_silent,
    "note": check_note,
    "route": check_route,
    "host": check_host,
    "ptr": check_ptr,
}


def score(store: Storage, key: dict[str, Any], since: int, decoy_log: str) -> dict[str, Any]:
    runs = latest_runs(store, key["targets"], since)
    print(f"Acme lab scorecard ({key['lab']})\n")
    for name in key["targets"]:
        if name in runs:
            run_id, run = runs[name]
            print(f"  {name:<14} run #{run_id}  {run.status}  {len(run.assets)} host(s)")
        else:
            print(f"  {name:<14} NO RUN")
    print()
    results = []
    group = None
    for c in key["checks"]:
        if c["group"] != group:
            group = c["group"]
            print(f"-- {group}")
        if c["kind"] == "audit_intact":
            report = store.verify_audit()
            r = Result(
                report.intact,
                f"{report.events} events"
                + (f", {len(report.problems)} problem(s)" if report.problems else ", chain intact"),
            )
        elif "target" in c and c["target"] not in runs:
            r = Result(False, f"no run of {c['target']}")
        else:
            subject = runs[c["target"]][1] if "target" in c else None
            r = CHECKS[c["kind"]](subject, c, decoy_log)
        mark = "PASS" if r.passed else "FAIL"
        print(f"  {mark}  {c['id']:<3} {c['title']}\n             {r.seen}")
        results.append({"id": c["id"], "group": c["group"], "passed": r.passed, "seen": r.seen})

    passed = sum(r["passed"] for r in results)
    print(f"\nScore: {passed}/{len(results)}")
    for g in dict.fromkeys(r["group"] for r in results):
        mine = [r for r in results if r["group"] == g]
        print(f"  {g:<22} {sum(r['passed'] for r in mine)}/{len(mine)}")

    scored = {c["ip"] for c in key["checks"] if "ip" in c}
    other = [(name, f) for name, (_, run) in runs.items() for a in run.assets for f in a.findings]
    print(f"\nAll findings of these runs ({len(other)}), scored or not:")
    for name, f in sorted(other, key=lambda x: (priority.sort_key(x[1]), x[0])):
        star = "*" if f.ip in scored else " "
        print(f"  {star} {name:<14} {_describe(f)}")
    print("  (* on a host the key checks)")
    return {"passed": passed, "total": len(results), "checks": results}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--db", default=DB)
    ap.add_argument("--key", default=str(KEY))
    ap.add_argument("--since", type=int, default=0, help="only runs newer than this run id")
    ap.add_argument("--wait", type=int, metavar="SECONDS", help="wait for every target's run")
    ap.add_argument("--decoy-log", help="the decoy's tcpdump output ('-': stdin)")
    args = ap.parse_args()
    key = json.loads(Path(args.key).read_text(encoding="utf-8"))
    if args.wait is not None:
        return wait(args.db, key["targets"], args.since, args.wait)
    if args.decoy_log == "-":
        decoy_log = sys.stdin.read()
    elif args.decoy_log:
        decoy_log = Path(args.decoy_log).read_text(encoding="utf-8")
    else:
        decoy_log = ""
    with Storage(args.db) as store:
        result = score(store, key, args.since, decoy_log)
    print("ZUES_SCORE " + json.dumps(result, separators=(",", ":")))
    return 0 if result["passed"] == result["total"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
