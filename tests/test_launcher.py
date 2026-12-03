"""The Windows launcher (launcher/windows): its icon, its scripts' logic, the tray.

The PowerShell parts run where PowerShell is (Windows PowerShell, or pwsh on Linux and
macOS); without it they are skipped. The launcher reads `zues user list` and
`zues user add`, so its functions are fed the CLI's real output: a change of that output
breaks these tests, not the icon on someone's desktop.
"""

from __future__ import annotations

import importlib.util
import json
import shutil
import struct
import subprocess
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from zues_scan.cli import main

LAUNCHER = Path(__file__).resolve().parent.parent / "launcher"
SCRIPTS = sorted((LAUNCHER / "windows").glob("*.ps1"))
POWERSHELL = shutil.which("powershell") or shutil.which("pwsh")
needs_powershell = pytest.mark.skipif(POWERSHELL is None, reason="no PowerShell here")


def build_icon() -> ModuleType:
    spec = importlib.util.spec_from_file_location("build_icon", LAUNCHER / "build_icon.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def read_ico(data: bytes) -> dict[int, bytes]:
    """{side: image} of an ICO, checking every entry on the way: a PNG at 256 px, 32-bit
    bitmaps (what .NET's System.Drawing.Icon can read) below."""
    reserved, kind, count = struct.unpack_from("<HHH", data)
    assert (reserved, kind) == (0, 1)
    images = {}
    for i in range(count):
        w, h, colors, _, planes, bits, size, offset = struct.unpack_from(
            "<BBBBHHII", data, 6 + 16 * i
        )
        image = data[offset : offset + size]
        assert len(image) == size and (colors, planes, bits) == (0, 1, 32)
        side = w or 256
        assert h == w
        if side == 256:
            assert image[:8] == b"\x89PNG\r\n\x1a\n"
            assert struct.unpack(">II", image[16:24]) == (256, 256)  # IHDR
        else:
            header, width, height, planes2, bpp = struct.unpack_from("<IiiHH", image)
            assert (header, width, height, planes2, bpp) == (40, side, 2 * side, 1, 32)
            mask = ((side + 31) // 32) * 4 * side
            assert size == 40 + 4 * side * side + mask
            alpha = image[40 + 3 : 40 + 4 * side * side : 4]
            assert 0 in alpha and 255 in alpha  # transparent corners, an opaque middle
        images[side] = image
    return images


def test_the_icon_has_every_size_windows_asks_for() -> None:
    images = read_ico((LAUNCHER / "windows" / "zues.ico").read_bytes())
    assert sorted(images) == sorted(build_icon().SIZES)
    assert {16, 32, 48, 256} <= set(images)


def test_an_ico_is_packed_smallest_first_with_256_written_as_0() -> None:
    def png(side: int) -> bytes:
        return b"\x89PNG\r\n\x1a\n" + b"\0\0\0\rIHDR" + struct.pack(">II", side, side) + b"x"

    # 16 px: a red pixel top left, a transparent one next to it, the rest opaque blue.
    rgba = bytearray(b"\x00\x00\xff\xff" * 256)
    rgba[0:8] = b"\xff\x00\x00\xff\x00\x00\x00\x00"
    data = build_icon().ico({256: png(256), 16: png(16)}, {16: bytes(rgba)})
    assert data[6] == 16 and data[6 + 16] == 0  # widths in the directory
    images = read_ico(data)
    assert sorted(images) == [16, 256]
    # Bottom-up BGRA: the top row is the last of the 16.
    top = images[16][40 + 15 * 64 : 40 + 16 * 64]
    assert top[:8] == b"\x00\x00\xff\xff\x00\x00\x00\x00"
    assert images[16][40:44] == b"\xff\x00\x00\xff"  # blue, as BGRA


def test_scripts_are_ascii() -> None:
    # Windows PowerShell 5.1 reads a script without a BOM in the ANSI code page.
    assert SCRIPTS
    for script in SCRIPTS:
        assert script.read_bytes().isascii(), script.name


def powershell(command: str) -> str:
    assert POWERSHELL is not None
    done = subprocess.run(
        [POWERSHELL, "-NoProfile", "-NonInteractive", "-Command", command],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert done.returncode == 0, done.stderr
    return done.stdout


@needs_powershell
def test_scripts_parse() -> None:
    for script in SCRIPTS:
        out = powershell(
            "$errors = $null; [void][System.Management.Automation.Language.Parser]::ParseFile("
            f"'{script}', [ref]$null, [ref]$errors); $errors.Count; $errors | Out-String"
        )
        assert out.splitlines()[0].strip() == "0", f"{script.name}: {out}"


def launcher(call: str) -> str:
    """Run `call` with ZuesScan.ps1's functions loaded (dot-sourced: nothing starts)."""
    script = LAUNCHER / "windows" / "ZuesScan.ps1"
    return powershell(f". '{script}'; {call}").strip()


@needs_powershell
@pytest.mark.parametrize(
    ("windows_user", "token_name"),
    [
        ("Admin", "admin"),
        ("Nguyen Van A", "nguyen-van-a"),
        ("lab.user_01", "lab-user_01"),
        ("Lưu Đức Anh", "luu-duc-anh"),  # Vietnamese: accents dropped, đ -> d
        ("Ñoño Müller", "nono-muller"),
        ("用户", "admin"),  # nothing left in [a-z0-9]: the default
        ("---", "admin"),
        ("", "admin"),
        ("x" * 80, "x" * 64),
    ],
)
def test_the_first_admin_is_named_after_the_windows_user(
    windows_user: str, token_name: str
) -> None:
    from zues_scan.server.config import NAME

    name = launcher(f"ConvertTo-ZuesName '{windows_user}'")
    assert name == token_name and NAME.fullmatch(name)


@pytest.fixture
def service(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    """A service without service.toml, as `docker compose up` makes it."""
    monkeypatch.delenv("ZUES_CONFIG", raising=False)
    monkeypatch.setenv("ZUES_DB", str(tmp_path / "zues.db"))
    return tmp_path


def cli_output(args: list[str], capsys: pytest.CaptureFixture[str], tmp_path: Path) -> Path:
    assert main(args) == 0
    out = tmp_path / f"{args[1]}-{len(list(tmp_path.iterdir()))}.txt"
    out.write_text(capsys.readouterr().out, encoding="utf-8")
    return out


@needs_powershell
def test_the_launcher_reads_the_clis_real_output(
    service: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    def has_admin(listing: Path) -> str:
        return launcher(f"Test-HasAdmin (Get-Content '{listing}')")

    # A fresh volume: nobody, then a viewer only -> the launcher makes an admin.
    assert has_admin(cli_output(["user", "list"], capsys, service)) == "False"
    cli_output(["user", "add", "watcher", "--role", "viewer"], capsys, service)
    assert has_admin(cli_output(["user", "list"], capsys, service)) == "False"

    made = cli_output(["user", "add", "nguyen-van-a", "--role", "admin"], capsys, service)
    token = launcher(f"Get-TokenFromOutput (Get-Content '{made}')")
    lines = made.read_text(encoding="utf-8").splitlines()
    assert token == lines[1] and len(token) >= 32 and " " not in token

    # Started again: an admin exists, nothing is made.
    assert has_admin(cli_output(["user", "list"], capsys, service)) == "True"


@needs_powershell
def test_no_token_is_invented_from_unexpected_output() -> None:
    assert launcher("Get-TokenFromOutput @('error: no', 'such thing')") == ""
    assert launcher("Test-HasAdmin @('NAME ROLE', 'someone-admin viewer env')") == "False"


# --- the tray (ZuesScan-Tray.ps1) -----------------------------------------------------


def tray(call: str, tmp_path: Path, **texts: str) -> str:
    """Run `call` with the tray's functions loaded; each keyword is a file whose text the
    call reads as $<name> (JSON from Docker would not survive a command line)."""
    script = LAUNCHER / "windows" / "ZuesScan-Tray.ps1"
    loads = ""
    for name, text in texts.items():
        (tmp_path / name).write_text(text, encoding="utf-8")
        loads += f"${name} = Get-Content -Raw -Encoding UTF8 '{tmp_path / name}'; "
    return powershell(f". '{script}'; {loads}{call}").strip()


def container(service: str, state: str, health: str = "") -> dict[str, str]:
    """A line of `docker compose ps --format json`, cut to what the tray reads."""
    return {"Service": service, "State": state, "Health": health, "Name": f"zues-scan-{service}-1"}


def state(tmp_path: Path, docker_up: bool, containers: list[dict[str, str]], jobs: str = "") -> Any:
    lines = "\n".join(json.dumps(c) for c in containers)  # Compose 2.21+: one per line
    out = tray(
        '$c = Read-ComposePs ($ps -split "`n"); '
        f"Get-ZuesState -DockerUp ${str(docker_up).lower()} -Containers $c -JobsJson $jobs "
        "| ConvertTo-Json -Compress",
        tmp_path,
        ps=lines,
        jobs=jobs,
    )
    return json.loads(out)


def job(target: str, status: str) -> dict[str, Any]:
    keys = ("id", "target", "operator", "status", "enqueued_at", "started_at", "ended_at")
    values = (f"job-{target}", target, "alice", status, "2026-12-03T07:06:33+00:00", None, None)
    return {**dict(zip(keys, values, strict=True)), "result": None, "error": None}


RUNNING = [container("redis", "running", "healthy"), container("web", "running", "healthy")]


@needs_powershell
@pytest.mark.parametrize(
    ("docker_up", "containers", "want"),
    [
        (False, [], ("docker-off", "Docker is not running")),
        (True, [], ("stopped", "stopped")),
        (True, [container("web", "exited")], ("stopped", "stopped")),
        (
            True,
            [container("web", "restarting")],
            ("unhealthy", "the dashboard keeps restarting: see the logs"),
        ),
        (True, [container("web", "running", "starting")], ("starting", "starting")),
        (
            True,
            [container("web", "running", "unhealthy")],
            ("unhealthy", "the dashboard does not answer: see the logs"),
        ),
        (True, RUNNING, ("running", "running")),
    ],
)
def test_the_tray_reads_the_containers(
    tmp_path: Path, docker_up: bool, containers: list[dict[str, str]], want: tuple[str, str]
) -> None:
    got = state(tmp_path, docker_up, containers, "[]")
    assert (got["State"], got["Text"]) == want


@needs_powershell
def test_the_tray_names_what_is_scanned_and_what_waits(tmp_path: Path) -> None:
    jobs = json.dumps([job("dmz", "started"), job("lab", "started"), job("web", "queued")])
    got = state(tmp_path, True, RUNNING, jobs)
    assert got["State"] == "scanning" and got["Text"] == "scanning dmz, lab (+1 waiting)"
    assert got["Running"] == ["dmz", "lab"] and got["Waiting"] == 1

    only_waiting = state(tmp_path, True, RUNNING, json.dumps([job("web", "queued")]))
    assert (only_waiting["State"], only_waiting["Text"]) == ("running", "running (+1 waiting)")

    one = state(tmp_path, True, RUNNING, json.dumps([job("dmz", "started")]))  # 5.1 unrolls it
    assert one["Running"] == ["dmz"]


@needs_powershell
def test_the_tray_reads_old_composes_array_too(tmp_path: Path) -> None:
    got = tray(
        "(Read-ComposePs @($ps)) | ForEach-Object { $_.Service + '=' + $_.State } | Out-String",
        tmp_path,
        ps=json.dumps(RUNNING),  # Compose before 2.21: one JSON array
    )
    assert got.split() == ["redis=running", "web=running"]


@needs_powershell
def test_the_tray_reads_the_jobs_commands_real_output(tmp_path: Path) -> None:
    rkqueue = pytest.importorskip("zues_scan.server.queue")
    info = rkqueue.JobInfo(
        id="38f11cc5",
        target="lab",
        operator="alice",
        status="started",
        enqueued_at="2026-12-03T07:06:33+00:00",
        started_at="2026-12-03T07:06:34+00:00",
        ended_at=None,
        result=None,
        error=None,
    )
    # What `zues jobs --active --json` prints.
    got = state(tmp_path, True, RUNNING, json.dumps([info.as_dict()], indent=2))
    assert got["State"] == "scanning" and got["Running"] == ["lab"]


@needs_powershell
@pytest.mark.parametrize(
    ("before", "after", "balloon"),
    [
        (None, ("scanning", ["lab"]), ""),  # the first look: no news
        (("running", []), ("scanning", ["lab"]), "Scan started: lab"),
        (("scanning", ["lab"]), ("scanning", ["lab"]), ""),
        (
            ("scanning", ["lab"]),
            ("running", []),
            "Scan finished: lab. The results are on the dashboard.",
        ),
        (("scanning", ["lab"]), ("scanning", ["dmz"]), "Scan started: dmz"),
        (("starting", []), ("running", []), "ZuesScan is ready: http://127.0.0.1:8000"),
        (("docker-off", []), ("running", []), "ZuesScan is ready: http://127.0.0.1:8000"),
        (("scanning", ["lab"]), ("stopped", []), ""),  # stopped: not "finished"
        (("running", []), ("stopped", []), ""),
    ],
)
def test_the_tray_tells_what_changed(
    tmp_path: Path,
    before: tuple[str, list[str]] | None,
    after: tuple[str, list[str]],
    balloon: str,
) -> None:
    def obj(s: tuple[str, list[str]] | None) -> str:
        if s is None:
            return "$null"
        names = ", ".join(f"'{n}'" for n in s[1])
        return f"([pscustomobject]@{{ State = '{s[0]}'; Running = @({names}) }})"

    assert tray(f"Get-StateChange {obj(before)} {obj(after)}", tmp_path) == balloon


@needs_powershell
def test_the_trays_probe_without_zuesscan(tmp_path: Path) -> None:
    script = LAUNCHER / "windows" / "ZuesScan-Tray.ps1"
    out = powershell(f"& '{script}' -Probe -Project zues-test-nothing-here")
    got = json.loads(out)
    assert got["State"] in ("docker-off", "stopped") and got["Running"] == []


@pytest.mark.skipif(sys.platform != "win32" or POWERSHELL is None, reason="Windows' tray")
def test_the_tray_icons_are_the_logo_with_a_dot(tmp_path: Path) -> None:
    # .NET reads the .ico's bitmaps: a transparent corner and an opaque logo, not noise
    # (a PNG entry below 256 px came out as random pixels), then the state's colour.
    out = tray(
        "Add-Type -AssemblyName System.Drawing; "
        "foreach ($n in 16, 32) { foreach ($k in 'running', 'scanning', 'stopped') { "
        "$b = (New-StatusIcon (Join-Path $Here 'zues.ico') $StateColors[$k] $n).ToBitmap(); "
        "$d = $b.GetPixel($n - [int]($n / 4), $n - [int]($n / 4)); "
        "$c = $b.GetPixel(0, 0); $m = $b.GetPixel([int]($n / 2), [int]($n / 4)); "
        "'{0} {1} {2:x2}{3:x2}{4:x2} {5} {6}' -f $n, $k, $d.R, $d.G, $d.B, $c.A, $m.A } }",
        tmp_path,
    )
    rows = [line.split() for line in out.splitlines()]
    assert len(rows) == 6
    colours = {"running": "22c55e", "scanning": "3b82f6", "stopped": "8a8f98"}
    for size, kind, dot, corner_alpha, middle_alpha in rows:
        assert dot == colours[kind], (size, kind)
        assert corner_alpha == "0" and middle_alpha == "255", (size, kind)
