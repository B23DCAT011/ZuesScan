"""The Windows launcher (launcher/windows): its icon, and its scripts' logic.

The PowerShell parts run where PowerShell is (Windows PowerShell, or pwsh on Linux and
macOS); without it they are skipped. The launcher reads `zues user list` and
`zues user add`, so its functions are fed the CLI's real output: a change of that output
breaks these tests, not the icon on someone's desktop.
"""

from __future__ import annotations

import importlib.util
import shutil
import struct
import subprocess
from pathlib import Path
from types import ModuleType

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
    """{side: PNG} of an ICO whose images are PNGs, checking every entry on the way."""
    reserved, kind, count = struct.unpack_from("<HHH", data)
    assert (reserved, kind) == (0, 1)
    images = {}
    for i in range(count):
        w, h, colors, _, planes, bits, size, offset = struct.unpack_from(
            "<BBBBHHII", data, 6 + 16 * i
        )
        png = data[offset : offset + size]
        assert png[:8] == b"\x89PNG\r\n\x1a\n" and len(png) == size
        width, height = struct.unpack(">II", png[16:24])  # IHDR
        assert (width, height) == (w or 256, h or 256) and (colors, planes, bits) == (0, 1, 32)
        images[width] = png
    return images


def test_the_icon_has_every_size_windows_asks_for() -> None:
    images = read_ico((LAUNCHER / "windows" / "zues.ico").read_bytes())
    assert sorted(images) == sorted(build_icon().SIZES)
    assert {16, 32, 48, 256} <= set(images)


def test_an_ico_is_packed_smallest_first_with_256_written_as_0() -> None:
    def png(side: int) -> bytes:
        return b"\x89PNG\r\n\x1a\n" + b"\0\0\0\rIHDR" + struct.pack(">II", side, side) + b"x"

    data = build_icon().ico({256: png(256), 16: png(16)})
    assert data[6] == 16 and data[6 + 16] == 0  # widths in the directory
    assert sorted(read_ico(data)) == [16, 256]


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
