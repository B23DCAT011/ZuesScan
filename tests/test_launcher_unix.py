"""The Linux and macOS launcher (launcher/unix): its scripts, icons and installed apps.

The scripts are POSIX sh. Their functions are fed the CLI's real `zues user` output, and
the whole start runs against a fake `docker` (and `curl`) that answers with that output:
what the icon does on a fresh volume and on the next start, without Docker. The real
start against Docker is checked by hand (see the CHANGELOG); the macOS install is run in
CI on a real Mac.
"""

from __future__ import annotations

import configparser
import importlib.util
import os
import plistlib
import shlex
import shutil
import stat
import struct
import subprocess
import sys
from pathlib import Path

import pytest

from zues_scan.cli import main

REPO = Path(__file__).resolve().parent.parent
UNIX = REPO / "launcher" / "unix"
SCRIPTS = sorted(UNIX.glob("*.sh"))
SH = shutil.which("sh")
needs_sh = pytest.mark.skipif(SH is None, reason="no sh here")
# Running the scripts for real (files made executable, fake programs on PATH): not on
# Windows, whose sh is Git's.
needs_unix = pytest.mark.skipif(sys.platform == "win32" or SH is None, reason="Linux/macOS")


def run(
    args: list[str], env: dict[str, str] | None = None, stdin: str = ""
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        args,
        input=stdin,
        capture_output=True,
        text=True,
        timeout=60,
        env={**os.environ, **(env or {})},
    )


def lib(call: str, *args: str, stdin: str = "") -> subprocess.CompletedProcess[str]:
    """Run `call` with zues-scan.sh's functions loaded (ZUES_LIB=1: nothing starts)."""
    assert SH is not None
    script = (UNIX / "zues-scan.sh").as_posix()
    return run([SH, "-c", f'. "$0"; {call}', script, *args], {"ZUES_LIB": "1"}, stdin)


def test_scripts_are_ascii_with_lf() -> None:
    assert [s.name for s in SCRIPTS] == ["install.sh", "stop-zues-scan.sh", "zues-scan.sh"]
    for script in SCRIPTS:
        data = script.read_bytes()
        assert data.isascii() and b"\r" not in data, script.name
        assert data.startswith(b"#!/bin/sh\n"), script.name


@needs_sh
def test_scripts_parse() -> None:
    assert SH is not None
    for script in SCRIPTS:
        done = run([SH, "-n", script.as_posix()])
        assert done.returncode == 0, (script.name, done.stderr)


@pytest.mark.skipif(shutil.which("shellcheck") is None, reason="no shellcheck here")
def test_shellcheck_is_clean() -> None:
    done = subprocess.run(
        ["shellcheck", "-s", "sh", "-x", *(s.name for s in SCRIPTS)],
        cwd=UNIX,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert done.returncode == 0, done.stdout


# --- the functions --------------------------------------------------------------------


@needs_sh
@pytest.mark.parametrize(
    ("login", "token_name"),
    [
        ("admin", "admin"),
        ("DucAnh", "ducanh"),
        ("Nguyen Van A", "nguyen-van-a"),
        ("lab.user_01", "lab-user_01"),
        ("_svc", "svc"),
        ("---", "admin"),
        ("", "admin"),
        ("x" * 80, "x" * 64),
        ("a" * 63 + "-b", "a" * 63),  # cut at 64, then no '-' left at the end
    ],
)
def test_the_first_admin_is_named_after_the_login(login: str, token_name: str) -> None:
    from zues_scan.server.config import NAME

    name = lib('zues_name "$1"', login).stdout.strip()
    assert name == token_name and NAME.fullmatch(name)


@needs_sh
def test_a_non_ascii_name_still_makes_a_valid_token_name() -> None:
    from zues_scan.server.config import NAME

    name = lib('zues_name "$1"', "Lưu Đức Anh").stdout.strip()
    assert NAME.fullmatch(name) and name.startswith("l") and name.endswith("anh")


@pytest.fixture
def service(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    """A service without service.toml, as `docker compose up` makes it."""
    monkeypatch.delenv("ZUES_CONFIG", raising=False)
    monkeypatch.setenv("ZUES_DB", str(tmp_path / "zues.db"))
    return tmp_path


def cli(args: list[str], capsys: pytest.CaptureFixture[str]) -> str:
    assert main(args) == 0
    return capsys.readouterr().out


@needs_sh
def test_the_launcher_reads_the_clis_real_output(
    service: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    def has_admin(listing: str) -> bool:
        return lib("has_admin", stdin=listing).returncode == 0

    # A fresh volume: nobody, then a viewer only -> the launcher makes an admin.
    assert not has_admin(cli(["user", "list"], capsys))
    cli(["user", "add", "watcher", "--role", "viewer"], capsys)
    assert not has_admin(cli(["user", "list"], capsys))

    made = cli(["user", "add", "nguyen-van-a", "--role", "admin"], capsys)
    token = lib("token_from_output", stdin=made).stdout.strip()
    assert token == made.splitlines()[1] and len(token) >= 32 and " " not in token

    # Started again: an admin exists, nothing is made.
    assert has_admin(cli(["user", "list"], capsys))


@needs_sh
def test_no_token_is_invented_from_unexpected_output() -> None:
    assert lib("token_from_output", stdin="error: no\nsuch thing\n").stdout == ""
    assert lib("has_admin", stdin="NAME ROLE\nsomeone-admin viewer env\n").returncode == 1


@needs_sh
def test_text_for_zenity_is_escaped() -> None:
    out = lib('markup "$1"', "a <b> & 'c'").stdout
    assert out == "a &lt;b&gt; &amp; 'c'"


# --- the whole start, against a fake docker -------------------------------------------

FAKE_DOCKER = r"""#!/bin/sh
# docker as the launcher sees it; every call is logged.
printf '%s\n' "$*" >> "$FAKE/calls"
case "$*" in
    info*) [ -f "$FAKE/info.err" ] && { cat "$FAKE/info.err" >&2; exit 1; }; exit 0 ;;
    "compose version") echo "Docker Compose version v2.40.0" ;;
    *" up -d"*) echo "Container zues-scan-web-1  Started" ;;
    *"exec -T web zues user list") cat "$FAKE/list" ;;
    *"exec -T web zues user add "*)
        cat "$FAKE/add"
        cp "$FAKE/list-after" "$FAKE/list" ;;
    *) echo "fake docker: unexpected: $*" >&2; exit 9 ;;
esac
"""


@pytest.fixture
def fake(tmp_path: Path, service: Path, capsys: pytest.CaptureFixture[str]) -> Path:
    """A PATH with a fake docker and curl, and the CLI's real answers for them."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name, body in (("docker", FAKE_DOCKER), ("curl", "#!/bin/sh\nexit 0\n")):
        (bin_dir / name).write_text(body, newline="\n")
        (bin_dir / name).chmod(0o755)
    (tmp_path / "list").write_text(cli(["user", "list"], capsys))
    (tmp_path / "add").write_text(cli(["user", "add", "tester", "--role", "admin"], capsys))
    (tmp_path / "list-after").write_text(cli(["user", "list"], capsys))
    return tmp_path


def start(fake: Path, **env: str) -> subprocess.CompletedProcess[str]:
    path = f"{fake / 'bin'}:/usr/bin:/bin"
    return run(
        ["sh", str(UNIX / "zues-scan.sh")],
        {"PATH": path, "FAKE": str(fake), "ZUES_UNATTENDED": "1", **env},
    )


@needs_unix
def test_the_first_start_makes_an_admin_and_shows_its_token_once(fake: Path) -> None:
    first = start(fake)
    assert first.returncode == 0, first.stderr
    token = (fake / "add").read_text().splitlines()[1]
    assert "Token (shown once):" in first.stdout and token in first.stdout
    assert "zues user rotate" in first.stdout
    assert first.stdout.rstrip().endswith("ZuesScan is running: http://127.0.0.1:8000")
    calls = (fake / "calls").read_text()
    assert f"compose -f {REPO / 'compose.yaml'} -p zues-scan up -d --build" in calls
    assert "zues user add" in calls

    # The next start finds the admin: no new token, nothing printed that looks like one.
    (fake / "calls").unlink()
    again = start(fake)
    assert again.returncode == 0, again.stderr
    assert token not in again.stdout and "shown once" not in again.stdout
    assert "user add" not in (fake / "calls").read_text()


@needs_unix
def test_a_released_image_is_not_built(fake: Path) -> None:
    done = start(fake, ZUES_IMAGE="ghcr.io/b23dcat011/zues-scan:0.2.0", ZUES_PROJECT="other")
    assert done.returncode == 0, done.stderr
    calls = (fake / "calls").read_text()
    assert "-p other up -d\n" in calls and "--build" not in calls


@needs_unix
def test_without_docker_it_says_where_to_get_it(fake: Path) -> None:
    for place in ("/usr/local/bin", "/opt/homebrew/bin", "/Applications/Docker.app"):
        if Path(place, "docker").exists() or Path(place).suffix == ".app" and Path(place).exists():
            pytest.skip(f"Docker is installed here ({place}): the launcher would find it")
    # A PATH with the tools the script uses, and no docker.
    (fake / "bin" / "docker").unlink()
    for tool in ("dirname", "sed", "tr", "cut", "awk", "id", "cat", "date", "uname"):
        found = shutil.which(tool)
        assert found, tool
        (fake / "bin" / tool).symlink_to(found)
    done = run(
        ["/bin/sh", str(UNIX / "zues-scan.sh")],
        {"PATH": str(fake / "bin"), "HOME": str(fake), "ZUES_UNATTENDED": "1", "ZUES_OS": "Linux"},
    )
    assert done.returncode == 1
    assert "Docker is not installed" in done.stderr
    assert "https://docs.docker.com/engine/install/" in done.stderr


@needs_unix
def test_a_user_outside_the_docker_group_is_told_how_to_join(fake: Path) -> None:
    (fake / "info.err").write_text(
        "permission denied while trying to connect to the Docker daemon socket\n"
    )
    done = start(fake, ZUES_OS="Linux")
    assert done.returncode == 1 and "usermod -aG docker" in done.stderr


@needs_unix
def test_the_stop_icon_stops_and_keeps_the_data(fake: Path) -> None:
    (fake / "bin" / "docker").write_text(
        '#!/bin/sh\nprintf "%s\\n" "$*" >> "$FAKE/calls"\n', newline="\n"
    )
    done = run(
        ["sh", str(UNIX / "stop-zues-scan.sh")],
        {"PATH": f"{fake / 'bin'}:/usr/bin:/bin", "FAKE": str(fake), "ZUES_UNATTENDED": "1"},
    )
    assert done.returncode == 0, done.stderr
    assert done.stdout.rstrip().endswith("Its data is kept; start it again with the ZuesScan icon.")
    assert (fake / "calls").read_text().splitlines()[-1] == (
        f"compose -f {REPO / 'compose.yaml'} -p zues-scan stop"
    )


# --- installing the icons -------------------------------------------------------------


def checkout(where: Path) -> Path:
    """The parts of a checkout install.sh looks at, copied to `where`."""
    where.mkdir(parents=True)
    shutil.copy(REPO / "compose.yaml", where)
    shutil.copytree(REPO / "launcher", where / "launcher", ignore=shutil.ignore_patterns("__py*"))
    return where


def install(root: Path, tmp: Path, os_name: str, *args: str) -> subprocess.CompletedProcess[str]:
    return run(
        ["sh", str(root / "launcher" / "unix" / "install.sh"), *args],
        {
            "ZUES_OS": os_name,
            "ZUES_APPLICATIONS": str(tmp / "apps"),
            "ZUES_DESKTOP": str(tmp / "desk"),
        },
    )


def desktop_file(path: Path) -> configparser.RawConfigParser:
    entry = configparser.RawConfigParser(interpolation=None, strict=True)
    entry.optionxform = str  # type: ignore[assignment,method-assign]
    entry.read(path, encoding="utf-8")
    return entry


@needs_unix
def test_linux_icons_run_the_scripts_from_a_path_with_spaces(tmp_path: Path) -> None:
    root = checkout(tmp_path / "My Tools" / "Zues Scan")
    (tmp_path / "desk").mkdir()
    done = install(root, tmp_path, "Linux")
    assert done.returncode == 0, done.stderr

    start_icon = tmp_path / "apps" / "zues-scan.desktop"
    stop_icon = tmp_path / "apps" / "zues-scan-stop.desktop"
    on_desktop = tmp_path / "desk" / "zues-scan.desktop"
    assert on_desktop.read_text() == start_icon.read_text()
    assert on_desktop.stat().st_mode & stat.S_IXUSR  # GNOME/KDE run it only then

    unix = root / "launcher" / "unix"
    entry = desktop_file(start_icon)["Desktop Entry"]
    # Exec's quoting is the shell's double quotes: the path stays one argument.
    assert shlex.split(entry["Exec"]) == ["sh", str(unix / "zues-scan.sh")]
    assert entry["Terminal"] == "true" and entry["Path"] == str(root)
    assert Path(entry["Icon"]).is_file() and entry["Icon"].endswith("logo.svg")
    assert entry["Actions"] == "stop;"
    action = desktop_file(start_icon)["Desktop Action stop"]
    assert shlex.split(action["Exec"]) == ["sh", str(unix / "stop-zues-scan.sh")]
    stop = desktop_file(stop_icon)["Desktop Entry"]
    assert shlex.split(stop["Exec"]) == ["sh", str(unix / "stop-zues-scan.sh")]

    if shutil.which("desktop-file-validate"):
        for icon in (start_icon, stop_icon):
            check = run(["desktop-file-validate", str(icon)])
            assert check.returncode == 0 and not check.stdout.strip(), check.stdout

    gone = install(root, tmp_path, "Linux", "--uninstall")
    assert gone.returncode == 0, gone.stderr
    assert not start_icon.exists() and not stop_icon.exists() and not on_desktop.exists()


@needs_unix
def test_no_desktop_folder_no_desktop_icon(tmp_path: Path) -> None:
    root = checkout(tmp_path / "zues")
    done = install(root, tmp_path, "Linux")
    assert done.returncode == 0, done.stderr
    assert not (tmp_path / "desk").exists()
    assert (tmp_path / "apps" / "zues-scan.desktop").is_file()


@needs_unix
@pytest.mark.parametrize("odd", ['q"uote', "dol$lar", "per%cent", "it's", "back\\slash"])
def test_a_path_that_cannot_be_quoted_is_refused(tmp_path: Path, odd: str) -> None:
    root = checkout(tmp_path / odd)
    done = install(root, tmp_path, "Linux")
    assert done.returncode == 1 and "plainer path" in done.stderr
    assert not (tmp_path / "apps").exists()


@needs_unix
def test_macos_apps_open_terminal_on_the_scripts(tmp_path: Path) -> None:
    root = checkout(tmp_path / "Zues Scan")
    done = install(root, tmp_path, "Darwin")
    assert done.returncode == 0, done.stderr
    unix = root / "launcher" / "unix"

    for app, script, bundle_id in (
        ("ZuesScan.app", "zues-scan.sh", "io.github.b23dcat011.zuesscan"),
        ("Stop ZuesScan.app", "stop-zues-scan.sh", "io.github.b23dcat011.zuesscan.stop"),
    ):
        contents = tmp_path / "apps" / app / "Contents"
        info = plistlib.loads((contents / "Info.plist").read_bytes())
        assert info["CFBundleIdentifier"] == bundle_id
        assert info["CFBundlePackageType"] == "APPL" and info["CFBundleIconFile"] == "zues"
        assert info["CFBundleName"] == app.removesuffix(".app")
        icon = contents / "Resources" / "zues.icns"
        assert icon.read_bytes() == (REPO / "launcher" / "macos" / "zues.icns").read_bytes()
        launch = contents / "MacOS" / info["CFBundleExecutable"]
        assert launch.stat().st_mode & stat.S_IXUSR
        if shutil.which("plutil"):
            assert run(["plutil", "-lint", str(contents / "Info.plist")]).returncode == 0

        # The app hands the script's path to osascript as one argument, spaces and all.
        spy = tmp_path / "spy"
        spy.mkdir(exist_ok=True)
        (spy / "osascript").write_text(
            '#!/bin/sh\nfor a in "$@"; do printf "%s\\n" "$a"; done\n', newline="\n"
        )
        (spy / "osascript").chmod(0o755)
        args = run([str(launch)], {"PATH": f"{spy}:/usr/bin:/bin"}).stdout.splitlines()
        assert args[-1] == str(unix / script)
        assert 'do script "exec sh " & quoted form of (item 1 of argv)' in args

    gone = install(root, tmp_path, "Darwin", "--uninstall")
    assert gone.returncode == 0, gone.stderr
    assert not list((tmp_path / "apps").iterdir())


@needs_unix
def test_windows_is_sent_to_its_own_launcher(tmp_path: Path) -> None:
    done = install(checkout(tmp_path / "zues"), tmp_path, "MINGW64_NT-10.0")
    assert done.returncode == 1 and "launcher/windows" in done.stderr


# --- the macOS icon -------------------------------------------------------------------


def test_the_macos_icon_has_every_size() -> None:
    spec = importlib.util.spec_from_file_location("build_icon", REPO / "launcher" / "build_icon.py")
    assert spec and spec.loader
    build_icon = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(build_icon)
    data = (REPO / "launcher" / "macos" / "zues.icns").read_bytes()
    assert data[:4] == b"icns" and struct.unpack(">I", data[4:8])[0] == len(data)
    entries, at = {}, 8
    while at < len(data):
        kind = data[at : at + 4]
        size = struct.unpack(">I", data[at + 4 : at + 8])[0]
        png = data[at + 8 : at + size]
        assert png[:8] == b"\x89PNG\r\n\x1a\n"
        width, height = struct.unpack(">II", png[16:24])
        assert width == height
        entries[kind] = width
        at += size
    assert at == len(data)
    assert entries == build_icon.ICNS
