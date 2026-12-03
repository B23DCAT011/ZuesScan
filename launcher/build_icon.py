"""Make launcher/windows/zues.ico and launcher/macos/zues.icns from launcher/logo.svg.

    python launcher/build_icon.py [--chrome PATH] [--png-dir DIR]

No image library: a headless Chrome (or Edge) draws the SVG on a canvas at each icon
size, so small sizes are rendered from the vector, not shrunk from a big bitmap. The
PNGs go into one .ico (PNG-compressed entries, read by Windows Vista and later) and one
.icns (PNG entries, read by macOS 10.7 and later). Linux needs neither: its .desktop
files point at the SVG itself. `--png-dir` also writes the PNGs as files, to look at.
"""

from __future__ import annotations

import argparse
import base64
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SIZES = (16, 20, 24, 32, 40, 48, 64, 96, 128, 256)
# macOS: each entry's type says its size in pixels; the @2x ones reuse the same PNGs.
ICNS = {
    b"icp4": 16,
    b"icp5": 32,
    b"ic11": 32,  # 16@2x
    b"icp6": 64,
    b"ic12": 64,  # 32@2x
    b"ic07": 128,
    b"ic08": 256,
    b"ic13": 256,  # 128@2x
    b"ic09": 512,
    b"ic14": 512,  # 256@2x
    b"ic10": 1024,  # 512@2x
}
RENDERED = tuple(sorted(set(SIZES) | set(ICNS.values())))
BROWSERS = (
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    "google-chrome",
    "chromium",
    "chromium-browser",
)

PAGE = """<!doctype html><meta charset="utf-8"><body><pre id="out"></pre><script>
const svg = %(svg)s, sizes = %(sizes)s;
const img = new Image();
img.onload = () => {
  const lines = sizes.map(n => {
    const c = document.createElement("canvas");
    c.width = c.height = n;
    const g = c.getContext("2d");
    g.imageSmoothingQuality = "high";
    g.drawImage(img, 0, 0, n, n);
    return n + " " + c.toDataURL("image/png").split(",")[1];
  });
  document.getElementById("out").textContent = "ICONS\\n" + lines.join("\\n") + "\\nEND";
};
img.src = "data:image/svg+xml;base64," + btoa(svg);
</script>"""


def browser(given: str | None) -> str:
    for candidate in (given, os.environ.get("CHROME"), *BROWSERS):
        if candidate and (Path(candidate).is_file() or shutil.which(candidate)):
            return candidate
    sys.exit("no Chrome or Edge found: pass --chrome PATH")


def render(chrome: str, svg: str) -> dict[int, bytes]:
    import json

    with tempfile.TemporaryDirectory() as tmp:
        page = Path(tmp) / "icon.html"
        page.write_text(PAGE % {"svg": json.dumps(svg), "sizes": list(RENDERED)}, "utf-8")
        out = subprocess.run(
            [
                chrome,
                "--headless=new",
                "--disable-gpu",
                f"--user-data-dir={Path(tmp) / 'profile'}",
                "--virtual-time-budget=10000",
                "--dump-dom",
                page.as_uri(),
            ],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=120,
            check=True,
        ).stdout
    if "ICONS\n" not in out or "\nEND" not in out:
        sys.exit("the browser did not draw the icons")
    body = out.split("ICONS\n", 1)[1].split("\nEND", 1)[0]
    pngs = {}
    for line in body.splitlines():
        size, data = line.split(" ", 1)
        pngs[int(size)] = base64.b64decode(data)
    if sorted(pngs) != list(RENDERED):
        sys.exit(f"missing sizes: {sorted(set(RENDERED) - set(pngs))}")
    return pngs


def ico(pngs: dict[int, bytes]) -> bytes:
    """An ICO file whose images are PNGs, smallest first."""
    sizes = sorted(n for n in pngs if n in SIZES)
    head = struct.pack("<HHH", 0, 1, len(sizes))
    offset = len(head) + 16 * len(sizes)
    entries, blobs = b"", b""
    for n in sizes:
        data = pngs[n]
        side = 0 if n >= 256 else n  # 0 means 256
        entries += struct.pack("<BBBBHHII", side, side, 0, 0, 1, 32, len(data), offset)
        blobs += data
        offset += len(data)
    return head + entries + blobs


def icns(pngs: dict[int, bytes]) -> bytes:
    """An ICNS file: 'icns', its length, then (type, length, PNG) per entry, big-endian."""
    body = b"".join(
        kind + struct.pack(">I", 8 + len(pngs[side])) + pngs[side] for kind, side in ICNS.items()
    )
    return b"icns" + struct.pack(">I", 8 + len(body)) + body


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--chrome", help="Chrome or Edge executable")
    parser.add_argument("--png-dir", type=Path, help="also write each size as a PNG here")
    args = parser.parse_args()
    pngs = render(browser(args.chrome), (HERE / "logo.svg").read_text("utf-8"))
    for target, data in (
        (HERE / "windows" / "zues.ico", ico(pngs)),
        (HERE / "macos" / "zues.icns", icns(pngs)),
    ):
        target.parent.mkdir(exist_ok=True)
        target.write_bytes(data)
        print(f"{target} ({len(data)} bytes)")
    if args.png_dir:
        args.png_dir.mkdir(parents=True, exist_ok=True)
        for n, data in pngs.items():
            (args.png_dir / f"zues-{n}.png").write_bytes(data)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
