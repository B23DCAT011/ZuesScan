"""Skills for AI agents that use ZuesScan through `zues mcp`.

The MCP tools say *what* an agent can do; a skill says *how* to do one piece of work with
them, in order and safely: scan a target and follow the job (`zues-scan`), decide what to
fix first (`zues-triage`), record a fix and prove it with a scan (`zues-verify-fix`), and
report what changed between scans (`zues-changes`).

One source, two ways out:

* `zues skills --install [DIR]` copies them as Agent Skills (`<name>/SKILL.md`) for clients
  that load skills: Claude Code reads `~/.claude/skills`, the default.
* `zues mcp` serves each one as an MCP prompt of the same name, for any MCP client.

The files live in `zues_scan/skills/<name>/SKILL.md` and ship in the wheel. Zero
dependencies: the front matter is two `key: value` lines, read without a YAML library.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from importlib import resources
from pathlib import Path

DEFAULT_DIR = Path.home() / ".claude" / "skills"

_FRONT = re.compile(r"\A---\n(.*?)\n---\n", re.DOTALL)
_NAME = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")


@dataclass(frozen=True, slots=True)
class Skill:
    name: str
    description: str  # what it does and when to use it: how a client picks it
    body: str  # the instructions, without the front matter (the MCP prompt)
    text: str  # the whole SKILL.md, as installed


def parse(text: str) -> Skill:
    """A SKILL.md: `---`, `name:` and `description:` lines, `---`, then the instructions."""
    text = text.replace("\r\n", "\n")
    match = _FRONT.match(text)
    if match is None:
        raise ValueError("a SKILL.md starts with front matter between two '---' lines")
    fields: dict[str, str] = {}
    for line in match.group(1).splitlines():
        key, sep, value = line.partition(":")
        if not sep:
            raise ValueError(f"front matter line is not 'key: value': {line!r}")
        fields[key.strip()] = value.strip()
    name = fields.get("name", "")
    description = fields.get("description", "")
    if not _NAME.match(name) or len(name) > 64:
        raise ValueError(f"skill name must be lowercase words joined by '-': {name!r}")
    if not description or len(description) > 1024:
        raise ValueError(f"skill {name}: description must be 1-1024 characters")
    body = text[match.end() :].strip()
    if not body:
        raise ValueError(f"skill {name} has no instructions")
    return Skill(name=name, description=description, body=body + "\n", text=text)


def available() -> list[Skill]:
    """The skills shipped with this version of ZuesScan, by name."""
    root = resources.files("zues_scan") / "skills"
    found = []
    for entry in sorted(root.iterdir(), key=lambda e: e.name):
        source = entry / "SKILL.md"
        if not (entry.is_dir() and source.is_file()):
            continue
        skill = parse(source.read_text(encoding="utf-8"))
        if skill.name != entry.name:
            raise ValueError(f"skills/{entry.name}/SKILL.md is named {skill.name!r}")
        found.append(skill)
    return found


@dataclass(frozen=True, slots=True)
class Installed:
    name: str
    path: Path
    action: str  # added | updated | unchanged | kept (differs; --force replaces it)


def install(dest: Path, *, force: bool = False) -> list[Installed]:
    """Copy every skill to `dest/<name>/SKILL.md`.

    A SKILL.md that is already there and differs (an older ZuesScan, or edited by its
    owner) is kept unless `force`: an install never silently drops someone's changes.
    """
    done = []
    for skill in available():
        path = dest / skill.name / "SKILL.md"
        if path.is_file():
            current = path.read_text(encoding="utf-8").replace("\r\n", "\n")
            if current == skill.text:
                done.append(Installed(skill.name, path, "unchanged"))
                continue
            if not force:
                done.append(Installed(skill.name, path, "kept"))
                continue
            action = "updated"
        else:
            action = "added"
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("w", encoding="utf-8", newline="\n") as out:
            out.write(skill.text)
        done.append(Installed(skill.name, path, action))
    return done
