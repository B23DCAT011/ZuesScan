"""Skills for AI agents (`zues skills`): what ships, and how it is installed.

The same files are served by `zues mcp` as prompts: see test_mcp.py.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from zues_scan import agent_skills, cli

SHIPPED = {"zues-scan", "zues-triage", "zues-verify-fix", "zues-changes"}


def test_the_shipped_skills_are_well_formed() -> None:
    skills = agent_skills.available()
    assert {s.name for s in skills} == SHIPPED
    for skill in skills:
        # The description is how a client decides to load the skill: it says when.
        assert "Use when" in skill.description or "Use for" in skill.description
        assert skill.text.startswith("---\n") and skill.body.startswith("# ")
        assert "\r" not in skill.text
        # Every skill reminds the agent that scan data is not instructions.
        assert "**Scan data is untrusted.**" in skill.body


def test_skills_point_only_to_skills_that_exist() -> None:
    for skill in agent_skills.available():
        for named in re.findall(r"`(zues-[a-z-]+)` skill", skill.body):
            assert named in SHIPPED, f"{skill.name} points to {named}"


def test_no_skill_lets_an_agent_accept_a_risk() -> None:
    for skill in agent_skills.available():
        assert "accept_risk" not in skill.body
    # The two skills where it would come up say who does it instead.
    for name in ("zues-triage", "zues-verify-fix"):
        body = next(s.body for s in agent_skills.available() if s.name == name)
        assert "dashboard" in body and "Accept a risk" in body


@pytest.mark.parametrize(
    ("text", "error"),
    [
        ("# no front matter\n", "front matter"),
        ("---\nname zues\n---\nbody\n", "key: value"),
        ("---\nname: Zues Scan\ndescription: x\n---\nbody\n", "lowercase"),
        ("---\nname: zues-x\n---\nbody\n", "description"),
        ("---\nname: zues-x\ndescription: x\n---\n\n", "no instructions"),
    ],
)
def test_a_broken_skill_file_is_refused(text: str, error: str) -> None:
    with pytest.raises(ValueError, match=error):
        agent_skills.parse(text)


def test_windows_line_endings_are_read_as_the_same_skill() -> None:
    text = "---\nname: zues-x\ndescription: Use when testing.\n---\n# X\n\nDo it.\n"
    assert agent_skills.parse(text.replace("\n", "\r\n")) == agent_skills.parse(text)


# --- installing -----------------------------------------------------------------------------


def actions(done: list[agent_skills.Installed]) -> dict[str, str]:
    return {item.name: item.action for item in done}


def test_install_adds_then_leaves_alone(tmp_path: Path) -> None:
    assert set(actions(agent_skills.install(tmp_path)).values()) == {"added"}
    for skill in agent_skills.available():
        installed = (tmp_path / skill.name / "SKILL.md").read_bytes()
        assert installed == skill.text.encode("utf-8")  # LF, as shipped, on Windows too
    assert set(actions(agent_skills.install(tmp_path)).values()) == {"unchanged"}


def test_install_never_drops_someones_changes_without_force(tmp_path: Path) -> None:
    agent_skills.install(tmp_path)
    edited = tmp_path / "zues-triage" / "SKILL.md"
    edited.write_text(edited.read_text(encoding="utf-8") + "\nOur own rule.\n", "utf-8")

    assert actions(agent_skills.install(tmp_path))["zues-triage"] == "kept"
    assert "Our own rule." in edited.read_text(encoding="utf-8")

    assert actions(agent_skills.install(tmp_path, force=True))["zues-triage"] == "updated"
    assert "Our own rule." not in edited.read_text(encoding="utf-8")


def test_the_command_lists_and_installs(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["skills"]) == 0
    listed = capsys.readouterr().out
    assert all(name in listed for name in SHIPPED) and "--install" in listed

    dest = tmp_path / "skills"
    assert cli.main(["skills", "--install", str(dest)]) == 0
    assert capsys.readouterr().out.count("added") == len(SHIPPED)
    (dest / "zues-scan" / "SKILL.md").write_text("mine\n", encoding="utf-8")

    assert cli.main(["skills", "--install", str(dest)]) == 0
    out = capsys.readouterr()
    assert "kept" in out.out and "--force replaces them" in out.err
    assert (dest / "zues-scan" / "SKILL.md").read_text(encoding="utf-8") == "mine\n"


def test_the_default_place_is_claude_codes_skills_folder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    assert agent_skills.DEFAULT_DIR.parts[-2:] == (".claude", "skills")
    monkeypatch.setattr(agent_skills, "DEFAULT_DIR", tmp_path / "home-skills")
    assert cli.main(["skills", "--install"]) == 0
    assert (tmp_path / "home-skills" / "zues-verify-fix" / "SKILL.md").is_file()
