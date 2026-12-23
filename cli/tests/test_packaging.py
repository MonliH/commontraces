"""What PyPI gets: the one file, with the repository's license beside it."""
import json
import pathlib

CLI = pathlib.Path(__file__).resolve().parent.parent
ROOT = CLI.parent


def test_the_license_in_the_package_is_the_repositorys():
    assert (CLI / "LICENSE").read_text() == (CLI.parent / "LICENSE").read_text()


def test_the_version_is_written_once():
    text = (CLI / "pyproject.toml").read_text()
    assert 'dynamic = ["version"]' in text and "\nversion =" not in text
    assert 'path = "commontraces.py"' in text


def test_the_pi_skill_is_the_served_one():
    served = (ROOT / "server/install/SKILL.md").read_text().replace("__SITE__", "https://commontraces.org")
    assert (ROOT / "pi/skills/commontraces/SKILL.md").read_text() == served


def test_the_pi_package_loads_its_extension_and_keeps_the_skill_opt_in():
    manifest = json.loads((ROOT / "package.json").read_text())["pi"]
    assert manifest["extensions"] == ["./pi/extensions/commontraces.ts"]
    assert (ROOT / "pi/extensions/commontraces.ts").is_file()
    assert "skills" not in manifest  # the extension contributes it only after /commontraces on
    assert (ROOT / "pi/skills/commontraces/SKILL.md").is_file()
