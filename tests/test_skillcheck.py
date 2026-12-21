from pathlib import Path
import json

from skillcheck.cli import main
from skillcheck.engine import scan
from skillcheck.parser import parse_frontmatter

FX = Path(__file__).parent / "fixtures"


def rules(path):
    (r,) = scan(path)
    return {f.rule for f in r.findings}, r


def test_good_skill_is_clean():
    found, r = rules(FX / "good-skill")
    assert not {x for x in found if x.startswith(("SC", "SEC"))}
    assert r.grade == "A"


def test_bad_skill_flags_everything():
    found, r = rules(FX / "bad-skill")
    for rule in ["SC004", "SC011", "SEC001", "SEC003", "SEC005", "SEC007", "SEC008", "SEC011", "QLT001"]:
        assert rule in found, rule
    assert r.grade == "F"


def test_collision_between_twins(tmp_path):
    import shutil
    for n in ("twin-a", "twin-b", "good-skill"):
        shutil.copytree(FX / n, tmp_path / n)
    reports = {r.skill.name: r for r in scan(tmp_path)}
    assert any(f.rule == "COL001" for f in reports["twin-a"].findings)
    assert not any(f.rule == "COL001" for f in reports["good-skill"].findings)


def test_frontmatter_folded_block():
    meta = parse_frontmatter("name: x\ndescription: >\n  line one\n  line two\n")
    assert meta["description"] == "line one line two"


def test_cli_exit_codes_and_formats(tmp_path, capsys):
    assert main([str(FX / "good-skill")]) == 0
    assert main([str(FX / "bad-skill")]) == 1
    assert main([str(FX / "bad-skill"), "--fail-on", "never"]) == 0
    out = tmp_path / "r.sarif"
    main([str(FX / "bad-skill"), "-f", "sarif", "-o", str(out), "--fail-on", "never"])
    doc = json.loads(out.read_text())
    assert doc["version"] == "2.1.0" and doc["runs"][0]["results"]


def test_disable_rule():
    (r,) = scan(FX / "bad-skill", disabled={"SEC001"})
    assert "SEC001" not in {f.rule for f in r.findings}
