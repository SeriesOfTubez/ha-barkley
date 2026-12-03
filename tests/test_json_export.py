"""(0.15.1, issue #41) What `scan -o` and `scan --json` write: the readings, their verdict
and what the app touches, the same as the console, in place of the 0-100 score."""

from __future__ import annotations

import json

import pytest
from conftest import requires_semgrep

from sniff_test import cli, does, readings
from sniff_test.report.json_report import EXPORT_SCHEMA_VERSION, export, to_dict
from sniff_test.scanner import scan
from sniff_test.ui import verdict_line


@pytest.mark.parametrize(
    ("rd", "key"),
    [
        ({"threat_level": "found", "exposure_level": "high"}, "bork"),
        ({"threat_level": "possible", "exposure_level": "low"}, "grrrrr"),
        ({"threat_level": "none", "exposure_level": "low"}, "good_boy"),
        ({"threat_level": "none", "exposure_level": "medium"}, "needs_training"),
        ({"threat_level": "none", "exposure_level": "high"}, "needs_leash"),
        ({}, "good_boy"),
    ],
)
def test_the_verdict_is_the_consoles(rd, key):
    v = readings.verdict(rd)
    assert v["key"] == key
    assert v["label"] in verdict_line(rd)  # the console's line starts with the same words


def test_touches_line():
    rooms = [
        {"room": "files", "label": "Files on the system", "how": "reads", "does": []},
        {"room": "programs", "label": "Programs and the system", "how": "changes", "does": []},
        {"room": "users", "label": "Users and logins", "how": "none", "does": []},
    ]
    assert does.touches_line(rooms) == (
        "Touches: programs and the system (changes) · files on the system (reads)"
    )
    assert does.touches_line([{**r, "how": "none"} for r in rooms]).startswith("Touches nothing")


@pytest.fixture
def evil(fixtures):
    return to_dict(scan(str(fixtures / "evil_integration"), offline=True))


@requires_semgrep
def test_export_has_the_readings_and_not_the_score(evil):
    out = export(evil)
    assert out["schema_version"] == EXPORT_SCHEMA_VERSION
    rd = readings.compute(evil).to_dict()
    assert out["readings"] == rd
    assert out["verdict"] == readings.verdict(rd)
    for gone in ("score", "raw_score", "score_breakdown", "caps_applied"):
        assert gone not in out
    assert out["deprecated"]["score"] == evil["score"]
    assert out["deprecated"]["raw_score"] == evil["raw_score"]
    assert [r["room"] for r in out["touches"]] == [k for k, _, _ in does.ROOMS]
    assert any(r["how"] != "none" for r in out["touches"])
    brief = out["ai_brief"]
    assert "score" not in brief
    assert brief["verdict"] == out["verdict"]["label"]
    assert brief["contract"]["readings_are_final"] is True
    assert "score_is_final" not in brief["contract"]
    assert brief["contract"]["rules"][0].startswith(
        "Barkley gives each integration or card two readings"
    )
    # the stored form is left alone
    assert evil["schema_version"] == 1
    assert "score" in evil and "readings" not in evil


@requires_semgrep
def test_scan_o_says_what_the_console_says(tmp_path, fixtures, capsys):
    """The issue: the console said Good Boy, the JSON said Very Sus."""
    path = tmp_path / "r.json"
    cli.main(["scan", str(fixtures / "clean_integration"), "--offline", "-o", str(path)])
    shown = capsys.readouterr().out
    d = json.loads(path.read_text())
    assert d["verdict"]["label"] in shown
    assert "Capability score" not in shown
    assert "Touches" in shown
    t, x = d["readings"]["threat_level"], d["readings"]["exposure_level"]
    assert f"Threat: {t}" in shown and f"Exposure: {x}" in shown


@requires_semgrep
def test_history_shows_readings(tmp_path, fixtures, capsys):
    db = tmp_path / "s.db"
    cli.main(["scan", str(fixtures / "clean_integration"), "--offline", "--store", str(db)])
    capsys.readouterr()
    assert cli.main(["history", "--store", str(db), "--json"]) == 0
    rows = json.loads(capsys.readouterr().out)
    assert rows[0]["readings"]["threat_level"] == "none"
    assert rows[0]["verdict"]["key"] in readings.VERDICTS_KEYS
    assert "score" not in rows[0] and "score" in rows[0]["deprecated"]
    assert cli.main(["history", "--store", str(db)]) == 0
    assert rows[0]["verdict"]["label"] in capsys.readouterr().out
