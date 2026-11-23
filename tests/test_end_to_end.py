"""Full pipeline over the shipped samples, plus the CLI contract.

These are the tests that would catch a regression nobody notices in a unit
test: a parser and a rule that each work but no longer agree on a field name.
"""

import json

import pytest

from minisoc.cli import main
from minisoc.engine import Engine, load_rules
from minisoc.ingest import detect_source, read_events


@pytest.fixture
def detections(samples_dir, rules_dir):
    events = []
    for name in ("auth.log", "windows-events.jsonl", "zeek-conn.jsonl"):
        events.extend(read_events(samples_dir / name, "auto", year=2026))
    return Engine(load_rules([rules_dir])).run(events), events


def test_the_samples_trigger_every_expected_rule(detections):
    found, events = detections
    assert len(events) == 49
    assert {d.rule_id for d in found} == {
        "LIN-SSH-BRUTE-001",
        "LIN-SSH-BRUTE-002",
        "LIN-SUDO-001",
        "LIN-ACCT-001",
        "LIN-ACCT-002",
        "WIN-EXEC-001",
        "WIN-EXEC-002",
        "WIN-CRED-001",
        "WIN-EVAS-001",
        "WIN-PERS-001",
        "NET-EXFIL-001",
    }


def test_the_compromise_chain_is_detected_on_the_right_source(detections):
    found, _ = detections
    chain = next(d for d in found if d.rule_id == "LIN-SSH-BRUTE-002")
    assert chain.severity == "critical"
    assert chain.entity == {"src_ip": "203.0.113.45"}
    assert chain.events[-1].event_type == "ssh_auth_success"
    assert chain.events[-1].user == "deploy"


def test_the_noisy_scanner_does_not_produce_a_compromise_alert(detections):
    """198.51.100.23 fails a lot and never gets in: medium, not critical."""
    found, _ = detections
    scanner = [d for d in found if d.entity.get("src_ip") == "198.51.100.23"]
    assert {d.rule_id for d in scanner} == {"LIN-SSH-BRUTE-001"}


def test_password_spray_groups_ten_accounts_under_one_alert(detections):
    found, _ = detections
    spray = next(d for d in found if d.rule_id == "WIN-CRED-001")
    assert spray.event_count == 10
    assert len({e.user for e in spray.events}) == 10, "one alert, ten target accounts"


@pytest.mark.parametrize(
    "name,expected",
    [
        ("auth.log", "auth_log"),
        ("windows-events.jsonl", "windows"),
        ("zeek-conn.jsonl", "zeek"),
    ],
)
def test_source_auto_detection(samples_dir, name, expected):
    assert detect_source(samples_dir / name) == expected


# -- CLI ---------------------------------------------------------------------


def test_cli_writes_a_report_and_json(tmp_path, samples_dir, rules_dir, capsys):
    report = tmp_path / "report.html"
    payload = tmp_path / "detections.json"
    code = main(
        [
            "run",
            "-i", str(samples_dir / "auth.log"),
            "-r", str(rules_dir),
            "--year", "2026",
            "-o", str(report),
            "--json", str(payload),
        ]
    )
    assert code == 0
    capsys.readouterr()

    html = report.read_text(encoding="utf-8")
    assert "Successful SSH login after brute force" in html
    assert "203.0.113.45" in html
    assert "http" not in html.split("<style>")[0], "no external resources in the head"

    data = json.loads(payload.read_text(encoding="utf-8"))
    assert data["event_count"] == 29
    assert data["detection_count"] == len(data["detections"])
    assert data["detections"][0]["severity"] == "critical"


def test_cli_fail_on_sets_the_exit_code(tmp_path, samples_dir, rules_dir, capsys):
    args = ["run", "-i", str(samples_dir / "auth.log"), "-r", str(rules_dir),
            "--year", "2026", "-q"]
    assert main(args + ["--fail-on", "critical"]) == 1
    capsys.readouterr()
    # Nothing in the sample is 'info' only, but the clean file below has nothing at all.
    clean = tmp_path / "auth.log"
    clean.write_text(
        "Nov 23 09:58:12 web01 sshd[8812]: Accepted publickey for ubuntu "
        "from 10.10.4.21 port 51022 ssh2\n",
        encoding="utf-8",
    )
    assert main(["run", "-i", str(clean), "-r", str(rules_dir), "--year", "2026",
                 "-q", "--fail-on", "low"]) == 0
    capsys.readouterr()


def test_cli_reports_a_missing_input_without_a_traceback(tmp_path, rules_dir, capsys):
    code = main(["run", "-i", str(tmp_path / "nope.log"), "-r", str(rules_dir)])
    assert code == 2
    assert "input file not found" in capsys.readouterr().err


def test_cli_rules_commands(rules_dir, capsys):
    assert main(["rules", "validate", "-r", str(rules_dir)]) == 0
    assert "valid" in capsys.readouterr().out
    assert main(["rules", "list", "-r", str(rules_dir)]) == 0
    assert "LIN-SSH-BRUTE-002" in capsys.readouterr().out


def test_cli_sources_command(capsys):
    assert main(["sources"]) == 0
    out = capsys.readouterr().out
    for name in ("auth_log", "windows", "zeek", "evtx"):
        assert name in out
