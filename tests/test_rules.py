"""Rule loading, validation and the shipped ruleset."""

from datetime import timedelta

import pytest

from minisoc.engine.rules import RuleError, load_rules, parse_window, rule_from_dict

MINIMAL = {"id": "X-1", "title": "t", "selection": {"event_type": "a"}}


@pytest.mark.parametrize(
    "text,expected",
    [
        ("30s", timedelta(seconds=30)),
        ("5m", timedelta(minutes=5)),
        ("2h", timedelta(hours=2)),
        ("1d", timedelta(days=1)),
        (90, timedelta(seconds=90)),
    ],
)
def test_parse_window(text, expected):
    assert parse_window(text) == expected


@pytest.mark.parametrize("text", ["", "5", "five minutes", "5x", "-5m"])
def test_parse_window_rejects_nonsense(text):
    with pytest.raises(RuleError):
        parse_window(text)


def test_defaults():
    rule = rule_from_dict(MINIMAL)
    assert rule.severity == "medium"
    assert rule.condition_type == "single"
    assert rule.window is None


def test_condition_can_be_a_bare_type_name():
    assert rule_from_dict(dict(MINIMAL, condition="single")).condition_type == "single"


@pytest.mark.parametrize(
    "patch,message",
    [
        ({"id": None}, "missing required key 'id'"),
        ({"title": None}, "missing required key 'title'"),
        ({"severity": "catastrophic"}, "severity"),
        ({"condition": {"type": "magic"}}, "condition type"),
        ({"selection": {}}, "non-empty 'selection'"),
        ({"selection": "event_type: a"}, "'selection' must be a mapping"),
        ({"attack": ["T1110"]}, "'attack' must be a mapping"),
    ],
)
def test_validation_errors_name_the_problem(patch, message):
    with pytest.raises(RuleError, match=message):
        rule_from_dict({**MINIMAL, **patch}, origin="test.yml")


def test_threshold_requires_window_and_group_by():
    with pytest.raises(RuleError, match="condition.window"):
        rule_from_dict(dict(MINIMAL, condition={"type": "threshold", "count": 5}))
    with pytest.raises(RuleError, match="condition.group_by"):
        rule_from_dict(
            dict(MINIMAL, condition={"type": "threshold", "count": 5, "window": "60s"})
        )


def test_sequence_requires_at_least_two_stages():
    with pytest.raises(RuleError, match="at least 2 stages"):
        rule_from_dict(
            dict(
                MINIMAL,
                condition={
                    "type": "sequence",
                    "group_by": ["src_ip"],
                    "window": "5m",
                    "stages": [{"selection": {"event_type": "a"}}],
                },
            )
        )


def test_sequence_stage_needs_a_selection():
    with pytest.raises(RuleError, match="stage 2 needs a 'selection'"):
        rule_from_dict(
            dict(
                MINIMAL,
                condition={
                    "type": "sequence",
                    "group_by": ["src_ip"],
                    "window": "5m",
                    "stages": [{"selection": {"event_type": "a"}}, {"name": "oops"}],
                },
            )
        )


def test_duplicate_rule_ids_are_rejected(tmp_path):
    for name in ("a.yml", "b.yml"):
        (tmp_path / name).write_text(
            "id: SAME-1\ntitle: t\nselection:\n  event_type: a\n", encoding="utf-8"
        )
    with pytest.raises(RuleError, match="duplicate rule id"):
        load_rules([tmp_path])


def test_invalid_yaml_names_the_file(tmp_path):
    (tmp_path / "broken.yml").write_text("id: [unclosed\n", encoding="utf-8")
    with pytest.raises(RuleError, match="broken.yml"):
        load_rules([tmp_path])


def test_missing_rule_path_is_an_error():
    with pytest.raises(RuleError, match="rule path not found"):
        load_rules(["./does-not-exist"])


# -- the shipped ruleset -----------------------------------------------------


def test_shipped_rules_all_load(rules_dir):
    rules = load_rules([rules_dir])
    assert len(rules) >= 10


def test_shipped_rules_are_documented(rules_dir):
    """Every rule needs an ATT&CK technique and an analyst-facing description.

    A rule nobody can triage is a rule that gets muted.
    """
    for rule in load_rules([rules_dir]):
        assert rule.description, f"{rule.id} has no description"
        assert rule.technique, f"{rule.id} has no ATT&CK technique"
        assert rule.report_fields, f"{rule.id} lists no report fields"
        assert rule.sources, f"{rule.id} does not declare a source"


def test_shipped_rule_ids_are_stable(rules_dir):
    """Rule ids end up in tickets, so renaming one is a breaking change."""
    ids = {rule.id for rule in load_rules([rules_dir])}
    assert {
        "LIN-SSH-BRUTE-001",
        "LIN-SSH-BRUTE-002",
        "LIN-SUDO-001",
        "LIN-ACCT-001",
        "WIN-EXEC-001",
        "WIN-CRED-001",
        "WIN-EVAS-001",
    } <= ids
