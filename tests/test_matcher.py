"""Selection matching: every operator, plus the failure modes."""

import pytest

from minisoc.engine.matcher import SelectionError, match_selection
from tests.helpers import make_event


def test_scalar_equality_is_case_insensitive():
    event = make_event(user="Administrator")
    assert match_selection(event, {"user": "administrator"})
    assert not match_selection(event, {"user": "admin"})


def test_list_means_one_of():
    event = make_event(event_type="ssh_invalid_user")
    assert match_selection(event, {"event_type": ["ssh_auth_failure", "ssh_invalid_user"]})
    assert not match_selection(event, {"event_type": ["ssh_auth_success"]})


def test_all_entries_must_match():
    event = make_event(user="deploy", src_ip="203.0.113.45")
    assert match_selection(event, {"user": "deploy", "src_ip": "203.0.113.45"})
    assert not match_selection(event, {"user": "deploy", "src_ip": "10.0.0.1"})


def test_missing_field_does_not_match_and_does_not_raise():
    event = make_event()
    assert not match_selection(event, {"nonexistent_field": "x"})


def test_empty_selection_matches_everything():
    assert match_selection(make_event(), {})
    assert match_selection(make_event(), None)


def test_extra_fields_are_reachable():
    event = make_event(event_type="sudo_command", extra={"target_user": "root"})
    assert match_selection(event, {"target_user": "root"})


@pytest.mark.parametrize(
    "selection,expected",
    [
        ({"command_line": {"contains": "bash"}}, True),
        ({"command_line": {"contains": "BASH"}}, True),
        # A list under "contains" means every item must be present...
        ({"command_line": {"contains": ["bin", "bash"]}}, True),
        ({"command_line": {"contains": ["sudo", "bash"]}}, False),
        # ...while "contains_any" is the OR form.
        ({"command_line": {"contains_any": ["zsh", "bash"]}}, True),
        ({"command_line": {"not_contains": "powershell"}}, True),
        ({"command_line": {"startswith": "/bin"}}, True),
        ({"command_line": {"endswith": "bash"}}, True),
        ({"command_line": {"re": "^/bin/[a-z]+sh$"}}, True),
        ({"command_line": {"re": "^/usr"}}, False),
        ({"command_line": {"exists": True}}, True),
        ({"process": {"exists": False}}, True),
    ],
)
def test_operators(selection, expected):
    event = make_event(command_line="/bin/bash")
    assert match_selection(event, selection) is expected


def test_numeric_operators():
    event = make_event(extra={"orig_bytes": 94371840})
    assert match_selection(event, {"orig_bytes": {"gt": 52428800}})
    assert not match_selection(event, {"orig_bytes": {"gt": 100000000}})
    assert match_selection(event, {"orig_bytes": {"gte": 94371840}})
    assert match_selection(event, {"orig_bytes": {"lt": 100000000}})


def test_numeric_operator_on_a_non_number_is_false_not_an_error():
    event = make_event(extra={"orig_bytes": "unknown"})
    assert not match_selection(event, {"orig_bytes": {"gt": 1}})


def test_in_and_not_in():
    event = make_event(process="powershell.exe")
    assert match_selection(event, {"process": {"in": ["cmd.exe", "powershell.exe"]}})
    assert match_selection(event, {"process": {"not_in": ["wscript.exe"]}})


def test_any_of_is_an_or_group():
    event = make_event(process="cmd.exe")
    selection = {
        "any_of": [
            {"process": "powershell.exe"},
            {"process": "cmd.exe"},
        ]
    }
    assert match_selection(event, selection)
    assert not match_selection(make_event(process="chrome.exe"), selection)


def test_all_of_is_an_and_group():
    event = make_event(process="cmd.exe", user="jdoe")
    assert match_selection(event, {"all_of": [{"process": "cmd.exe"}, {"user": "jdoe"}]})
    assert not match_selection(event, {"all_of": [{"process": "cmd.exe"}, {"user": "root"}]})


def test_unknown_operator_is_a_clear_error():
    with pytest.raises(SelectionError, match="unknown operator"):
        match_selection(make_event(), {"user": {"startswidh": "a"}})


def test_malformed_or_group_is_a_clear_error():
    with pytest.raises(SelectionError, match="any_of"):
        match_selection(make_event(), {"any_of": {"user": "x"}})
