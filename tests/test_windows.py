"""The Windows parser has to survive three different export shapes."""

from datetime import datetime

import pytest

from minisoc.ingest.windows import event_from_record, parse

EVTX_DUMP_SHAPE = {
    "Event": {
        "System": {
            "Provider": {"#attributes": {"Name": "Microsoft-Windows-Sysmon"}},
            "EventID": 1,
            "Channel": "Microsoft-Windows-Sysmon/Operational",
            "Computer": "WS-FIN-07.corp.local",
            "TimeCreated": {"#attributes": {"SystemTime": "2026-11-23T11:05:14.321Z"}},
        },
        "EventData": {
            "Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            "ParentImage": r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE",
            "CommandLine": "powershell.exe -nop -w hidden -enc SQBFAFgA",
            "User": r"CORP\jdoe",
        },
    }
}

WINLOGBEAT_SHAPE = {
    "winlog": {
        "channel": "Security",
        "event_id": 4625,
        "computer_name": "DC-01.corp.local",
        "event_data": {
            "TargetUserName": "administrator",
            "IpAddress": "203.0.113.77",
            "IpPort": "51022",
            "LogonType": "3",
        },
    },
    "@timestamp": "2026-11-23T11:40:02.100Z",
}

NAMED_DATA_SHAPE = {
    "Event": {
        "System": {
            "EventID": 4625,
            "Channel": "Security",
            "Computer": "DC-01.corp.local",
            "TimeCreated": {"#attributes": {"SystemTime": "2026-11-23T11:41:23.100Z"}},
        },
        "EventData": {
            "Data": [
                {"@Name": "TargetUserName", "#text": "krbtgt"},
                {"@Name": "IpAddress", "#text": "203.0.113.77"},
                {"@Name": "LogonType", "#text": "3"},
            ]
        },
    }
}


def test_sysmon_process_create():
    event = event_from_record(EVTX_DUMP_SHAPE)
    assert event is not None
    assert event.event_type == "process_create"
    assert event.timestamp == datetime(2026, 11, 23, 11, 5, 14, 321000)
    assert event.host == "WS-FIN-07.corp.local"
    assert event.process == "powershell.exe"
    assert event.parent_process == "WINWORD.EXE"
    assert event.user == "jdoe", "the DOMAIN prefix should be stripped"
    assert event.extra["event_id"] == 1


def test_winlogbeat_logon_failure():
    event = event_from_record(WINLOGBEAT_SHAPE)
    assert event is not None
    assert event.event_type == "windows_logon_failure"
    assert event.user == "administrator"
    assert event.src_ip == "203.0.113.77"
    assert event.src_port == 51022
    assert event.timestamp == datetime(2026, 11, 23, 11, 40, 2, 100000)


def test_named_data_list_is_flattened():
    """Regression: the XML list form used to collapse to a single '@Name' key."""
    event = event_from_record(NAMED_DATA_SHAPE)
    assert event is not None
    assert event.user == "krbtgt"
    assert event.src_ip == "203.0.113.77"
    assert event.extra["LogonType"] == "3"


def test_the_channel_disambiguates_reused_event_ids():
    """Sysmon 1 is a process create; Security 1102 is a cleared log."""
    sysmon = event_from_record({"EventID": 1, "Channel": "Microsoft-Windows-Sysmon/Operational",
                                "UtcTime": "2026-11-23 11:05:14.321"})
    security = event_from_record({"EventID": 1102, "Channel": "Security",
                                  "SystemTime": "2026-11-23T11:52:18Z"})
    assert sysmon is not None and sysmon.event_type == "process_create"
    assert security is not None and security.event_type == "windows_log_cleared"


def test_unmapped_event_id_still_produces_an_event():
    event = event_from_record({"EventID": 4799, "Channel": "Security",
                               "SystemTime": "2026-11-23T11:52:18Z"})
    assert event is not None
    assert event.event_type == "security_event_4799"


@pytest.mark.parametrize(
    "record",
    [
        {},
        {"EventID": 1},                                  # no timestamp
        {"SystemTime": "2026-11-23T11:52:18Z"},          # no event id
        {"EventID": "not-a-number", "SystemTime": "2026-11-23T11:52:18Z"},
    ],
)
def test_unusable_records_are_dropped_not_raised(record):
    assert event_from_record(record) is None


def test_parse_reads_json_lines_and_json_arrays(tmp_path):
    import json

    lines = tmp_path / "events.jsonl"
    lines.write_text(json.dumps(WINLOGBEAT_SHAPE) + "\n", encoding="utf-8")
    array = tmp_path / "events.json"
    array.write_text(json.dumps([WINLOGBEAT_SHAPE, NAMED_DATA_SHAPE]), encoding="utf-8")

    assert len(list(parse(lines))) == 1
    assert len(list(parse(array))) == 2


def test_the_shipped_sample_parses(samples_dir):
    events = list(parse(samples_dir / "windows-events.jsonl"))
    assert len(events) == 16
    assert sum(1 for e in events if e.event_type == "windows_logon_failure") == 10
