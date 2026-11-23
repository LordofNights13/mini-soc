"""The Zeek parser: renaming the four-tuple and summing the byte counters."""

from datetime import datetime

from minisoc.ingest.zeek import event_from_record, parse

CONN = {
    "_path": "conn",
    "ts": 1795434344.902,
    "uid": "CqO1Nk3hGlZPbqa8f",
    "id.orig_h": "10.10.4.88",
    "id.orig_p": 49812,
    "id.resp_h": "198.51.100.9",
    "id.resp_p": 8443,
    "proto": "tcp",
    "service": "ssl",
    "orig_bytes": 94371840,
    "resp_bytes": 21044,
}


def test_conn_record():
    event = event_from_record(CONN)
    assert event is not None
    assert event.event_type == "zeek_conn"
    assert event.timestamp == datetime(2026, 11, 23, 11, 45, 44, 902000)
    assert event.src_ip == "10.10.4.88"
    assert event.dest_ip == "198.51.100.9"
    assert event.dest_port == 8443
    assert event.extra["total_bytes"] == 94371840 + 21044


def test_log_kind_is_inferred_without_path():
    record = {k: v for k, v in CONN.items() if k != "_path"}
    record["conn_state"] = "SF"
    event = event_from_record(record)
    assert event is not None and event.event_type == "zeek_conn"

    dns = {"ts": CONN["ts"], "query": "example.com", "id.orig_h": "10.0.0.1"}
    event = event_from_record(dns)
    assert event is not None and event.event_type == "zeek_dns"


def test_missing_byte_counters_do_not_crash():
    record = {k: v for k, v in CONN.items() if "bytes" not in k}
    event = event_from_record(record)
    assert event is not None and event.extra["total_bytes"] == 0


def test_record_without_timestamp_is_dropped():
    assert event_from_record({"id.orig_h": "10.0.0.1"}) is None


def test_the_shipped_sample_parses(samples_dir):
    events = list(parse(samples_dir / "zeek-conn.jsonl"))
    assert len(events) == 4
    assert {e.event_type for e in events} == {"zeek_conn", "zeek_dns"}
