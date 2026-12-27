"""Timestamp normalisation shared by every ingest parser.

``datetime.fromisoformat`` only became a general ISO-8601 parser in Python
3.11, so these cases are the ones that pass on a new interpreter and used to
be dropped on 3.10. The parsers' header patterns accept all of them, which is
what made the gap a silent one rather than an error.
"""

from datetime import datetime

from minisoc.ingest.base import normalise_iso, parse_iso

STAMP = datetime(2026, 11, 23, 10, 20, 1)


def test_plain_timestamp():
    assert parse_iso("2026-11-23T10:20:01") == STAMP


def test_space_separator():
    assert parse_iso("2026-11-23 10:20:01") == STAMP


def test_surrounding_whitespace_is_ignored():
    assert parse_iso("  2026-11-23T10:20:01  ") == STAMP


def test_utc_designator():
    assert parse_iso("2026-11-23T10:20:01Z") == STAMP


def test_lowercase_utc_designator():
    assert parse_iso("2026-11-23T10:20:01z") == STAMP


def test_offset_is_converted_to_utc():
    assert parse_iso("2026-11-23T10:20:01+03:00") == datetime(2026, 11, 23, 7, 20, 1)


def test_offset_without_a_colon():
    assert parse_iso("2026-11-23T10:20:01+0300") == datetime(2026, 11, 23, 7, 20, 1)


def test_negative_offset_without_a_colon():
    assert parse_iso("2026-11-23T10:20:01-0500") == datetime(2026, 11, 23, 15, 20, 1)


def test_three_digit_fraction():
    assert parse_iso("2026-11-23T10:20:01.123") == STAMP.replace(microsecond=123000)


def test_six_digit_fraction():
    assert parse_iso("2026-11-23T10:20:01.123456") == STAMP.replace(microsecond=123456)


def test_single_digit_fraction():
    assert parse_iso("2026-11-23T10:20:01.1") == STAMP.replace(microsecond=100000)


def test_five_digit_fraction():
    assert parse_iso("2026-11-23T10:20:01.12345") == STAMP.replace(microsecond=123450)


def test_over_long_fraction_is_truncated():
    assert parse_iso("2026-11-23T10:20:01.1234567") == STAMP.replace(microsecond=123456)


def test_fraction_and_offset_together():
    assert parse_iso("2026-11-23T10:20:01.5+0300") == datetime(
        2026, 11, 23, 7, 20, 1, 500000
    )


def test_a_date_is_not_mistaken_for_an_offset():
    """The offset pattern is anchored, so the date's own dashes survive."""
    assert normalise_iso("2026-11-23") == "2026-11-23"


def test_garbage_returns_none():
    assert parse_iso("not a timestamp") is None


def test_empty_string_returns_none():
    assert parse_iso("") is None
