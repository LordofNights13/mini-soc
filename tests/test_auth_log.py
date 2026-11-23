"""The auth.log parser: the regexes are the part most likely to rot silently."""

from datetime import datetime

import pytest

from minisoc.ingest import auth_log


def parse_line(tmp_path, line: str, year: int = 2026):
    path = tmp_path / "auth.log"
    path.write_text(line + "\n", encoding="utf-8")
    return list(auth_log.parse(path, year=year))


def test_failed_password(tmp_path):
    events = parse_line(
        tmp_path,
        "Nov 23 10:20:01 web01 sshd[9240]: Failed password for deploy "
        "from 203.0.113.45 port 44510 ssh2",
    )
    assert len(events) == 1
    event = events[0]
    assert event.event_type == "ssh_auth_failure"
    assert event.timestamp == datetime(2026, 11, 23, 10, 20, 1)
    assert event.host == "web01"
    assert event.user == "deploy"
    assert event.src_ip == "203.0.113.45"
    assert event.src_port == 44510
    assert event.process == "sshd"
    assert event.extra["pid"] == 9240


def test_failed_password_invalid_user_is_flagged(tmp_path):
    events = parse_line(
        tmp_path,
        "Nov 23 10:12:04 web01 sshd[9102]: Failed password for invalid user admin "
        "from 198.51.100.23 port 40122 ssh2",
    )
    assert events[0].user == "admin"
    assert events[0].extra["invalid_user"] is True


def test_accepted_password(tmp_path):
    events = parse_line(
        tmp_path,
        "Nov 23 10:20:15 web01 sshd[9250]: Accepted password for deploy "
        "from 203.0.113.45 port 44520 ssh2",
    )
    assert events[0].event_type == "ssh_auth_success"
    assert events[0].extra["method"] == "password"


def test_sudo_command(tmp_path):
    events = parse_line(
        tmp_path,
        "Nov 23 10:21:40 web01 sudo[9298]:   deploy : TTY=pts/1 ; PWD=/home/deploy ; "
        "USER=root ; COMMAND=/bin/bash",
    )
    event = events[0]
    assert event.event_type == "sudo_command"
    assert event.user == "deploy"
    assert event.extra["target_user"] == "root"
    assert event.command_line == "/bin/bash"


def test_useradd(tmp_path):
    events = parse_line(
        tmp_path,
        "Nov 23 10:22:05 web01 useradd[9312]: new user: name=svc-backup, UID=0, "
        "GID=0, home=/home/svc-backup, shell=/bin/bash",
    )
    event = events[0]
    assert event.event_type == "user_added"
    assert event.user == "svc-backup"
    assert event.extra["uid"] == "0"
    assert event.extra["shell"] == "/bin/bash"


def test_group_change(tmp_path):
    events = parse_line(
        tmp_path, "Nov 23 10:22:06 web01 usermod[9315]: add 'svc-backup' to group 'sudo'"
    )
    assert events[0].event_type == "user_added_to_group"
    assert events[0].extra["group"] == "sudo"


def test_pam_failure_keeps_the_source_ip(tmp_path):
    """Regression: an optional rhost group silently dropped src_ip."""
    events = parse_line(
        tmp_path,
        "Nov 23 10:12:15 web01 sshd[9108]: pam_unix(sshd:auth): authentication failure; "
        "logname= uid=0 euid=0 tty=ssh ruser= rhost=198.51.100.23  user=root",
    )
    event = events[0]
    assert event.event_type == "pam_auth_failure"
    assert event.src_ip == "198.51.100.23"
    assert event.user == "root"


def test_pam_failure_without_rhost(tmp_path):
    events = parse_line(
        tmp_path,
        "Nov 23 10:24:00 web01 sudo[9340]: pam_unix(sudo:auth): authentication failure; "
        "logname=www-data uid=33 euid=0 tty=/dev/pts/2 ruser=www-data rhost=",
    )
    assert events[0].event_type == "pam_auth_failure"
    assert events[0].src_ip is None


def test_session_opened_with_pam_prefix(tmp_path):
    events = parse_line(
        tmp_path,
        "Nov 23 10:20:15 web01 sshd[9250]: pam_unix(sshd:session): session opened "
        "for user deploy(uid=1001) by (uid=0)",
    )
    assert events[0].event_type == "session_opened"
    assert events[0].user == "deploy"


def test_iso_header_is_supported(tmp_path):
    events = parse_line(
        tmp_path,
        "2026-11-23T10:20:01.512345+00:00 web01 sshd[9240]: Failed password for deploy "
        "from 203.0.113.45 port 44510 ssh2",
    )
    assert events[0].timestamp == datetime(2026, 11, 23, 10, 20, 1, 512345)


def test_year_rolls_over_on_a_december_to_january_log(tmp_path):
    path = tmp_path / "auth.log"
    path.write_text(
        "Dec 31 23:59:58 web01 sshd[1]: Failed password for root from 10.0.0.1 port 1 ssh2\n"
        "Jan 01 00:00:02 web01 sshd[2]: Failed password for root from 10.0.0.1 port 2 ssh2\n",
        encoding="utf-8",
    )
    events = list(auth_log.parse(path, year=2026))
    assert events[0].timestamp.year == 2026
    assert events[1].timestamp.year == 2027


def test_uninteresting_lines_are_skipped(tmp_path):
    events = parse_line(
        tmp_path, "Nov 23 10:00:00 web01 CRON[1234]: pam_unix(cron:session): session closed"
    )
    assert events == []


@pytest.mark.parametrize(
    "line",
    [
        "",
        "not a log line at all",
        "Nov 23 10:20:01 web01 missing-colon Failed password for x from 1.2.3.4 port 1 ssh2",
    ],
)
def test_malformed_lines_do_not_raise(tmp_path, line):
    assert parse_line(tmp_path, line) == []
