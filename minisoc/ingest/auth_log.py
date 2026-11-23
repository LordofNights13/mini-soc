"""Parser for Linux ``/var/log/auth.log`` (Debian/Ubuntu) and ``secure`` (RHEL).

Both the classic syslog header (``Nov 23 10:15:02 web01 sshd[1234]:``) and the
ISO-8601 header used by newer systemd releases are handled.

Only lines that map to a security-relevant action are emitted; everything else
is skipped, which keeps the event stream small enough to correlate in memory.
"""

from __future__ import annotations

import re
from datetime import datetime
from pathlib import Path
from typing import Iterator

from ..models import Event
from .base import iter_lines, parse_iso

SOURCE = "auth_log"

_SYSLOG_HEADER = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<prog>[\w\-/.]+)(?:\[(?P<pid>\d+)\])?:\s*"
    r"(?P<msg>.*)$"
)
_ISO_HEADER = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[+-]\d{2}:?\d{2}|Z)?)\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<prog>[\w\-/.]+)(?:\[(?P<pid>\d+)\])?:\s*"
    r"(?P<msg>.*)$"
)

_MONTHS = {
    m: i
    for i, m in enumerate(
        ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"],
        start=1,
    )
}

# (compiled pattern, event_type) -- first match wins.
_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (
        re.compile(
            r"^Failed (?P<method>password|publickey|keyboard-interactive/pam) for "
            r"(?:(?P<invalid>invalid user) )?(?P<user>\S+) from (?P<src_ip>\S+) port (?P<src_port>\d+)"
        ),
        "ssh_auth_failure",
    ),
    (
        re.compile(
            r"^Accepted (?P<method>password|publickey|keyboard-interactive/pam|none) for "
            r"(?P<user>\S+) from (?P<src_ip>\S+) port (?P<src_port>\d+)"
        ),
        "ssh_auth_success",
    ),
    (
        re.compile(r"^Invalid user (?P<user>\S*) from (?P<src_ip>\S+)(?: port (?P<src_port>\d+))?"),
        "ssh_invalid_user",
    ),
    (
        re.compile(
            r"^error: maximum authentication attempts exceeded for "
            r"(?:(?P<invalid>invalid user) )?(?P<user>\S+) from (?P<src_ip>\S+) port (?P<src_port>\d+)"
        ),
        "ssh_max_auth_attempts",
    ),
    # Two patterns for PAM failures: with and without an rhost= field. One
    # pattern with an optional rhost group would always match the empty
    # alternative (the group is optional, so the regex engine stops early) and
    # silently drop the source IP -- exactly the field the rules correlate on.
    (
        re.compile(
            r"^pam_unix\((?P<service>[\w\-]+):auth\): authentication failure;"
            r".*\brhost=(?P<src_ip>\S*)(?:\s+user=(?P<user>\S+))?"
        ),
        "pam_auth_failure",
    ),
    (
        re.compile(r"^pam_unix\((?P<service>[\w\-]+):auth\): authentication failure;"),
        "pam_auth_failure",
    ),
    (
        re.compile(
            r"^(?P<user>\S+) : TTY=(?P<tty>\S*) ; PWD=(?P<pwd>\S*) ; "
            r"USER=(?P<target_user>\S+) ; COMMAND=(?P<command_line>.+)$"
        ),
        "sudo_command",
    ),
    (
        re.compile(r"^(?P<user>\S+) : (?P<attempts>\d+) incorrect password attempts?"),
        "sudo_auth_failure",
    ),
    (
        re.compile(r"^(?P<user>\S+) : user NOT in sudoers"),
        "sudo_not_permitted",
    ),
    (
        re.compile(
            r"^new user: name=(?P<user>[^,]+), UID=(?P<uid>\d+), GID=(?P<gid>\d+)"
            r"(?:, home=(?P<home>[^,]+))?(?:, shell=(?P<shell>[^,]+))?"
        ),
        "user_added",
    ),
    (
        re.compile(r"^add '(?P<user>[^']+)' to group '(?P<group>[^']+)'"),
        "user_added_to_group",
    ),
    (
        re.compile(r"^new group: name=(?P<group>[^,]+), GID=(?P<gid>\d+)"),
        "group_added",
    ),
    (
        re.compile(r"^delete user '(?P<user>[^']+)'"),
        "user_deleted",
    ),
    (
        re.compile(r"^password changed for (?P<user>\S+)"),
        "password_changed",
    ),
    (
        re.compile(
            r"^(?:pam_unix\([^)]*\):\s*)?session opened for user (?P<user>[^\s(]+)"
            r"(?:\(uid=(?P<uid>\d+)\))?(?: by (?P<by_user>[^\s(]*)\(uid=(?P<by_uid>\d+)\))?"
        ),
        "session_opened",
    ),
]


def _syslog_timestamp(text: str, year: int) -> datetime:
    month_name, day, clock = text.split(maxsplit=2)
    hour, minute, second = (int(part) for part in clock.split(":"))
    return datetime(year, _MONTHS[month_name], int(day), hour, minute, second)


def parse(path: Path | str, year: int | None = None) -> Iterator[Event]:
    """Yield :class:`Event` objects for the security-relevant lines of a file.

    ``year`` fills in the year missing from classic syslog timestamps and
    defaults to the file's modification year. A month going backwards inside the
    file is treated as a new year, which is what happens across a December log
    rotation.
    """
    path = Path(path)
    if year is None:
        year = datetime.fromtimestamp(path.stat().st_mtime).year

    previous_month: int | None = None
    for _number, line in iter_lines(path):
        match = _ISO_HEADER.match(line)
        if match:
            timestamp = parse_iso(match.group("ts"))
            if timestamp is None:
                continue
        else:
            match = _SYSLOG_HEADER.match(line)
            if not match:
                continue
            month = _MONTHS.get(match.group("ts").split()[0])
            if month is None:
                continue
            if previous_month is not None and month < previous_month:
                year += 1  # log rotated across new year
            previous_month = month
            timestamp = _syslog_timestamp(match.group("ts"), year)

        message = match.group("msg")
        for pattern, event_type in _PATTERNS:
            hit = pattern.match(message)
            if not hit:
                continue
            yield _build_event(match, hit, event_type, timestamp, line)
            break


def _build_event(header, hit, event_type: str, timestamp: datetime, raw: str) -> Event:
    groups = {k: v for k, v in hit.groupdict().items() if v not in (None, "")}
    src_port = groups.pop("src_port", None)
    extra: dict = {"program": header.group("prog")}
    if header.group("pid"):
        extra["pid"] = int(header.group("pid"))
    if "invalid" in groups:
        groups.pop("invalid")
        extra["invalid_user"] = True

    user = groups.pop("user", None)
    src_ip = groups.pop("src_ip", None)
    command_line = groups.pop("command_line", None)
    extra.update(groups)

    return Event(
        timestamp=timestamp,
        source=SOURCE,
        event_type=event_type,
        raw=raw,
        host=header.group("host"),
        user=user,
        src_ip=src_ip,
        src_port=int(src_port) if src_port else None,
        process=header.group("prog"),
        command_line=command_line,
        extra=extra,
    )
