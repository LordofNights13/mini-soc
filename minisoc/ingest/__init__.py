"""Ingest registry: name -> parser.

Adding support for a new log source means dropping a module in here with a
``parse(path, **kwargs) -> Iterator[Event]`` function and registering it below.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Callable, Iterator

from ..models import Event
from . import auth_log, evtx, windows, zeek
from .base import ParseError

Parser = Callable[..., Iterator[Event]]

PARSERS: dict[str, Parser] = {
    "auth_log": auth_log.parse,
    "windows": windows.parse,
    "evtx": evtx.parse,
    "zeek": zeek.parse,
}


def get_parser(name: str) -> Parser:
    try:
        return PARSERS[name]
    except KeyError:
        raise ParseError(
            f"unknown source {name!r}; available: {', '.join(sorted(PARSERS))}, auto"
        ) from None


def detect_source(path: Path | str) -> str:
    """Guess the parser for a file from its name and first useful line."""
    path = Path(path)
    if path.suffix.lower() == ".evtx":
        return "evtx"

    name = path.name.casefold()
    if "auth" in name or "secure" in name:
        return "auth_log"

    head = ""
    with path.open(encoding="utf-8", errors="replace") as handle:
        for line in handle:
            if line.strip():
                head = line.strip()
                break

    if head.startswith(("{", "[")):
        lowered = head.casefold()
        if '"_path"' in lowered or '"id.orig_h"' in lowered or '"uid"' in lowered:
            return "zeek"
        return "windows"
    return "auth_log"


def read_events(path: Path | str, source: str = "auto", **kwargs: Any) -> list[Event]:
    """Parse one file with the named parser (or an auto-detected one)."""
    resolved = detect_source(path) if source in ("auto", "", None) else source
    parser = get_parser(resolved)
    if resolved != "auth_log":
        kwargs.pop("year", None)
    return list(parser(path, **kwargs))


__all__ = ["PARSERS", "ParseError", "detect_source", "get_parser", "read_events"]
