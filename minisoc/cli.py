"""Command line interface.

    python -m minisoc run -i samples/auth.log -o report.html
    python -m minisoc rules list
    python -m minisoc rules validate
    python -m minisoc sources
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime
from pathlib import Path
from typing import Sequence

from . import __version__
from .attack.mitre import technique_tactic
from .engine import Engine, RuleError, load_rules
from .ingest import PARSERS, ParseError, detect_source, read_events
from .models import SEVERITY_ORDER, Detection
from .report import html as html_report

DEFAULT_RULES = "rules"
_SEVERITY_CHOICES = sorted(SEVERITY_ORDER, key=SEVERITY_ORDER.get)  # type: ignore[arg-type]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="minisoc",
        description="Run detection rules over log files and report what matched.",
    )
    parser.add_argument("--version", action="version", version=f"mini-soc {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    run = sub.add_parser("run", help="parse logs, run rules, write a report")
    run.add_argument(
        "-i", "--input", action="append", required=True, metavar="PATH",
        help="log file to analyse (repeatable)",
    )
    run.add_argument(
        "-s", "--source", default="auto", metavar="NAME",
        help=f"log format: auto (default), {', '.join(sorted(PARSERS))}",
    )
    run.add_argument(
        "-r", "--rules", action="append", metavar="PATH",
        help=f"rule file or directory (default: {DEFAULT_RULES}/)",
    )
    run.add_argument("-o", "--out", metavar="FILE", help="write the HTML report here")
    run.add_argument("--json", metavar="FILE", help="also write detections as JSON")
    run.add_argument(
        "--year", type=int, metavar="YYYY",
        help="year for syslog timestamps, which carry no year "
             "(default: the log file's modification year)",
    )
    run.add_argument(
        "--fail-on", choices=_SEVERITY_CHOICES, metavar="SEVERITY",
        help="exit 1 if any detection reaches this severity (for CI pipelines)",
    )
    run.add_argument("-q", "--quiet", action="store_true", help="only print the summary line")

    rules = sub.add_parser("rules", help="inspect the ruleset")
    rules.add_argument("action", choices=("list", "validate"))
    rules.add_argument(
        "-r", "--rules", action="append", metavar="PATH",
        help=f"rule file or directory (default: {DEFAULT_RULES}/)",
    )

    sub.add_parser("sources", help="list the supported log formats")
    return parser


def _rule_paths(values: Sequence[str] | None) -> list[str]:
    return list(values) if values else [DEFAULT_RULES]


def _print_summary(detections: Sequence[Detection], event_count: int, quiet: bool) -> None:
    counts: dict[str, int] = {}
    for detection in detections:
        counts[detection.severity] = counts.get(detection.severity, 0) + 1
    breakdown = ", ".join(
        f"{counts[s]} {s}" for s in reversed(_SEVERITY_CHOICES) if counts.get(s)
    )
    print(
        f"{event_count} event(s) parsed, {len(detections)} detection(s)"
        + (f": {breakdown}" if breakdown else "")
    )
    if quiet or not detections:
        return

    print()
    width = max(len(d.rule_id) for d in detections)
    for detection in detections:
        print(
            f"  [{detection.severity:<8}] {detection.rule_id:<{width}}  "
            f"{detection.title}\n"
            f"      {detection.entity_label} | {detection.event_count} event(s) | "
            f"{detection.first_seen:%Y-%m-%d %H:%M:%S} -> {detection.timestamp:%H:%M:%S} | "
            f"{detection.technique or '-'}"
        )


def cmd_run(args: argparse.Namespace) -> int:
    rules = load_rules(_rule_paths(args.rules))
    if not rules:
        print("no rules loaded; nothing to detect", file=sys.stderr)
        return 2

    events = []
    for entry in args.input:
        path = Path(entry)
        if not path.is_file():
            raise ParseError(f"input file not found: {path}")
        resolved = detect_source(path) if args.source == "auto" else args.source
        parsed = read_events(path, resolved, year=args.year)
        if not args.quiet:
            print(f"parsed {len(parsed):>5} event(s) from {path} as {resolved}")
        events.extend(parsed)

    detections = Engine(rules).run(events)
    _print_summary(detections, len(events), args.quiet)

    if args.out:
        html = html_report.render(
            detections,
            events,
            inputs=args.input,
            rule_count=len(rules),
            generated_at=datetime.now(),
            version=__version__,
        )
        written = html_report.write(args.out, html)
        print(f"\nHTML report: {written}")

    if args.json:
        payload = {
            "generated_at": datetime.now().isoformat(timespec="seconds"),
            "version": __version__,
            "inputs": list(args.input),
            "event_count": len(events),
            "detection_count": len(detections),
            "detections": [d.to_dict() for d in detections],
        }
        json_path = Path(args.json)
        json_path.parent.mkdir(parents=True, exist_ok=True)
        json_path.write_text(
            json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8"
        )
        print(f"JSON output: {json_path}")

    if args.fail_on:
        threshold = SEVERITY_ORDER[args.fail_on]
        if any(SEVERITY_ORDER.get(d.severity, 0) >= threshold for d in detections):
            print(f"\nfailing: detection at or above '{args.fail_on}'", file=sys.stderr)
            return 1
    return 0


def cmd_rules(args: argparse.Namespace) -> int:
    rules = load_rules(_rule_paths(args.rules))
    if args.action == "validate":
        print(f"{len(rules)} rule(s) loaded and valid")
        return 0

    rules.sort(key=lambda r: (-r.severity_score, r.id))
    width = max((len(r.id) for r in rules), default=2)
    for rule in rules:
        tactic = technique_tactic(rule.technique, rule.tactic) or "-"
        print(
            f"{rule.id:<{width}}  {rule.severity:<8}  {rule.condition_type:<9}  "
            f"{rule.technique or '-':<10}  {tactic:<20}  {rule.title}"
        )
    print(f"\n{len(rules)} rule(s)")
    return 0


def cmd_sources(_: argparse.Namespace) -> int:
    descriptions = {
        "auth_log": "Linux /var/log/auth.log or /var/log/secure (syslog or ISO header)",
        "windows": "Windows Security/Sysmon events exported as JSON lines",
        "evtx": "raw .evtx file (needs the optional python-evtx dependency)",
        "zeek": "Zeek logs in JSON-lines format (conn, http, dns, notice)",
    }
    for name in sorted(PARSERS):
        print(f"{name:<10}  {descriptions.get(name, '')}")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    handlers = {"run": cmd_run, "rules": cmd_rules, "sources": cmd_sources}
    try:
        return handlers[args.command](args)
    except (RuleError, ParseError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
