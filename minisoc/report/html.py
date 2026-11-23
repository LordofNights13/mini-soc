"""Self-contained HTML report.

No CDN, no external fonts, no JavaScript beyond a details/summary toggle the
browser gives us for free: the output is a single file you can attach to a
ticket or open on an air-gapped box.
"""

from __future__ import annotations

from datetime import datetime
from html import escape
from pathlib import Path
from typing import Iterable, Sequence

from ..attack.mitre import technique_tactic, technique_url
from ..models import SEVERITY_ORDER, Detection, Event

_SEVERITIES = ("critical", "high", "medium", "low", "info")

_CSS = """
:root {
  color-scheme: light dark;
  --bg: #f6f7f9; --panel: #ffffff; --border: #dfe3e8; --text: #1b1f24;
  --muted: #5b6670; --accent: #2f6fb3;
  --critical: #8b1a1a; --high: #c2410c; --medium: #a16207; --low: #15803d; --info: #475569;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #14171a; --panel: #1c2024; --border: #2e343a; --text: #e6e8ea;
    --muted: #9aa4ad; --accent: #7fb0e0;
    --critical: #f87171; --high: #fb923c; --medium: #fbbf24; --low: #4ade80; --info: #94a3b8;
  }
}
* { box-sizing: border-box; }
body { margin: 0; padding: 24px 16px 48px; background: var(--bg); color: var(--text);
  font: 15px/1.55 "Segoe UI", system-ui, -apple-system, sans-serif; }
main { max-width: 1100px; margin: 0 auto; }
h1 { font-size: 24px; margin: 0 0 4px; }
h2 { font-size: 17px; margin: 32px 0 12px; }
.sub { color: var(--muted); font-size: 13px; margin: 0 0 24px; }
.cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr)); gap: 12px; }
.card { background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 14px 16px; }
.card .n { font-size: 26px; font-weight: 650; line-height: 1.1; }
.card .l { font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: .04em; }
table { width: 100%; border-collapse: collapse; background: var(--panel);
  border: 1px solid var(--border); border-radius: 10px; overflow: hidden; }
th, td { text-align: left; padding: 9px 12px; border-bottom: 1px solid var(--border); font-size: 14px; }
th { font-size: 12px; text-transform: uppercase; letter-spacing: .04em; color: var(--muted); }
tr:last-child td { border-bottom: none; }
td.num { text-align: right; font-variant-numeric: tabular-nums; }
a { color: var(--accent); }
.badge { display: inline-block; padding: 1px 8px; border-radius: 999px; font-size: 11px;
  font-weight: 650; text-transform: uppercase; letter-spacing: .04em; border: 1px solid currentColor; }
.sev-critical { color: var(--critical); } .sev-high { color: var(--high); }
.sev-medium { color: var(--medium); } .sev-low { color: var(--low); } .sev-info { color: var(--info); }
details { background: var(--panel); border: 1px solid var(--border); border-radius: 10px;
  margin-bottom: 10px; overflow: hidden; }
details > summary { cursor: pointer; padding: 12px 16px; display: flex; gap: 10px;
  align-items: baseline; flex-wrap: wrap; }
details > summary:hover { background: color-mix(in srgb, var(--panel) 85%, var(--accent)); }
summary .title { font-weight: 600; }
summary .meta { color: var(--muted); font-size: 12.5px; }
.body { padding: 0 16px 16px; border-top: 1px solid var(--border); }
.body p { margin: 12px 0; }
.kv { color: var(--muted); font-size: 13px; }
pre { background: var(--bg); border: 1px solid var(--border); border-radius: 6px;
  padding: 8px 10px; overflow-x: auto; font-size: 12.5px; margin: 0; white-space: pre-wrap;
  word-break: break-word; }
.empty { background: var(--panel); border: 1px solid var(--border); border-radius: 10px;
  padding: 28px; text-align: center; color: var(--muted); }
footer { color: var(--muted); font-size: 12px; margin-top: 36px; text-align: center; }
"""


def _fmt(value: datetime | None) -> str:
    return value.strftime("%Y-%m-%d %H:%M:%S") if value else "-"


def _counts(detections: Sequence[Detection]) -> dict[str, int]:
    counts = {sev: 0 for sev in _SEVERITIES}
    for detection in detections:
        counts[detection.severity] = counts.get(detection.severity, 0) + 1
    return counts


def _summary_cards(detections: Sequence[Detection], event_count: int) -> str:
    counts = _counts(detections)
    cells = [
        f'<div class="card"><div class="n">{event_count}</div><div class="l">events parsed</div></div>',
        f'<div class="card"><div class="n">{len(detections)}</div><div class="l">detections</div></div>',
    ]
    for severity in _SEVERITIES:
        if not counts.get(severity):
            continue
        cells.append(
            f'<div class="card sev-{severity}"><div class="n">{counts[severity]}</div>'
            f'<div class="l">{severity}</div></div>'
        )
    return f'<div class="cards">{"".join(cells)}</div>'


def _attack_table(detections: Sequence[Detection]) -> str:
    grouped: dict[tuple[str, str, str], int] = {}
    for detection in detections:
        if not detection.technique:
            continue
        key = (
            technique_tactic(detection.technique, detection.tactic) or "-",
            detection.technique,
            detection.technique_name or "",
        )
        grouped[key] = grouped.get(key, 0) + 1
    if not grouped:
        return ""

    rows = []
    for (tactic, technique, name), count in sorted(grouped.items()):
        url = technique_url(technique)
        rows.append(
            f"<tr><td>{escape(tactic)}</td>"
            f'<td><a href="{escape(url)}" rel="noreferrer noopener">{escape(technique)}</a></td>'
            f"<td>{escape(name)}</td><td class='num'>{count}</td></tr>"
        )
    return (
        "<h2>MITRE ATT&amp;CK coverage</h2><table><thead><tr><th>Tactic</th>"
        "<th>Technique</th><th>Name</th><th class='num'>Detections</th></tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table>"
    )


def _event_rows(detection: Detection, limit: int = 20) -> str:
    fields = detection.report_fields or ["host", "user", "src_ip", "process", "command_line"]
    shown = detection.events[:limit]
    rows = []
    for event in shown:
        parts = []
        for name in fields:
            value = event.get(name)
            if value not in (None, ""):
                parts.append(f"{escape(name)}=<b>{escape(str(value))}</b>")
        rows.append(
            f"<tr><td>{_fmt(event.timestamp)}</td><td>{escape(event.event_type)}</td>"
            f"<td>{' '.join(parts) or '-'}</td></tr>"
        )
    table = (
        "<table><thead><tr><th>Time (UTC)</th><th>Event type</th><th>Fields</th></tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table>"
    )
    more = ""
    if len(detection.events) > limit:
        more = f'<p class="kv">+ {len(detection.events) - limit} more matching events.</p>'
    raw = escape("\n".join(e.raw for e in shown if e.raw))
    raw_block = f"<p class='kv'>Raw log lines</p><pre>{raw}</pre>" if raw else ""
    return table + more + raw_block


def _detection_block(detection: Detection, index: int) -> str:
    technique = ""
    if detection.technique:
        url = technique_url(detection.technique)
        label = escape(detection.technique)
        name = escape(detection.technique_name or "")
        technique = (
            f' &middot; <a href="{escape(url)}" rel="noreferrer noopener">{label}</a>'
            f"{' ' + name if name else ''}"
        )
    refs = ""
    if detection.references:
        links = " ".join(
            f'<a href="{escape(r)}" rel="noreferrer noopener">{escape(r)}</a>'
            for r in detection.references
        )
        refs = f'<p class="kv">References: {links}</p>'
    description = (
        f"<p>{escape(detection.description)}</p>" if detection.description else ""
    )
    window = (
        f"{_fmt(detection.first_seen)} &rarr; {_fmt(detection.timestamp)}"
        if detection.first_seen != detection.timestamp
        else _fmt(detection.timestamp)
    )
    return f"""<details{' open' if index == 0 else ''}>
  <summary>
    <span class="badge sev-{detection.severity}">{detection.severity}</span>
    <span class="title">{escape(detection.title)}</span>
    <span class="meta">{escape(detection.entity_label)} &middot; {detection.event_count} event(s) &middot; {window}</span>
  </summary>
  <div class="body">
    <p class="kv">{escape(detection.rule_id)}{technique}</p>
    {description}
    {_event_rows(detection)}
    {refs}
  </div>
</details>"""


def render(
    detections: Sequence[Detection],
    events: Sequence[Event],
    *,
    inputs: Iterable[str] = (),
    rule_count: int = 0,
    generated_at: datetime | None = None,
    version: str = "",
) -> str:
    """Render the full report as one HTML string."""
    generated_at = generated_at or datetime.now()
    sources = sorted({e.source for e in events})
    span = ""
    if events:
        ordered = sorted(events, key=lambda e: e.timestamp)
        span = f"{_fmt(ordered[0].timestamp)} &rarr; {_fmt(ordered[-1].timestamp)} (UTC)"

    if detections:
        ordered_detections = sorted(
            detections,
            key=lambda d: (-SEVERITY_ORDER.get(d.severity, 0), d.timestamp),
        )
        body = "".join(
            _detection_block(detection, index)
            for index, detection in enumerate(ordered_detections)
        )
    else:
        body = '<div class="empty">No rule matched. Either the logs are clean or the ruleset has a gap &mdash; check <code>minisoc rules list</code>.</div>'

    input_list = ", ".join(escape(str(i)) for i in inputs) or "-"
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>mini-soc detection report</title>
<style>{_CSS}</style>
</head>
<body>
<main>
  <h1>Detection report</h1>
  <p class="sub">
    Generated {_fmt(generated_at)} &middot; {rule_count} rule(s) &middot;
    sources: {escape(', '.join(sources) or '-')}<br>
    Input: {input_list}{f'<br>Log window: {span}' if span else ''}
  </p>
  {_summary_cards(detections, len(events))}
  {_attack_table(detections)}
  <h2>Detections</h2>
  {body}
  <footer>mini-soc {escape(version)} &middot; offline report, no external resources</footer>
</main>
</body>
</html>
"""


def write(path: Path | str, html: str) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(html, encoding="utf-8")
    return path
