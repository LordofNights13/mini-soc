# mini-soc

[![CI](https://github.com/LordofNights13/mini-soc/actions/workflows/ci.yml/badge.svg)](https://github.com/LordofNights13/mini-soc/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

A small detection engine that reads security logs, runs YAML rules over them, and
produces a triage-ready report mapped to MITRE ATT&CK.

It is the boring half of a SIEM — parse, normalise, correlate, report — with the
expensive half (storage, search, a web UI) deliberately left out. The point is to
show how a detection actually works end to end, in code you can read in one
sitting.

```
49 event(s) parsed, 12 detection(s): 3 critical, 5 high, 4 medium

  [critical] LIN-SSH-BRUTE-002  Successful SSH login after brute force
      src_ip=203.0.113.45 | 6 event(s) | 2026-11-23 10:20:01 -> 10:20:15 | T1110.001
  [critical] WIN-EXEC-001       Office application spawned a command interpreter
      host=WS-FIN-07.corp.local, user=jdoe, process=powershell.exe | 1 event(s) | T1059.001
  [high    ] LIN-SUDO-001       Interactive root shell through sudo
      host=web01, user=deploy, process=sudo | 1 event(s) | T1548.003
  ...
```

## Why

A single failed SSH login is noise. Five in a minute is a scanner. Five followed by
a success is an incident — and the difference between those three readings is
correlation, not parsing. Most "log analyser" projects stop at grep. This one
implements the correlation layer:

- **single** — one matching event is enough (a local account was created)
- **threshold** — N events for the same entity inside a window (brute force)
- **sequence** — ordered stages for the same entity inside a window (brute force
  *then* a successful login)

## Quickstart

```bash
git clone https://github.com/LordofNights13/mini-soc.git
cd mini-soc
pip install -r requirements.txt

# analyse the bundled sample logs
python -m minisoc run \
  -i samples/auth.log \
  -i samples/windows-events.jsonl \
  -i samples/zeek-conn.jsonl \
  --year 2026 \
  -o out/report.html
```

Open `out/report.html`. It is a single self-contained file: no CDN, no fonts, no
JavaScript, nothing that phones home — you can read it on an isolated machine and
attach it to a ticket.

Other commands:

```bash
python -m minisoc rules list        # the ruleset, with ATT&CK technique and tactic
python -m minisoc rules validate    # schema check, for CI
python -m minisoc sources           # supported log formats
python -m minisoc run ... --json out/detections.json   # machine-readable output
python -m minisoc run ... --fail-on high               # exit 1 on a high/critical hit
```

## Supported log sources

| Source     | What it reads                                                         |
|------------|-----------------------------------------------------------------------|
| `auth_log` | Linux `/var/log/auth.log` / `secure` — SSH, sudo, useradd, PAM        |
| `windows`  | Security and Sysmon events exported as JSON lines                      |
| `evtx`     | raw `.evtx` files (optional: `pip install python-evtx`)                |
| `zeek`     | Zeek `conn` / `dns` / `http` logs in JSON-lines format                 |

`--source auto` (the default) guesses from the filename and the first line.

The Windows parser accepts the three export shapes you meet in practice —
`evtx_dump` nested JSON, Winlogbeat/Elastic, and already-flat records — and
flattens all of them onto the same field names, so one rule covers all three.

## Rules

Rules are one YAML file each, loosely modelled on Sigma but with the correlation
logic in the rule instead of in Python:

```yaml
id: LIN-SSH-BRUTE-002
title: Successful SSH login after brute force
severity: critical
source: auth_log
attack:
  tactic: Credential Access
  technique: T1110.001
condition:
  type: sequence
  group_by: [src_ip]
  window: 5m
  stages:
    - name: failures
      count: 5
      selection:
        event_type: [ssh_auth_failure, ssh_invalid_user]
    - name: success
      selection:
        event_type: ssh_auth_success
fields: [host, user, src_ip, src_port]
```

The full schema, every operator, and the normalised field list are in
[docs/rule-format.md](docs/rule-format.md).

The 11 shipped rules cover SSH brute force and compromise, sudo privilege
escalation, local account and privileged group changes, Office spawning a shell,
encoded PowerShell, Windows password spraying, a cleared Security log, scheduled
task persistence, and large outbound transfers.

## Design notes

**Everything normalises to one `Event`.** Parsers are the only code that knows
what a log looks like; rules and the engine only see `src_ip`, `user`,
`process`, `command_line` and friends. Adding a source means adding one module,
not touching the engine.

**Threshold windows do not overlap.** A 1000-attempt brute force should produce a
handful of alerts, not 996 near-identical ones, so the buffer is cleared when a
detection fires.

**String comparison is case-insensitive.** The same account appears as
`Administrator`, `administrator` and `ADMINISTRATOR` across Windows logs; a rule
that misses on casing is worse than no rule.

**Timestamps are normalised to naive UTC.** Correlating a timezone-aware Zeek
record against a naive syslog line would otherwise raise at comparison time.
Syslog carries no year, so `--year` fills it in and a month going backwards inside
a file is treated as a rotation across New Year.

**A rule must carry a description, an ATT&CK technique and a field list** — this
is enforced by a test. An alert an analyst cannot triage is an alert that gets
muted.

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest
```

113 tests cover the parsers line by line, every selection operator, the three
correlation strategies, rule validation errors, and the CLI contract. The suite
caught a real bug during development: the sequence matcher treated the extra
failures that arrive *while* a brute force is still running as a restart, so the
eventual success never lined up with a completed stage and the most important
rule in the set never fired.

## Roadmap

- `distinct_count` conditions, so password spraying (many accounts, one source)
  can be told apart from brute force (one account, many attempts) in the rule
- an allowlist/suppression file, so known scanners and backup jobs stop paying
  rent in the report
- Sigma rule import, to reuse a public ruleset instead of hand-writing every rule
- an ML pass over the same normalised events for the behaviour rules cannot
  express

## Scope

This is a defensive tool: it reads logs you already have. The sample logs are
synthetic and use the documentation IP ranges reserved by RFC 5737
(`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`). Run it against systems you
own or are authorised to monitor.

## License

MIT — see [LICENSE](LICENSE).
