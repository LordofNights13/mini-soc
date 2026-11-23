# Rule format

One rule per YAML file in `rules/`. Rule ids end up in tickets, so treat renaming
one as a breaking change.

## Skeleton

```yaml
id: LIN-SSH-BRUTE-001          # required, unique across the ruleset
title: SSH brute force attempt # required, the alert headline
description: >                 # required by the test suite: how to triage this
  Five or more failed SSH authentications from one source IP within a minute.
severity: medium               # info | low | medium | high | critical (default: medium)
source: auth_log               # which parser(s) this applies to; a list is allowed
attack:
  tactic: Credential Access
  technique: T1110.001
  technique_name: Password Guessing
selection:                     # which events the rule cares about
  event_type: [ssh_auth_failure, ssh_invalid_user]
condition:                     # how they are correlated (default: single)
  type: threshold
  group_by: [src_ip]
  count: 5
  window: 60s
fields: [host, user, src_ip]   # which fields to show in the report
references:
  - https://attack.mitre.org/techniques/T1110/001/
```

## Normalised fields

Every parser maps its native format onto these. A field a source does not provide
is `None`, and a selection on it simply does not match — it never raises.

| Field            | Meaning                                                  |
|------------------|----------------------------------------------------------|
| `timestamp`      | naive UTC datetime                                        |
| `source`         | `auth_log`, `windows`, `zeek`                             |
| `event_type`     | normalised action, e.g. `ssh_auth_failure`, `process_create` |
| `host`           | the machine the event came from                           |
| `user`           | the account involved (Windows domain prefix stripped)     |
| `src_ip`, `src_port`   | where it came from                                  |
| `dest_ip`, `dest_port` | where it went                                       |
| `process`, `parent_process` | executable basenames                           |
| `command_line`   | the full command line                                     |

Anything else the parser found stays reachable by its original name:
`target_user` and `group` for sudo and group changes, `LogonType` and `Status`
for Windows logons, `orig_bytes` and `service` for Zeek. Rules can select on
those directly.

Run `python -m minisoc run -i <file> --json out.json` to see exactly which fields
a given log produces.

## Selections

A selection is a mapping of field name to expected value. **All entries must
match.** String comparison is case-insensitive everywhere.

```yaml
selection:
  event_type: process_create          # scalar  -> equals
  process: [cmd.exe, powershell.exe]  # list    -> one of
  command_line:                       # mapping -> operators
    contains_any: [-enc, -EncodedCommand]
```

### Operators

| Operator        | Matches when                                            |
|-----------------|---------------------------------------------------------|
| `equals`        | equal (the default for a scalar)                        |
| `not_equals`    | not equal                                               |
| `in` / `not_in` | value is / is not in the list                           |
| `contains`      | **every** listed substring is present                   |
| `contains_any`  | **any** listed substring is present                     |
| `not_contains`  | none of the listed substrings is present                |
| `startswith` / `endswith` | starts/ends with any listed value             |
| `re`            | any listed regex matches (case-insensitive)             |
| `gt` `gte` `lt` `lte` | numeric comparison; a non-numeric value is False  |
| `exists`        | the field is present (`true`) or absent (`false`)       |

Quote regexes with **single** quotes in YAML so backslashes stay literal:
`'-e(nc)?\s+[A-Za-z0-9+/=]{40,}'`.

### Groups

```yaml
selection:
  any_of:                    # OR
    - { process: powershell.exe }
    - { process: cmd.exe }
  all_of:                    # AND, useful for nesting
    - { user: { not_in: [SYSTEM] } }
```

## Conditions

### `single`

Every matching event is a detection. `group_by` is optional and only affects the
label in the report.

```yaml
condition: single
```

### `threshold`

`count` matching events for the same `group_by` entity inside `window`. Windows
do not overlap: when a detection fires, the buffer for that entity is cleared, so
a long attack produces a readable number of alerts.

```yaml
condition:
  type: threshold
  group_by: [src_ip]
  count: 10
  window: 5m
```

Events missing any `group_by` field are ignored — there is nothing to correlate on.

### `sequence`

Ordered stages for the same entity inside `window`. Each stage has its own
`selection` and an optional `count`. Events that match an **already-completed**
stage are kept as context without resetting progress, because a brute force keeps
failing while it waits to succeed.

```yaml
condition:
  type: sequence
  group_by: [src_ip]
  window: 5m
  stages:
    - name: failures
      count: 5
      selection: { event_type: ssh_auth_failure }
    - name: success
      selection: { event_type: ssh_auth_success }
```

If the window expires before the last stage, the sequence resets and the current
event is retried as stage one.

`window` accepts `90s`, `5m`, `2h`, `1d`, or a plain number of seconds.

## Adding a rule

1. Write the YAML file in `rules/`.
2. `python -m minisoc rules validate` — the loader reports the file and the
   problem, not a traceback.
3. Add a log line that should trigger it to `samples/`, and one that should
   *not*. A rule without a negative case is a rule you cannot tune.
4. `python -m pytest` — `tests/test_rules.py` checks that every rule carries a
   description, an ATT&CK technique, a source and a field list.
