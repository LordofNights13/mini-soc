"""Rule loading and validation.

Rules are YAML files, one rule per file, loosely modelled on Sigma but with an
explicit correlation block so that threshold and sequence logic lives in the
rule rather than in Python. See ``docs/rule-format.md``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path
from typing import Any, Iterable

import yaml

from ..models import SEVERITY_ORDER

CONDITION_TYPES = ("single", "threshold", "sequence")
_WINDOW_RE = re.compile(r"^\s*(\d+)\s*([smhd])\s*$", re.IGNORECASE)
_UNITS = {"s": "seconds", "m": "minutes", "h": "hours", "d": "days"}


class RuleError(ValueError):
    """Raised when a rule file is malformed."""


def parse_window(value: Any) -> timedelta:
    """Parse ``'90s'`` / ``'5m'`` / ``'2h'`` / ``'1d'`` into a timedelta."""
    if isinstance(value, timedelta):
        return value
    if isinstance(value, (int, float)):
        return timedelta(seconds=float(value))
    match = _WINDOW_RE.match(str(value))
    if not match:
        raise RuleError(f"invalid window {value!r}; use e.g. '60s', '5m', '2h', '1d'")
    amount, unit = match.groups()
    return timedelta(**{_UNITS[unit.lower()]: int(amount)})


@dataclass
class Stage:
    """One step of a sequence rule."""

    name: str
    selection: dict[str, Any]
    count: int = 1


@dataclass
class Rule:
    id: str
    title: str
    severity: str
    condition_type: str
    selection: dict[str, Any] = field(default_factory=dict)
    sources: list[str] = field(default_factory=list)
    group_by: list[str] = field(default_factory=list)
    count: int = 1
    window: timedelta | None = None
    stages: list[Stage] = field(default_factory=list)
    description: str = ""
    tactic: str = ""
    technique: str = ""
    technique_name: str = ""
    references: list[str] = field(default_factory=list)
    report_fields: list[str] = field(default_factory=list)
    path: Path | None = None

    @property
    def severity_score(self) -> int:
        return SEVERITY_ORDER.get(self.severity, 0)


def _require(data: dict[str, Any], key: str, origin: str) -> Any:
    if key not in data or data[key] in (None, ""):
        raise RuleError(f"{origin}: missing required key '{key}'")
    return data[key]


def _str_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    return [str(item) for item in value]


def rule_from_dict(data: dict[str, Any], origin: str = "<dict>") -> Rule:
    """Build and validate a :class:`Rule` from a parsed YAML mapping."""
    if not isinstance(data, dict):
        raise RuleError(f"{origin}: rule must be a mapping, got {type(data).__name__}")

    rule_id = str(_require(data, "id", origin))
    title = str(_require(data, "title", origin))

    severity = str(data.get("severity", "medium")).lower()
    if severity not in SEVERITY_ORDER:
        raise RuleError(
            f"{origin}: severity {severity!r} not in {sorted(SEVERITY_ORDER)}"
        )

    condition = data.get("condition") or {"type": "single"}
    if isinstance(condition, str):
        condition = {"type": condition}
    if not isinstance(condition, dict):
        raise RuleError(f"{origin}: 'condition' must be a mapping or a type name")

    ctype = str(condition.get("type", "single")).lower()
    if ctype not in CONDITION_TYPES:
        raise RuleError(f"{origin}: condition type {ctype!r} not in {CONDITION_TYPES}")

    attack = data.get("attack") or {}
    if not isinstance(attack, dict):
        raise RuleError(f"{origin}: 'attack' must be a mapping")

    selection = data.get("selection") or {}
    if not isinstance(selection, dict):
        raise RuleError(f"{origin}: 'selection' must be a mapping")

    window = condition.get("window")
    rule = Rule(
        id=rule_id,
        title=title,
        severity=severity,
        condition_type=ctype,
        selection=selection,
        sources=_str_list(data.get("source") or data.get("sources")),
        group_by=_str_list(condition.get("group_by")),
        count=int(condition.get("count", 1)),
        window=parse_window(window) if window is not None else None,
        description=str(data.get("description", "")).strip(),
        tactic=str(attack.get("tactic", "")),
        technique=str(attack.get("technique", "")),
        technique_name=str(attack.get("technique_name", "")),
        references=_str_list(data.get("references")),
        report_fields=_str_list(data.get("fields")),
    )

    if rule.count < 1:
        raise RuleError(f"{origin}: condition count must be >= 1")

    if ctype == "single":
        if not selection:
            raise RuleError(f"{origin}: a 'single' rule needs a non-empty 'selection'")
    elif ctype == "threshold":
        if not selection:
            raise RuleError(f"{origin}: a 'threshold' rule needs a 'selection'")
        if rule.window is None:
            raise RuleError(f"{origin}: a 'threshold' rule needs condition.window")
        if not rule.group_by:
            raise RuleError(f"{origin}: a 'threshold' rule needs condition.group_by")
    else:  # sequence
        raw_stages = condition.get("stages")
        if not raw_stages or not isinstance(raw_stages, list):
            raise RuleError(f"{origin}: a 'sequence' rule needs condition.stages (list)")
        if len(raw_stages) < 2:
            raise RuleError(f"{origin}: a 'sequence' rule needs at least 2 stages")
        if rule.window is None:
            raise RuleError(f"{origin}: a 'sequence' rule needs condition.window")
        if not rule.group_by:
            raise RuleError(f"{origin}: a 'sequence' rule needs condition.group_by")
        for index, raw in enumerate(raw_stages, start=1):
            if not isinstance(raw, dict):
                raise RuleError(f"{origin}: stage {index} must be a mapping")
            stage_selection = raw.get("selection") or {}
            if not stage_selection:
                raise RuleError(f"{origin}: stage {index} needs a 'selection'")
            stage_count = int(raw.get("count", 1))
            if stage_count < 1:
                raise RuleError(f"{origin}: stage {index} count must be >= 1")
            rule.stages.append(
                Stage(
                    name=str(raw.get("name", f"stage{index}")),
                    selection=stage_selection,
                    count=stage_count,
                )
            )

    return rule


def load_rule_file(path: Path) -> Rule:
    with path.open(encoding="utf-8") as handle:
        try:
            data = yaml.safe_load(handle)
        except yaml.YAMLError as exc:
            raise RuleError(f"{path.name}: invalid YAML: {exc}") from exc
    rule = rule_from_dict(data, origin=path.name)
    rule.path = path
    return rule


def load_rules(paths: Iterable[Path | str]) -> list[Rule]:
    """Load every rule under the given files or directories.

    Duplicate rule ids are rejected: two rules with the same id would make the
    report ambiguous and silently hide one of them.
    """
    files: list[Path] = []
    for entry in paths:
        path = Path(entry)
        if path.is_dir():
            files.extend(sorted(p for p in path.rglob("*") if p.suffix in (".yml", ".yaml")))
        elif path.is_file():
            files.append(path)
        else:
            raise RuleError(f"rule path not found: {path}")

    rules: list[Rule] = []
    seen: dict[str, Path] = {}
    for file in files:
        rule = load_rule_file(file)
        if rule.id in seen:
            raise RuleError(
                f"duplicate rule id {rule.id!r} in {file.name} "
                f"(already defined in {seen[rule.id].name})"
            )
        seen[rule.id] = file
        rules.append(rule)
    return rules
