from dataclasses import dataclass, field
from pathlib import Path

import yaml


@dataclass
class Threshold:
    count: int
    window_seconds: int


@dataclass
class Filter:
    field: str
    value: str


@dataclass
class Rule:
    id: str
    title: str
    description: str
    severity: str
    mitre_attack: str
    enabled: bool
    event_type: str
    filters: list[Filter]
    group_by: str
    threshold: Threshold
    alert_dedup_seconds: int


def load_rules(rules_dir: str) -> list[Rule]:
    rules = []
    for path in sorted(Path(rules_dir).glob("*.yml")):
        with open(path) as f:
            data = yaml.safe_load(f)
        if not data.get("enabled", True):
            continue
        detection = data["detection"]
        raw_filters = detection.get("filters") or []
        rules.append(Rule(
            id=data["id"],
            title=data["title"],
            description=data.get("description", ""),
            severity=data["severity"],
            mitre_attack=data["mitre_attack"],
            enabled=data.get("enabled", True),
            event_type=detection["event_type"],
            filters=[Filter(f["field"], f["value"]) for f in raw_filters],
            group_by=detection["group_by"],
            threshold=Threshold(
                count=detection["threshold"]["count"],
                window_seconds=detection["threshold"]["window_seconds"],
            ),
            alert_dedup_seconds=data.get("alert_dedup_seconds", 300),
        ))
    return rules
