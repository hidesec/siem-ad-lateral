from rule_loader import Rule


def apply_threshold(events: list[dict], rule: Rule) -> list[dict]:
    groups: dict[str, list[dict]] = {}
    for event in events:
        key = event.get(rule.group_by)
        if key:
            groups.setdefault(key, []).append(event)

    return [
        {
            "group_key": key,
            "count": len(evs),
            "event_ids": [e["_id"] for e in evs if "_id" in e],
            "events": evs,
        }
        for key, evs in groups.items()
        if len(evs) >= rule.threshold.count
    ]
