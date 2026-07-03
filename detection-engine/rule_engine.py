import logging

from matcher import apply_threshold
from opensearch_client import alert_exists, fetch_events_for_rule, write_alert
from rule_loader import Rule

log = logging.getLogger(__name__)


def run_rule(rule: Rule) -> list[str]:
    events = fetch_events_for_rule(rule)
    matches = apply_threshold(events, rule)

    alert_ids = []
    for match in matches:
        if alert_exists(rule.id, match["group_key"], rule.alert_dedup_seconds):
            log.info("alert exists rule=%s group=%s, skipping", rule.id, match["group_key"])
            continue
        alert_id = write_alert(rule, match)
        log.info(
            "ALERT %s — rule=%s %s=%s count=%d",
            alert_id, rule.id, rule.group_by, match["group_key"], match["count"],
        )
        alert_ids.append(alert_id)

    return alert_ids
