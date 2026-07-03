import logging
import os
import time

from rule_engine import run_rule
from rule_loader import load_rules

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger(__name__)

POLL_INTERVAL_SECONDS = 30
RULES_DIR = os.getenv("RULES_DIR", "/app/rules")


def run():
    rules = load_rules(RULES_DIR)
    log.info("Loaded %d rules: %s", len(rules), [r.id for r in rules])
    while True:
        for rule in rules:
            try:
                run_rule(rule)
            except Exception as exc:
                log.error("rule=%s error: %s", rule.id, exc)
        time.sleep(POLL_INTERVAL_SECONDS)


if __name__ == "__main__":
    run()
