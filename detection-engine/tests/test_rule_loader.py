from pathlib import Path
from rule_loader import load_rules

RULES_DIR = str(Path(__file__).parent.parent / "rules")


def test_loads_brute_force_rule():
    ids = [r.id for r in load_rules(RULES_DIR)]
    assert "brute_force_auth" in ids


def test_loads_kerberos_rule():
    ids = [r.id for r in load_rules(RULES_DIR)]
    assert "kerberos_failure_burst" in ids


def test_brute_force_rule_properties():
    rules = {r.id: r for r in load_rules(RULES_DIR)}
    r = rules["brute_force_auth"]
    assert r.threshold.count == 5
    assert r.threshold.window_seconds == 60
    assert r.group_by == "src_ip"
    assert r.severity == "medium"
    assert r.mitre_attack == "T1110"
    assert r.filters == []


def test_kerberos_rule_properties():
    rules = {r.id: r for r in load_rules(RULES_DIR)}
    r = rules["kerberos_failure_burst"]
    assert r.threshold.count == 3
    assert r.threshold.window_seconds == 30
    assert r.severity == "high"
    assert r.mitre_attack == "T1558"
    assert len(r.filters) == 1
    assert r.filters[0].field == "metadata.auth_type"
    assert r.filters[0].value == "Kerberos"


def test_all_loaded_rules_are_enabled():
    assert all(r.enabled for r in load_rules(RULES_DIR))


def test_alert_dedup_seconds_default():
    rules = {r.id: r for r in load_rules(RULES_DIR)}
    assert rules["brute_force_auth"].alert_dedup_seconds == 300


def test_loads_dcsync_rule():
    ids = [r.id for r in load_rules(RULES_DIR)]
    assert "dcsync_attempt" in ids


def test_dcsync_rule_properties():
    rules = {r.id: r for r in load_rules(RULES_DIR)}
    r = rules["dcsync_attempt"]
    assert r.severity == "critical"
    assert r.mitre_attack == "T1003.006"
    assert r.threshold.count == 1
    assert r.threshold.window_seconds == 300
    assert r.group_by == "log_source"
    assert r.alert_dedup_seconds == 600
