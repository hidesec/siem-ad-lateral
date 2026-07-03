from rule_loader import Filter, Rule, Threshold
from matcher import apply_threshold


def _rule(threshold_count=5, window_seconds=60, group_by="src_ip", filters=None):
    return Rule(
        id="test_rule",
        title="Test Rule",
        description="",
        severity="medium",
        mitre_attack="T1110",
        enabled=True,
        event_type="auth_failed",
        filters=filters or [],
        group_by=group_by,
        threshold=Threshold(count=threshold_count, window_seconds=window_seconds),
        alert_dedup_seconds=300,
    )


def _event(src_ip="10.0.0.1", user="jdoe", _id=None, **extra):
    return {
        "_id": _id or f"{src_ip}-{user}",
        "src_ip": src_ip,
        "user": user,
        "timestamp": "2026-07-02T17:57:09+0000",
        "event_type": "auth_failed",
        **extra,
    }


def _events(src_ip, count):
    return [_event(src_ip, _id=f"{src_ip}-{i}") for i in range(count)]


def test_below_threshold_no_match():
    assert apply_threshold(_events("10.0.0.1", 4), _rule(threshold_count=5)) == []


def test_at_threshold_matches():
    results = apply_threshold(_events("10.0.0.1", 5), _rule(threshold_count=5))
    assert len(results) == 1
    assert results[0]["group_key"] == "10.0.0.1"
    assert results[0]["count"] == 5


def test_above_threshold_matches():
    results = apply_threshold(_events("10.0.0.1", 10), _rule(threshold_count=5))
    assert results[0]["count"] == 10


def test_only_ip_exceeding_threshold_alerted():
    events = _events("10.0.0.1", 5) + _events("10.0.0.2", 4)
    results = apply_threshold(events, _rule(threshold_count=5))
    assert len(results) == 1
    assert results[0]["group_key"] == "10.0.0.1"


def test_both_ips_exceed_threshold():
    events = _events("10.0.0.1", 5) + _events("10.0.0.2", 5)
    assert len(apply_threshold(events, _rule(threshold_count=5))) == 2


def test_group_by_user():
    events = [_event(user="jdoe", _id=f"e{i}") for i in range(3)]
    results = apply_threshold(events, _rule(threshold_count=3, group_by="user"))
    assert results[0]["group_key"] == "jdoe"


def test_event_without_group_key_skipped():
    events = [{"_id": "x", "event_type": "auth_failed"}] * 10
    assert apply_threshold(events, _rule()) == []


def test_event_ids_in_match():
    events = [_event(_id=f"id-{i}") for i in range(5)]
    results = apply_threshold(events, _rule(threshold_count=5))
    assert set(results[0]["event_ids"]) == {f"id-{i}" for i in range(5)}


def test_kerberos_rule_threshold():
    rule = _rule(
        threshold_count=3,
        window_seconds=30,
        filters=[Filter(field="metadata.auth_type", value="Kerberos")],
    )
    events = _events("10.0.0.1", 3)
    results = apply_threshold(events, rule)
    assert len(results) == 1
    assert results[0]["count"] == 3
