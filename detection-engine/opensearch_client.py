import os
import uuid
from datetime import datetime, timezone

from opensearchpy import OpenSearch

_client: OpenSearch | None = None
_known_indices: set[str] = set()

ALERT_INDEX_MAPPING = {
    "mappings": {
        "properties": {
            "alert_id": {"type": "keyword"},
            "rule_id": {"type": "keyword"},
            "rule_title": {"type": "keyword"},
            "severity": {"type": "keyword"},
            "mitre_attack": {"type": "keyword"},
            "triggered_at": {"type": "date"},
            "matched_events": {"type": "keyword"},
            "group_by": {"type": "keyword"},
            "group_key": {"type": "keyword"},
            "users": {"type": "keyword"},
            "summary": {"type": "text"},
            "status": {"type": "keyword"},
        }
    }
}


def get_client() -> OpenSearch:
    global _client
    if _client is None:
        url = os.getenv("OPENSEARCH_URL", "https://opensearch:9200")
        password = os.getenv("OPENSEARCH_PASSWORD", "")
        _client = OpenSearch(
            hosts=[url],
            http_auth=("admin", password),
            use_ssl=True,
            verify_certs=False,
            ssl_show_warn=False,
        )
    return _client


def fetch_events_for_rule(rule) -> list[dict]:
    client = get_client()
    filters = [
        {"term": {"event_type": rule.event_type}},
        {"range": {"timestamp": {"gte": f"now-{rule.threshold.window_seconds}s"}}},
    ]
    for f in rule.filters:
        filters.append({"term": {f.field: f.value}})

    body = {
        "query": {"bool": {"filter": filters}},
        "size": 1000,
        "_source": True,
    }
    resp = client.search(index="siem-events-*", body=body)
    return [{"_id": hit["_id"], **hit["_source"]} for hit in resp["hits"]["hits"]]


def alert_exists(rule_id: str, group_key: str, lookback_seconds: int) -> bool:
    client = get_client()
    body = {
        "query": {
            "bool": {
                "filter": [
                    {"term": {"rule_id": rule_id}},
                    {"term": {"group_key": group_key}},
                    {"range": {"triggered_at": {"gte": f"now-{lookback_seconds}s"}}},
                ]
            }
        },
        "size": 1,
    }
    try:
        resp = client.search(index="siem-alerts-*", body=body)
        return resp["hits"]["total"]["value"] > 0
    except Exception:
        return False


def write_alert(rule, match: dict) -> str:
    client = get_client()
    alert_id = str(uuid.uuid4())
    now = datetime.now(timezone.utc)
    index = f"siem-alerts-{now.strftime('%Y.%m.%d')}"

    _ensure_index(client, index)

    users = sorted({e.get("user") for e in match["events"] if e.get("user")})

    doc = {
        "alert_id": alert_id,
        "rule_id": rule.id,
        "rule_title": rule.title,
        "severity": rule.severity,
        "mitre_attack": rule.mitre_attack,
        "triggered_at": now.isoformat(),
        "matched_events": match["event_ids"],
        "group_by": rule.group_by,
        "group_key": match["group_key"],
        "users": users,
        "summary": (
            f"{match['count']} {rule.event_type} events "
            f"for {rule.group_by}={match['group_key']} "
            f"within {rule.threshold.window_seconds}s"
        ),
        "status": "new",
    }

    client.index(index=index, body=doc)
    return alert_id


def _ensure_index(client: OpenSearch, index: str):
    if index in _known_indices:
        return
    if not client.indices.exists(index=index):
        client.indices.create(index=index, body=ALERT_INDEX_MAPPING)
    _known_indices.add(index)
