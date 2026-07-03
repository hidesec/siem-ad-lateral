import os
from datetime import datetime, timezone
from opensearchpy import OpenSearch

_client: OpenSearch | None = None
_known_indices: set[str] = set()

INDEX_MAPPING = {
    "mappings": {
        "properties": {
            "timestamp": {"type": "date"},
            "event_type": {"type": "keyword"},
            "log_source": {"type": "keyword"},
            "user": {"type": "keyword"},
            "src_ip": {"type": "ip"},
            "dst_host": {"type": "keyword"},
            "result": {"type": "keyword"},
            "raw_message": {"type": "text"},
            "metadata": {"type": "object", "enabled": True},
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


def index_event(event: dict):
    client = get_client()
    index = _daily_index("siem-events")
    _ensure_index(client, index)
    client.index(index=index, body=event)


def index_unmatched(log_line: str, log_source: str):
    client = get_client()
    index = _daily_index("siem-unmatched")
    _ensure_index(client, index)
    client.index(index=index, body={"raw_message": log_line, "log_source": log_source})


def _daily_index(prefix: str) -> str:
    date = datetime.now(timezone.utc).strftime("%Y.%m.%d")
    return f"{prefix}-{date}"


def _ensure_index(client: OpenSearch, index: str):
    if index in _known_indices:
        return
    if not client.indices.exists(index=index):
        client.indices.create(index=index, body=INDEX_MAPPING)
    _known_indices.add(index)
