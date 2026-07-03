import json
import re

_DRSUAPI_RE = re.compile(
    r'^\[(\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}\.\d+),\s+\d+\].*\(dcesrv_drsuapi_DsGetNCChanges\)'
)


def parse_samba_log_line(line: str, log_source: str) -> dict | None:
    stripped = line.strip()
    if stripped.startswith('{"timestamp"'):
        return _parse_json_auth(stripped, log_source)
    return _parse_drsuapi_text(stripped, log_source)


def _parse_json_auth(stripped: str, log_source: str) -> dict | None:
    try:
        data = json.loads(stripped)
    except json.JSONDecodeError:
        return None

    if data.get("type") != "Authentication":
        return None

    auth = data.get("Authentication", {})
    event_id = auth.get("eventId")

    if event_id == 4624:
        event_type = "auth_success"
        result = "success"
    elif event_id == 4625:
        event_type = "auth_failed"
        result = "failed"
    else:
        return None

    src_ip = _extract_ip(auth.get("remoteAddress", ""))
    dst_host = _extract_ip(auth.get("localAddress", ""))

    return {
        "timestamp": data.get("timestamp"),
        "event_type": event_type,
        "log_source": log_source,
        "user": auth.get("clientAccount"),
        "src_ip": src_ip,
        "dst_host": dst_host,
        "result": result,
        "raw_message": stripped,
        "metadata": {
            "event_id": event_id,
            "service": auth.get("serviceDescription"),
            "auth_type": auth.get("authDescription"),
            "domain": auth.get("clientDomain"),
            "password_type": auth.get("passwordType"),
            "logon_type": auth.get("logonType"),
        },
    }


def _parse_drsuapi_text(stripped: str, log_source: str) -> dict | None:
    if "dcesrv_drsuapi_DsGetNCChanges" not in stripped:
        return None
    m = _DRSUAPI_RE.match(stripped)
    if not m:
        return None
    ts = m.group(1).replace("/", "-").replace(" ", "T", 1) + "+0000"
    return {
        "timestamp": ts,
        "event_type": "dcsync_attempt",
        "log_source": log_source,
        "user": None,
        "src_ip": None,
        "dst_host": None,
        "result": "attempted",
        "raw_message": stripped,
        "metadata": {
            "event_id": None,
            "service": "DRSUAPI",
            "auth_type": None,
            "domain": None,
            "password_type": None,
            "logon_type": None,
        },
    }


def _extract_ip(addr: str) -> str | None:
    match = re.match(r"ipv[46]:([^:]+):\d+", addr)
    return match.group(1) if match else None
