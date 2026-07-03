from pathlib import Path

import pytest

from parser import parse_samba_log_line

BRUTE_FORCE_SAMPLE = Path(__file__).parent.parent.parent / "samples" / "log.samba.brute_force.sample"
DCSYNC_SAMPLE = Path(__file__).parent.parent.parent / "samples" / "log.samba.dcsync.sample"


def _lines_with(path: Path, keyword: str) -> list[str]:
    results = []
    with open(path, errors="replace") as f:
        for line in f:
            stripped = line.strip()
            if stripped.startswith('{"timestamp"') and keyword in stripped:
                results.append(line)
    return results


def test_parse_auth_failed():
    lines = _lines_with(BRUTE_FORCE_SAMPLE, "NT_STATUS_WRONG_PASSWORD")
    assert lines, "no auth_failed entries found in sample"
    event = parse_samba_log_line(lines[0], log_source="log.172.28.0.1")
    assert event is not None
    assert event["event_type"] == "auth_failed"
    assert event["result"] == "failed"
    assert event["user"] is not None
    assert event["src_ip"] == "172.28.0.1"
    assert event["dst_host"] == "172.28.0.10"
    assert event["log_source"] == "log.172.28.0.1"
    assert event["metadata"]["event_id"] == 4625


def test_parse_auth_success_jdoe():
    lines = _lines_with(BRUTE_FORCE_SAMPLE, "NT_STATUS_OK")
    jdoe_lines = [l for l in lines if '"clientAccount": "jdoe"' in l]
    assert jdoe_lines, "no auth_success entry for jdoe found in sample"
    event = parse_samba_log_line(jdoe_lines[0], log_source="log.172.28.0.1")
    assert event is not None
    assert event["event_type"] == "auth_success"
    assert event["result"] == "success"
    assert event["user"] == "jdoe"
    assert event["metadata"]["event_id"] == 4624


def test_non_json_line_returns_none():
    line = "[2026/07/02 17:57:09.447000,  3] ../../source3/smbd/smb2_sesssetup.c:147(smbd_smb2_request_error_ex)"
    assert parse_samba_log_line(line, "log.172.28.0.1") is None


def test_non_auth_type_returns_none():
    line = '  {"timestamp": "2026-07-02T17:57:09.000Z", "type": "Authorization", "Authorization": {}}'
    assert parse_samba_log_line(line, "log.172.28.0.1") is None


def test_unknown_event_id_returns_none():
    line = '  {"timestamp": "2026-07-02T17:57:09.000Z", "type": "Authentication", "Authentication": {"eventId": 9999, "status": "NT_STATUS_SOMETHING"}}'
    assert parse_samba_log_line(line, "log.172.28.0.1") is None


def test_ip_extracted_from_remote_address():
    lines = _lines_with(BRUTE_FORCE_SAMPLE, "NT_STATUS_WRONG_PASSWORD")
    event = parse_samba_log_line(lines[0], log_source="log.172.28.0.1")
    assert event["src_ip"] == "172.28.0.1"


def test_raw_message_preserved():
    lines = _lines_with(BRUTE_FORCE_SAMPLE, "NT_STATUS_WRONG_PASSWORD")
    event = parse_samba_log_line(lines[0], log_source="log.172.28.0.1")
    assert "NT_STATUS_WRONG_PASSWORD" in event["raw_message"]


def test_dcsync_dsgetncchanges_detected():
    line = "[2026/07/03 06:37:45.474311,  0] ../../source4/rpc_server/drsuapi/getncchanges.c:2900(dcesrv_drsuapi_DsGetNCChanges)"
    event = parse_samba_log_line(line, log_source="log.%m")
    assert event is not None
    assert event["event_type"] == "dcsync_attempt"
    assert event["result"] == "attempted"
    assert event["log_source"] == "log.%m"
    assert event["metadata"]["service"] == "DRSUAPI"


def test_dcsync_timestamp_converted():
    line = "[2026/07/03 06:37:45.474311,  0] ../../source4/rpc_server/drsuapi/getncchanges.c:2900(dcesrv_drsuapi_DsGetNCChanges)"
    event = parse_samba_log_line(line, log_source="log.%m")
    assert event["timestamp"] == "2026-07-03T06:37:45.474311+0000"


def test_dcsync_raw_message_preserved():
    line = "[2026/07/03 06:37:45.474311,  0] ../../source4/rpc_server/drsuapi/getncchanges.c:2900(dcesrv_drsuapi_DsGetNCChanges)"
    event = parse_samba_log_line(line, log_source="log.%m")
    assert "dcesrv_drsuapi_DsGetNCChanges" in event["raw_message"]


def test_dcsync_src_ip_is_none():
    line = "[2026/07/03 06:37:45.474311,  0] ../../source4/rpc_server/drsuapi/getncchanges.c:2900(dcesrv_drsuapi_DsGetNCChanges)"
    event = parse_samba_log_line(line, log_source="log.%m")
    assert event["src_ip"] is None


def test_dcsync_from_real_sample():
    with open(DCSYNC_SAMPLE, errors="replace") as f:
        lines = f.readlines()
    dcsync_lines = [l for l in lines if "dcesrv_drsuapi_DsGetNCChanges" in l]
    assert len(dcsync_lines) >= 1, "no DsGetNCChanges lines found in dcsync sample"
    event = parse_samba_log_line(dcsync_lines[0], log_source="log.%m")
    assert event is not None
    assert event["event_type"] == "dcsync_attempt"


def test_dcsync_auth_event_from_sample():
    lines = _lines_with(DCSYNC_SAMPLE, "DCE/RPC")
    assert lines, "no DCE/RPC auth event found in dcsync sample"
    event = parse_samba_log_line(lines[0], log_source="log.%m")
    assert event is not None
    assert event["event_type"] == "auth_success"
    assert event["metadata"]["service"] == "DCE/RPC"
    assert event["user"] == "administrator"


def test_dsbind_line_returns_none():
    line = "[2026/07/03 06:37:45.461365,  3] ../../source4/rpc_server/drsuapi/dcesrv_drsuapi.c:88(dcesrv_drsuapi_DsBind)"
    assert parse_samba_log_line(line, "log.%m") is None
