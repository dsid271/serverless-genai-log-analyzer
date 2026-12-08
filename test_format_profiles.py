import pytest
from fastapi.testclient import TestClient

from api.main import app
from processing.format_profiles import FormatNormalizer, get_normalizer


@pytest.fixture(scope="module")
def norm() -> FormatNormalizer:
    return get_normalizer()


def one(norm, log, profile):
    return norm.normalize_batch([log], profile)[0]


def test_generic_passthrough_is_unchanged(norm):
    log = {"timestamp": "2026-10-11T10:00:01Z", "severity": "ERROR", "source": "svc", "message": "boom", "x": 1}
    assert one(norm, log, "generic") == log


def test_generic_aliases_and_level_names(norm):
    out = one(norm, {"ts": 1700000000, "level": "fatal", "service": "api", "msg": "down"}, "generic")
    assert out["severity"] == "CRITICAL"
    assert out["source"] == "api"
    assert out["message"] == "down"
    assert out["timestamp"] == "2023-11-14T22:13:20Z"
    assert not {"ts", "level", "service", "msg"} & out.keys()


def test_trace_id_aliases_map_to_trace_id(norm):
    assert one(norm, {"message": "m", "traceId": "4bf92f35"}, "generic")["trace_id"] == "4bf92f35"
    otel = one(norm, {"body": "m", "traceId": "4bf92f35", "resource": {"service": {"name": "s"}}}, "acme_ai_platform")
    assert otel["trace_id"] == "4bf92f35" and "traceId" not in otel
    assert "trace_id" not in one(norm, {"message": "m"}, "generic")


def test_epoch_units_normalise_to_same_instant(norm):
    expected = "2023-11-14T22:13:20Z"
    for value in (1700000000, 1700000000000, 1700000000000000, 1700000000000000000, "1700000000"):
        assert one(norm, {"time": value}, "generic")["timestamp"] == expected


def test_siem_hec_envelope_with_object_and_string_event(norm):
    out = one(norm, {"time": 1700000000.5, "sourcetype": "orders", "event": {"level": "warn", "message": "slow"}}, "siem_hec")
    assert (out["severity"], out["source"], out["message"]) == ("WARNING", "orders", "slow")
    assert out["timestamp"] == "2023-11-14T22:13:20.500000Z"
    out = one(norm, {"time": 1700000000, "source": "edge", "event": "plain text line"}, "siem_hec")
    assert out["message"] == "plain text line" and "event" not in out


def test_acme_insight_custom_timestamp_format(norm):
    out = one(norm, {"_time": "2026-10-11 10:00:01,250", "log_level": "SEVERE", "svc": "billing", "msg": "x"}, "acme_insight")
    assert out["timestamp"] == "2026-10-11T10:00:01.250000Z"
    assert out["severity"] == "ERROR" and out["source"] == "billing"


def test_acme_ai_platform_otel_nested_fields_and_numeric_severity(norm):
    log = {
        "timeUnixNano": "1700000000000000000",
        "severityNumber": 17,
        "resource": {"attributes": {"service": {"name": "llm-gateway"}, "region": "r1"}},
        "body": {"prompt_tokens": 12},
    }
    out = one(norm, log, "acme_ai_platform")
    assert out["severity"] == "ERROR"
    assert out["source"] == "llm-gateway"
    assert out["message"] == '{"prompt_tokens": 12}'
    assert out["resource"]["attributes"] == {"region": "r1"}
    # The caller's record must not be mutated.
    assert log["resource"]["attributes"]["service"] == {"name": "llm-gateway"}


def test_default_severity_and_unparseable_timestamp(norm):
    out = one(norm, {"timestamp": "not a date", "service.name": "s", "body": "m"}, "acme_ai_platform")
    assert out["severity"] == "INFO"
    assert out["timestamp"] == "not a date"
    assert out["source"] == "s"


def test_unknown_profile_raises(norm):
    with pytest.raises(KeyError):
        norm.normalize_batch([{}], "nope")


def test_ingest_route_applies_profile_and_rejects_unknown(monkeypatch):
    monkeypatch.setenv("ENABLE_AUTH", "false")
    monkeypatch.setenv("ENABLED_DETECTORS", "")
    monkeypatch.setenv("ENABLED_ANALYZERS", "")
    monkeypatch.setenv("GEMINI_API_KEY", "")
    with TestClient(app) as client:
        ok = client.post("/ingest", json={
            "format": "acme_insight",
            "logs": [{"_time": 1700000000, "log_level": "ERR", "svc": "billing", "msg": "pool exhausted"}],
        })
        assert ok.status_code == 200, ok.text
        assert ok.json()["count"] == 1

        bad = client.post("/ingest", json={"format": "does_not_exist", "logs": [{"message": "x"}]})
        assert bad.status_code == 400
        assert "acme_insight" in bad.json()["detail"]


_OTLP = {"resourceLogs": [{
    "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "checkout"}},
                                {"key": "k8s.pod", "value": {"stringValue": "p-1"}}]},
    "scopeLogs": [{"scope": {"name": "app.http"}, "logRecords": [
        {"timeUnixNano": "1700000000000000000", "severityText": "", "severityNumber": 17,
         "body": {"stringValue": "upstream timeout"},
         "traceId": "4bf92f3577b34da6a3ce929d0e0e4736", "spanId": "00f067aa0ba902b7",
         "attributes": [{"key": "http.status_code", "value": {"intValue": "504"}},
                        {"key": "http.duration_ms", "value": {"doubleValue": 3012.5}},
                        {"key": "retry", "value": {"boolValue": True}}]},
        {"severityText": "INFO", "body": {"stringValue": "ok"}, "traceId": "0" * 32, "timeUnixNano": "0"},
    ]}],
}]}


def test_otlp_flatten_and_profile_mapping(norm):
    from processing.otlp import OtlpError, flatten_otlp_logs

    flat = flatten_otlp_logs(_OTLP)
    assert len(flat) == 2
    assert flat[0]["resource_service_name"] == "checkout" and flat[0]["http_status_code"] == 504
    assert flat[0]["http_duration_ms"] == 3012.5 and flat[0]["retry"] is True and flat[0]["span_id"]
    assert "traceId" not in flat[1] and "timeUnixNano" not in flat[1]   # zero values mean unset

    first, second = norm.normalize_batch(flat, "otlp")
    assert first["source"] == "checkout" and first["severity"] == "ERROR"   # from severityNumber 17
    assert first["message"] == "upstream timeout" and first["timestamp"] == "2023-11-14T22:13:20Z"
    assert first["trace_id"] == "4bf92f3577b34da6a3ce929d0e0e4736" and first["http_status_code"] == 504
    # Resource attributes apply to every record in the resource, so the second record is also "checkout".
    assert second["source"] == "checkout" and second["severity"] == "INFO" and "trace_id" not in second

    assert flatten_otlp_logs({}) == []
    for bad in ([], {"resourceLogs": "x"}, {"resourceLogs": [1]}):
        with pytest.raises(OtlpError):
            flatten_otlp_logs(bad)


def test_otlp_endpoint_accepts_json_and_gzip_and_rejects_others(monkeypatch):
    import gzip
    import json

    monkeypatch.setenv("ENABLE_AUTH", "false")
    monkeypatch.setenv("ENABLED_DETECTORS", "")
    monkeypatch.setenv("ENABLED_ANALYZERS", "")
    monkeypatch.setenv("GEMINI_API_KEY", "")
    body = json.dumps(_OTLP).encode()
    with TestClient(app) as client:
        plain = client.post("/v1/logs", content=body, headers={"content-type": "application/json"})
        assert plain.status_code == 200, plain.text
        assert plain.json() == {}
        zipped = client.post("/v1/logs", content=gzip.compress(body),
                             headers={"content-type": "application/json", "content-encoding": "gzip"})
        assert zipped.status_code == 200, zipped.text

        found = client.post("/query", json={"filters": {"trace_id": "4bf92f3577b34da6a3ce929d0e0e4736",
                                                        "http_status_code": 504}})
        assert found.json()["total"] >= 2

        assert client.post("/v1/logs", content=b"\x0a\x00",
                           headers={"content-type": "application/x-protobuf"}).status_code == 415
        assert client.post("/v1/logs", content=b"{nope", headers={"content-type": "application/json"}).status_code == 400
        assert client.post("/v1/logs", content=b"[]", headers={"content-type": "application/json"}).status_code == 400
        assert client.post("/v1/logs", content=b"junk", headers={
            "content-type": "application/json", "content-encoding": "gzip"}).status_code == 400
        assert client.post("/v1/logs", content=body, headers={
            "content-type": "application/json", "content-encoding": "br"}).status_code == 415


def test_spark_record_processor_normalizes_redacts_and_patterns(monkeypatch, tmp_path):
    import json

    monkeypatch.setenv("PII_LEARNED_DB", str(tmp_path / "learned.sqlite3"))
    from spark.transform import COLUMNS, RecordProcessor

    proc = RecordProcessor(format_profile="acme_insight")
    raw = json.dumps({"_time": 1700000000, "log_level": "ERR", "svc": "billing",
                      "msg": "card 4111 1111 1111 1111 declined after 350ms"}).encode()
    row = proc.process(raw, kafka_ts="ts")
    assert set(row) == set(COLUMNS)
    assert row["source"] == "billing" and row["severity"] == "ERROR" and row["is_error"] is True
    assert row["timestamp"].startswith("2023-11-14")
    assert "4111 1111 1111 1111" not in row["message"] and "4111" not in row["record"]
    assert row["contains_pii"] is True and row["redaction_mode"] == "rules-only"
    assert row["kafka_ts"] == "ts"

    again = proc.process(json.dumps({"_time": 1700000001, "log_level": "ERR", "svc": "billing",
                                     "msg": "card 4111 1111 1111 1111 declined after 12ms"}))
    assert again["pattern_id"] == row["pattern_id"] and "<n>ms" in again["pattern"]

    assert proc.process(b"not json") is None
    assert proc.process(b"[1, 2]") is None
    with pytest.raises(ValueError):
        RecordProcessor(format_profile="does_not_exist")


def test_actor_and_session_fields_map_from_generic_and_otlp(norm):
    agent = one(norm, {"message": "m", "agent_id": "agent-7", "sessionId": "s-1"}, "generic")
    assert (agent["actor_id"], agent["actor_type"], agent["session_id"]) == ("agent-7", "agent", "s-1")
    assert not {"agent_id", "sessionId"} & agent.keys()

    # An explicit actor_type wins over the type implied by the path; an unknown one is dropped.
    explicit = one(norm, {"message": "m", "agent_id": "svc-acct", "actor_type": " Service "}, "generic")
    assert explicit["actor_type"] == "service"
    junk = one(norm, {"message": "m", "actor_id": "x", "actor_type": "robot"}, "generic")
    assert junk["actor_id"] == "x" and "actor_type" not in junk

    otlp = one(norm, {"body": "m", "gen_ai_agent_id": "arn:aws:bedrock:us-east-1:1:agent/42",
                      "user_id": "u-9", "session_id": "sess-3", "gen_ai_conversation_id": "conv-1"}, "otlp")
    assert (otlp["actor_id"], otlp["actor_type"], otlp["session_id"]) == (
        "arn:aws:bedrock:us-east-1:1:agent/42", "agent", "sess-3")
    assert otlp["user_id"] == "u-9" and otlp["gen_ai_conversation_id"] == "conv-1"

    person = one(norm, {"body": "m", "enduser_id": "alice@example.com"}, "otlp")
    assert (person["actor_id"], person["actor_type"]) == ("alice@example.com", "human")

    assert not {"actor_id", "actor_type", "session_id", "action"} & one(norm, {"message": "m"}, "generic").keys()


def test_action_maps_tool_name_before_operation_name(norm):
    tool = one(norm, {"body": "m", "gen_ai_operation_name": "execute_tool", "gen_ai_tool_name": "send_email"}, "otlp")
    assert tool["action"] == "send_email" and tool["gen_ai_operation_name"] == "execute_tool"
    assert one(norm, {"body": "m", "gen_ai_operation_name": "chat"}, "otlp")["action"] == "chat"
    assert one(norm, {"message": "m", "tool_name": "search"}, "generic")["action"] == "search"


def test_actor_types_must_be_known(tmp_path):
    path = tmp_path / "p.yaml"
    path.write_text("profiles:\n  generic:\n    actor_types: {agent_id: robot}\n", encoding="utf-8")
    with pytest.raises(ValueError, match="actor_types"):
        FormatNormalizer(str(path))


def test_redaction_pseudonymizes_people_but_keeps_agent_and_service_ids(monkeypatch, tmp_path):
    monkeypatch.setenv("PII_LEARNED_DB", str(tmp_path / "learned.sqlite3"))
    from processing.redactor import LogRedactor

    red = LogRedactor(use_ner=False)
    human = red.redact_log({"message": "m", "actor_id": "alice@example.com", "actor_type": "human"})
    unknown = red.redact_log({"message": "m", "actor_id": "alice@example.com"})
    again = red.redact_log({"message": "m", "actor_id": "alice@example.com", "actor_type": "human"})
    assert human["actor_id"].startswith("anon_") and "alice" not in human["actor_id"]
    assert human["actor_id"] == unknown["actor_id"] == again["actor_id"]
    assert "actor_id" in human["pii_fields"] and human["contains_pii"] is True

    for kind in ("agent", "service"):
        out = red.redact_log({"message": "m", "actor_id": "agent-7", "actor_type": kind, "session_id": "s-1"})
        assert out["actor_id"] == "agent-7" and out["session_id"] == "s-1" and out["contains_pii"] is False

    assert "actor_id" not in red.redact_log({"message": "m"})


def test_spark_record_carries_actor_and_session(monkeypatch, tmp_path):
    import json

    monkeypatch.setenv("PII_LEARNED_DB", str(tmp_path / "learned.sqlite3"))
    from spark.transform import COLUMNS, RecordProcessor

    proc = RecordProcessor(format_profile="otlp")
    row = proc.process(json.dumps({"body": "tool call failed", "gen_ai_agent_id": "agent-7",
                                   "session_id": "sess-3", "severityText": "ERROR",
                                   "gen_ai_tool_name": "send_email"}))
    assert set(row) == set(COLUMNS)
    assert (row["actor_id"], row["actor_type"], row["session_id"], row["action"]) == (
        "agent-7", "agent", "sess-3", "send_email")
    plain = proc.process(json.dumps({"body": "hello"}))
    assert plain["actor_id"] is None and plain["actor_type"] is None and plain["session_id"] is None
    assert plain["action"] is None
