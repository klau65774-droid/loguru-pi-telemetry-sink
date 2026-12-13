"""API contract, transport security guards, and OpenAPI schema parity tests."""

from __future__ import annotations

import asyncio
import json
import secrets

import pytest
from fastapi.testclient import TestClient
from pi_telemetry_sink.api import create_app
from pi_telemetry_sink.config import OPENAPI_PATH, PiLogSettings
from starlette.types import Message, Scope


def test_openapi_schema_matches_locked_file_byte_exact() -> None:
    app = create_app()
    expected = json.dumps(app.openapi(), indent=2, sort_keys=True) + "\n"
    assert OPENAPI_PATH.read_bytes() == expected.encode()
    for route in app.openapi()["paths"].values():
        for operation in route.values():
            for code, response in operation["responses"].items():
                assert "X-Request-Id" in response["headers"]
                if int(code) >= 400:
                    assert response["content"]["application/json"]["schema"]["$ref"].endswith("/ErrorEnvelope")


def test_all_eight_routes_and_request_id_envelope() -> None:
    client = TestClient(create_app())

    r_health = client.get("/health")
    assert r_health.status_code == 200
    assert r_health.json() == {"status": "ok"}
    assert "X-Request-Id" in r_health.headers

    r_meta = client.get("/api/v1/meta")
    assert r_meta.status_code == 200
    assert r_meta.json()["upstream_file_count"] == 282
    assert len(r_meta.json()["redaction_classes"]) == 15

    r_presets = client.get("/api/v1/presets")
    assert r_presets.status_code == 200
    presets = r_presets.json()["presets"]
    assert len(presets) == 8

    r_inspect = client.post("/api/v1/inspect/preset", json={"preset_id": presets[1]["preset_id"]})
    assert r_inspect.status_code == 200
    assert r_inspect.json()["upstream"]["status"] == "VULNERABLE"
    assert r_inspect.json()["guard"]["crlf_neutralized"] >= 1

    r_custom = client.post(
        "/api/v1/inspect/custom",
        json={
            "level": "WARNING",
            "message": "probe\r\nforged",
            "extra_json": '{"imu_z": NaN}',
            "ram_used_mb": 1800,
            "cpu_temp_c": 62.0,
        },
    )
    assert r_custom.status_code == 200
    assert r_custom.json()["upstream"]["emitted_non_rfc8259_nan"] is True
    assert r_custom.json()["guard"]["non_finite_floats_sanitized"] == 1

    r_lab = client.post(
        "/api/v1/lab/simulate",
        json={"stress": {"events_per_step": 40}, "wal_ledger": {"committed_records": 64, "batch_size": 16}},
    )
    assert r_lab.status_code == 200
    assert r_lab.json()["wal_ledger"]["recovery_rate_pct"] == 100.0

    r_sec = client.post(
        "/api/v1/security/audit",
        json={
            "payload_text": '{"ok": true}',
            "log_text": "line1\nforged\x1b[31m",
            "idempotency_key": "audit-key-1",
            "record_replay": True,
        },
    )
    assert r_sec.status_code == 200
    assert r_sec.json()["admission_accepted"] is True
    assert r_sec.json()["replay_accepted"] is True

    r_sec_replay = client.post(
        "/api/v1/security/audit",
        json={
            "payload_text": '{"ok": true}',
            "log_text": "clean",
            "idempotency_key": "audit-key-1",
            "record_replay": True,
        },
    )
    assert r_sec_replay.status_code == 200
    assert r_sec_replay.json()["replay_accepted"] is False

    r_bench = client.get("/api/v1/benchmarks")
    assert r_bench.status_code == 200
    assert r_bench.json()["all_ci_gates_passed"] is True
    assert len(r_bench.json()["ci_gates"]) == 10
    for response in (r_health, r_meta, r_presets, r_inspect, r_custom, r_lab, r_sec, r_sec_replay, r_bench):
        assert response.headers["X-Request-Id"]


def test_body_size_cap_and_strict_json_rejection() -> None:
    tiny_app = create_app(PiLogSettings(max_request_bytes=1024))
    client = TestClient(tiny_app)

    big = client.post("/api/v1/security/audit", json={"log_text": "A" * 2048})
    assert big.status_code == 413
    assert big.json()["error"]["code"] == "PAYLOAD_TOO_LARGE"
    assert "X-Request-Id" in big.headers

    bad_json = client.post(
        "/api/v1/security/audit",
        content=b'{"log_text": "x", "num": NaN}',
        headers={"Content-Type": "application/json"},
    )
    assert bad_json.status_code == 422
    assert bad_json.json()["error"]["code"] == "PAYLOAD_VALIDATION_ERROR"
    assert "X-Request-Id" in bad_json.headers

    assert bad_json.json()["error"]["request_id"] == bad_json.headers["X-Request-Id"]


def test_streaming_guard_before_framework() -> None:
    app = create_app(PiLogSettings(max_request_bytes=16))

    async def request(headers: list[tuple[bytes, bytes]], chunks: list[bytes], method: str = "POST") -> int:
        scope: Scope = {
            "type": "http",
            "method": method,
            "path": "/api/v1/security/audit",
            "query_string": b"",
            "headers": headers + [(b"x-request-id", b"\xff")],
            "http_version": "1.1",
        }
        out: list[Message] = []

        async def receive() -> Message:
            chunk = chunks.pop(0)
            return {"type": "http.request", "body": chunk, "more_body": bool(chunks)}

        async def send(event: Message) -> None:
            out.append(event)

        await app(scope, receive, send)
        request_id = dict(out[0]["headers"])[b"x-request-id"].decode("ascii")
        assert request_id
        if out[0]["status"] >= 400:
            assert json.loads(out[1]["body"])["error"]["request_id"] == request_id
        return int(out[0]["status"])

    for method in ("GET", "POST", "DELETE"):
        stream = [b" " * 16, b"x", b"unread"]
        assert asyncio.run(request([], stream, method)) == 413
        assert stream == [b"unread"]
    length = b"content-length"
    for headers in (
        [(length, b"+2")],
        [(length, b"1_0")],
        [(length, b"2"), (length, b"2")],
        [(length, b"2"), (b"transfer-encoding", b"chunked")],
        [(length, b"1")],
    ):
        assert asyncio.run(request(headers, [b"{}"])) == 400
    assert asyncio.run(request([(length, b"16"), (b"content-type", b"application/json")], [b" " * 14, b"{}"])) == 200


def test_error_envelopes_and_preflight(monkeypatch: pytest.MonkeyPatch) -> None:
    app = create_app()
    client = TestClient(app, raise_server_exceptions=False)
    headers = {"Origin": PiLogSettings().cors_origins[0], "Access-Control-Request-Method": "POST"}
    allowed = client.options("/api/v1/security/audit", headers=headers)
    assert allowed.status_code == 200 and allowed.headers["X-Request-Id"]
    assert allowed.headers["access-control-allow-origin"] == headers["Origin"]

    def fail() -> None:
        raise RuntimeError("internal diagnostic")

    monkeypatch.setattr(app.state.service, "get_meta", fail)
    for response, status in (
        (client.get("/absent"), 404),
        (client.get("/api/v1/security/audit"), 405),
        (client.post("/api/v1/inspect/custom", json={}), 422),
        (client.get("/api/v1/meta"), 500),
        (client.options("/health", headers={**headers, "Origin": "https://untrusted.invalid"}), 400),
    ):
        assert response.status_code == status
        assert set(response.json()["error"]) == {"request_id", "code", "message"}
        assert response.headers["X-Request-Id"] == response.json()["error"]["request_id"]
        assert "internal diagnostic" not in response.text


def test_custom_extra_probe_does_not_bypass_validation_or_echo_host_paths() -> None:
    client = TestClient(create_app())
    path = "/api/v1/inspect/custom"
    body = {"level": "INFO", "message": "ok"}
    for invalid in (r'{"m":NaN,"m":1}', r'{"m":NaN,"b":"\ud800"}', '{"v":Infinity} tail', '{"v":1e9999}'):
        assert client.post(path, json={**body, "extra_json": invalid}).status_code == 422
    result = client.post(path, json=body).json()
    file = json.loads(result["upstream"]["logged_output"])["record"]["file"]
    assert file["path"] == file["name"]
    fragment = secrets.token_hex(16)
    extra = json.dumps({"nested": [{"wifi_psk": fragment}, {"d": fragment, "kty": "EC"}]})
    response = client.post(path, json={**body, "extra_json": extra})
    assert fragment not in response.text
    assert response.json()["upstream"]["plaintext_secret_leaked"]
    assert response.json()["guard"]["total_redactions"] == 2
    for invalid_body in (r'{"level":"INFO","message":"\ud800"}', '{"v":' + "9" * 5000 + "}"):
        assert client.post(path, content=invalid_body).status_code == 422


def test_audit_preserves_offsets_without_echoing_plaintext_or_poisoning_replay() -> None:
    client = TestClient(create_app())
    fragment = secrets.token_hex(16)
    body = {
        "log_text": f"log\nwifi_psk={fragment}",
        "idempotency_key": secrets.token_hex(8),
        "record_replay": True,
    }
    path = "/api/v1/security/audit"
    bad = client.post(path, json={**body, "payload_text": "[NaN]"})
    assert bad.status_code == 200 and not bad.json()["admission_accepted"]
    response = client.post(path, json=body)
    assert response.status_code == 200 and response.json()["replay_accepted"]
    assert fragment not in response.text
    span = response.json()["spans"][0]
    masked = response.json()["sanitized_log_text"][span["start"] : span["end"]]
    assert masked and set(masked) == {"*"}


def test_configured_but_invalid_manifest_is_unavailable() -> None:
    app = create_app(PiLogSettings(sealed_dir="."))
    response = TestClient(app).get("/api/v1/benchmarks")
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "PROVENANCE_VERIFICATION_FAILED"
    assert response.headers["X-Request-Id"] == response.json()["error"]["request_id"]
