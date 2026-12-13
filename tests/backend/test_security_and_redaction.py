"""Tests for anti-pickle admission, strict RFC-8259 JSON, CRLF/ANSI firewall, replay fence, and 15-class redactor."""

from __future__ import annotations

import base64
import json
import pickle
import secrets

from pi_telemetry_sink.security import (
    SUPPORTED_REDACTION_CLASSES,
    ReplayFence,
    evaluate_payload_admission,
    redact_sensitive_text,
    sanitize_log_text,
)


def test_anti_pickle_and_strict_rfc8259_admission() -> None:
    raw_pickle = pickle.dumps({"k": "v"}, protocol=4)
    b64_pickle = base64.b64encode(raw_pickle).decode("ascii")
    urlsafe_pickle = base64.urlsafe_b64encode(raw_pickle).decode("ascii")

    for bad in (
        raw_pickle,
        b64_pickle,
        urlsafe_pickle,
        "!!python/object/apply:os.system ['id']",
        '{"x": NaN}',
        '{"x": Infinity}',
        '{"a": 1, "a": 2}',
        '{"a": 1} extra',
        b"\xff\xfe",
    ):
        report = evaluate_payload_admission(bad)
        assert report.accepted is False

    ok = evaluate_payload_admission('{"node":"pi4b","ok":true,"metrics":[1,2,3]}')
    assert ok.accepted is True
    assert ok.pickle_blocked is False
    assert ok.strict_json_valid is True


def test_log_injection_firewall_crlf_and_ansi() -> None:
    raw = "user=ok\r\n2026-12-13 | CRITICAL | fake=1\x1b[31mALERT\x1b[0m\x00"
    rep = sanitize_log_text(raw)
    assert rep.injection_detected is True
    assert rep.crlf_neutralized == 1
    assert rep.ansi_stripped == 2
    assert rep.control_chars_escaped == 1
    assert "\r" not in rep.sanitized_text
    assert "\n" not in rep.sanitized_text
    assert "\x1b" not in rep.sanitized_text


def test_replay_fence_ttl_and_eviction() -> None:
    fence = ReplayFence(capacity=2, ttl_seconds=60)
    ok1, _ = fence.check_and_record("k1", "d1", now=100.0)
    dup, _ = fence.check_and_record("k1", "d1", now=110.0)
    expired_ok, _ = fence.check_and_record("k1", "d1", now=170.0)
    assert ok1 is True
    assert dup is False
    assert expired_ok is True


def test_15_class_ood_redaction_100pct_recall_and_zero_benign_fpr() -> None:
    fragment = secrets.token_hex(16)
    basic = base64.b64encode(f"node:{fragment}".encode()).decode()
    pem = f"{'-' * 5}BEGIN RSA PRIVATE KEY{'-' * 5}\n{fragment}\n{'-' * 5}END RSA PRIVATE KEY{'-' * 5}"
    aws = "ASIA" + fragment[:16].upper()
    google = "AIzaSy" + fragment + "0"
    jwt_part = base64.urlsafe_b64encode(json.dumps({"id": fragment}).encode()).decode().rstrip("=")
    jwk = json.dumps({"kty": "oct", "k": fragment})
    cases = [
        ("WIFI_PSK_CREDENTIAL", f"wifi_psk={fragment}", fragment),
        ("MQTT_CREDENTIAL_URI", f"mqtts://node:{fragment}@broker.invalid/in", fragment),
        ("JWT_BEARER_TOKEN", f"Bearer {jwt_part}.{jwt_part}.{fragment}", fragment),
        ("BEARER_HEX_TOKEN", f"Bearer {fragment}", fragment),
        ("BASIC_AUTH_HEADER", f"Basic {basic}", basic),
        ("PEM_PRIVATE_KEY", pem, fragment),
        ("AWS_ACCESS_KEY_ID", aws, aws),
        ("GITHUB_PAT_TOKEN", "ghp_" + fragment, fragment),
        ("OPENAI_API_KEY", "sk-proj-" + fragment, fragment),
        ("ANTHROPIC_API_KEY", "sk-ant-api03-" + fragment, fragment),
        ("GOOGLE_API_KEY", google, google),
        ("SLACK_BOT_TOKEN", "-".join(["xoxb", str(10**6), str(10**7), fragment]), fragment),
        ("STRIPE_SECRET_KEY", "sk_live_" + fragment, fragment),
        ("PRIVATE_JWK_MATERIAL", jwk, fragment),
        ("GENERIC_SECRET_ASSIGNMENT", f"api_secret={fragment}", fragment),
    ]
    assert {c[0] for c in cases} == set(SUPPORTED_REDACTION_CLASSES)
    for cls_name, text, frag in cases:
        rep = redact_sensitive_text(text)
        assert cls_name in rep.categories_hit
        assert frag not in rep.redacted_text
        assert [(span.start, span.end) for span in rep.spans] == [(0, len(text))]
        after_break = sanitize_log_text("ok\r\n" + text)
        assert frag not in redact_sensitive_text(after_break.sanitized_text).redacted_text

    decoys = [
        "uuid=123e4567-e89b-12d3-a456-426614174000",
        "digest=9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
        "iso=2026-12-13T04:00:00Z",
        f"order_no={10**10 + secrets.randbelow(10**10)}",
        "Bearer responsibility for edge telemetry uptime.",
        "mqtt://broker.internal:1883/sensors",
    ]
    for d in decoys:
        assert redact_sensitive_text(d).total_redactions == 0


def test_encoded_and_decoded_admission_boundaries() -> None:
    for invalid in (
        r'"\ud800"',
        r'{"\udfff":0}',
        r'["\ud800"]',
        r'{"a":0,"\u0061":1}',
        "1e9999",
        "-Infinity",
        "4" * 5000,
        "[" * 5000 + "]" * 5000,
        '"\x00"',
        "{}\u00a0",
    ):
        assert not evaluate_payload_admission(invalid).accepted
    assert evaluate_payload_admission(r'{"ok":"\ud83d\ude00"}').accepted
    for protocol in range(pickle.HIGHEST_PROTOCOL + 1):
        raw = pickle.dumps({"label": bytes(range(256))}, protocol=protocol)
        for encode in (base64.b64encode, base64.urlsafe_b64encode):
            text = encode(raw).decode().rstrip("=")
            assert evaluate_payload_admission(json.dumps({"data": text})).pickle_blocked
    assert evaluate_payload_admission(json.dumps(["a.", "b.", "1."])).accepted
    wrapped = base64.encodebytes(pickle.dumps(list(range(128)))).decode()
    assert evaluate_payload_admission(json.dumps({"data": wrapped})).pickle_blocked
    tag = "!!python/object"
    for bad in (json.dumps(tag).encode(), r'"\u0021!python/object"'):
        assert evaluate_payload_admission(bad).pickle_blocked


def test_c1_control_and_partial_redaction_overlap() -> None:
    result = sanitize_log_text("\x85\x9b31m\x9dtitle\x9c")
    assert result.injection_detected and result.crlf_neutralized == 1
    assert all(ord(c) < 128 for c in result.sanitized_text)
    secret = secrets.token_hex(16)
    text = f"api_secret=prefix:Bearer {secret}"
    assert secret not in redact_sensitive_text(text).redacted_text


def test_replay_expiration_and_bounded_fifo() -> None:
    fence = ReplayFence(capacity=2, ttl_seconds=3)
    assert fence.check_and_record("a", "1", now=0)[0]
    assert fence.check_and_record("b", "2", now=1)[0]
    assert not fence.check_and_record("a", "3", now=2)[0]
    assert fence.check_and_record("a", "4", now=3)[0]
    assert fence.check_and_record("c", "5", now=3)[0]
    assert not fence.check_and_record("a", "6", now=3)[0]
    assert fence.check_and_record("b", "7", now=3)[0]
