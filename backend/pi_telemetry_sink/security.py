"""Anti-pickle admission, strict RFC-8259 JSON, log-injection firewall, replay fence, and 15-class OOD redactor."""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import math
import pickletools
import re
import time
from collections import OrderedDict
from collections.abc import Iterator
from dataclasses import dataclass
from threading import Lock
from typing import Any

from .errors import PayloadValidationError, PickleDeserializationError

SUPPORTED_REDACTION_CLASSES: tuple[str, ...] = (
    "WIFI_PSK_CREDENTIAL",
    "MQTT_CREDENTIAL_URI",
    "JWT_BEARER_TOKEN",
    "BEARER_HEX_TOKEN",
    "BASIC_AUTH_HEADER",
    "PEM_PRIVATE_KEY",
    "AWS_ACCESS_KEY_ID",
    "GITHUB_PAT_TOKEN",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "GOOGLE_API_KEY",
    "SLACK_BOT_TOKEN",
    "STRIPE_SECRET_KEY",
    "PRIVATE_JWK_MATERIAL",
    "GENERIC_SECRET_ASSIGNMENT",
)

_PICKLE_PROTO_HEADERS: tuple[bytes, ...] = (b"\x80\x02", b"\x80\x03", b"\x80\x04", b"\x80\x05")
_B64_CANDIDATE_RE = re.compile(r"[A-Za-z0-9+/_-]{3,}+={0,2}")
_UNSAFE_YAML_TAG_RE = re.compile(r"(?:!!|tag:yaml\.org,2002:)python/|__reduce__|cos\nsystem", re.IGNORECASE)
_CONTROL_ASCII_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")
_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")
_JSON_WHITESPACE = " \t\r\n"

# Log-injection firewall patterns (ANSI CSI/OSC/single-char ESC, CRLF/Unicode line breaks)
_ANSI_ESCAPE_RE = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])")
_LINE_BREAK_RE = re.compile(r"\r\n|\r|\n|\u2028|\u2029|\x0b|\x0c|\x85")
_OTHER_CTRL_RE = re.compile(r"[\x00-\x09\x0e-\x1f\x7f-\x9f\ud800-\udfff]")

_ESCAPED_CONTROL = re.compile(r"\\(?:[rn]|x[0189][0-9a-f]|x7f|u(?:202[89]|00(?:0[bc]|85)))")
_PEM_BOUNDARY = re.compile(("-" * 5) + r"(BEGIN|END) ([A-Z0-9 ]{0,48}PRIVATE KEY)" + ("-" * 5))
_BROKER_SCHEME = re.compile(r"(?a:\b)(?:mqtts?|amqps?|rediss?|https?)://", re.IGNORECASE)
_URI_AUTHORITY = re.compile(r"[^/?#\s\"'<>]*")
_URI_TAIL = re.compile(r"[^\s\"'<>]*")
_JSON_STRING = r'"(?:[^"\\\r\n]++|\\[^\r\n])*+"'
_LOG_STRING_PATTERN = r'"(?:[^"\\\r\n]++|\\[^\r\n])*+(?:"|\\?(?=[\r\n]|\Z))'
_JWK_TOKEN = re.compile(rf"({_JSON_STRING})[ \t\r\n]*+:[ \t\r\n]*+({_JSON_STRING})|[{{}}\[\]]|{_LOG_STRING_PATTERN}")
_JWK_FIELDS = {
    "oct": {"k"},
    "RSA": {"d", "p", "q", "dp", "dq", "qi"},
    "EC": {"d"},
    "OKP": {"d"},
}
_WIFI_VALUE = r"""(?:"(?:[^"\\\r\n]|\\[^\r\n]){4,}+"|'(?:[^'\\\r\n]|\\[^\r\n]){4,}+'|[^\s,;}"']{6,}+)"""
_GENERIC_VALUE_REGEX = r"""(?:"(?:[^"\\\r\n]|\\[^\r\n]){6,}+"|'(?:[^'\\\r\n]|\\[^\r\n]){6,}+'|[^\s,;}"']{8,}+)"""

_WIFI_NAMES = ("wifi_psk", "wpa_passphrase", "psk", "ssid_password", "fallback_psk")
_SECRET_NAMES = (
    "edge_secret",
    "api_secret",
    "client_secret",
    "access_token",
    "refresh_token",
    "device_password",
    "db_password",
    "signing_key",
    "master_secret",
)


def credential_fields(obj: dict[str, Any]) -> dict[str, str]:
    """Classify structured values while keys and JWK sibling context are still available."""
    kty = obj.get("kty")
    private = _JWK_FIELDS.get(kty, set()) if isinstance(kty, str) else set()
    fields: dict[str, str] = {}
    for key in obj:
        name = sanitize_log_text(str(key)).sanitized_text.casefold()
        if name in _WIFI_NAMES:
            fields[key] = "WIFI_PSK_CREDENTIAL"
        elif name in _SECRET_NAMES:
            fields[key] = "GENERIC_SECRET_ASSIGNMENT"
        elif key in private:
            fields[key] = "PRIVATE_JWK_MATERIAL"
    return fields


_REDACTION_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "JWT_BEARER_TOKEN",
        re.compile(
            r"(?a:\b)Bearer\s++eyJ[A-Za-z0-9_-]{6,}+\.eyJ[A-Za-z0-9_-]{6,}+\.[A-Za-z0-9_-]{8,}+",
            re.IGNORECASE,
        ),
    ),
    (
        "BASIC_AUTH_HEADER",
        re.compile(r"(?a:\b)Basic\s++[A-Za-z0-9+/]{8,}+={0,2}+(?![A-Za-z0-9+/=])", re.IGNORECASE),
    ),
    (
        "BEARER_HEX_TOKEN",
        re.compile(
            r"(?a:\b)Bearer\s++(?:[0-9a-f]{24,}+|(?=[A-Za-z0-9._~+/=-]*[0-9])[A-Za-z0-9._~+/=-]{16,}+)(?![A-Za-z0-9._~+/=-])",
            re.IGNORECASE,
        ),
    ),
    ("ANTHROPIC_API_KEY", re.compile(r"(?a:\b)sk-ant-[A-Za-z0-9_-]{16,}+")),
    ("OPENAI_API_KEY", re.compile(r"(?a:\b)sk-(?!ant-)(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}+")),
    (
        "GITHUB_PAT_TOKEN",
        re.compile(
            r"(?a:\b)(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}+|github_pat_[A-Za-z0-9_]{24,}+)(?![A-Za-z0-9_])"
        ),
    ),
    ("AWS_ACCESS_KEY_ID", re.compile(r"(?a:\b)(?:AKIA|ASIA)[0-9A-Z]{16}(?a:\b)")),
    ("GOOGLE_API_KEY", re.compile(r"(?a:\b)AIza[0-9A-Za-z_-]{35}(?![A-Za-z0-9_-])")),
    ("SLACK_BOT_TOKEN", re.compile(r"(?a:\b)xox[baprs]-[0-9]{6,}+-[0-9]{6,}+-[A-Za-z0-9]{10,}+(?a:\b)")),
    ("STRIPE_SECRET_KEY", re.compile(r"(?a:\b)sk_(?:live|test)_[0-9A-Za-z]{16,}+(?a:\b)")),
    (
        "WIFI_PSK_CREDENTIAL",
        re.compile(
            rf"""(?<![A-Za-z0-9_])"?(?:{"|".join(_WIFI_NAMES)})"?\s*+[:=]\s*+{_WIFI_VALUE}""",
            re.IGNORECASE,
        ),
    ),
    (
        "GENERIC_SECRET_ASSIGNMENT",
        re.compile(
            rf"""(?<![A-Za-z0-9_])"?(?:{"|".join(_SECRET_NAMES)})"?\s*+[:=]\s*+{_GENERIC_VALUE_REGEX}""",
            re.IGNORECASE,
        ),
    ),
)


@dataclass(frozen=True)
class RedactionSpan:
    """Single character span masked by the 15-class redactor."""

    category: str
    start: int
    end: int
    replacement: str


@dataclass(frozen=True)
class RedactionReport:
    """Aggregate redaction output with full-span provenance."""

    redacted_text: str
    total_redactions: int
    categories_hit: tuple[str, ...]
    spans: tuple[RedactionSpan, ...]


@dataclass(frozen=True)
class LogSanitizationReport:
    """Result of neutralizing CRLF, ANSI escapes, and C0/C1 control sequences."""

    sanitized_text: str
    crlf_neutralized: int
    ansi_stripped: int
    control_chars_escaped: int
    injection_detected: bool


@dataclass(frozen=True)
class PayloadGateReport:
    """Admission report for anti-pickle & strict RFC-8259 JSON verification."""

    accepted: bool
    pickle_blocked: bool
    strict_json_valid: bool
    reason: str


def _is_pickle_stream(raw: bytes) -> bool:
    if len(raw) >= 2 and raw[:2] in _PICKLE_PROTO_HEADERS:
        return True
    try:
        # Inspect opcodes only. Never construct objects from the stream.
        dangerous = False
        valid_start = False
        for op, _, pos in pickletools.genops(raw):
            if pos == 0:
                valid_start = not op.stack_before and bool(op.stack_after)
            if op.name in {"GLOBAL", "REDUCE", "STACK_GLOBAL", "INST", "OBJ", "PROTO"}:
                dangerous = True
            if op.name == "STOP":
                return dangerous or (valid_start and pos is not None and pos > 0 and pos == len(raw) - 1)
    except Exception:
        return False
    return False


def assert_no_pickle_payload(raw: bytes | str) -> None:
    """Reject raw pickle streams, base64-wrapped pickles, and unsafe YAML tags."""
    raw_bytes = raw.encode("utf-8", errors="surrogatepass") if isinstance(raw, str) else raw
    text = raw_bytes.decode("latin-1")
    if _UNSAFE_YAML_TAG_RE.search(text):
        raise PickleDeserializationError("Unsafe serialization tag blocked")

    if _is_pickle_stream(raw_bytes):
        raise PickleDeserializationError("Binary pickle stream rejected")

    if "\n" in text or "\r" in text:
        compact = "".join(text.split())
        if _B64_CANDIDATE_RE.fullmatch(compact):
            text = compact
    for match in _B64_CANDIDATE_RE.finditer(text):
        token = match.group(0)
        padded = token + ("=" * (-len(token) % 4))
        try:
            decoded = base64.b64decode(padded, altchars=b"-_", validate=True)
        except (binascii.Error, ValueError):
            continue
        if _is_pickle_stream(decoded):
            raise PickleDeserializationError("Encoded pickle stream rejected")


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, val in pairs:
        if key in obj:
            raise PayloadValidationError("Duplicate JSON key rejected")
        obj[key] = val
    return obj


def _reject_invalid_constant(token: str) -> Any:
    raise PayloadValidationError(f"Non-RFC-8259 JSON constant rejected: {token}")


def _validate_depth_and_keys(value: Any, *, max_depth: int, max_keys: int, probe: bool) -> None:
    key_count = 0
    stack: list[tuple[Any, int]] = [(value, 1)]
    while stack:
        node, depth = stack.pop()
        if isinstance(node, (dict, list)) and depth > max_depth:
            raise PayloadValidationError(f"JSON nesting depth exceeds {max_depth}")
        if isinstance(node, dict):
            key_count += len(node)
            if key_count > max_keys:
                raise PayloadValidationError(f"JSON key count exceeds {max_keys}")
            for key, child in node.items():
                stack.extend(((key, depth + 1), (child, depth + 1)))
        elif isinstance(node, list):
            stack.extend((child, depth + 1) for child in node)
        elif isinstance(node, float) and not probe and not math.isfinite(node):
            raise PayloadValidationError("Non-finite float rejected")
        elif isinstance(node, str):
            if _SURROGATE_RE.search(node):
                raise PayloadValidationError("Lone UTF-16 surrogate rejected")
            assert_no_pickle_payload(node)


def parse_strict_rfc8259_json(
    raw: bytes | str,
    *,
    max_bytes: int = 262144,
    max_depth: int = 32,
    max_keys: int = 1024,
) -> Any:
    """Parse strict RFC-8259 JSON rejecting NaN, Infinity, duplicate keys, and pickle bytes."""
    return _parse_json(raw, max_bytes=max_bytes, max_depth=max_depth, max_keys=max_keys, probe=False)


def parse_inspector_extra(raw: str) -> Any:
    """Permit explicit non-finite demo literals only inside the inspector's extra string."""
    return _parse_json(raw, max_bytes=32768, max_depth=64, max_keys=512, probe=True)


def _finite_float(value: str) -> float:
    number = float(value)
    if not math.isfinite(number):
        raise PayloadValidationError("Non-finite float rejected")
    return number


def _parse_json(raw: bytes | str, *, max_bytes: int, max_depth: int, max_keys: int, probe: bool) -> Any:
    if isinstance(raw, bytes):
        if len(raw) > max_bytes:
            raise PayloadValidationError(f"Payload exceeds {max_bytes} byte limit")
        assert_no_pickle_payload(raw)
        try:
            text = raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise PayloadValidationError("Payload must be valid UTF-8") from exc
    else:
        raw_bytes = raw.encode("utf-8", errors="surrogatepass")
        if len(raw_bytes) > max_bytes:
            raise PayloadValidationError(f"Payload exceeds {max_bytes} byte limit")
        if _SURROGATE_RE.search(raw):
            raise PayloadValidationError("Lone UTF-16 surrogate rejected")
        assert_no_pickle_payload(raw_bytes)
        text = raw

    if _CONTROL_ASCII_RE.search(text):
        raise PayloadValidationError("Unescaped ASCII control characters rejected")

    stripped = text.lstrip(_JSON_WHITESPACE)
    if not stripped:
        raise PayloadValidationError("Empty JSON payload")

    decoder = json.JSONDecoder(
        object_pairs_hook=_reject_duplicate_keys,
        parse_constant=float if probe else _reject_invalid_constant,
        parse_float=_finite_float,
    )
    try:
        parsed, idx = decoder.raw_decode(stripped)
    except PayloadValidationError:
        raise
    except json.JSONDecodeError as exc:
        raise PayloadValidationError(f"Invalid RFC-8259 JSON: {exc.msg}") from exc
    except (ValueError, OverflowError, RecursionError) as exc:
        raise PayloadValidationError("JSON number or nesting limit exceeded") from exc

    if stripped[idx:].strip(_JSON_WHITESPACE):
        raise PayloadValidationError("Trailing bytes after JSON document")

    _validate_depth_and_keys(parsed, max_depth=max_depth, max_keys=max_keys, probe=probe)
    return parsed


def sanitize_log_text(text: str) -> LogSanitizationReport:
    """Neutralize ANSI escape sequences, CRLF log-forging breaks, and C0/C1 controls."""
    ansi_count = 0

    def _strip_ansi(_m: re.Match[str]) -> str:
        nonlocal ansi_count
        ansi_count += 1
        return ""

    without_ansi = _ANSI_ESCAPE_RE.sub(_strip_ansi, text)

    crlf_count = 0

    def _escape_break(m: re.Match[str]) -> str:
        nonlocal crlf_count
        crlf_count += 1
        seq = m.group(0)
        if seq == "\r\n":
            return "\\r\\n"
        if seq == "\r":
            return "\\r"
        if seq == "\n":
            return "\\n"
        return f"\\u{ord(seq):04x}"

    without_breaks = _LINE_BREAK_RE.sub(_escape_break, without_ansi)

    ctrl_count = 0

    def _escape_ctrl(m: re.Match[str]) -> str:
        nonlocal ctrl_count
        ctrl_count += 1
        return f"\\x{ord(m.group(0)):02x}"

    clean = _OTHER_CTRL_RE.sub(_escape_ctrl, without_breaks)
    return LogSanitizationReport(
        sanitized_text=clean,
        crlf_neutralized=crlf_count,
        ansi_stripped=ansi_count,
        control_chars_escaped=ctrl_count,
        injection_detected=(crlf_count > 0 or ansi_count > 0 or ctrl_count > 0),
    )


def _iter_pem_spans(text: str) -> Iterator[tuple[int, int]]:
    pos = 0
    missing_end: set[str] = set()
    while True:
        begin_match = _PEM_BOUNDARY.search(text, pos)
        if begin_match is None:
            return
        if begin_match.group(1) != "BEGIN":
            pos = begin_match.end()
            continue
        key_type = begin_match.group(2)
        end_marker = ("-" * 5) + f"END {key_type}" + ("-" * 5)
        if key_type in missing_end:
            pos = begin_match.end()
            continue
        end_idx = text.find(end_marker, begin_match.end())
        if end_idx == -1:
            missing_end.add(key_type)
            pos = begin_match.end()
            continue
        span_end = end_idx + len(end_marker)
        yield (begin_match.start(), span_end)
        pos = span_end


def _iter_uri_credential_spans(text: str) -> Iterator[tuple[int, int]]:
    covered = 0
    for scheme in _BROKER_SCHEME.finditer(text):
        if scheme.start() < covered:
            continue
        auth_start = scheme.end()
        auth_match = _URI_AUTHORITY.match(text, auth_start)
        assert auth_match is not None
        authority = auth_match.group(0)
        at_pos = authority.rfind("@")
        if at_pos <= 0:
            continue
        userinfo = authority[:at_pos]
        if ":" not in userinfo:
            continue
        tail_match = _URI_TAIL.match(text, auth_match.end())
        assert tail_match is not None
        covered = tail_match.end()
        yield (scheme.start(), covered)


def _iter_jwk_spans(text: str) -> Iterator[tuple[int, int]]:
    stack: list[list[Any]] = []
    for tok in _JWK_TOKEN.finditer(text):
        raw = tok.group(0)
        if raw == "{":
            stack.append([tok.start(), None, False, set()])
        elif raw == "}":
            if stack:
                start, kty, has_private, keys = stack.pop()
                if has_private or (kty in _JWK_FIELDS and bool(keys & _JWK_FIELDS[kty])):
                    yield (start, tok.end())
        elif tok.group(1) is not None and stack:
            try:
                key_name = json.loads(tok.group(1))
                val_str = json.loads(tok.group(2))
            except ValueError:
                continue
            frame = stack[-1]
            keys_set: set[str] = frame[3]
            keys_set.add(str(key_name))
            if key_name == "kty" and isinstance(val_str, str):
                frame[1] = val_str
            elif key_name in {"d", "p", "q", "dp", "dq", "qi", "k"} and isinstance(val_str, str) and len(val_str) >= 8:
                if frame[1] in _JWK_FIELDS and key_name in _JWK_FIELDS[str(frame[1])]:
                    frame[2] = True


def redact_sensitive_text(text: str) -> RedactionReport:
    """Mask all 15 OOD credential/PII classes with deterministic full-span provenance."""
    raw_spans: list[tuple[int, int, str]] = []

    for start, end in _iter_pem_spans(text):
        raw_spans.append((start, end, "PEM_PRIVATE_KEY"))
    for start, end in _iter_uri_credential_spans(text):
        raw_spans.append((start, end, "MQTT_CREDENTIAL_URI"))
    for start, end in _iter_jwk_spans(text):
        raw_spans.append((start, end, "PRIVATE_JWK_MATERIAL"))

    for category, pattern in _REDACTION_RULES:
        for match in pattern.finditer(text):
            raw_spans.append((match.start(), match.end(), category))

    # Escaped line/control separators must not join the next token to a word character.
    # Keep offsets identical to the sanitized preview, including multi-byte characters.
    if "\\" in text:
        separated = _ESCAPED_CONTROL.sub(lambda m: " " * len(m[0]), text)
        if separated != text:
            raw_spans.extend((s.start, s.end, s.category) for s in redact_sensitive_text(separated).spans)

    if not raw_spans:
        return RedactionReport(
            redacted_text=text,
            total_redactions=0,
            categories_hit=(),
            spans=(),
        )

    # Sort earliest start first, longest span first to resolve overlaps deterministically
    raw_spans.sort(key=lambda item: (item[0], -(item[1] - item[0])))
    selected: list[RedactionSpan] = []
    cursor = 0
    for start, end, category in raw_spans:
        if start < cursor:
            if end > cursor:
                previous = selected[-1]
                selected[-1] = RedactionSpan(previous.category, previous.start, end, previous.replacement)
                cursor = end
            continue
        selected.append(
            RedactionSpan(
                category=category,
                start=start,
                end=end,
                replacement=f"[REDACTED:{category}]",
            )
        )
        cursor = end

    out_parts: list[str] = []
    last = 0
    for span in selected:
        out_parts.append(text[last : span.start])
        out_parts.append(span.replacement)
        last = span.end
    out_parts.append(text[last:])

    categories = tuple(dict.fromkeys(span.category for span in selected))
    return RedactionReport(
        redacted_text="".join(out_parts),
        total_redactions=len(selected),
        categories_hit=categories,
        spans=tuple(selected),
    )


def masked_preview(sanitized: str, report: RedactionReport) -> str:
    """Mask credentials without changing offsets in the sanitized audit preview."""
    if not report.spans:
        return sanitized
    chars = list(sanitized)
    for span in report.spans:
        chars[span.start : span.end] = "*" * (span.end - span.start)
    return "".join(chars)


def evaluate_payload_admission(raw: bytes | str, *, max_bytes: int = 262144) -> PayloadGateReport:
    """Run anti-pickle + strict RFC-8259 JSON admission gate without raising."""
    try:
        parse_strict_rfc8259_json(raw, max_bytes=max_bytes)
    except PickleDeserializationError as exc:
        return PayloadGateReport(
            accepted=False,
            pickle_blocked=True,
            strict_json_valid=False,
            reason=str(exc),
        )
    except PayloadValidationError as exc:
        return PayloadGateReport(
            accepted=False,
            pickle_blocked=False,
            strict_json_valid=False,
            reason=str(exc),
        )
    return PayloadGateReport(
        accepted=True,
        pickle_blocked=False,
        strict_json_valid=True,
        reason="Strict RFC-8259 JSON admitted",
    )


class ReplayFence:
    """Thread-safe O(1) TTL replay fence for audit_sandbox idempotency keys."""

    def __init__(self, *, capacity: int = 1024, ttl_seconds: int = 300) -> None:
        self._capacity = max(1, capacity)
        self._ttl_seconds = max(1, ttl_seconds)
        self._entries: OrderedDict[str, tuple[float, str]] = OrderedDict()
        self._lock = Lock()

    def check_and_record(self, key: str, payload_digest: str, *, now: float | None = None) -> tuple[bool, str]:
        """Return (accepted, reason). Duplicate unexpired keys are rejected as replays."""
        normalized = hashlib.sha256(key.encode("utf-8")).hexdigest()
        with self._lock:
            ts = time.monotonic() if now is None else now
            # Fixed TTL preserves insertion order. Expire on lookup or oldest eviction.
            entry = self._entries.get(normalized)
            if entry is not None and entry[0] > ts:
                return False, "Idempotency key replay blocked within TTL window"
            self._entries.pop(normalized, None)
            if len(self._entries) >= self._capacity:
                self._entries.popitem(last=False)
            self._entries[normalized] = (ts + self._ttl_seconds, payload_digest)
            return True, "Fresh idempotency key recorded"
