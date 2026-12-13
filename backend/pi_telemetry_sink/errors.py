"""Domain exception hierarchy for loguru-pi-telemetry-sink."""

from __future__ import annotations


class TelemetryError(Exception):
    """Base error for all hardened telemetry sink operations."""

    code: str = "TELEMETRY_ERROR"
    status_code: int = 400


class PayloadValidationError(TelemetryError):
    """Raised when strict RFC-8259 JSON, UTF-8, or size bounds fail."""

    code = "PAYLOAD_VALIDATION_ERROR"
    status_code = 422


class PickleDeserializationError(TelemetryError):
    """Raised when pickle binary/base64 or unsafe deserialization tags are detected."""

    code = "PICKLE_PAYLOAD_BLOCKED"
    status_code = 400


class RecordBudgetError(TelemetryError):
    """Raised when log record size, extra depth, or key count exceeds O(1) bounds."""

    code = "RECORD_BUDGET_EXCEEDED"
    status_code = 422


class ThermalSheddingError(TelemetryError):
    """Raised when non-critical telemetry is shed under thermal stress."""

    code = "THERMAL_SHEDDING_ACTIVE"
    status_code = 503


class MemoryBudgetExceededError(TelemetryError):
    """Raised when AI RAM allocation breaches the 3072 MB Pi 4B ceiling."""

    code = "MEMORY_BUDGET_EXCEEDED"
    status_code = 503


class ProvenanceError(TelemetryError):
    """Raised when upstream baseline or benchmark provenance fails verification."""

    code = "PROVENANCE_VERIFICATION_FAILED"
    status_code = 503
