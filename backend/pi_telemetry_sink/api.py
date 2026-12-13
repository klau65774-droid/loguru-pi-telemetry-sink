"""FastAPI application with streaming body caps, strict RFC-8259 JSON admission, and X-Request-Id."""

from __future__ import annotations

import uuid
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.datastructures import Headers
from starlette.exceptions import HTTPException
from starlette.responses import Response
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from .api_models import (
    BenchmarksResponse,
    CustomInspectRequest,
    ErrorDetail,
    ErrorEnvelope,
    HealthResponse,
    InspectResponse,
    LabSimulateRequest,
    LabSimulateResponse,
    MetaResponse,
    PresetInspectRequest,
    PresetListResponse,
    SecurityAuditRequest,
    SecurityAuditResponse,
)
from .config import PiLogSettings
from .errors import TelemetryError
from .security import parse_strict_rfc8259_json
from .service import TelemetryWorkbenchService


def _error_json(status_code: int, code: str, message: str, request_id: str) -> JSONResponse:
    body = ErrorEnvelope(error=ErrorDetail(code=code, message=message, request_id=request_id)).model_dump()
    return JSONResponse(status_code=status_code, content=body, headers={"X-Request-Id": request_id})


class ContractCORS(CORSMiddleware):
    def preflight_response(self, request_headers: Headers) -> Response:
        response = super().preflight_response(request_headers)
        if response.status_code < 400:
            return response
        error = _error_json(400, "CORS_REJECTED", "Preflight denied", request_headers["x-request-id"])
        for name, value in response.headers.items():
            if name == "vary" or name.startswith("access-control-"):
                error.headers[name] = value
        return error


class StreamingBodyGuardMiddleware:
    """Bound the received bytes before invoking the framework's body parser."""

    def __init__(self, app: ASGIApp, *, settings: PiLogSettings) -> None:
        self._app = app
        self._settings = settings

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return

        headers = Headers(scope=scope)
        ids = headers.getlist("x-request-id")
        req_id = ids[0] if len(ids) == 1 else ""
        if not 0 < len(req_id) <= 128 or not all(33 <= ord(c) <= 126 for c in req_id):
            req_id = uuid.uuid4().hex
        scope.setdefault("state", {})["request_id"] = req_id
        scope["headers"] = [(k, v) for k, v in scope["headers"] if k.lower() != b"x-request-id"] + [
            (b"x-request-id", req_id.encode("ascii"))
        ]

        async def reject(status: int, code: str, detail: str) -> None:
            response = _error_json(status, code, detail, req_id)
            origin = headers.get("origin")
            if origin and origin in self._settings.cors_origins:
                response.headers["Access-Control-Allow-Origin"] = origin
                response.headers["Access-Control-Expose-Headers"] = "X-Request-Id"
                response.headers["Vary"] = "Origin"
            await response(scope, receive, send)

        cap = self._settings.max_request_bytes
        lengths = headers.getlist("content-length")
        declared = None
        if lengths:
            raw = lengths[0].strip(" \t")
            if len(lengths) != 1 or "transfer-encoding" in headers or not raw.isascii() or not raw.isdecimal():
                await reject(400, "INVALID_CONTENT_LENGTH", "Malformed Content-Length header")
                return
            digits = raw.lstrip("0") or "0"
            if len(digits) > len(str(cap)) or int(digits) > cap:
                await reject(413, "PAYLOAD_TOO_LARGE", f"Request exceeds {cap} byte cap")
                return
            declared = int(digits)

        body = bytearray()
        while True:
            event = await receive()
            if event["type"] == "http.disconnect":
                return
            if event["type"] != "http.request":
                await reject(400, "INVALID_REQUEST", "Malformed request stream")
                return
            chunk = event.get("body", b"")
            if len(body) + len(chunk) > cap:
                await reject(413, "PAYLOAD_TOO_LARGE", f"Request exceeds {cap} byte cap")
                return
            body.extend(chunk)
            if not event.get("more_body", False):
                break

        if declared is not None and declared != len(body):
            await reject(400, "INVALID_CONTENT_LENGTH", "Content-Length mismatch")
            return
        full_body = bytes(body)
        if full_body:
            try:
                parse_strict_rfc8259_json(full_body, max_bytes=cap)
            except TelemetryError as exc:
                await reject(exc.status_code, exc.code, str(exc))
                return

        delivered = False

        async def replay_receive() -> Message:
            nonlocal delivered
            if delivered:
                return await receive()
            delivered = True
            return {"type": "http.request", "body": full_body, "more_body": False}

        async def send_with_id(message: Message) -> None:
            if message["type"] == "http.response.start":
                message["headers"] = [(k, v) for k, v in message.get("headers", []) if k.lower() != b"x-request-id"] + [
                    (b"x-request-id", req_id.encode("ascii"))
                ]
            await send(message)

        await self._app(scope, replay_receive, send_with_id)


def _contract_responses() -> dict[int | str, dict[str, Any]]:
    headers = {"X-Request-Id": {"required": True, "schema": {"type": "string"}}}
    responses: dict[int | str, dict[str, Any]] = {200: {"headers": headers}}
    for status in (400, 413, 422, 500, 503):
        responses[status] = {"headers": headers, "model": ErrorEnvelope}
    return responses


def create_app(settings: PiLogSettings | None = None) -> FastAPI:
    """Create configured FastAPI application with locked 8-route contract."""
    cfg = settings or PiLogSettings.from_env()
    service = TelemetryWorkbenchService(cfg)

    app = FastAPI(
        responses=_contract_responses(),
        title="loguru-pi-telemetry-sink",
        version="0.1.0",
        description="Hardened Raspberry Pi 4B (4 GB RAM, Cortex-A72) embedded AI telemetry & SQLite WAL audit sink.",
    )
    app.state.service = service

    @app.exception_handler(HTTPException)
    async def _http_error_handler(request: Request, exc: HTTPException) -> JSONResponse:
        response = _error_json(
            exc.status_code, f"HTTP_{exc.status_code}", "Request cannot be served", request.state.request_id
        )
        if exc.headers and "Allow" in exc.headers:
            response.headers["Allow"] = exc.headers["Allow"]
        return response

    @app.exception_handler(TelemetryError)
    async def _telemetry_error_handler(request: Request, exc: TelemetryError) -> JSONResponse:
        req_id = getattr(request.state, "request_id", uuid.uuid4().hex)
        return _error_json(exc.status_code, exc.code, str(exc), req_id)

    @app.exception_handler(RequestValidationError)
    async def _validation_error_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
        req_id = getattr(request.state, "request_id", uuid.uuid4().hex)
        first = exc.errors()[0] if exc.errors() else {}
        loc = ".".join(str(part) for part in first.get("loc", ()))
        msg = f"Validation failed at {loc}: {first.get('msg', 'invalid input')}" if loc else "Invalid request payload"
        return _error_json(422, "REQUEST_VALIDATION_ERROR", msg, req_id)

    @app.exception_handler(Exception)
    async def _unhandled_error_handler(request: Request, exc: Exception) -> JSONResponse:
        req_id = getattr(request.state, "request_id", uuid.uuid4().hex)
        return _error_json(500, "INTERNAL_SERVER_ERROR", "Internal telemetry processing error", req_id)

    @app.get("/health", response_model=HealthResponse)
    def health() -> HealthResponse:
        return HealthResponse(status="ok")

    @app.get("/api/v1/meta", response_model=MetaResponse)
    def meta() -> MetaResponse:
        return service.get_meta()

    @app.get("/api/v1/presets", response_model=PresetListResponse)
    def presets() -> PresetListResponse:
        return service.list_presets()

    @app.post("/api/v1/inspect/preset", response_model=InspectResponse)
    def inspect_preset(body: PresetInspectRequest) -> InspectResponse:
        return service.inspect_preset(body.preset_id)

    @app.post("/api/v1/inspect/custom", response_model=InspectResponse)
    def inspect_custom(body: CustomInspectRequest) -> InspectResponse:
        return service.inspect_custom(body)

    @app.post("/api/v1/lab/simulate", response_model=LabSimulateResponse)
    def lab_simulate(body: LabSimulateRequest) -> LabSimulateResponse:
        return service.simulate_lab(body)

    @app.post("/api/v1/security/audit", response_model=SecurityAuditResponse)
    def security_audit(body: SecurityAuditRequest) -> SecurityAuditResponse:
        return service.audit_security(body)

    @app.get("/api/v1/benchmarks", response_model=BenchmarksResponse)
    def benchmarks() -> BenchmarksResponse:
        return service.get_benchmarks()

    app.add_middleware(
        ContractCORS,
        allow_origins=list(cfg.cors_origins),
        allow_credentials=False,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["Content-Type", "X-Request-Id"],
        expose_headers=["X-Request-Id"],
    )
    app.add_middleware(StreamingBodyGuardMiddleware, settings=cfg)
    return app


def get_service(app_instance: FastAPI) -> TelemetryWorkbenchService:
    svc: TelemetryWorkbenchService = app_instance.state.service
    return svc
