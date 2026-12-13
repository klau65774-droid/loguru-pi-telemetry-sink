import type {
  BenchmarksResponse,
  CustomInspectRequest,
  InspectResponse,
  LabSimulateRequest,
  LabSimulateResponse,
  MetaResponse,
  PresetListResponse,
  SecurityAuditRequest,
  SecurityAuditResponse,
} from "../types/api";

export class ApiClientError extends Error {
  readonly status: number;
  readonly code: string;
  readonly requestId: string;

  constructor(message: string, status: number, code: string, requestId: string) {
    super(message);
    this.name = "ApiClientError";
    this.status = status;
    this.code = code;
    this.requestId = requestId;
  }
}

async function requestJson<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, {
    ...init,
    headers: {
      "Content-Type": "application/json",
      ...(init?.headers ?? {}),
    },
  });
  const reqId = res.headers.get("X-Request-Id") ?? "";
  if (!res.ok) {
    let code = `HTTP_${res.status}`;
    let message = `Request failed (${res.status})`;
    try {
      const errBody = (await res.json()) as {
        error?: { code?: string; message?: string; request_id?: string };
      };
      if (errBody.error) {
        code = errBody.error.code ?? code;
        message = errBody.error.message ?? message;
      }
    } catch {
      // ignore non-JSON body
    }
    throw new ApiClientError(message, res.status, code, reqId);
  }
  return (await res.json()) as T;
}

export function fetchMeta(signal?: AbortSignal): Promise<MetaResponse> {
  return requestJson<MetaResponse>("/api/v1/meta", { signal });
}

export function fetchPresets(signal?: AbortSignal): Promise<PresetListResponse> {
  return requestJson<PresetListResponse>("/api/v1/presets", { signal });
}

export function inspectPreset(presetId: string, signal?: AbortSignal): Promise<InspectResponse> {
  return requestJson<InspectResponse>("/api/v1/inspect/preset", {
    method: "POST",
    body: JSON.stringify({ preset_id: presetId }),
    signal,
  });
}

export function inspectCustom(payload: CustomInspectRequest, signal?: AbortSignal): Promise<InspectResponse> {
  return requestJson<InspectResponse>("/api/v1/inspect/custom", {
    method: "POST",
    body: JSON.stringify(payload),
    signal,
  });
}

export function simulateLab(payload: LabSimulateRequest, signal?: AbortSignal): Promise<LabSimulateResponse> {
  return requestJson<LabSimulateResponse>("/api/v1/lab/simulate", {
    method: "POST",
    body: JSON.stringify(payload),
    signal,
  });
}

export function auditSecurity(payload: SecurityAuditRequest, signal?: AbortSignal): Promise<SecurityAuditResponse> {
  return requestJson<SecurityAuditResponse>("/api/v1/security/audit", {
    method: "POST",
    body: JSON.stringify(payload),
    signal,
  });
}

export function fetchBenchmarks(signal?: AbortSignal): Promise<BenchmarksResponse> {
  return requestJson<BenchmarksResponse>("/api/v1/benchmarks", { signal });
}
