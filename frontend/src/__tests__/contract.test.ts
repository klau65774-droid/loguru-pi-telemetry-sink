import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";

interface OpenApiSpec {
  paths: Record<string, Record<string, unknown>>;
  components?: {
    schemas?: Record<string, unknown>;
  };
}

describe("Backend OpenAPI contract lock", () => {
  const openapiPath = resolve(process.cwd(), "../backend/docs/openapi.json");
  const spec = JSON.parse(readFileSync(openapiPath, "utf-8")) as OpenApiSpec;

  it("exposes all 8 locked API routes", () => {
    const routes = Object.keys(spec.paths).sort();
    expect(routes).toEqual([
      "/api/v1/benchmarks",
      "/api/v1/inspect/custom",
      "/api/v1/inspect/preset",
      "/api/v1/lab/simulate",
      "/api/v1/meta",
      "/api/v1/presets",
      "/api/v1/security/audit",
      "/health",
    ]);
  });

  it("includes required request/response schema models", () => {
    const schemas = Object.keys(spec.components?.schemas ?? {});
    for (const required of [
      "MetaResponse",
      "PresetListResponse",
      "InspectResponse",
      "CustomInspectRequest",
      "LabSimulateRequest",
      "LabSimulateResponse",
      "SecurityAuditRequest",
      "SecurityAuditResponse",
      "BenchmarksResponse",
    ]) {
      expect(schemas).toContain(required);
    }
  });
});


it("locks each verb and success schema and declares the actual error envelope", () => {
  const spec = JSON.parse(readFileSync(resolve(process.cwd(), "../backend/docs/openapi.json"), "utf-8"));
  const routes = [
    ["/health", "get", "HealthResponse"],
    ["/api/v1/meta", "get", "MetaResponse"],
    ["/api/v1/presets", "get", "PresetListResponse"],
    ["/api/v1/inspect/preset", "post", "InspectResponse"],
    ["/api/v1/inspect/custom", "post", "InspectResponse"],
    ["/api/v1/lab/simulate", "post", "LabSimulateResponse"],
    ["/api/v1/security/audit", "post", "SecurityAuditResponse"],
    ["/api/v1/benchmarks", "get", "BenchmarksResponse"],
  ];
  for (const [path, verb, schema] of routes) {
    expect(Object.keys(spec.paths[path])).toEqual([verb]);
    const { responses } = spec.paths[path][verb];
    for (const code of ["200", "400", "413", "422", "500", "503"]) {
      expect(responses[code].headers["X-Request-Id"].required).toBe(true);
      expect(responses[code].content["application/json"].schema.$ref).toBe(
        `#/components/schemas/${code === "200" ? schema : "ErrorEnvelope"}`
      );
    }
  }
});
