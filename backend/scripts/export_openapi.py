"""Export deterministic OpenAPI schema to backend/docs/openapi.json."""

from __future__ import annotations

import json
import sys
from pathlib import Path

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from pi_telemetry_sink.api import create_app  # noqa: E402
from pi_telemetry_sink.config import OPENAPI_PATH  # noqa: E402


def main() -> None:
    app = create_app()
    schema = app.openapi()
    OPENAPI_PATH.parent.mkdir(parents=True, exist_ok=True)
    OPENAPI_PATH.write_text(json.dumps(schema, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    print(f"Exported OpenAPI schema ({len(schema.get('paths', {}))} routes) -> {OPENAPI_PATH.name}")


if __name__ == "__main__":
    main()
