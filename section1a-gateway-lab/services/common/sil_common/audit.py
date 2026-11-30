"""Structured audit events: one JSON object per line.

Rules for what goes in an event:
* who (subject id), what (action), which record (id only), outcome, and the
  gateway request id so one request can be followed across WAF, gateway and
  service logs;
* never field values: no names, phone numbers, national IDs or prompt text.

The same format is shipped to the SIEM (see section1b-appsec-siem/wazuh).
"""

from __future__ import annotations

import json
import os
import sys
from datetime import UTC, datetime
from typing import Any

SERVICE = os.environ.get("SERVICE_NAME", "unknown")
_LOG_FILE = os.environ.get("AUDIT_LOG_FILE")  # optional extra sink, e.g. a volume the SIEM reads


def audit(event: str, *, request_id: str | None, actor: str | None, outcome: str, **fields: Any) -> None:
    record = {
        "ts": datetime.now(UTC).isoformat(timespec="milliseconds"),
        "service": SERVICE,
        "event": event,
        "outcome": outcome,
        "actor": actor,
        "request_id": request_id,
        **fields,
    }
    line = json.dumps(record, separators=(",", ":"), default=str)
    print(line, file=sys.stdout, flush=True)
    if _LOG_FILE:
        with open(_LOG_FILE, "a", encoding="utf-8") as handle:
            handle.write(line + "\n")
