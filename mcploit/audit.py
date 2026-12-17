"""Append-only audit log for authorized-testing provenance (stdlib)."""
from __future__ import annotations

import json
import os
import time

_LOG = os.path.expanduser("~/.mcploit/audit.log")


def record(entry: dict) -> dict:
    entry = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), **entry}
    try:
        os.makedirs(os.path.dirname(_LOG), exist_ok=True)
        with open(_LOG, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry) + "\n")
    except Exception:
        pass
    return entry
