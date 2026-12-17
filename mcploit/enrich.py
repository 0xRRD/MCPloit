"""Optional offline LLM enrichment. No-op unless an LLM URL is provided; then it
asks a local Ollama-compatible endpoint to explain/remediate each finding. Never
required — degrades to a clean no-op so the core stays dependency-free + offline."""
from __future__ import annotations

import json
import urllib.request


def enrich(findings, llm_url=None, model="llama3", timeout=20):
    if not llm_url:
        return findings  # no-op (offline default)
    for f in findings:
        prompt = "Explain this MCP/agent security finding and give one remediation line:\n" + f.title
        try:
            body = json.dumps({"model": model, "prompt": prompt, "stream": False}).encode()
            req = urllib.request.Request(llm_url.rstrip("/") + "/api/generate", data=body,
                                         headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310
                resp = json.loads(r.read(5_000_000).decode("utf-8", "replace"))  # cap body
            note = resp.get("response", "").strip()
            if note:
                f.description = (f.description + "\n\n[LLM] " + note).strip()
        except Exception:
            pass  # enrichment is best-effort
    return findings
