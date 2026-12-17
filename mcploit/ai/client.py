"""BYO-key LLM egress for the AI-adaptive tier (stdlib only).

Self-contained so the engine/CLI path can reach it (the shipped _ai_call lives in webui.py
and is web-only). The key is used to build ONE upstream request and is never stored, cached,
or logged -- the same guarantee as webui._ai_call (webui.py:373-405). Providers and response
parsing mirror that function verbatim so behaviour is identical.

The LLM is only ever asked to PROPOSE (which oracle template / param / dialect) or to ANALYZE
already-confirmed findings. It never decides a verdict: ai/oracles.py and ai/safety.py do.
"""
from __future__ import annotations

import json
import os
import re
import sys
import urllib.request

from .. import audit
from ..llm_provider import is_loopback_url

_WARNED = set()


def _warn_once(key, msg):
    if key not in _WARNED:
        _WARNED.add(key)
        print(msg, file=sys.stderr)


def llm_call(provider, base, model, key, system, prompt, timeout=40, max_tokens=1200, allow_remote=False):
    """One stateless POST to the chosen provider. Returns plain text ("" on any error handled
    by the caller). `key` stays local to this call frame; nothing is persisted."""
    provider = (provider or "openai").strip().lower()
    sys_msg = system or "You are a senior AI/application security engineer."
    if provider == "fake":            # offline: real tests inject an ask() instead
        return ""
    if provider == "anthropic":
        url = (base or "https://api.anthropic.com").rstrip("/") + "/v1/messages"
        headers = {"x-api-key": key, "anthropic-version": "2023-06-01", "content-type": "application/json"}
        body = {"model": model or "claude-3-5-sonnet-latest", "max_tokens": max_tokens, "system": sys_msg,
                "messages": [{"role": "user", "content": prompt}]}
    elif provider in ("ollama", "local", "local / ollama"):
        url = (base or "http://localhost:11434").rstrip("/") + "/api/chat"
        headers = {"content-type": "application/json"}
        body = {"model": model or "llama3", "stream": False,
                "messages": [{"role": "system", "content": sys_msg}, {"role": "user", "content": prompt}]}
    elif provider in ("azure", "azure openai"):
        url = (base or "").rstrip("/") + "/openai/deployments/" + (model or "") + "/chat/completions?api-version=2024-06-01"
        headers = {"api-key": key, "content-type": "application/json"}
        body = {"max_tokens": max_tokens,
                "messages": [{"role": "system", "content": sys_msg}, {"role": "user", "content": prompt}]}
    else:
        url = (base or "https://api.openai.com").rstrip("/") + "/v1/chat/completions"
        headers = {"Authorization": "Bearer " + (key or ""), "content-type": "application/json"}
        body = {"model": model or "gpt-4o-mini", "max_tokens": max_tokens,
                "messages": [{"role": "system", "content": sys_msg}, {"role": "user", "content": prompt}]}
    if not allow_remote and not is_loopback_url(url):
        _warn_once("remote:" + provider,
                   "note: AI tier refuses non-loopback endpoint (%s) without --ai-allow-remote; sending "
                   "target metadata off-box can violate rules of engagement. Using the offline heuristic." % url)
        return ""
    audit.record({"command": "ai-llm-call", "provider": provider, "model": model or "", "endpoint": url})
    req = urllib.request.Request(url, data=json.dumps(body).encode(), headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as r:
        data = json.loads(r.read(5_000_000).decode())   # cap body from a hostile endpoint
    if provider == "anthropic":
        return "".join(b.get("text", "") for b in data.get("content", []) if isinstance(b, dict)).strip()
    if provider in ("ollama", "local", "local / ollama"):
        return ((data.get("message") or {}).get("content", "") or "").strip()
    return (((data.get("choices") or [{}])[0].get("message") or {}).get("content", "") or "").strip()


def make_ask(cfg):
    """Build an ask(system, prompt) -> str closure from a config dict. The key is captured in
    the closure only; it is never attached to any object, logged, or written to disk. Returns
    None when no model is configured (the tier then uses its offline heuristic)."""
    cfg = cfg or {}
    # env-var fallback (MCPLOIT_AI_KEY etc.) keeps the key out of argv / shell history.
    provider = cfg.get("ai_provider") or cfg.get("provider") or os.environ.get("MCPLOIT_AI_PROVIDER")
    key = cfg.get("ai_key") or cfg.get("key") or os.environ.get("MCPLOIT_AI_KEY")
    if not provider and not key:
        return None
    base = cfg.get("ai_base") or cfg.get("base") or os.environ.get("MCPLOIT_AI_BASE")
    model = cfg.get("ai_model") or cfg.get("model") or os.environ.get("MCPLOIT_AI_MODEL")
    timeout = cfg.get("ai_timeout") or cfg.get("timeout") or 40
    # Egress default-closed: a non-loopback endpoint is refused unless the operator opts in, mirroring
    # the semantic layer's llm_provider stance (sending target metadata off-box is an RoE decision).
    allow_remote = bool(cfg.get("ai_allow_remote") or cfg.get("allow_remote")
                        or os.environ.get("MCPLOIT_AI_ALLOW_REMOTE"))

    def ask(system, prompt):
        try:
            return llm_call(provider, base, model, key, system, prompt, timeout=timeout,
                            allow_remote=allow_remote)
        except Exception:
            return ""

    return ask


_JSON = re.compile(r"(\{.*\}|\[.*\])", re.S)


def parse_json(text):
    """Extract the first JSON object/array from model text (mirrors triage_ai._parse). Returns
    the parsed value or None. Deterministic; the text is never executed or trusted as control."""
    if not text:
        return None
    try:
        return json.loads(text)
    except Exception:
        pass
    m = _JSON.search(text)
    if not m:
        return None
    try:
        return json.loads(m.group(1))
    except Exception:
        return None
