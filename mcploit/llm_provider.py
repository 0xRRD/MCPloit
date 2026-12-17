"""Optional, sandboxed local-LLM provider for the semantic lead-generator (pure stdlib).

This file is the TRUST BOUNDARY for the optional LLM layer. Security posture:

  * EGRESS DEFAULT-CLOSED — a non-loopback ``base_url`` is refused unless ``allow_remote`` is set
    explicitly. Sending a target's metadata to a third-party API can violate rules of engagement.
  * CAPABILITY-LESS — text-in / text-out HTTP only; the model gets no tools and cannot act.
  * FAIL-CLOSED — any timeout / connection error / HTTP error / malformed reply makes ``classify()``
    return ``None`` => zero leads, and the scan never breaks.
  * The CALLER (``modules_metadata_spoof._semantic``) fences untrusted input and CAPS every lead at
    LOW / advisory, so even a fully-jailbroken model can never mint a finding of record. The fence
    lowers probability; the output cap is the actual guarantee.

Two wire dialects only (verified against official docs): Ollama-native (``/api/chat``, ``format``,
``options.temperature``) and OpenAI-compatible (``/v1/chat/completions``, ``response_format``,
top-level ``temperature``). The dialect is detected by probing ``GET {base}/api/tags``.
"""
from __future__ import annotations

import ipaddress
import json
import os
import socket
import sys
import urllib.error
import urllib.request
from urllib.parse import urlsplit


class LoopbackError(Exception):
    """Raised when a non-loopback endpoint is configured without explicit remote opt-in."""


def is_loopback_url(url, allow_unspecified: bool = True) -> bool:
    """True iff `url`'s host is the local machine. Literal IP -> is_loopback; DNS name -> resolve ALL
    addresses and require EVERY one to be loopback (fail-closed). Handles 0.0.0.0/::, IPv4-mapped
    IPv6, and IPv6 zone ids."""
    host = urlsplit(url).hostname if url else None
    if not host:
        return False
    host = host.rstrip(".")
    try:
        ip = ipaddress.ip_address(host.split("%")[0])
        if ip.is_loopback:
            return True
        mapped = getattr(ip, "ipv4_mapped", None)
        if mapped is not None and mapped.is_loopback:
            return True
        if ip.is_unspecified:          # 0.0.0.0 / :: — bind-all; connecting lands on the local host
            return allow_unspecified
        return False
    except ValueError:
        pass  # not an IP literal -> a name; resolve it
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        return False
    addrs = {info[4][0] for info in infos}
    if not addrs:
        return False
    for a in addrs:
        try:
            if not ipaddress.ip_address(a.split("%")[0]).is_loopback:
                return False
        except ValueError:
            return False
    return True


def extract_json(text):
    """Robustly pull a JSON object out of a model reply: direct parse -> strip ``` fences ->
    first balanced {...} (honoring strings/escapes). Returns a dict/list or None."""
    if not text:
        return None
    try:
        return json.loads(text)
    except Exception:
        pass
    t = text.strip()
    if t.startswith("```"):
        parts = t.split("```")
        if len(parts) >= 2:
            body = parts[1]
            if body.lstrip().lower().startswith("json"):
                body = body.lstrip()[4:]
            try:
                return json.loads(body.strip())
            except Exception:
                pass
    s = text
    start = s.find("{")
    while start != -1:
        depth, in_str, esc = 0, False, False
        for i in range(start, len(s)):
            c = s[i]
            if in_str:
                if esc:
                    esc = False
                elif c == "\\":
                    esc = True
                elif c == '"':
                    in_str = False
            else:
                if c == '"':
                    in_str = True
                elif c == "{":
                    depth += 1
                elif c == "}":
                    depth -= 1
                    if depth == 0:
                        try:
                            return json.loads(s[start:i + 1])
                        except Exception:
                            break
        start = s.find("{", start + 1)
    return None


class LLMProvider:
    """A minimal, sandboxed HTTP client for a LOCAL OpenAI-compatible or Ollama endpoint."""

    def __init__(self, base_url, model, api_key=None, timeout=20.0,
                 dialect="auto", allow_remote=False):
        self.base_url = (base_url or "").rstrip("/")
        self.model = model or "llama3.1"
        self.api_key = api_key
        self.timeout = float(timeout or 20.0)
        self.dialect = dialect or "auto"
        self.allow_remote = bool(allow_remote)
        self._warned = False
        if not self.base_url:
            raise LoopbackError("semantic provider: no base_url configured")
        if not self.allow_remote and not is_loopback_url(self.base_url):
            raise LoopbackError(
                "semantic provider refuses a non-loopback endpoint (%s) without --semantic-allow-remote; "
                "sending target metadata off-box can violate rules of engagement" % self.base_url)

    def _post(self, path, payload):
        data = json.dumps(payload).encode("utf-8")
        headers = {"Content-Type": "application/json",
                   "Authorization": "Bearer " + (self.api_key or "no-key")}
        req = urllib.request.Request(self.base_url + path, data=data, method="POST", headers=headers)
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            return json.loads(resp.read().decode("utf-8", "replace"))

    def _detect(self):
        if self.dialect in ("ollama", "openai"):
            return self.dialect
        try:
            req = urllib.request.Request(self.base_url + "/api/tags", method="GET")
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                if getattr(resp, "status", 200) == 200:
                    self.dialect = "ollama"
                    return "ollama"
        except Exception:
            pass
        self.dialect = "openai"
        return "openai"

    def classify(self, system, user):
        """Text-in -> parsed-JSON dict, or None (fail-closed; no exception escapes). Temperature 0
        and JSON-mode requested per dialect; the reply is always run through extract_json."""
        try:
            dialect = self._detect()
            if dialect == "ollama":
                payload = {"model": self.model, "stream": False,
                           "options": {"temperature": 0}, "format": "json",
                           "messages": [{"role": "system", "content": system},
                                        {"role": "user", "content": user}]}
                raw = self._post("/api/chat", payload)
                text = (((raw or {}).get("message") or {}).get("content")) or ""
            else:
                payload = {"model": self.model, "temperature": 0, "stream": False,
                           "response_format": {"type": "json_object"},
                           "messages": [{"role": "system", "content": system},
                                        {"role": "user", "content": user}]}
                raw = self._post("/v1/chat/completions", payload)
                choices = (raw or {}).get("choices") or []
                text = ""
                if choices and isinstance(choices[0], dict):
                    text = ((choices[0].get("message") or {}).get("content")) or ""
            return extract_json(text)
        except Exception as exc:
            if not self._warned:
                self._warned = True
                print("note: semantic provider unreachable/failed (%s); continuing without leads"
                      % type(exc).__name__, file=sys.stderr)
            return None


def from_options(options):
    """Build a provider from options / env, or None if the semantic layer is not enabled.

    Precedence: an injected provider object (``options['semantic_provider']``, for tests/programmatic
    use) -> explicit ``options['semantic']`` config -> env vars. Returns None when unconfigured, so
    the base tool stays inert and zero-dependency. A misconfig (e.g. a refused remote endpoint) emits
    a one-time note and returns None (fail-closed)."""
    options = options or {}
    inj = options.get("semantic_provider")
    if inj is not None:
        return inj
    cfg = options.get("semantic")
    if not cfg:
        return None
    if cfg is True:
        cfg = {}
    if not isinstance(cfg, dict):
        return None
    url = cfg.get("url") or os.environ.get("MCPLOIT_LLM_URL") or "http://localhost:11434"
    model = cfg.get("model") or os.environ.get("MCPLOIT_LLM_MODEL") or "llama3.1"
    key = cfg.get("api_key") or os.environ.get("MCPLOIT_LLM_KEY")
    timeout = cfg.get("timeout") or 20.0
    allow_remote = bool(cfg.get("allow_remote") or os.environ.get("MCPLOIT_LLM_ALLOW_REMOTE"))
    try:
        return LLMProvider(url, model, api_key=key, timeout=timeout, allow_remote=allow_remote)
    except LoopbackError as exc:
        print("warning: %s" % exc, file=sys.stderr)
        return None
