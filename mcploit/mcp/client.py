"""MCP client: lifecycle + typed methods over a transport. Stdlib only.

Robustness: cursor-based pagination (tools/resources/prompts), protocol-version
capture, and hard caps on pages/items so a hostile server can't make enumeration
run forever.
"""
from __future__ import annotations

import threading
import time
import urllib.error

from .. import __version__
from ..models import ToolInfo
from . import transport_http, transport_sse, transport_stdio
from .versions import HANDSHAKE_VERSION, LATEST_VERSION, SUPPORTED_VERSIONS  # noqa: F401

PROTOCOL_VERSION = HANDSHAKE_VERSION   # back-compat alias -> single source in versions.py
MAX_PAGES = 50
MAX_ITEMS = 2000

# --- modern `server/discover` negotiation cache -------------------------------------
# Per-process {url -> verdict} so only the FIRST connect to a host probes the modern path; the
# other ~11 module connections in a scan reuse the verdict (else modern-first DOUBLES handshake
# round-trips for every legacy host). verdict = negotiated version str (modern) or False
# (legacy-only). Thread-safe: hunt --concurrency probes many hosts at once.
_DISCOVER_CACHE: dict = {}
_DISCOVER_LOCK = threading.Lock()
_DOWNGRADE = object()    # server rejected our version but offered a supported set -> retry once
_NOT_MODERN = object()   # DEFINITIVE not-modern (method-not-found / non-discover reply) -> cache legacy


def _cache_get(url):
    if not url:
        return None
    with _DISCOVER_LOCK:
        return _DISCOVER_CACHE.get(url)


def _cache_set(url, verdict):
    if not url:
        return
    with _DISCOVER_LOCK:
        _DISCOVER_CACHE[url] = verdict


def _extract_supported(err) -> list:
    """Pull a supported-versions list from a JSON-RPC error's `data` (lenient about the key name).
    Empty => not a recoverable version error (fall back to legacy)."""
    data = err.get("data") if isinstance(err, dict) else None
    if isinstance(data, dict):
        for k in ("supportedVersions", "supported", "supported_versions"):
            v = data.get(k)
            if isinstance(v, list) and v:
                return [str(x) for x in v]
    return []


def _looks_initialize_gone(exc) -> bool:
    """True when an `initialize` failure looks like 'this server REMOVED the handshake' (a modern
    2026-07-28 server) rather than an auth/connection error — the ONLY case where trying
    server/discover is warranted. This keeps the modern probe entirely OFF the legacy fleet: a
    legacy server whose initialize succeeds (or fails for auth/connection reasons) is never probed."""
    if isinstance(exc, urllib.error.HTTPError):
        return exc.code in (400, 404, 405, 501)   # bad-request(header) / not-found / not-allowed / not-impl
    if isinstance(exc, MCPError):
        err = exc.args[0] if exc.args else None
        code = err.get("code") if isinstance(err, dict) else None
        return code in (-32601, -32000)            # JSON-RPC method-not-found / server error re: the method
    return False


class MCPError(Exception):
    pass


class MCPClient:
    def __init__(self, transport):
        self.t = transport
        self._id = 0
        self.server_info: dict = {}
        self.capabilities: dict = {}
        self.instructions: str | None = None
        self.protocol_version: str | None = None
        self.enum_truncated = False   # set True when a list_* enumeration was cut short by an
                                      # error/timeout (list may be INCOMPLETE) — discovery re-probes.
        self.modern = False              # True once server/discover succeeded (2026-07-28, stateless)
        self.stateless = False           # True when no Mcp-Session-Id is in play (modern or sessionless)
        self.supported_versions: list = []
        self._server_supported: list = []   # a server's advertised set from an unsupported-version error

    def _request(self, method: str, params: dict | None = None) -> dict:
        self._id += 1
        resp = self.t.request({"jsonrpc": "2.0", "id": self._id, "method": method, "params": params or {}})
        if isinstance(resp, dict) and "error" in resp:
            raise MCPError(resp["error"])
        result = resp.get("result", {}) if isinstance(resp, dict) else {}
        # Tolerate non-conformant servers whose `result` is not a JSON object
        # (e.g. a bare string/list) — callers expect a dict and would otherwise crash.
        return result if isinstance(result, dict) else {}

    def initialize(self, capabilities=None, client_info=None) -> dict:
        """Dual-stack. The deployed fleet is ~99% handshake-era, so try the LEGACY
        `initialize` handshake FIRST: zero overhead, zero probe/timeout risk, and BYTE-IDENTICAL
        requests for every legacy server. Only when initialize reports the method is GONE (the
        modern 2026-07-28 spec removed the handshake) do we fall to the modern `server/discover`
        path. A host already known modern (cached) skips straight to discover, avoiding the now-dead
        initialize. HTTP only for the modern path; stdio/SSE are legacy-only. Contract unchanged."""
        http = getattr(self.t, "name", "") == "http"
        if http and isinstance(_cache_get(getattr(self.t, "url", None)), str):
            res = self._modern_discover(client_info)      # known-modern host -> discover, skip dead initialize
            if res is not None:
                return res
            if hasattr(self.t, "protocol_version"):
                self.t.protocol_version = HANDSHAKE_VERSION   # reset before the legacy fallthrough
        try:
            return self._legacy_initialize(capabilities, client_info)
        except Exception as exc:
            if http and _looks_initialize_gone(exc):
                res = self._modern_discover(client_info)
                if res is not None:
                    return res
            raise

    def _legacy_initialize(self, capabilities=None, client_info=None) -> dict:
        # client_info lets a caller advertise a specific clientInfo.name (e.g. "Cursor")
        # so the client-identity differential (exploit.baitswitch) can detect servers that
        # serve different tools per client. Defaults to MCPloit's own identity.
        res = self._request("initialize", {
            "protocolVersion": HANDSHAKE_VERSION,
            "capabilities": capabilities or {},
            "clientInfo": client_info or {"name": "MCPloit", "version": __version__},
        })
        self.server_info = res.get("serverInfo", {})
        self.capabilities = res.get("capabilities", {})
        self.instructions = res.get("instructions")
        self.protocol_version = res.get("protocolVersion")
        self.modern = False
        self.stateless = getattr(self.t, "session", None) is None
        try:
            self.t.notify({"jsonrpc": "2.0", "method": "notifications/initialized"})
        except Exception:
            pass
        return res

    def _modern_discover(self, client_info=None):
        """HTTP-only modern path (server/discover). Returns a legacy-shaped result dict on success,
        or None to signal 'stay on the handshake'. On success the negotiated version is cached so the
        next connect to this host goes straight to discover (skipping the now-known-dead initialize).
        We never cache a NON-modern verdict: legacy hosts are handled by initialize-first at no cost."""
        url = getattr(self.t, "url", None)
        cached = _cache_get(url)
        start = cached if isinstance(cached, str) else LATEST_VERSION
        outcome = self._discover_once(start, client_info)
        if outcome is _DOWNGRADE:                        # server offered a supported set -> retry once
            common = [v for v in SUPPORTED_VERSIONS if v in self._server_supported]
            outcome = self._discover_once(common[0], client_info) if common else _NOT_MODERN
        if isinstance(outcome, dict):
            _cache_set(url, self.protocol_version)       # remember modern -> skip initialize next time
            return outcome
        return None

    def _discover_once(self, version, client_info=None):
        """One server/discover attempt at `version`. -> result-dict | _DOWNGRADE | _NOT_MODERN | None."""
        if not hasattr(self.t, "protocol_version"):
            return _NOT_MODERN
        self.t.protocol_version = version                # header MUST match the body _meta version
        self._id += 1
        msg = {"jsonrpc": "2.0", "id": self._id, "method": "server/discover",
               "params": {"_meta": {
                   "io.modelcontextprotocol/protocolVersion": version,
                   "io.modelcontextprotocol/clientInfo": client_info or {"name": "MCPloit", "version": __version__},
                   "io.modelcontextprotocol/clientCapabilities": {}}}}
        try:
            resp = self.t.request(msg, tolerate_errors=True)
        except TypeError:
            return _NOT_MODERN                            # transport can't tolerate_errors -> not modern
        except Exception:
            return None                                  # transport/connection failure -> transient
        if not isinstance(resp, dict):
            return _NOT_MODERN
        result = resp.get("result")
        # Require a genuine DiscoverResult SIGNATURE (capabilities dict + supportedVersions list). A
        # LEGACY server that echoes an empty {"result": {}} for the unknown server/discover method must
        # NOT be mistaken for modern — that misdetection would skip the initialize handshake entirely.
        if (isinstance(result, dict) and isinstance(result.get("capabilities"), dict)
                and isinstance(result.get("supportedVersions"), list)):
            return self._apply_discover(result, version)
        supported = _extract_supported(resp.get("error"))
        if supported:
            self._server_supported = supported
            return _DOWNGRADE
        return _NOT_MODERN

    def _apply_discover(self, result, version):
        """Populate client state from a DiscoverResult (capabilities, NOT the tool list — callers still
        call tools/list) and return a legacy-shaped dict. NO notifications/initialized (handshake removed)."""
        meta = result.get("_meta") or {}
        self.server_info = meta.get("io.modelcontextprotocol/serverInfo") or result.get("serverInfo") or {}
        self.capabilities = result.get("capabilities") or {}
        self.instructions = result.get("instructions")
        self.supported_versions = result.get("supportedVersions") or [version]
        self.protocol_version = version
        self.t.protocol_version = version
        self.modern = True
        self.stateless = getattr(self.t, "session", None) is None
        return {"serverInfo": self.server_info, "capabilities": self.capabilities,
                "protocolVersion": self.protocol_version, "instructions": self.instructions}

    def _paginate(self, method: str, field: str) -> list:
        # Robust enumeration: retry a slow/loaded page a few times before giving up, and if a
        # page still fails, FLAG the result as truncated (incomplete) rather than silently
        # returning a partial list the caller would mistake for the full set. This is what stops
        # a heavily-loaded server from yielding e.g. "2 tools" for a 25-tool server.
        out, cursor, pages = [], None, 0
        self.enum_truncated = False
        while pages < MAX_PAGES and len(out) < MAX_ITEMS:
            res = None
            for attempt in range(3):
                try:
                    res = self._request(method, {"cursor": cursor} if cursor else {})
                    break
                except MCPError:
                    if attempt < 2:
                        time.sleep(0.4 * (attempt + 1))   # 0.4s, 0.8s backoff
            if res is None:
                self.enum_truncated = True   # a page failed after retries -> list is INCOMPLETE
                break
            items = res.get(field, []) if isinstance(res, dict) else []
            if isinstance(items, list):
                out.extend(items)
            cursor = res.get("nextCursor")
            pages += 1
            if not cursor:
                break
        return out[:MAX_ITEMS]

    def list_tools(self) -> list[ToolInfo]:
        out = []
        for t in self._paginate("tools/list", "tools"):
            if not isinstance(t, dict):
                continue  # tolerate servers that return malformed (non-object) tool entries

            def _d(key):
                v = t.get(key, {})
                return v if isinstance(v, dict) else {}
            out.append(ToolInfo(name=str(t.get("name", "") or ""),
                                description=str(t.get("description", "") or ""),
                                input_schema=_d("inputSchema"),
                                annotations=_d("annotations"),
                                title=str(t.get("title", "") or ""),
                                output_schema=_d("outputSchema"),
                                meta=_d("_meta")))
        return out

    def list_resources(self) -> list:
        return self._paginate("resources/list", "resources")

    def list_prompts(self) -> list:
        return self._paginate("prompts/list", "prompts")

    def read_resource(self, uri):
        try:
            return self._request("resources/read", {"uri": uri})
        except MCPError:
            return {}

    def get_prompt(self, name, arguments=None):
        try:
            return self._request("prompts/get", {"name": name, "arguments": arguments or {}})
        except MCPError:
            return {}

    def call_tool(self, name: str, arguments: dict | None = None) -> dict:
        """Invoke a tool. Used only by authorized canary PoCs — never on
        third-party servers in enumerate-only mode."""
        return self._request("tools/call", {"name": name, "arguments": arguments or {}})

    def close(self) -> None:
        try:
            self.t.close()
        except Exception:
            pass


def connect_stdio(command: list[str] | str, timeout: float = 10.0) -> MCPClient:
    if isinstance(command, str):
        command = transport_stdio.split_command(command)
    return MCPClient(transport_stdio.StdioTransport(command, timeout))


def connect_http(url: str, timeout: float = 10.0) -> MCPClient:
    return MCPClient(transport_http.HttpTransport(url, timeout))


def connect_sse(url: str, timeout: float = 10.0) -> MCPClient:
    return MCPClient(transport_sse.SseTransport(url, timeout))
