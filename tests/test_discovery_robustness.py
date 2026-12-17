"""Discovery must never SILENTLY under-count tools.

A loaded/slow MCP server used to make `tools/list` time out mid-pagination; the client
returned the partial list and the scan treated it as complete — a 25-tool server could
look like a 2-tool one, producing an incomplete attack graph. These tests lock in the fix:
per-page retries, a truncation flag, and a discovery re-probe that recovers the full list."""
from mcploit.mcp.client import MCPClient
from mcploit import discovery
from mcploit.models import Transport


class FlakyTransport:
    """Errors on the first `fail_first` tools/list calls, then returns `n_tools` tools."""
    def __init__(self, fail_first, n_tools=25):
        self.fail_first = fail_first
        self.n_tools = n_tools
        self.calls = 0

    def request(self, msg):
        m, i = msg.get("method"), msg.get("id")
        if m == "initialize":
            return {"jsonrpc": "2.0", "id": i,
                    "result": {"protocolVersion": "2025-06-18", "capabilities": {}, "serverInfo": {"name": "x"}}}
        if m == "tools/list":
            self.calls += 1
            if self.calls <= self.fail_first:
                return {"jsonrpc": "2.0", "id": i, "error": {"code": -32000, "message": "busy"}}
            return {"jsonrpc": "2.0", "id": i,
                    "result": {"tools": [{"name": "tool%d" % k, "description": "", "inputSchema": {}}
                                         for k in range(self.n_tools)]}}
        return {"jsonrpc": "2.0", "id": i, "result": {}}

    def notify(self, msg):
        pass

    def close(self):
        pass


def test_transient_page_failure_is_retried_not_truncated(monkeypatch):
    monkeypatch.setattr("time.sleep", lambda *_: None)  # no real backoff wait in tests
    c = MCPClient(FlakyTransport(fail_first=2))
    c.initialize()
    tools = c.list_tools()
    assert len(tools) == 25 and c.enum_truncated is False  # per-page retry recovered the full list


def test_exhausted_page_retries_flag_truncation(monkeypatch):
    monkeypatch.setattr("time.sleep", lambda *_: None)
    c = MCPClient(FlakyTransport(fail_first=5))  # more failures than the 3 per-page retries
    c.initialize()
    tools = c.list_tools()
    # the partial result is FLAGGED as incomplete rather than silently returned as complete
    assert c.enum_truncated is True and len(tools) < 25


def test_discovery_reprobes_and_recovers_full_tool_list(monkeypatch):
    monkeypatch.setattr("time.sleep", lambda *_: None)
    # a heavily-loaded server: list_tools truncates the first time, but discovery re-probes
    ep = discovery._enumerate(MCPClient(FlakyTransport(fail_first=5)), "stdio:x", Transport.STDIO)
    assert len(ep.tools) == 25, "discovery must re-probe a truncated enumeration to the full 25 tools"


def test_healthy_server_not_slowed_by_retries(monkeypatch):
    monkeypatch.setattr("time.sleep", lambda *_: None)
    c = MCPClient(FlakyTransport(fail_first=0, n_tools=25))
    c.initialize()
    assert len(c.list_tools()) == 25 and c.enum_truncated is False  # no regression on a fast server
