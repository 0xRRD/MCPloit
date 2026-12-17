"""Protocol version is a SINGLE source of truth (mcp/versions.py), wired to every
pin site with no drift, and the HTTP transport carries a per-connection (settable) version header.
No behavior change: the default stays 2025-06-18 (byte-identical)."""
import mcploit.mcp as mcp_pkg
from mcploit import modules_auth, modules_authz, modules_extra
from mcploit.mcp import client as mcp_client
from mcploit.mcp import transport_http, versions
from mcploit.sources import wellknown


def test_versions_single_source_shape():
    assert versions.HANDSHAKE_VERSION == "2025-06-18"        # legacy-safe default (unchanged)
    assert versions.LATEST_VERSION == "2026-07-28"           # newest ratified (server/discover)
    assert versions.SUPPORTED_VERSIONS[0] == versions.LATEST_VERSION     # newest-first negotiation set
    assert versions.HANDSHAKE_VERSION in versions.SUPPORTED_VERSIONS
    # strictly descending by date string (newest-first, no dupes)
    assert list(versions.SUPPORTED_VERSIONS) == sorted(set(versions.SUPPORTED_VERSIONS), reverse=True)


def test_core_pins_alias_the_single_source():
    # the mcp/ core no longer holds its own literal — every PROTOCOL_VERSION is the one constant
    assert (mcp_pkg.PROTOCOL_VERSION == mcp_client.PROTOCOL_VERSION
            == transport_http.PROTOCOL_VERSION == versions.HANDSHAKE_VERSION)


def test_raw_probe_modules_import_single_source():
    # modules/sources that craft their OWN initialize probe pull the version from versions.py, not a literal
    for mod in (modules_auth, modules_authz, modules_extra, wellknown):
        assert getattr(mod, "HANDSHAKE_VERSION", None) == versions.HANDSHAKE_VERSION
    # and no stray "2025-06-18" literal remains in wellknown's module-level init template
    assert wellknown._INIT["params"]["protocolVersion"] == versions.HANDSHAKE_VERSION


def test_http_transport_version_is_per_connection():
    t = transport_http.HttpTransport("http://127.0.0.1:1/mcp")
    assert t.protocol_version == versions.HANDSHAKE_VERSION                      # default unchanged
    assert t._headers()["MCP-Protocol-Version"] == versions.HANDSHAKE_VERSION    # byte-identical header
    # bumping the per-connection version changes the emitted header
    t.protocol_version = versions.LATEST_VERSION
    assert t._headers()["MCP-Protocol-Version"] == versions.LATEST_VERSION
