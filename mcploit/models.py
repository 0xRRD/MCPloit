"""Core data models (stdlib dataclasses — zero third-party deps)."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Transport(str, Enum):
    STDIO = "stdio"
    SSE = "sse"
    HTTP = "http"
    A2A = "a2a"


@dataclass
class Target:
    raw: str
    host: str | None = None
    port: int | None = None
    url: str | None = None
    authorized: bool = False
    transport: str | None = None      # "http" or "sse" once discovery has connected


@dataclass
class ToolInfo:
    name: str
    description: str = ""
    input_schema: dict = field(default_factory=dict)
    annotations: dict = field(default_factory=dict)   # MCP tool annotations (readOnlyHint/
                                                       # destructiveHint/idempotentHint/openWorldHint/
                                                       # title) — UNTRUSTED per spec; used by metadata.spoof
    title: str = ""                                    # UI display label (BaseMetadata.title); name is the id
    output_schema: dict = field(default_factory=dict)
    meta: dict = field(default_factory=dict)           # optional free-form _meta channel


@dataclass
class Endpoint:
    target: str
    transport: Transport = Transport.HTTP
    url: str | None = None
    tools: list = field(default_factory=list)
    capabilities: dict = field(default_factory=dict)
    instructions: str | None = None
    server_info: dict = field(default_factory=dict)
    unauthenticated: bool | None = None
    protocol_version: str | None = None              # negotiated MCP protocol version (for downgrade diff)
    modern: bool = False                             # True = enumerated via server/discover (2026-07-28+)
    stateless: bool = False                          # True = no Mcp-Session-Id (modern, or a sessionless HTTP server)
    prompts: list = field(default_factory=list)         # raw prompt dicts (name/description/arguments)
    resources: list = field(default_factory=list)       # raw resource dicts (uri/name/description/mimeType/annotations)
    resource_templates: list = field(default_factory=list)  # raw uriTemplate dicts


@dataclass
class Finding:
    id: str
    module: str
    title: str
    severity: Severity = Severity.INFO
    description: str = ""
    evidence: str = ""
    taxonomy: dict = field(default_factory=dict)
    remediation: str = ""
    detection: str = ""
    target: str = ""
    confirmation: str = "detected"   # detected | canary-confirmed
    confidence: str = "medium"       # low | medium | high
    impact: str = ""                 # what an attacker gains (business/technical)
    repro: list = field(default_factory=list)   # ordered reproduction steps
    refs: list = field(default_factory=list)     # CWE / OWASP / spec references
    # --- analyst verification / triage (manual checks + false-positive marking) ---
    verify_independence: str = ""    # out-of-band | second-identity | external | same-server | analyst-asserted
    triage_reason: str = ""          # required when confirmation == "false-positive"
    triage_by: str = ""              # operator label for a triage/verify action
    triage_at: str = ""              # ISO-8601 timestamp of the triage/verify action
    pre_confirmation: str = ""       # confirmation before a triage action, for exact "undo"
    phase: str = ""                  # kill-chain phase OVERRIDE (attackpath.PHASES) — set only when
                                     # a finding's phase differs from its module default (e.g. a module
                                     # that emits both exec AND destructive findings). Empty => use the
                                     # module's default phase. Generic: any module, any scan.


@dataclass
class ScanResult:
    target: str
    endpoints: list = field(default_factory=list)
    findings: list = field(default_factory=list)
    risk_score: float = 0.0
    engagement: dict = field(default_factory=dict)
    risk_factors: dict = field(default_factory=dict)
    started: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    finished: str | None = None


@dataclass
class DiscoveredTarget:
    """A candidate MCP server surfaced by an OSINT DiscoverySource (see base.py).

    Untrusted until confirmed: `authorized` is never set here — the scope-gated
    confirm stage decides. `raw_hit` MUST be secret-free (no API keys ever). `source`
    is the provider ('shodan'); `sources` accumulates all providers after dedupe.
    """
    raw: str
    host: str | None = None
    port: int | None = None
    url: str | None = None
    transport: Transport | None = None
    source: str = ""
    query: str = ""
    confidence: str = "medium"      # low | medium | high (source-strength weighting)
    raw_hit: dict = field(default_factory=dict)
    sources: list = field(default_factory=list)
    enriched: bool = False           # True = carries ACTIVE-source enrichment (e.g. wellknown).
                                     # Gates dedupe's metadata-merge so a pre-existing passive-
                                     # passive collision stays byte-identical (no confidence drift).

    def to_target(self, authorized: bool = False) -> "Target":
        """Bridge into the existing pipeline. authorized is decided by the caller
        ONLY after scope.contains() passes — never trusted from the source."""
        return Target(raw=self.url or self.raw, host=self.host, port=self.port,
                      url=self.url, authorized=authorized)


def to_dict(obj) -> dict:
    return asdict(obj)
