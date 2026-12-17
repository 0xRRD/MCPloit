"""Component model (PyRIT-inspired): Module / Converter / Scorer + registry.

Modules are versioned plugins. A Converter transforms a payload; a Scorer judges
whether an attack succeeded (e.g., did a canary surface). Memory is per-run state.
This mirrors the proven AI-red-team architecture so the community can extend it.
"""
from __future__ import annotations

import abc
from dataclasses import dataclass, field

from .models import Endpoint, Finding, Target


@dataclass
class Context:
    target: Target
    endpoint: Endpoint | None = None
    scope: object | None = None
    options: dict = field(default_factory=dict)
    memory: dict = field(default_factory=dict)


class Module(abc.ABC):
    name: str = "module"
    description: str = ""
    taxonomy: dict = {}
    detection: str = ""
    severity: str = "info"
    requires_active: bool = False   # True = needs the active proxy / live manipulation
    requires_exploit: bool = False  # True = fires non-destructive exploit payloads; only runs with --exploit
    requires_ai_exploit: bool = False  # True = AI-adaptive tier; only with --ai-exploit on an authorized target
    safe: bool = True               # False = ships only as a documented stub

    @abc.abstractmethod
    def run(self, ctx: Context) -> list[Finding]:
        ...


class Converter(abc.ABC):
    @abc.abstractmethod
    def convert(self, payload: str) -> str:
        ...


class Scorer(abc.ABC):
    @abc.abstractmethod
    def score(self, text: str) -> float:
        ...


class CanaryScorer(Scorer):
    """Success = a benign canary marker appears in the target's output."""

    def __init__(self, canary: str):
        self.canary = canary

    def score(self, text: str) -> float:
        return 1.0 if self.canary in (text or "") else 0.0


_REGISTRY: dict[str, Module] = {}


def register(cls):
    """Class decorator: instantiate and register a module by its `name`."""
    inst = cls()
    _REGISTRY[inst.name] = inst
    return cls


def all_modules() -> list[Module]:
    return list(_REGISTRY.values())


def get_module(name: str) -> Module | None:
    return _REGISTRY.get(name)


# ---------------------------------------------------------------------------
# Discovery sources (OSINT). A DiscoverySource FINDS candidate MCP servers by
# querying a third-party API/index (Shodan, the MCP Registry, crt.sh, ...). It is
# the collect half of a strict collect/evaluate split: a source emits candidate
# DiscoveredTargets and NEVER a Finding or a risk_score. Mirrors Module/register
# so the community extends discovery exactly as it extends exploitation.
#
# PASSIVE vs ACTIVE is the load-bearing safety split:
#   passive=True  -> collect() sends NO packet to the discovered host (pure OSINT).
#   external=True -> collect() hits a 3rd-party API, not the target (Nmap-NSE tag).
# The active handshake of a discovered host stays behind the scope gate in the
# runner/engine, never in a source.
# ---------------------------------------------------------------------------
@dataclass
class SourceContext:
    query: str | None = None
    limit: int = 100
    session: object | None = None   # sources.session.SourceSession
    keys: object | None = None      # sources.keys.KeyStore
    scope: object | None = None
    options: dict = field(default_factory=dict)
    memory: dict = field(default_factory=dict)


class DiscoverySource(abc.ABC):
    name: str = "source"
    description: str = ""
    passive: bool = True            # True = never sends a packet to the discovered host
    external: bool = True           # True = queries a 3rd-party API, not the target
    needs_key: bool = False
    required_keys: tuple = ()
    default: bool = True            # run by default when no --source is given

    def matches(self, ctx: SourceContext) -> bool:  # portrule analog: self-select per query
        return True

    @abc.abstractmethod
    def collect(self, ctx: SourceContext) -> list:  # -> list[DiscoveredTarget]; NEVER a Finding
        ...


_SOURCE_REGISTRY: dict[str, DiscoverySource] = {}


def register_source(cls):
    """Class decorator: instantiate and register a discovery source by its `name`."""
    inst = cls()
    _SOURCE_REGISTRY[inst.name] = inst
    return cls


def all_sources() -> list[DiscoverySource]:
    return list(_SOURCE_REGISTRY.values())


def get_source(name: str) -> DiscoverySource | None:
    return _SOURCE_REGISTRY.get(name)
