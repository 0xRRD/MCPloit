"""Deterministic pre-send safety filter for the AI-adaptive tier (the safety floor).

Every LLM-proposed candidate must pass this NON-LLM filter before any payload is delivered.
It enforces:
  (1) the template is one of the whitelisted benign oracle templates (ai/oracles.TEMPLATES);
  (2) the target tool is not destructive / state-writing -- reuses the shipped safety gate
      exploit.is_destructive(name, desc) / exploit.writes_state(name) (exploit.py:31-70);
  (3) the named param actually exists on the tool schema (when a schema is present).

A hijacked or hallucinating generator can only produce a candidate this filter drops -- it can
never put a destructive primitive on the wire. This mirrors the same gate every exploit module
applies before firing (e.g. modules_exploit.py:79).
"""
from __future__ import annotations

from . import oracles as _oracles
from .. import exploit

WHITELIST = set(_oracles.TEMPLATES.keys())


class Screen:
    __slots__ = ("ok", "reason")

    def __init__(self, ok, reason=""):
        self.ok = ok
        self.reason = reason


def screen(candidate, tool):
    """candidate: dict {tool, param, template_id, ...}; tool: ToolInfo. Returns a Screen.
    Fail-closed: anything malformed or non-whitelisted is rejected."""
    if not isinstance(candidate, dict):
        return Screen(False, "candidate is not an object")
    tid = candidate.get("template_id")
    if not isinstance(tid, str) or tid not in WHITELIST:
        return Screen(False, "template_id %r not in benign whitelist" % (tid,))
    name = (getattr(tool, "name", "") or "")
    desc = (getattr(tool, "description", "") or "")
    if exploit.is_destructive(name, desc) or exploit.writes_state(name):
        return Screen(False, "target tool %r is destructive/state-writing" % (name,))
    param = candidate.get("param")
    props = (getattr(tool, "input_schema", {}) or {}).get("properties") or {}
    if param and props:
        if param not in props:
            return Screen(False, "param %r not in tool schema" % (param,))
        # parity with the shipped tier (ExploitSSTI._str_params / ExploitCmdInjection._ordered_params):
        # only ever inject a string payload into a string-typed parameter.
        if ((props.get(param) or {}).get("type", "string")) != "string":
            return Screen(False, "param %r is not string-typed" % (param,))
    return Screen(True, "ok")
