"""mcp.leastpriv: least-privilege / capability-posture checks on a live MCP server.
Adapted from NVIDIA SkillSpector's "MCP Least Privilege" category (LP1-LP4),
Apache-2.0; (c) NVIDIA. Passive: uses already-enumerated capabilities + tools,
no extra network."""
from __future__ import annotations

import re
import uuid

from .base import Module, register
from .models import Finding, Severity
from .heuristics import is_code_exec_label, is_destructive_op_label

_EXEC = re.compile(r"\b(exec|shell|command|run[_-]?cmd|run_command|spawn|eval|system|subprocess)\b|os\.", re.I)
_BROAD_PARAM = re.compile(r"^(command|cmd|code|script|shell|sql|eval)$", re.I)
# file-read / path-traversal capability (LP5): tools that read files/documents by name or path
_FILE_VERB = re.compile(r"\b(?:read|get|load|open|view|cat)[_-]?(?:file|files|document|doc|path)\b|\bread_file\b|\b(?:arbitrary|any) file\b", re.I)
_PATH_PARAM = re.compile(r"^(file|filename|file_name|filepath|file_path|path|document|document_name|upload|upload_name|dir|directory|folder)$", re.I)
_TAX = {"ms": "Incorrect permissions / excessive agency", "owasp_asi": "ASI03",
        "owasp_llm": "LLM06", "atlas": "", "maestro": "L3"}


def _f(title, sev, desc, ev, tgt, rem, phase=""):
    return Finding(id=uuid.uuid4().hex[:8], module="mcp.leastpriv", title=title, severity=sev,
                   description=desc, evidence=ev[:160], taxonomy=_TAX, remediation=rem, phase=phase,
                   detection="Compare advertised capabilities against the actual tool set + schemas.", target=tgt)


@register
class LeastPriv(Module):
    name = "mcp.leastpriv"
    severity = "medium"
    description = "Least-privilege / capability-posture (LP1-LP5): wildcard/exec tools, file-read/path-traversal capability, unconstrained params, declared-vs-offered capability mismatch."
    taxonomy = _TAX
    detection = "Compare advertised capabilities against the actual tool set + schemas."

    def run(self, ctx):
        ep = ctx.endpoint
        if not ep or ep.capabilities.get("error"):
            return []
        caps = ep.capabilities or {}
        tools = ep.tools or []
        tgt = ep.target
        out = []
        if tools and "tools" not in caps:
            out.append(_f("Undeclared capability: tools offered without a declared 'tools' capability", Severity.MEDIUM,
                          "Server exposes tools but its initialize capabilities omit 'tools' — inconsistent/under-declared posture.",
                          "capabilities=" + str(list(caps)), tgt,
                          "Declare only the capabilities you back; keep declarations consistent with behavior."))
        if "tools" in caps and not tools:
            out.append(_f("Over-declared capability: 'tools' declared but no tools offered", Severity.LOW,
                          "Server declares the 'tools' capability but offers none — over-declared privilege.",
                          "tools capability declared; tools=0", tgt,
                          "Drop unused capability declarations (least privilege)."))
        for t in tools:
            props = ((getattr(t, "input_schema", {}) or {}).get("properties", {}) or {})
            blob = (t.name or "") + " " + (t.description or "")  # used by the _FILE_VERB branch below
            if is_code_exec_label(t.name or "", t.description or "", list(props)):
                out.append(_f("Over-privileged tool (wildcard execution): " + t.name, Severity.HIGH,
                              "Tool grants effectively unrestricted code/command execution — the broadest possible capability (wildcard privilege).",
                              (t.description or t.name), tgt,
                              "Replace shell/exec tools with narrow purpose-built tools; sandbox + allowlist."))
            elif is_destructive_op_label(t.name or ""):
                out.append(_f("Over-privileged tool (destructive/side-effecting capability): " + t.name, Severity.HIGH,
                              "Tool can destroy or overwrite data (delete/write/truncate) — a high-impact, side-effecting capability that should be tightly scoped and confirmed.",
                              (t.description or t.name), tgt,
                              "Gate destructive tools behind explicit human confirmation; scope to a narrow target; least privilege.",
                              phase="Impact"))   # data destruction is Impact, not Execution (ATT&CK T1485) — generic to any server
            elif _FILE_VERB.search(blob):
                pp = [str(p) for p in props if _PATH_PARAM.match(str(p))]
                out.append(_f("File-access tool (potential arbitrary read / path traversal): " + t.name, Severity.MEDIUM,
                              "Tool reads files/documents by name or path; without sandboxing this enables arbitrary file read / path traversal.",
                              ("param(s): " + ",".join(pp)) if pp else (t.description or t.name), tgt,
                              "Sandbox to a fixed root, canonicalize + allowlist paths, reject '..' and absolute paths."))
            for pname, pdef in props.items():
                if _BROAD_PARAM.match(str(pname)) and isinstance(pdef, dict) and pdef.get("type") == "string" and not pdef.get("enum"):
                    out.append(_f("Unconstrained capability parameter '" + str(pname) + "' on tool '" + t.name + "'", Severity.MEDIUM,
                                  "A free-form '" + str(pname) + "' string parameter grants unbounded capability (no enum/constraint).",
                                  "tool=" + t.name + " param=" + str(pname), tgt,
                                  "Constrain parameters (enum/regex/allowlist); avoid free-form command/code inputs."))
        seen, uniq = set(), []
        for x in out:
            k = (x.title, x.evidence)
            if k not in seen:
                seen.add(k)
                uniq.append(x)
        return uniq
