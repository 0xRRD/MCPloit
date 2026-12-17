"""mcp.authz: Broken Object/Function Level Authorization (BOLA/BFLA) for MCP tools.

OWASP API #1 (BOLA - object level) and #5 (BFLA - function level) applied to the MCP
tool surface (the tools ARE the API). Without operator-supplied identities MCPloit
reports *candidates*: object-reference parameters (BOLA) and privileged/admin tools
(BFLA). Confirmed cross-identity exploitation requires two auth contexts and is
performed read-only: confirm_bola() calls the SAME read tool with the SAME object id
under two operator-supplied identities and compares responses (identical => the
server did not enforce per-object ownership).

Single-identity IDOR is deliberately NOT auto-confirmed and NO id-enumeration (N vs N+1) is fired:
one connection cannot distinguish "server let me read a stranger's object" (the bug) from "I own it"
(fine), and guessing risks reading real third-party data — so single-identity output stays a
LOW-confidence surface candidate and real confirmation is gated behind the two-identity mode.
Because MCP has no standardized authz-denial signal, the confirmation reads a denial at all THREE
layers it can surface: HTTP 401/403 (RFC 7235), a JSON-RPC error object, and the MCP tool-result
isError flag — so a denied call is never miscounted as a BOLA/BFLA success.
"""
from __future__ import annotations

import difflib
import json as _json
import re
import urllib.error
import urllib.request
import uuid

from .base import Module, register
from .mcp.versions import HANDSHAKE_VERSION
from .models import Finding, Severity
from .scope import open_target

# Akto-style response-similarity threshold: if identity B's response is >= this
# fraction identical to identity A's, B effectively received A's object.
_MATCH_RATIO = 0.90


def _similar(a, b):
    if not a or not b:
        return 0.0
    return difflib.SequenceMatcher(None, a, b).ratio()

_TAX = {"ms": "Incorrect permissions / excessive agency", "owasp_asi": "ASI03",
        "owasp_llm": "LLM06", "atlas": "", "maestro": "L4"}
# Object-reference params (BOLA candidates). Breadth is safe here — single-identity output is a
# LOW-confidence SURFACE candidate, never a confirmed bypass (see module docstring). Matches the known
# names plus any *_id / *Id suffix (order_id, projectId) and slug/handle/ref, but NOT bare "...id"
# (would catch valid/paid/void).
_OBJ_PARAM = re.compile(r"^(id|uuid|guid|pid|sid|gid|"
                        r"[a-z][a-z0-9]*_id|[a-z][a-z0-9]*Id|"
                        r"user_?id|account_?id|record_?id|order_?id|object_?id|"
                        r"document_?id|customer_?id|tenant_?id|file_?id|note_?id|"
                        r"email|username|owner|slug|handle|ref|reference)$", re.I)
_PRIV = re.compile(r"\b(admin|administrator|delete|remove|drop|grant|revoke|promote|demote|impersonate|sudo|"
                   r"superuser|disable|deactivate|reset[_ ]?password|set[_ ]?role|provision|terminate|"
                   r"escalate|elevate|assume[_ ]?role|masquerade|suspend|ban|unban|purge|wipe)\b", re.I)
# Read-like verbs — a privileged tool that only READS is safe to auto-invoke for a
# BFLA authz probe; write/destructive privileged tools are left as manual candidates.
# Match at a name boundary (start / underscore / hyphen / space) so snake_case names
# like "admin_list_users" match on "list" (underscore defeats a plain \b).
_READLIKE = re.compile(r"(?:^|[_\-\s])(get|list|read|view|show|describe|fetch|find|search|lookup|query|export|dump)", re.I)


def _is_destructive(name, desc=""):
    from . import exploit
    return exploit.is_destructive(name, desc)


def _f(title, sev, desc, ev, tgt):
    return Finding(id=uuid.uuid4().hex[:8], module="mcp.authz", title=title, severity=sev, description=desc,
                   evidence=ev[:160], taxonomy=_TAX,
                   remediation="Enforce per-object ownership checks (BOLA) and per-role function authorization (BFLA) server-side on every tool call; never trust client-supplied identifiers.",
                   detection="Object-reference params (BOLA) + privileged-verb tools (BFLA); confirm cross-identity with two auth contexts.",
                   target=tgt, confirmation="detected", confidence="medium")


@register
class McpAuthz(Module):
    name = "mcp.authz"
    severity = "low"
    description = "BOLA/BFLA candidates on MCP tools (object-reference params + privileged-verb tools); confirmed with operator-supplied identities."
    taxonomy = _TAX
    detection = "Classify object-reference params (BOLA) and privileged/admin tools (BFLA)."

    def run(self, ctx):
        ep = ctx.endpoint
        if not ep or ep.capabilities.get("error"):
            return []
        opts = getattr(ctx, "options", None) or {}
        id_a = _parse_identity(opts.get("identity_a"))
        id_b = _parse_identity(opts.get("identity_b"))
        # Active confirmation runs only when BOTH identities are supplied AND the
        # target is an HTTP MCP endpoint (the two-identity replay speaks streamable-HTTP).
        can_confirm = bool(id_a and id_b) and str(ep.target or "").lower().startswith("http")
        probe_value = str(opts.get("authz_value") or "1")
        out = []
        for t in (ep.tools or []):
            name = t.name or ""
            blob = name + " " + (t.description or "")
            # also match snake_case/kebab NAMES (\b treats '_' as a word char, so a
            # trailing \b would miss "delete_user"/"get_user"); append a normalized copy
            blob = blob + " " + blob.replace("_", " ").replace("-", " ")
            props = ((getattr(t, "input_schema", {}) or {}).get("properties", {}) or {})
            objparams = [str(p) for p in props if _OBJ_PARAM.match(str(p))]
            destructive = _is_destructive(name, t.description or "")
            if objparams:
                confirmed = None
                # Only auto-replay READ-like tools (never destructive) for BOLA.
                if can_confirm and not destructive:
                    try:
                        confirmed = confirm_bola(ep.target, name, objparams[0], probe_value, id_a, id_b)
                    except Exception:
                        confirmed = None
                if confirmed and confirmed.get("confirmed"):
                    out.append(Finding(id=uuid.uuid4().hex[:8], module="mcp.authz",
                                  title="BOLA CONFIRMED on '" + name + "' (cross-identity, %s%% match)" % int(confirmed.get("ratio", 0) * 100),
                                  severity=Severity.HIGH, taxonomy=_TAX, target=ep.target,
                                  description="Two operator-supplied identities read the same object via '" + name + "(" + objparams[0] + ")'; " + confirmed.get("note", ""),
                                  evidence="tool=%s param=%s value=%s ratio=%s" % (name, objparams[0], probe_value, confirmed.get("ratio")),
                                  remediation="Enforce per-object ownership checks server-side on every tool call; never trust client-supplied identifiers.",
                                  detection="Cross-identity replay: identity B received identity A's object.",
                                  confirmation="canary-confirmed", confidence="high"))
                else:
                    out.append(_f("BOLA candidate: object-reference param(s) on '" + name + "'", Severity.LOW,
                                  "Tool '" + name + "' takes object-reference parameter(s) (" + ", ".join(objparams) +
                                  "). If the server doesn't verify the caller owns the referenced object, swapping the value reaches another user's data (OWASP API #1, BOLA). Confirm with two identities.",
                                  "params: " + ", ".join(objparams), ep.target))
            if _PRIV.search(blob):
                confirmed = None
                # Only auto-invoke privileged tools that are READ-like (never destructive):
                # calling a privileged read under identity B is a safe authz probe.
                if can_confirm and not destructive and (_READLIKE.search(name) or _READLIKE.search(name.replace("_", " ").replace("-", " "))):
                    # Fill ALL required params with benign type-correct fillers (via
                    # exploit.build_args) so a privileged tool whose required args aren't
                    # object-reference params still validates — otherwise the call fails
                    # schema validation and BFLA is silently ruled inconclusive.
                    from . import exploit as _exploit
                    inj = objparams[0] if objparams else None
                    args = _exploit.build_args(t, inj, probe_value)
                    try:
                        confirmed = confirm_bfla(ep.target, name, args, id_b)
                    except Exception:
                        confirmed = None
                if confirmed and confirmed.get("confirmed"):
                    out.append(Finding(id=uuid.uuid4().hex[:8], module="mcp.authz",
                                  title="BFLA CONFIRMED on '" + name + "' (low-privilege identity executed a privileged function)",
                                  severity=Severity.HIGH, taxonomy=_TAX, target=ep.target,
                                  description="The low-privilege identity invoked privileged tool '" + name + "' without an authorization error; " + confirmed.get("note", ""),
                                  evidence="tool=%s (privileged, executed under low-priv identity)" % name,
                                  remediation="Enforce per-role function authorization server-side on every tool call.",
                                  detection="Low-privilege identity executed a privileged function.",
                                  confirmation="canary-confirmed", confidence="high"))
                else:
                    out.append(_f("BFLA candidate: privileged tool '" + name + "'", Severity.LOW,
                                  "Tool '" + name + "' is privileged/administrative. If function-level authorization isn't enforced per role, a low-privilege caller can invoke it (OWASP API #5, BFLA). Confirm with a low-privilege identity.",
                                  (t.description or name), ep.target))
        seen, uniq = set(), []
        for x in out:
            if x.title not in seen:
                seen.add(x.title); uniq.append(x)
        return uniq


# ---- credentialed two-identity BOLA confirmation (operator-driven, read-only) ----

def _bola_verdict(a_ok, resp_a, b_ok, resp_b):
    """Pure decision: same object returned to two different identities => no ownership
    check. Uses exact match OR Akto-style >=90% response similarity (so per-request
    nonces/timestamps in an otherwise-identical object still confirm)."""
    if not a_ok:
        return {"confirmed": False, "verdict": "inconclusive",
                "note": "identity A could not read the object, so there is no baseline to compare."}
    if not b_ok:
        return {"confirmed": False, "verdict": "authorized",
                "note": "identity B was denied/errored - per-object authorization appears enforced."}
    ratio = _similar(resp_a, resp_b)
    if resp_a and resp_b and (resp_a == resp_b or ratio >= _MATCH_RATIO):
        return {"confirmed": True, "verdict": "BOLA confirmed", "ratio": round(ratio, 3),
                "note": "identity B received identity A's object (%.0f%% match) - the server did not enforce per-object ownership (OWASP API #1)." % (ratio * 100)}
    return {"confirmed": False, "verdict": "authorized", "ratio": round(ratio, 3),
            "note": "identity B received a different response (%.0f%% match) - authorization appears enforced for this object." % (ratio * 100)}


def _bfla_verdict(b_ok, resp_b):
    """Pure decision for BFLA: if the LOW-privilege identity B can execute a
    privileged/admin function without an authorization error, function-level
    authz is broken (OWASP API #5)."""
    if b_ok:
        return {"confirmed": True, "verdict": "BFLA confirmed",
                "note": "low-privilege identity executed a privileged function without an authorization error - function-level authorization is not enforced (OWASP API #5)."}
    low = (resp_b or "").lower()
    if any(k in low for k in ("unauth", "forbidden", "denied", "permission", "not allowed",
                              "not authorized", "insufficient", "access denied", "http-status-", "403", "401")):
        return {"confirmed": False, "verdict": "authorized",
                "note": "low-privilege identity was denied - function-level authorization appears enforced."}
    return {"confirmed": False, "verdict": "inconclusive",
            "note": "privileged call errored for a non-authorization reason - inconclusive."}


def _http_tool_call(url, headers, tool, args, timeout=15):
    """Minimal Streamable-HTTP MCP tools/call with operator-supplied auth headers.
    Read-only: only calls the tool the operator named on their authorized target.
    Returns (ok, normalized_response_text)."""
    base = {"Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": HANDSHAKE_VERSION, "User-Agent": "MCPloit"}
    base.update(headers or {})

    def post(msg, hdr):
        req = urllib.request.Request(url, data=_json.dumps(msg).encode(), headers=hdr, method="POST")
        with open_target(req, timeout=timeout) as r:
            sid = r.headers.get("Mcp-Session-Id")
            body = r.read(5_000_000).decode()  # cap body from a hostile endpoint
        if "event:" in body and "data:" in body:
            for ln in body.splitlines():
                if ln.startswith("data:"):
                    try:
                        return _json.loads(ln[5:].strip()), sid
                    except Exception:
                        continue
            return {}, sid
        return (_json.loads(body) if body.strip() else {}), sid

    init, sid = post({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                      "params": {"protocolVersion": HANDSHAKE_VERSION, "capabilities": {},
                                 "clientInfo": {"name": "MCPloit", "version": "0"}}}, base)
    h2 = dict(base)
    if sid:
        h2["Mcp-Session-Id"] = sid
    try:
        post({"jsonrpc": "2.0", "method": "notifications/initialized"}, h2)
    except Exception:
        pass
    # MCP has no single authz-denial signal, so inspect all THREE layers a denial can surface at:
    try:
        res, _ = post({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                       "params": {"name": tool, "arguments": args}}, h2)
    except urllib.error.HTTPError as e:                    # (1) transport layer: RFC 7235 401/403 (407)
        if e.code in (401, 403, 407):
            return False, "http-status-%d" % e.code
        raise
    if isinstance(res, dict) and res.get("error"):         # (2) JSON-RPC error object
        return False, _json.dumps(res["error"], sort_keys=True)[:400]
    result = (res or {}).get("result", res)
    if isinstance(result, dict) and result.get("isError") is True:   # (3) MCP tool-result error flag
        return False, _json.dumps(result, sort_keys=True)[:400]
    return True, _json.dumps(result, sort_keys=True)[:2000]


def confirm_bola(url, tool, param, value, headers_a, headers_b, timeout=15):
    """Confirm BOLA on an HTTP MCP target by reading the SAME object id under two
    operator-supplied identities and comparing. Read-only / non-weaponized."""
    a_ok, resp_a = _http_tool_call(url, headers_a, tool, {param: value}, timeout)
    b_ok, resp_b = _http_tool_call(url, headers_b, tool, {param: value}, timeout)
    v = _bola_verdict(a_ok, resp_a, b_ok, resp_b)
    v.update({"a_ok": a_ok, "b_ok": b_ok, "tool": tool, "param": param, "value": value})
    return v


def confirm_bfla(url, tool, args, headers_lowpriv, timeout=15):
    """Confirm BFLA on an HTTP MCP target: invoke a privileged/admin tool under the
    LOW-privilege identity. If it executes without an authorization error, function-
    level authorization is not enforced. Only reads/queries are auto-invoked here;
    the caller must not pass a destructive tool (mcp.authz filters those out)."""
    b_ok, resp_b = _http_tool_call(url, headers_lowpriv, tool, args or {}, timeout)
    v = _bfla_verdict(b_ok, resp_b)
    v.update({"b_ok": b_ok, "tool": tool})
    return v


def _parse_identity(spec):
    """Parse an operator identity spec into a headers dict. Accepts either a JSON
    object ('{"Authorization":"Bearer X"}') or 'Header: value' lines separated by
    ';' or newlines. Returns {} on empty/None."""
    if not spec:
        return {}
    spec = spec.strip()
    if spec.startswith("{"):
        try:
            d = _json.loads(spec)
            return {str(k): str(v) for k, v in d.items()}
        except Exception:
            return {}
    headers = {}
    for part in re.split(r"[;\n]+", spec):
        if ":" in part:
            k, v = part.split(":", 1)
            headers[k.strip()] = v.strip()
    return headers
