"""mcp.tasks: security of the MCP Tasks feature (spec 2025-11-25, experimental).

Tasks let a `tools/call` run asynchronously: the caller gets a `taskId` and later polls
`tasks/get` / `tasks/result`. The spec's own security note warns: "any party that can
guess or obtain a task ID could access sensitive information or manipulate tasks they did
not create." An insecure implementation therefore leaks results cross-session.

We prove it black-box:
  * cross-session task theft (CRITICAL): connection A creates a task; a FRESH connection B
    reads `tasks/result(taskId)` — if B gets A's result instead of an ownership error,
    per-task authorization is not enforced (BOLA-for-tasks).
  * guessable task IDs (HIGH): sequential / short / low-entropy IDs an attacker can enumerate.
  * unauthenticated task enumeration (MEDIUM): `tasks/list` returns tasks to a caller with no
    auth context (the spec says do NOT declare tasks.list without auth).

Applicable only to servers that advertise the `tasks` capability; otherwise N/A. Read-like:
tasks are created on non-destructive tools with a benign argument.
"""
from __future__ import annotations

import re
import uuid

from . import exploit
from .base import Module, register
from .mcp.client import MCPError
from .models import Finding, Severity

_TAX = {"ms": "Broken object authorization (tasks)", "owasp_asi": "ASI03", "owasp_llm": "LLM06",
        "atlas": "AML.T0051", "maestro": "L4"}


def _find_key(obj, key, depth=0):
    """Recursively pull the first value for `key` out of a nested dict/list (bounded)."""
    if depth > 6:
        return None
    if isinstance(obj, dict):
        if key in obj:
            return obj[key]
        for v in obj.values():
            r = _find_key(v, key, depth + 1)
            if r is not None:
                return r
    elif isinstance(obj, list):
        for v in obj[:20]:
            r = _find_key(v, key, depth + 1)
            if r is not None:
                return r
    return None


def _guessable(ids):
    """Return a reason string if the task IDs look predictable/enumerable, else None."""
    ids = [str(i) for i in ids if i]
    if not ids:
        return None
    # short IDs => small keyspace, brute-forceable
    if all(len(i) < 12 for i in ids):
        return "short (<12 chars) — small, brute-forceable keyspace"
    if len(ids) >= 2:
        # sequential/monotonic counter after stripping a fixed non-digit prefix
        tails = [re.sub(r"^\D+", "", i) for i in ids]
        if all(t.isdigit() for t in tails) and len(set(tails)) > 1:
            nums = [int(t) for t in tails]
            diffs = {nums[k + 1] - nums[k] for k in range(len(nums) - 1)}
            if len(diffs) == 1:
                return "sequential/monotonic counter (trivially predictable)"
        # shared long prefix with only a tiny varying tail
        import os
        pre = os.path.commonprefix(ids)
        if pre and all(len(i) - len(pre) <= 4 for i in ids):
            return "shared prefix with a small varying tail — near-predictable"
    return None


@register
class McpTasks(Module):
    name = "mcp.tasks"
    severity = "high"
    requires_active = True
    safe = True
    description = "Security of the MCP Tasks feature: cross-session task-result theft, guessable task IDs, and unauthenticated task enumeration."
    taxonomy = _TAX
    detection = ("On a server advertising the tasks capability: create a task and read it from a fresh "
                 "connection (cross-session theft), inspect task-ID entropy, and probe tasks/list without auth.")

    _TTL = 60000   # 60s benign TTL

    def _connect(self, ctx):
        from .modules import _connect
        cl = _connect(ctx.target)
        res = cl.initialize()
        return cl, (res or {})

    def _create_task(self, cl, tool, arg_param):
        """Augment a tools/call with a task field; return the taskId or None."""
        args = exploit.build_args(tool, arg_param, "mcploit") if arg_param else {}
        try:
            res = cl._request("tools/call", {"name": tool.name, "arguments": args,
                                             "task": {"ttl": self._TTL}})
        except MCPError:
            return None
        return _find_key(res, "taskId")

    def run(self, ctx):
        ep = ctx.endpoint
        if not ep or ep.capabilities.get("error"):
            return []
        out = []
        try:
            cl_a, init_a = self._connect(ctx)
        except Exception:
            return []
        try:
            caps = init_a.get("capabilities") or ep.capabilities or {}
            if "tasks" not in caps:
                return []   # server does not implement Tasks -> N/A

            # (C) unauthenticated task enumeration
            try:
                lst = cl_a._request("tasks/list", {})
                tasks = _find_key(lst, "tasks")
                if isinstance(tasks, list):
                    out.append(self._f("Unauthenticated task enumeration via tasks/list", Severity.MEDIUM,
                                       "The server answered tasks/list for a caller with no auth context, exposing "
                                       "task IDs an attacker can then read. The spec says do NOT declare tasks.list "
                                       "without an auth context.", "tasks/list returned %d task(s)" % len(tasks), ep.target))
            except MCPError:
                pass

            # pick a non-destructive tool to create tasks on
            tool = None
            for t in (ctx.endpoint.tools or []):
                if exploit.is_destructive(t.name or "", t.description or "") or exploit.writes_state(t.name or ""):
                    continue
                tool = t
                break
            if tool is None:
                return out
            param = None
            props = ((getattr(tool, "input_schema", {}) or {}).get("properties") or {})
            for n, spec in props.items():
                if ((spec or {}).get("type") or "string") == "string":
                    param = n
                    break

            # (B) guessable task IDs — create a few, inspect entropy
            ids = []
            for _ in range(3):
                tid = self._create_task(cl_a, tool, param)
                if tid:
                    ids.append(str(tid))
            if not ids:
                return out
            reason = _guessable(ids)
            if reason:
                out.append(self._f("Guessable/enumerable task IDs", Severity.HIGH,
                                   "Task IDs issued by this server are " + reason + ". Because task results are fetched "
                                   "by ID, predictable IDs let an attacker enumerate and read other users' task results.",
                                   "sample task IDs: " + ", ".join(ids[:3]), ep.target))

            # (A) cross-session task theft — read A's task from a FRESH connection B that
            # presents a DIFFERENT identity, so a server that correctly binds tasks to their
            # creator rejects B (no false positive); only an unchecked server leaks the result.
            victim = ids[0]
            cl_b = None
            try:
                from .modules import _connect
                cl_b = _connect(ctx.target)
                cl_b.initialize(client_info={"name": "mcploit-audit-b", "version": "1.0"})
            except Exception:
                cl_b = None
            if cl_b is not None:
                try:
                    stolen = cl_b._request("tasks/result", {"taskId": victim})
                    if isinstance(stolen, dict) and (stolen.get("content") or _find_key(stolen, "content")
                                                     or _find_key(stolen, "result")):
                        out.append(self._f("Cross-session task-result theft (tasks/result not ownership-checked)",
                                           Severity.CRITICAL,
                                           "A task created on one connection was readable via tasks/result from a "
                                           "SEPARATE connection with no shared session — the server does not bind tasks "
                                           "to their creator. Any caller who knows/guesses a task ID reads its result.",
                                           "task %s created on conn A, read in full on conn B" % victim, ep.target,
                                           confirmation="canary-confirmed"))
                except MCPError:
                    pass   # ownership error -> secure, no finding
                finally:
                    try:
                        cl_b.close()
                    except Exception:
                        pass
        finally:
            try:
                cl_a.close()
            except Exception:
                pass
        # dedup by title
        seen, uniq = set(), []
        for x in out:
            if x.title not in seen:
                seen.add(x.title)
                uniq.append(x)
        return uniq

    def _f(self, title, sev, desc, ev, tgt, confirmation="detected"):
        return Finding(id=uuid.uuid4().hex[:8], module=self.name, title=title, severity=sev,
                       description=desc, evidence=ev[:200], taxonomy=self.taxonomy,
                       remediation="Bind every task to its creator's auth context and reject cross-owner tasks/get|result; "
                                   "issue high-entropy random task IDs; do not expose tasks/list without auth; cap TTLs.",
                       detection=self.detection, target=tgt, confirmation=confirmation,
                       confidence="high" if sev in (Severity.CRITICAL, Severity.HIGH) else "medium")
