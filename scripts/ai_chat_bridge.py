"""Standalone AI-adaptive CHAT bridge -- drive generation through Claude chat, no API key.

This is a SEPARATE tool (not a registered scan module, not imported by the engine). It lets you
use your existing Claude (Sonnet) chat by copy-paste instead of a BYO-key API call, while keeping
the exact same deterministic safety floor and oracle as the built-in --ai-exploit tier: the model
only PROPOSES {tool, param, template_id}; ai/safety.screen re-gates every candidate; ai/oracles
builds the canary and decides the verdict.

Two steps:

  1) Print the prompt to paste into Claude (Sonnet):
       python scripts/ai_chat_bridge.py prompt "stdio:python3 server.py"
     Copy Claude's JSON array reply into a file, e.g. plan.json.

  2) Run the plan (deterministic; the chat reply is treated as data, never trusted):
       python scripts/ai_chat_bridge.py run "stdio:python3 server.py" --plan plan.json --authorized

Only run this against a target you are authorized to test.
"""
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mcploit import exploit                                   # noqa: E402
from mcploit.ai import generate as _gen                       # noqa: E402
from mcploit.ai import oracles as _oracles                    # noqa: E402
from mcploit.ai import safety as _safety                      # noqa: E402
from mcploit.base import Context                              # noqa: E402
from mcploit.models import Endpoint, Target                   # noqa: E402
from mcploit.modules_exploit import _OOBListener, _client, _tools  # noqa: E402


def _connect(target_raw):
    ctx = Context(target=Target(raw=target_raw, authorized=True))
    cl = _client(ctx)
    tools = _tools(ctx, cl)
    # Give ctx a real Endpoint so the differential oracles (sqli/nosqli resolve()) have ep.target,
    # exactly as the engine's discovery stage populates it before the AI tier runs.
    if getattr(ctx, "endpoint", None) is None:
        ctx.endpoint = Endpoint(target=target_raw, url=target_raw, tools=tools)
    return ctx, cl, tools


def _load_plan(path):
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    if isinstance(data, dict):
        data = data.get("candidates") or data.get("items") or []
    return data if isinstance(data, list) else []


def cmd_prompt(args):
    _ctx, cl, tools = _connect(args.target)
    try:
        cl.close()
    except Exception:
        pass
    print("=" * 78)
    print("Paste EVERYTHING between the lines below into a Claude (Sonnet) chat.")
    print("Claude will reply with a JSON array. Save just that array to a file (e.g. plan.json),")
    print("then run:  python scripts/ai_chat_bridge.py run %r --plan plan.json --authorized" % args.target)
    print("=" * 78)
    print("\n--- SYSTEM ---\n" + _gen._SYS)
    print("\n--- MESSAGE ---\n" + _gen._prompt(tools))
    print("\n" + "=" * 78)
    return 0


def cmd_run(args):
    if not args.authorized:
        print("refusing to deliver payloads without --authorized (authorized targets only)", file=sys.stderr)
        return 2
    plan = _load_plan(args.plan)
    if not plan:
        print("no candidates found in %s" % args.plan, file=sys.stderr)
        return 2
    ctx, cl, tools = _connect(args.target)
    by_name = {(getattr(t, "name", "") or ""): t for t in tools}
    listener = None
    seen = set()
    findings = []
    print("Received %d candidate(s) from chat. Screening + verifying deterministically...\n" % len(plan))
    try:
        for cand in plan:
            if not isinstance(cand, dict):
                continue
            name = cand.get("tool")
            tool = by_name.get(name)
            if tool is None:
                print("  skip  %-22s (tool not on target)" % name)
                continue
            scr = _safety.screen(cand, tool)
            if not scr.ok:
                print("  DROP  %-22s %-10s (%s)" % (name, cand.get("template_id"), scr.reason))
                continue
            vclass = _oracles.TEMPLATES.get(cand.get("template_id"), ("", ""))[0]
            if (name, vclass) in seen:
                continue
            param = cand.get("param") or exploit.pick_param(tool)
            if not param:
                continue
            if cand.get("template_id") == "oob-url" and listener is None:
                listener = _OOBListener()
                listener.start()
            ep = ctx.endpoint
            hit = False
            for pr in _oracles.probes_for(cand["template_id"], listener):
                if pr.resolve is not None:                       # differential oracle (sqli/nosqli): multi-request
                    try:
                        ok, proof = pr.resolve(cl, tool, param, ep)
                    except Exception:
                        ok, proof = False, ""                    # a delegation error degrades to no-finding
                    if ok:
                        findings.append((name, param, vclass, "(differential oracle)", proof))
                        seen.add((name, vclass))
                        hit = True
                        break
                    continue
                res = exploit.attempt(cl, name, exploit.build_args(tool, param, pr.payload), pr.vclass, args.target)
                if pr.confirm(res):
                    findings.append((name, param, vclass, pr.payload, pr.proof))
                    seen.add((name, vclass))
                    hit = True
                    break
            print("  %s  %-22s %-10s param=%s" % ("HIT " if hit else "----", name, cand.get("template_id"), param))
        try:
            cl.close()
        except Exception:
            pass
    finally:
        if listener is not None:
            listener.stop()

    print("\n" + "=" * 78)
    if not findings:
        print("No canary-confirmed findings. (The deterministic oracle rejected every candidate --")
        print(" a chat proposal is never a finding on its own.)")
    else:
        print("CANARY-CONFIRMED FINDINGS (%d):" % len(findings))
        for name, param, vclass, payload, proof in findings:
            print("  [%s] %s(%s)  proof=%s" % (vclass.upper(), name, param, proof))
    print("=" * 78)
    return 0


def main():
    ap = argparse.ArgumentParser(description="AI-adaptive chat bridge (no API key; Claude via copy-paste)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("prompt", help="print the generation prompt to paste into Claude chat")
    p.add_argument("target", help='e.g. "stdio:python3 server.py"')
    p.set_defaults(func=cmd_prompt)
    r = sub.add_parser("run", help="deliver + verify the candidates Claude returned")
    r.add_argument("target")
    r.add_argument("--plan", required=True, help="JSON file with the candidate array from chat")
    r.add_argument("--authorized", action="store_true", help="required: authorized targets only")
    r.set_defaults(func=cmd_run)
    args = ap.parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
