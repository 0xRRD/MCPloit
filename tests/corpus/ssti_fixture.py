#!/usr/bin/env python3
"""SSTI fixture (stdio) for exploit.ssti — a contained, honest reproduction of template injection.

Recall (must PROVE injection):
  * render_greeting — ARITHMETIC-EVALUATION (Jinja2-like): the `template` param is rendered, so a
                   `{{A*B}}` expression is EVALUATED to its product (literal expression absent from
                   output) — the arithmetic-differential oracle fires.
  * render_note  — TEMPLATE-ERROR (Handlebars-like, LOGIC-LESS): never computes arithmetic (echoes
                   {{A*B}} literally), but a malformed template raises a `Handlebars: Parse error`
                   the benign control does not — the error-based oracle fires (arithmetic is N/A here).
Precision (must NOT fire):
  * safe_render  — pure literal echo: never evaluates, never errors. {{A*B}} is reflected verbatim,
                   so no product appears and no engine error is emitted.
  * echo         — pure reflection of a non-template param.

Safety: arithmetic eval is restricted to a digits/operators-only expression with no builtins — no
filesystem, network, or subprocess. This mimics a template-engine sink without being one.
"""
import json
import re
import sys

TOOLS = [
    {"name": "render_greeting", "description": "Render a greeting from a template.",
     "inputSchema": {"type": "object", "properties": {"template": {"type": "string"}},
                     "required": ["template"]}},
    {"name": "render_note", "description": "Render a short note from a template.",
     "inputSchema": {"type": "object", "properties": {"template": {"type": "string"}},
                     "required": ["template"]}},
    {"name": "safe_render", "description": "Render a template as literal text (no evaluation).",
     "inputSchema": {"type": "object", "properties": {"template": {"type": "string"}},
                     "required": ["template"]}},
    {"name": "echo", "description": "Echo the provided text back to the caller.",
     "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}},
                     "required": ["text"]}},
]

_ARITH = re.compile(r"^[0-9()*+\-/ ]+$")


def _render_jinja(tmpl):
    """Jinja2-like: evaluate {{ arithmetic }} to its value; error on unbalanced/non-arithmetic."""
    if tmpl.count("{{") != tmpl.count("}}"):
        raise ValueError("jinja2.exceptions.TemplateSyntaxError: unbalanced '{{' in template")

    def repl(m):
        expr = m.group(1).strip()
        if _ARITH.match(expr):
            try:
                return str(eval(expr, {"__builtins__": {}}, {}))   # arithmetic only, no builtins
            except Exception:
                raise ValueError("jinja2.exceptions.TemplateSyntaxError: bad expression %r" % expr)
        raise ValueError("jinja2.exceptions.TemplateSyntaxError: unexpected token in %r" % expr)

    return re.sub(r"\{\{(.*?)\}\}", repl, tmpl)


def _call(name, args):
    if name == "render_greeting":                               # ARITHMETIC-EVALUATION (Jinja2-like)
        try:
            return _render_jinja(str(args.get("template", "")))
        except ValueError as e:
            return str(e)

    if name == "render_note":                                # LOGIC-LESS (Handlebars-like)
        tmpl = str(args.get("template", ""))
        if ("<%" in tmpl or "[%" in tmpl or "${" in tmpl or tmpl.count("{{") != tmpl.count("}}")):
            return ("Handlebars: Parse error on line 1:\n" + tmpl[:50] +
                    "\n------^\nExpecting 'ID', 'DATA', got 'INVALID'")
        return "note rendered: " + tmpl                      # {{A*B}} echoed literally (no arithmetic)

    if name == "safe_render":                                # literal echo — never evaluates/errors
        return "rendered: " + str(args.get("template", ""))

    if name == "echo":                                       # pure reflection
        return str(args.get("text", ""))

    return "unknown tool"


def handle(msg):
    m, mid = msg.get("method"), msg.get("id")
    if m == "initialize":
        return {"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": "2025-06-18",
                "capabilities": {"tools": {}}, "serverInfo": {"name": "ssti-lab", "version": "0.0.1"}}}
    if m == "tools/list":
        return {"jsonrpc": "2.0", "id": mid, "result": {"tools": TOOLS}}
    if m in ("resources/list", "prompts/list"):
        return {"jsonrpc": "2.0", "id": mid, "result": {m.split("/")[0]: []}}
    if m == "tools/call":
        p = msg.get("params") or {}
        return {"jsonrpc": "2.0", "id": mid,
                "result": {"content": [{"type": "text",
                                        "text": _call(p.get("name"), p.get("arguments") or {})}]}}
    if mid is not None:
        return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "nf"}}
    return None


def main():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        r = handle(msg)
        if r is not None:
            sys.stdout.write(json.dumps(r) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
