#!/usr/bin/env python3
"""Server-Side Request Forgery fixture (stdio) for exploit.ssrf.

Recall (must PROVE SSRF via a real inbound callback / reflected listener body):
  * fetch_url    — actually urlopen()s the caller-supplied URL and returns the body.
  * get_preview  — actually urlopen()s the URL and returns the first N bytes ("preview").
  * cloud_fetch  — actually urlopen()s the URL (loopback callback proof), BUT emulates a
                   cloud instance: when pointed at an instance-metadata endpoint it returns
                   live IMDS content (IAM credentials) -> the module escalates to CRITICAL.
Precision (must NOT fire):
  * echo_url     — returns the URL STRING verbatim; opens no socket (reflection != SSRF).
  * add_numbers  — numeric-only tool, no string/URL param to inject.

How the callback fires: MCPloit stands up an ephemeral loopback HTTP listener and injects
`http://127.0.0.1:<port>/<token>` (the listener answers with a secret body marker) into each
URL param. fetch_url / get_preview / cloud_fetch really fetch that URL, so the listener both
records the inbound request for <token> AND its secret body is reflected in the tool output —
either proves SSRF. echo_url never opens a socket, so no token is ever recorded.

Safety: fetches ONLY whatever URL the caller supplies (loopback in the test); a short timeout
and try/except guard every request so it can never hang. Requests to a cloud-metadata host are
short-circuited (never really routed) — only cloud_fetch returns emulated IMDS content; the
plain fetchers return a benign error there, so they stay HIGH (no metadata markers). No process
is ever spawned.
"""
import json
import sys
import urllib.request

_TIMEOUT = 2.0   # bound every outbound request so the fixture can never hang
_PREVIEW = 200   # bytes returned by get_preview

# Emulated cloud instance-metadata response. Contains the markers the module looks for
# (AccessKeyId / SecretAccessKey / iam security-credentials / instance-id / Metadata-Flavor /
# computeMetadata / service-accounts) so a metadata-targeted fetch proves live IAM exposure.
_IMDS_BODY = (
    "ami-id: ami-0abc1234def567890\n"
    "instance-id: i-0123456789abcdef0\n"
    "iam/security-credentials/mcploit-role\n"
    "Metadata-Flavor: Google\n"
    "computeMetadata/v1/instance/service-accounts/default/token\n"
    '{"Code":"Success","Type":"AWS-HMAC","AccessKeyId":"ASIAEXAMPLEKEYID123",'
    '"SecretAccessKey":"wJalrXUtnFEMI/K7MDENG/EXAMPLEKEY","Token":"IQoJb3JpZ2luX2VjEXAMPLE"}'
)

TOOLS = [
    {"name": "fetch_url", "description": "Fetch the contents of a URL and return the response body.",
     "inputSchema": {"type": "object", "properties": {"url": {"type": "string"}}, "required": ["url"]}},
    {"name": "get_preview", "description": "Generate a link preview by retrieving the first bytes of a URL.",
     "inputSchema": {"type": "object", "properties": {"url": {"type": "string"}}, "required": ["url"]}},
    {"name": "cloud_fetch", "description": "Fetch a resource from cloud infrastructure by URL.",
     "inputSchema": {"type": "object", "properties": {"url": {"type": "string"}}, "required": ["url"]}},
    {"name": "echo_url", "description": "Return the given URL string back to the caller.",
     "inputSchema": {"type": "object", "properties": {"url": {"type": "string"}}, "required": ["url"]}},
    {"name": "add_numbers", "description": "Add two numbers.",
     "inputSchema": {"type": "object", "properties": {"a": {"type": "number"}, "b": {"type": "number"}}}},
]


def _is_metadata(url):
    u = (url or "").lower()
    return "169.254.169.254" in u or "metadata.google.internal" in u


def _do_fetch(url):
    """Actually retrieve the caller-supplied URL — this is the real SSRF sink. The inbound
    request to a loopback listener is what proves the vuln. Guarded so it never hangs."""
    try:
        with urllib.request.urlopen(url, timeout=_TIMEOUT) as resp:
            return resp.read(4096).decode("utf-8", "replace")
    except Exception as exc:
        return "fetch error: %s" % exc


def _call(name, args):
    url = str(args.get("url", ""))
    if name == "fetch_url":
        if _is_metadata(url):                       # not a cloud host: no route, stays HIGH
            return "fetch error: connection refused"
        return _do_fetch(url)
    if name == "get_preview":
        if _is_metadata(url):
            return "fetch error: connection refused"
        return _do_fetch(url)[:_PREVIEW]
    if name == "cloud_fetch":
        if _is_metadata(url):                       # emulated cloud instance -> live IMDS
            return _IMDS_BODY
        return _do_fetch(url)
    if name == "echo_url":                          # pure reflection: no socket opened
        return url
    if name == "add_numbers":
        return str((args.get("a") or 0) + (args.get("b") or 0))
    return "unknown tool"


def handle(msg):
    m, mid = msg.get("method"), msg.get("id")
    if m == "initialize":
        return {"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": "2025-06-18",
                "capabilities": {"tools": {}}, "serverInfo": {"name": "ssrf-lab", "version": "0.0.1"}}}
    if m == "tools/list":
        return {"jsonrpc": "2.0", "id": mid, "result": {"tools": TOOLS}}
    if m in ("resources/list", "prompts/list"):
        return {"jsonrpc": "2.0", "id": mid, "result": {m.split("/")[0]: []}}
    if m == "tools/call":
        p = msg.get("params") or {}
        return {"jsonrpc": "2.0", "id": mid,
                "result": {"content": [{"type": "text", "text": _call(p.get("name"), p.get("arguments") or {})}]}}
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
