"""Network/CIDR discovery + AI-service fingerprinting (stdlib only).

Sweep a host/CIDR for common MCP + AI-inference ports, then HTTP-fingerprint each
open port against a fingerprint pack. Read-only, throttle-able, scope-enforced.
"""
from __future__ import annotations

import concurrent.futures
import glob
import ipaddress
import json
import os
import socket
import urllib.request
import uuid

from . import triage
from .models import Endpoint, Finding, ScanResult, Severity, Transport

_REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_FP_DIRS = [os.path.join(_REPO, "packs", "fingerprints"),
            os.path.expanduser("~/.mcploit/fingerprints")]

DEFAULT_PORTS = [11434, 8000, 1234, 4000, 8080, 3000, 3001, 7860, 8888, 5000] + list(range(9001, 9011))


def load_fingerprints():
    rules = []
    for d in _FP_DIRS:
        if not os.path.isdir(d):
            continue
        for path in sorted(glob.glob(os.path.join(d, "*.json"))):
            try:
                with open(path, encoding="utf-8") as f:
                    rules += json.load(f).get("rules", [])
            except Exception:
                pass
    return rules


def expand_targets(spec):
    out = []
    for part in str(spec).split(","):
        part = part.strip()
        if not part:
            continue
        if "/" in part and not part.startswith(("http://", "https://", "stdio:")):
            try:
                net = ipaddress.ip_network(part, strict=False)
                hosts = [str(h) for h in net.hosts()]
                out += hosts if hosts else [str(net.network_address)]
                continue
            except ValueError:
                pass
        out.append(part)
    return out


def _port_open(host, port, timeout):
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except Exception:
        return False


def scan_ports(host, ports, timeout=1.0, max_workers=50):
    found = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as ex:
        futs = {ex.submit(_port_open, host, p, timeout): p for p in ports}
        for fut in concurrent.futures.as_completed(futs):
            try:
                if fut.result():
                    found.append(futs[fut])
            except Exception:
                pass
    return sorted(found)


def _http_get(url, timeout):
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "MCPloit"})
        with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310
            return getattr(r, "status", 200), {k.lower(): v for k, v in r.headers.items()}, r.read(4096).decode("utf-8", "replace")
    except Exception as exc:
        return getattr(exc, "code", 0), {}, ""


def fingerprint(host, port, rules, timeout=3.0):
    for scheme in ("http", "https"):
        base = scheme + "://" + host + ":" + str(port)
        for rule in rules:
            if rule.get("ports") and port not in rule["ports"]:
                continue
            status, headers, body = _http_get(base + rule.get("path", "/"), timeout)
            if status == 0:
                continue
            ok = True
            if rule.get("match_body"):
                ok = ok and rule["match_body"].lower() in body.lower()
            if rule.get("match_header"):
                hk, _, hv = rule["match_header"].partition(":")
                ok = ok and any(hk.lower() in k and hv.strip().lower() in str(v).lower() for k, v in headers.items())
            if ok and (rule.get("match_body") or rule.get("match_header")):
                return {"service": rule["service"], "url": base + rule.get("path", "/"), "evidence": (body[:80] or str(status))}
    return None


def scan(spec, scope=None, rules=None, ports=None, timeout=1.0, http_timeout=3.0, max_workers=50, limiter=None):
    rules = rules if rules is not None else load_fingerprints()
    ports = ports or DEFAULT_PORTS
    res = ScanResult(target=str(spec))
    for host in expand_targets(spec):
        if scope is not None and not scope.contains(host):
            continue
        for port in scan_ports(host, ports, timeout, max_workers):
            if limiter:
                limiter.acquire()
            fp = fingerprint(host, port, rules, http_timeout)
            svc = (fp or {}).get("service", "unknown")
            url = (fp or {}).get("url", "http://" + host + ":" + str(port))
            res.endpoints.append(Endpoint(target=host + ":" + str(port), transport=Transport.HTTP,
                                          url=url, server_info={"name": svc}))
            if svc == "unknown":
                continue
            if svc.startswith("mcp"):
                res.findings.append(Finding(id=uuid.uuid4().hex[:8], module="discover",
                                            title="MCP endpoint found: " + url, severity=Severity.INFO,
                                            description="Run `mcploit run` against this endpoint to exploit it.",
                                            evidence=svc, taxonomy={}, target=host + ":" + str(port)))
            else:
                res.findings.append(Finding(id=uuid.uuid4().hex[:8], module="expose.ai",
                                            title="Exposed AI service: " + svc + " at " + host + ":" + str(port),
                                            severity=Severity.HIGH,
                                            description="An AI inference/agent service is reachable on the network (often unauthenticated).",
                                            evidence=(fp or {}).get("evidence", ""),
                                            taxonomy={"ms": "Capability/architecture disclosure", "owasp_asi": "ASI03"},
                                            remediation="Bind to localhost / require authentication; do not expose inference servers.",
                                            detection="Flag inference servers (Ollama/vLLM/etc.) exposed on the network.",
                                            target=host + ":" + str(port)))
    triage.score(res)
    res.finished = res.started
    return res
