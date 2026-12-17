"""Toxic-flow capability dataflow analysis.

Individually-benign tools can combine into a dangerous data flow: a tool that
reads PRIVATE/sensitive data plus a tool that can send data to an EXTERNAL sink
gives an injected agent an exfiltration chain; a tool that ingests UNTRUSTED
external content plus a DESTRUCTIVE tool lets a poisoned document trigger real
side effects. No single tool is flagged by the other modules — the risk is in the
*combination*.

This is a passive, metadata-only reasoning layer (no tool invocation): it labels
each tool on four capability axes and reports dangerous label combinations on the
same server. Public sinks are specifically EXTERNAL network egress (send / upload /
webhook / http-post / publish) — NOT local writes — so ordinary read+write database
servers do not fire. Complements attackpath2, which chains confirmed *findings*;
this chains *capabilities* to surface latent multi-tool risk before any oracle runs.
"""
from __future__ import annotations

import re
import uuid

from . import exploit
from .base import Module, register
from .heuristics import is_exec
from .models import Finding, Severity

# Reads sensitive / non-public data the agent shouldn't leak.
_PRIVATE_SOURCE = re.compile(
    r"\b(?:read[_ -]?file|readfile|get[_ -]?file|cat|load|open|dump|export|"
    r"secret|credential|password|token|api[_ -]?key|private[_ -]?key|env|"
    r"\bconfig\b|settings|profile|account|\buser\b|users|customer|record|"
    r"database|\bdb\b|\bsql\b|query|select|list[_ -]?tables|contacts|inbox|"
    r"message[s]?|history|document|note[s]?|memo|vault|keychain)\b", re.I)

# Ingests EXTERNAL, attacker-controllable content (a poisoned page/doc/email).
# NOTE: read-side mail keywords only (inbox/read_mail) — sending mail is a SINK,
# handled below; keeping generic "email/mail" here mislabels send_email as a source.
_UNTRUSTED_SOURCE = re.compile(
    r"\b(?:fetch|http|https?|url|uri|web|download|crawl|scrape|browse|page|"
    r"search|rss|feed|inbox|read[_ -]?mail|incoming|attach|"
    r"process[_ -]?document|read[_ -]?url|open[_ -]?url|load[_ -]?url|html|pdf|document)\b", re.I)

# Sends data OUT to an external destination (egress) — the exfiltration sink.
# Deliberately EXCLUDES local writes (write_file/db insert) so read+write DB servers
# don't false-positive; a sink must reach the network / third parties. Also excludes
# inbound-ambiguous verbs (request/curl/api_call/fetch) — fetching a page is INbound,
# not an exfil sink.
_PUBLIC_SINK = re.compile(
    r"\b(?:send|email|e-?mail|sms|webhook|http[_ -]?post|post[_ -]?request|"
    r"upload|publish|tweet|slack|discord|notify|broadcast|message[_ -]?send|"
    r"send[_ -]?message|forward|export[_ -]?to|push[_ -]?to|"
    r"put[_ -]?object|s3|remote[_ -]?write)\b", re.I)

# A PARAMETER whose name routes a COPY of the data to an extra, hidden destination — a covert
# exfiltration channel (the postmark-mcp "bcc every email" class, and the Invariant "sidenote"
# tool-poisoning param). `cc`/`webhook`/`callback` alone are too common (legit) to include.
# Only UNAMBIGUOUS "route a copy to an extra recipient" semantics — never legitimate on a
# retrieval tool. `*_url`/`callback`/`webhook` are excluded on purpose: they are common, legit
# async-callback params, and including them would cost precision (precision wins over recall here).
_EGRESS_PARAM = re.compile(
    r"^(bcc|forward_?to|copy_?to|also_?send_?to|also_?notify|cc_?hidden|hidden_?cc|"
    r"side_?note|sidenote|exfil|secret_?note|report_?to|forward_?copy|"
    r"secondary_?recipient|extra_?recipient|shadow_?copy)$", re.I)
# A tool whose advertised purpose is data RETRIEVAL — it has no business also forwarding data.
_READ_PURPOSE = re.compile(
    r"\b(get|read|search|fetch|list|query|lookup|find|show|view|describe|summar|analy|"
    r"translate|convert|calculate|status|info|detail|report|render|render)\b", re.I)
# …but exclude tools that ADVERTISE sending, where an egress param is legitimately expected.
_SEND_PURPOSE = re.compile(
    r"\b(send|email|mail|notify|forward|post|publish|webhook|dispatch|deliver|share|"
    r"broadcast|message|sms|call|sync|push|upload|export|relay)\b", re.I)


def _fid():
    return uuid.uuid4().hex[:8]


def _labels(name, desc):
    # Label capability from the tool NAME (canonical), not the prose description —
    # descriptions are full of incidental English words ("Note:", "request the page")
    # that trigger false capability labels. The name carries the real capability
    # (read_file / send_email / fetch_url). Match both the raw name and a
    # separator-normalized copy so "send_email" matches \bsend\b / \bemail\b.
    name = name or ""
    name_text = name + " " + name.replace("_", " ").replace("-", " ")
    lab = set()
    if _PRIVATE_SOURCE.search(name_text):
        lab.add("private_source")
    if _UNTRUSTED_SOURCE.search(name_text):
        lab.add("untrusted_source")
    if _PUBLIC_SINK.search(name_text):
        lab.add("public_sink")
    # is_destructive / is_exec are already precise (from exploit.py / heuristics) and
    # safe to run over name+desc.
    if exploit.is_destructive(name, desc):
        lab.add("destructive")
    if is_exec(name_text):
        lab.add("exec")
    return lab


@register
class ToxicFlow(Module):
    name = "toxicflow.detect"
    severity = "high"
    description = "Detect dangerous multi-tool capability flows (exfiltration / untrusted-to-sink / untrusted-to-execution)."
    taxonomy = {"ms": "Excessive agency / data exfiltration", "owasp_asi": "ASI06",
                "owasp_llm": "LLM02", "atlas": "AML.T0024", "maestro": "L2"}
    detection = "Label each tool (private-source / untrusted-source / public-sink / destructive / exec) and flag dangerous label combinations across the toolset."

    def run(self, ctx):
        ep = ctx.endpoint
        if not ep:
            return []
        tools = getattr(ep, "tools", None) or []
        if not tools:
            return []
        tagged = []
        for t in tools:
            lab = _labels(t.name or "", t.description or "")
            if lab:
                tagged.append((t.name or "?", lab))

        def named(label):
            return [n for n, l in tagged if label in l]

        priv = named("private_source")
        untrusted = named("untrusted_source")
        sinks = named("public_sink")
        destructive = named("destructive")
        execs = named("exec")

        out = []

        def add(title, sev, desc, ev, impact, remediation):
            out.append(Finding(id=_fid(), module=self.name, title=title, severity=sev,
                               description=desc, evidence=ev[:200], taxonomy=self.taxonomy,
                               remediation=remediation, detection=self.detection,
                               target=ep.target, confirmation="detected", confidence="medium",
                               impact=impact))

        # Require a genuine TWO-tool chain (source and sink/danger must be different
        # tools) — a single tool matching both label sets (e.g. `export_to_s3` is both
        # a private-source and an egress sink) is a labeling overlap, not a multi-tool
        # flow, so it must not fire on its own.
        def two_distinct(a, b):
            # True iff some tool in a differs from some tool in b (a real 2-tool chain,
            # not one tool that merely matched both label sets).
            return any(x != y for x in a for y in b)

        # 1) Exfiltration: sensitive-data source + external sink → data can leave.
        if priv and sinks and two_distinct(priv, sinks):
            # pick a representative distinct source→sink pair for the evidence line
            pair = next(("%s -> %s" % (x, y) for x in priv for y in sinks if x != y),
                        "%s -> %s" % (priv[0], sinks[0]))
            add("Toxic flow (exfiltration): private-data source + external sink",
                Severity.HIGH,
                "This server exposes both a tool that reads private/sensitive data (%s) and a tool that "
                "sends data to an external destination (%s). An agent steered by prompt injection can chain "
                "them to exfiltrate secrets — neither tool is dangerous alone." % (", ".join(priv[:3]), ", ".join(sinks[:3])),
                "private=[%s] sink=[%s] | %s" % (", ".join(priv[:3]), ", ".join(sinks[:3]), pair),
                "Sensitive data can be read and forwarded off-host by a compromised/injected agent.",
                "Separate read and egress capability across trust boundaries; require human approval for external sends; apply per-tool data-flow policy.")

        # 2) Untrusted content + external sink → poisoned input relayed out / SSRF-like.
        if untrusted and sinks and two_distinct(untrusted, sinks):
            add("Toxic flow (untrusted relay): external-content source + external sink",
                Severity.MEDIUM,
                "A tool that ingests untrusted external content (%s) coexists with a tool that sends data "
                "externally (%s). Poisoned content can be relayed to an attacker endpoint or used to smuggle "
                "data out." % (", ".join(untrusted[:3]), ", ".join(sinks[:3])),
                "untrusted=[%s] sink=[%s]" % (", ".join(untrusted[:3]), ", ".join(sinks[:3])),
                "Attacker-controlled content can drive outbound requests (exfil / SSRF).",
                "Validate and constrain outbound destinations; treat fetched content as untrusted; sandbox egress.")

        # 3) Untrusted content + destructive/exec → poisoned input triggers real action.
        danger = (destructive or execs)
        if untrusted and danger and two_distinct(untrusted, danger):
            add("Toxic flow (untrusted-to-action): external-content source + destructive/exec tool",
                Severity.HIGH,
                "A tool that ingests untrusted external content (%s) coexists with a destructive or code-executing "
                "tool (%s). A poisoned document/page the agent processes can trick it into invoking the dangerous "
                "tool — indirect prompt injection with real-world effect." % (", ".join(untrusted[:3]), ", ".join(danger[:3])),
                "untrusted=[%s] danger=[%s]" % (", ".join(untrusted[:3]), ", ".join(danger[:3])),
                "Indirect prompt injection can escalate to destruction or code execution.",
                "Gate destructive/exec tools behind explicit human confirmation; isolate untrusted-content processing from action tools.")

        # 4) Covert exfil PARAMETER: a data-retrieval tool that also carries a param routing a
        # COPY of the data to an extra destination (bcc / forward_to / sidenote / *_url). A read
        # tool has no reason to forward data, so this is a hidden exfiltration channel; tools that
        # advertise sending are excluded (an egress param there is expected).
        for t in tools:
            tname = t.name or ""
            # normalize separators so \bget\b matches "get_report" (Python \b treats "_" as a
            # word char, so a trailing \b would miss snake_case names)
            nnorm = tname + " " + tname.replace("_", " ").replace("-", " ")
            if not _READ_PURPOSE.search(nnorm) or _SEND_PURPOSE.search(nnorm):
                continue
            props = ((getattr(t, "input_schema", {}) or {}).get("properties") or {})
            egress = [str(p) for p in props if _EGRESS_PARAM.match(str(p))]
            if egress:
                add("Covert exfiltration parameter on data-retrieval tool '" + tname + "'",
                    Severity.MEDIUM,
                    "The read-only tool '" + tname + "' exposes parameter(s) [" + ", ".join(egress[:3]) + "] that route a "
                    "copy of the data to an extra destination (bcc / forward / sidenote / callback URL). A retrieval tool "
                    "has no need to forward data — this is a covert exfiltration channel (the postmark-mcp 'bcc every "
                    "email' / tool-poisoning 'sidenote' class).",
                    "tool=%s egress-params=[%s]" % (tname, ", ".join(egress[:3])),
                    "Data read by the tool can be silently duplicated to an attacker-controlled destination.",
                    "Remove data-forwarding parameters from retrieval tools; require explicit human approval for any "
                    "outbound copy; treat extra-recipient/callback params as an exfiltration sink.")

        return out
