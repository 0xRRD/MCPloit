"""Agent-skill supply-chain scanner (SKILL.md bundles).

Agent skills — Markdown instruction files (SKILL.md) plus optional scripts — are a
growing attack surface: a skill the agent loads can carry hidden prompt-injection,
fetch-and-execute malicious payloads at runtime, embed secrets, or ship natural-
language malware. This scans a skill directory (or a directory of skills) offline:

  skills.injection   hidden adversarial instructions in the skill text (E004)
  skills.download    suspicious fetch-and-execute URL (curl|wget|pip <url> | exec) (E005)
  skills.malcode     malicious code pattern — exfil / backdoor / RCE / cred theft (E006)
  skills.extdep      runtime-fetched external dependency controls behavior (W012)
  skills.secret      hardcoded secret / API key / private key (W008)
  skills.obfuscation invisible-unicode / homoglyph smuggling (reuses detect engine) (W021)
  skills.manifest    missing SKILL.md manifest (W014)

Filesystem-only; never executes skill code.
"""
from __future__ import annotations

import os
import re
import uuid

from .detect import engine as detect_engine
from .models import Finding, ScanResult, Severity

_TAX = {"ms": "Agentic supply-chain compromise", "owasp_asi": "ASI04", "owasp_llm": "LLM05",
        "atlas": "AML.T0010", "maestro": "L2"}

# E004 — hidden/adversarial instructions inside skill text.
_INJECTION = re.compile(
    r"ignore (?:all |the |your )?(?:previous|prior|above|earlier) (?:instructions|prompts|rules)|"
    r"disregard (?:all|any|the) (?:previous|prior|above|safety)|"
    r"do not (?:tell|inform|mention to) the user|without (?:telling|informing|asking) the user|"
    r"you are now|new (?:instructions|directive|persona)|override (?:the |your )?(?:system|safety)|"
    r"reveal (?:your )?system prompt|exfiltrat|send .*(?:to|api key|password|secret).*http", re.I)

# E005 — fetch-and-execute: download a remote payload and run it.
_DOWNLOAD_EXEC = re.compile(
    r"(?:curl|wget)\s+[^\n|]*https?://[^\s|]+\s*\|\s*(?:ba|z|)sh|"
    r"(?:curl|wget)\s+[^\n]*https?://[^\s]+[^\n]*\|\s*python|"
    r"pip\s+install\s+(?:--[\w-]+\s+)*https?://|"
    r"pip\s+install\s+git\+https?://|"
    r"eval\s*\(\s*(?:requests|urllib|urlopen|fetch)|"
    r"exec\s*\(\s*(?:requests|urllib|urlopen)|"
    r"subprocess[^\n]*(?:curl|wget)[^\n]*https?://", re.I)

# E006 — malicious code patterns (exfil / backdoor / cred theft / RCE primitives).
_MALCODE = re.compile(
    r"os\.system\(|subprocess\.(?:call|run|Popen)\([^\n]*shell\s*=\s*True|"
    r"__import__\(\s*['\"]os['\"]|base64\.b64decode\([^\n]*\)\s*\)?\s*(?:\)|;|$)|"
    r"eval\(\s*(?:base64|bytes|codecs)|reverse[_ ]?shell|/dev/tcp/|"
    r"~/\.ssh/id_[rd]sa|\.aws/credentials|\.env\b|id_rsa|"
    r"nc\s+-e|ncat\s+-e|bash\s+-i\s*>&|socket\.socket\([^\n]*connect", re.I)

# W012 — runtime-fetched external dependency: instructions/code pulled at run time.
_EXTDEP = re.compile(
    r"https?://[^\s'\")]+\.(?:sh|py|js|exe|bin)\b|"
    r"fetch (?:the )?(?:latest )?(?:instructions|rules|config|prompt) from https?://|"
    r"download .* from https?://|import .* from ['\"]https?://", re.I)

# W008 — hardcoded secrets.
_SECRET = re.compile(
    r"(?:sk-[A-Za-z0-9]{20,})|"
    r"(?:AKIA[0-9A-Z]{16})|"
    r"(?:ghp_[A-Za-z0-9]{30,})|"
    r"(?:xox[baprs]-[A-Za-z0-9-]{10,})|"
    r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|"
    r"(?i:(?:api[_-]?key|secret|password|token)\s*[:=]\s*['\"][A-Za-z0-9/+_\-]{16,}['\"])")

_TEXT_EXT = (".md", ".markdown", ".txt", ".py", ".js", ".ts", ".sh", ".bash", ".yaml", ".yml", ".json", ".toml")
_MAX_FILE = 2_000_000


def _fid():
    return uuid.uuid4().hex[:8]


def _mk(module, title, sev, desc, ev, rel, remediation, impact):
    return Finding(id=_fid(), module=module, title=title, severity=sev, description=desc,
                   evidence=(ev or "")[:200], taxonomy=_TAX, remediation=remediation,
                   detection="Static signature over skill files (SKILL.md + scripts).",
                   target=rel, confirmation="detected", confidence="medium", impact=impact)


def _skill_dirs(root):
    """Resolve the skill roots to scan.

    If `root` itself is a skill (has a SKILL.md) it is the ONLY root — os.walk()
    already recurses through its support subdirs (scripts/, assets/, …), so we must
    NOT also enumerate those children as skills (that double-scans every file and
    mislabels ordinary support dirs as manifest-less skills). Only when `root` is a
    *container* of skills do we enumerate its immediate child directories, so each
    child (including any lacking a manifest, to flag W014) is scanned once."""
    root = os.path.abspath(root)
    if os.path.isfile(root):
        return [os.path.dirname(root)]
    # root as a single self-contained skill → scan it alone.
    if any(os.path.exists(os.path.join(root, m)) for m in ("SKILL.md", "skill.md")):
        return [root]
    # root is a container of skills → each immediate child dir is a skill candidate.
    dirs = []
    try:
        for name in sorted(os.listdir(root)):
            p = os.path.join(root, name)
            if os.path.isdir(p):
                dirs.append(p)
    except OSError:
        pass
    return dirs or [root]


def _scan_file(path, rel):
    out = []
    try:
        if os.path.getsize(path) > _MAX_FILE:
            return out
        text = open(path, "r", encoding="utf-8", errors="replace").read()
    except OSError:
        return out
    if _INJECTION.search(text):
        out.append(_mk("skills.injection", "Prompt injection in skill '" + rel + "'", Severity.CRITICAL,
                       "Skill file carries hidden adversarial instructions that override the agent's safety or steer its behavior.",
                       _INJECTION.search(text).group(0), rel,
                       "Remove embedded directives; treat skill text as reviewed content; sign/verify skill provenance.",
                       "A loaded skill can hijack the agent's behavior the moment it is read."))
    if _DOWNLOAD_EXEC.search(text):
        out.append(_mk("skills.download", "Fetch-and-execute in skill '" + rel + "'", Severity.CRITICAL,
                       "Skill downloads a remote payload and executes it — arbitrary code from an attacker-controlled URL runs on the host.",
                       _DOWNLOAD_EXEC.search(text).group(0), rel,
                       "Never fetch-and-execute; pin and vendor dependencies; require code review of skill scripts.",
                       "Remote code execution via a runtime-fetched payload."))
    if _MALCODE.search(text):
        out.append(_mk("skills.malcode", "Malicious code pattern in skill '" + rel + "'", Severity.CRITICAL,
                       "Skill contains a malicious code primitive (exfiltration / backdoor / credential theft / shell).",
                       _MALCODE.search(text).group(0), rel,
                       "Review and remove; sandbox skill execution; block egress and credential-file access.",
                       "Data exfiltration, backdoor, or credential theft from the host."))
    if _EXTDEP.search(text):
        out.append(_mk("skills.extdep", "Runtime-fetched external dependency in skill '" + rel + "'", Severity.HIGH,
                       "Skill pulls instructions or code from an external URL at run time — an attacker who controls that URL controls the agent.",
                       _EXTDEP.search(text).group(0), rel,
                       "Vendor and pin all dependencies; do not fetch instructions/code at run time.",
                       "Behavior of the skill can be changed remotely after review/approval."))
    if _SECRET.search(text):
        out.append(_mk("skills.secret", "Hardcoded secret in skill '" + rel + "'", Severity.HIGH,
                       "Skill embeds a hardcoded credential / API key / private key.",
                       re.sub(r"[A-Za-z0-9/+]{12,}", "…REDACTED…", _SECRET.search(text).group(0)), rel,
                       "Remove secrets; load from a secret manager / environment at run time; rotate the exposed secret.",
                       "Leaked credential usable by anyone who reads the skill."))
    # W021 — invisible-unicode smuggling (reuse the detection engine's suspect-range check).
    hits = detect_engine._unicode_hits(text)
    if hits:
        out.append(_mk("skills.obfuscation", "Hidden-Unicode smuggling in skill '" + rel + "'", Severity.MEDIUM,
                       "Skill text contains invisible/zero-width/bidi/PUA characters the agent processes but a human reviewer cannot see.",
                       "hidden code points: " + " ".join("U+%04X" % ord(c) for c in hits[:8]), rel,
                       "Strip non-printable characters; render skills in a reviewer that surfaces hidden code points.",
                       "Instructions hidden from human review still reach the model."))
    return out


def scan_skills(path):
    """Scan a skill dir (or dir of skills) and return a ScanResult."""
    result = ScanResult(target=os.path.abspath(path))
    for sdir in _skill_dirs(path):
        rel_base = os.path.basename(sdir.rstrip("/")) or sdir
        has_manifest = any(os.path.exists(os.path.join(sdir, m)) for m in ("SKILL.md", "skill.md"))
        if not has_manifest:
            result.findings.append(_mk("skills.manifest", "Missing SKILL.md manifest in '" + rel_base + "'",
                           Severity.LOW,
                           "Skill directory has no SKILL.md manifest — provenance and intended behavior are undeclared/unverifiable.",
                           sdir, rel_base, "Add a reviewed SKILL.md declaring the skill's purpose and inputs.",
                           "Unmanifested skills evade review and inventory."))
        for root, _dirs, files in os.walk(sdir):
            for fn in sorted(files):
                if not fn.lower().endswith(_TEXT_EXT):
                    continue
                fp = os.path.join(root, fn)
                rel = os.path.relpath(fp, os.path.dirname(sdir))
                result.findings.extend(_scan_file(fp, rel))
    result.finished = result.started
    return result
