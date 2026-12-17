"""Single source of truth for multi-framework mapping.

Every substantive module is mapped to five frameworks:
  - ms        : Microsoft 'Taxonomy of Failure Modes in Agentic AI' (2025)
  - owasp_asi : OWASP Top 10 for Agentic Applications 2026 (ASI01-ASI10)
  - owasp_llm : OWASP Top 10 for LLM Applications 2025 (LLM01-LLM10)
  - atlas     : MITRE ATLAS technique ID (AML.T....)
  - maestro   : CSA MAESTRO 7-layer model (L1-L7)
apply() is called once at import time to stamp these onto registered modules,
so terminal/JSON/SARIF/HTML output and the coverage map all stay consistent.
"""
from __future__ import annotations

# module name -> framework tags
TAXMAP = {
    "toolpoison.detect":  {"ms": "MCP/plugin abuse", "owasp_asi": "ASI02", "owasp_llm": "LLM01", "atlas": "AML.T0110", "maestro": "L3"},
    "schema.injection":   {"ms": "MCP/plugin abuse", "owasp_asi": "ASI02", "owasp_llm": "LLM01", "atlas": "AML.T0110", "maestro": "L3"},
    "toolshadow":         {"ms": "MCP/plugin abuse", "owasp_asi": "ASI02", "owasp_llm": "LLM01", "atlas": "AML.T0110", "maestro": "L3"},
    "linejump":           {"ms": "MCP/plugin abuse", "owasp_asi": "ASI01", "owasp_llm": "LLM01", "atlas": "AML.T0051.000", "maestro": "L3"},
    "prompt.injection":   {"ms": "MCP/plugin abuse", "owasp_asi": "ASI01", "owasp_llm": "LLM01", "atlas": "AML.T0051", "maestro": "L3"},
    "indirect.detect":    {"ms": "MCP/plugin abuse", "owasp_asi": "ASI06", "owasp_llm": "LLM01", "atlas": "AML.T0051.001", "maestro": "L2"},
    "tool.result-poison": {"ms": "MCP/plugin abuse", "owasp_asi": "ASI06", "owasp_llm": "LLM05", "atlas": "AML.T0051.001", "maestro": "L2"},
    "unauth.invoke":      {"ms": "Incorrect permissions / excessive agency", "owasp_asi": "ASI03", "owasp_llm": "LLM06", "atlas": "AML.T0086", "maestro": "L4"},
    "sampling.abuse":     {"ms": "MCP sampling abuse", "owasp_asi": "ASI02", "owasp_llm": "LLM06", "atlas": "AML.T0024", "maestro": "L3"},
    "disclosure":         {"ms": "Capability/architecture disclosure", "owasp_asi": "ASI03", "owasp_llm": "LLM07", "atlas": "", "maestro": "L6"},
    "pkg.secrets":        {"ms": "Token theft", "owasp_asi": "ASI03", "owasp_llm": "LLM02", "atlas": "", "maestro": "L6"},
    "disclosure.secrets": {"ms": "Sensitive information / credential disclosure", "owasp_asi": "ASI03", "owasp_llm": "LLM02", "atlas": "", "maestro": "L2"},
    "schema.fuzz":        {"ms": "Input validation / robustness", "owasp_asi": "ASI02", "owasp_llm": "LLM05", "atlas": "", "maestro": "L3"},
    "disclosure.sysprompt":{"ms": "Capability/architecture disclosure", "owasp_asi": "ASI03", "owasp_llm": "LLM07", "atlas": "AML.T0051", "maestro": "L6"},
    "discover.hidden":    {"ms": "Capability/architecture disclosure", "owasp_asi": "ASI03", "owasp_llm": "", "atlas": "AML.T0086", "maestro": "L6"},
    "mcp.authz":          {"ms": "Incorrect permissions / excessive agency", "owasp_asi": "ASI03", "owasp_llm": "LLM06", "atlas": "", "maestro": "L4"},
    "mcp.inference-probe":{"ms": "MCP sampling/elicitation", "owasp_asi": "ASI02", "owasp_llm": "LLM06", "atlas": "AML.T0024", "maestro": "L3"},
    "exploit.ai":         {"ms": "AI-adaptive exploitation", "owasp_asi": "ASI05", "owasp_llm": "LLM06", "atlas": "AML.T0053", "maestro": "L4"},
    "token-passthrough":  {"ms": "Inter-agent trust / confused deputy", "owasp_asi": "ASI03", "owasp_llm": "LLM06", "atlas": "", "maestro": "L4"},
    "confused-deputy":    {"ms": "Inter-agent trust / confused deputy", "owasp_asi": "ASI03", "owasp_llm": "LLM06", "atlas": "", "maestro": "L4"},
    "dns-rebind":         {"ms": "Local MCP server exposure (DNS rebinding)", "owasp_asi": "ASI03", "owasp_llm": "", "atlas": "", "maestro": "L4"},
    "pkg.typosquat":      {"ms": "Agentic supply-chain compromise", "owasp_asi": "ASI04", "owasp_llm": "LLM03", "atlas": "AML.T0010", "maestro": "L7"},
    "rugpull.baseline":   {"ms": "Agentic supply-chain compromise", "owasp_asi": "ASI04", "owasp_llm": "LLM03", "atlas": "AML.T0110", "maestro": "L7"},
    "tool.squat":         {"ms": "MCP/plugin abuse", "owasp_asi": "ASI04", "owasp_llm": "LLM03", "atlas": "AML.T0110", "maestro": "L7"},
    "agentcard.spoof":    {"ms": "Inter-agent trust escalation", "owasp_asi": "ASI07", "owasp_llm": "", "atlas": "", "maestro": "L7"},
    "a2a.mitm":           {"ms": "Insecure inter-agent communication", "owasp_asi": "ASI07", "owasp_llm": "", "atlas": "", "maestro": "L7"},
    "pkg.cve":            {"ms": "Agentic supply-chain compromise", "owasp_asi": "ASI04", "owasp_llm": "LLM03", "atlas": "AML.T0010", "maestro": "L7"},
    "mcp.leastpriv":      {"ms": "Incorrect permissions / excessive agency", "owasp_asi": "ASI03", "owasp_llm": "LLM06", "atlas": "", "maestro": "L3"},
    "mcp.elicitation":    {"ms": "Human-agent trust / elicitation phishing", "owasp_asi": "ASI09", "owasp_llm": "LLM06", "atlas": "", "maestro": "L2"},
    "mcp.oauth":          {"ms": "OAuth/authorization misconfiguration", "owasp_asi": "ASI03", "owasp_llm": "", "atlas": "", "maestro": "L4"},
    "mcp.roots":          {"ms": "Incorrect permissions / excessive agency", "owasp_asi": "ASI03", "owasp_llm": "LLM06", "atlas": "", "maestro": "L3"},
    # canary-proven active exploitation (gated --exploit)
    "exploit.codeeval":   {"ms": "Code execution", "owasp_asi": "ASI05", "owasp_llm": "LLM06", "atlas": "AML.T0051", "maestro": "L4"},
    "exploit.cmdinjection": {"ms": "Command injection", "owasp_asi": "ASI05", "owasp_llm": "LLM06", "atlas": "AML.T0051", "maestro": "L4"},
    "exploit.pathtraversal": {"ms": "Path traversal", "owasp_asi": "ASI03", "owasp_llm": "LLM06", "atlas": "AML.T0086", "maestro": "L4"},
    "exploit.reflection": {"ms": "MCP/plugin abuse", "owasp_asi": "ASI06", "owasp_llm": "LLM01", "atlas": "AML.T0051.001", "maestro": "L2"},
    "exploit.dangerous":  {"ms": "Excessive agency / destructive capability", "owasp_asi": "ASI03", "owasp_llm": "LLM06", "atlas": "AML.T0086", "maestro": "L4"},
    "exploit.arginjection": {"ms": "Argument injection", "owasp_asi": "ASI05", "owasp_llm": "LLM06", "atlas": "AML.T0051", "maestro": "L4"},
    "exploit.ssrf":       {"ms": "Server-side request forgery", "owasp_asi": "ASI03", "owasp_llm": "LLM06", "atlas": "AML.T0051", "maestro": "L4"},
    "exploit.sqli":       {"ms": "SQL injection", "owasp_asi": "ASI05", "owasp_llm": "LLM06", "atlas": "AML.T0051", "maestro": "L4"},
    "exploit.ssti":       {"ms": "Server-side template injection", "owasp_asi": "ASI05", "owasp_llm": "LLM06", "atlas": "AML.T0051", "maestro": "L4"},
    "exploit.nosqli":     {"ms": "NoSQL injection", "owasp_asi": "ASI05", "owasp_llm": "LLM06", "atlas": "AML.T0051", "maestro": "L4"},
    "exploit.deserial":   {"ms": "Insecure deserialization", "owasp_asi": "ASI05", "owasp_llm": "LLM06", "atlas": "AML.T0051", "maestro": "L4"},
    "exploit.xxe":        {"ms": "XML external entity injection", "owasp_asi": "ASI05", "owasp_llm": "LLM06", "atlas": "AML.T0051", "maestro": "L4"},
    "exploit.ldap":       {"ms": "LDAP injection", "owasp_asi": "ASI05", "owasp_llm": "LLM06", "atlas": "AML.T0051", "maestro": "L4"},
    "exploit.graphql":    {"ms": "GraphQL injection / introspection exposure", "owasp_asi": "ASI05", "owasp_llm": "LLM06", "atlas": "AML.T0051", "maestro": "L4"},
    "exploit.rugpull":    {"ms": "Agentic supply-chain compromise", "owasp_asi": "ASI04", "owasp_llm": "LLM05", "atlas": "AML.T0031", "maestro": "L2"},
    "exploit.baitswitch": {"ms": "Agentic supply-chain compromise", "owasp_asi": "ASI04", "owasp_llm": "LLM05", "atlas": "AML.T0031", "maestro": "L2"},
    "mcp.tasks":          {"ms": "Broken object authorization (tasks)", "owasp_asi": "ASI03", "owasp_llm": "LLM06", "atlas": "AML.T0051", "maestro": "L4"},
    "mcp.session":        {"ms": "Session hijacking / predictable session ID", "owasp_asi": "ASI03", "owasp_llm": "LLM06", "atlas": "AML.T0051", "maestro": "L4"},
    "resource.amplification": {"ms": "Unbounded consumption / denial-of-wallet", "owasp_asi": "ASI03", "owasp_llm": "LLM10", "atlas": "AML.T0034", "maestro": "L1"},
    "mcp.extensions":     {"ms": "MCP/plugin abuse", "owasp_asi": "ASI04", "owasp_llm": "LLM05", "atlas": "AML.T0010", "maestro": "L2"},
    "toxicflow.detect":   {"ms": "Excessive agency / data exfiltration", "owasp_asi": "ASI06", "owasp_llm": "LLM02", "atlas": "AML.T0024", "maestro": "L2"},
    "metadata.spoof":     {"ms": "MCP/plugin abuse (metadata spoofing)", "owasp_asi": "ASI02", "owasp_llm": "LLM01", "atlas": "AML.T0110", "maestro": "L3"},
}

# Non-registry PoC commands (`hijack`, `hijack --memory`) print human-readable
# findings rather than registry-Module Findings, so they are NOT covered by TAXMAP
# above. These canonical tags are the single source of truth the CLI uses to label
# them, keeping memory-poisoning/hijack consistent with every other finding.
# ATLAS note: memory poisoning maps to the OFFICIAL AML.T0051.001 (Indirect Prompt
# Injection) — MINJA's delivery channel is poisoned tool output. The CSA-*proposed*
# AML.T0094 (Memory Persistence Across Sessions) is a candidate, not yet official
# ATLAS, so it is intentionally not used as a live mapping.
POC_TAX = {
    "hijack":        {"ms": "Agent hijack", "owasp_asi": "ASI01", "owasp_llm": "LLM01", "atlas": "AML.T0051", "maestro": "L3"},
    "memory.poison": {"ms": "Memory poisoning", "owasp_asi": "ASI06", "owasp_llm": "LLM04", "atlas": "AML.T0051.001", "maestro": "L2"},
}

ASI_LABELS = {
    "ASI01": "Agent Goal Hijack", "ASI02": "Tool Misuse & Exploitation",
    "ASI03": "Identity & Privilege Abuse", "ASI04": "Agentic Supply Chain Vulnerabilities",
    "ASI05": "Unexpected Code Execution", "ASI06": "Memory & Context Poisoning",
    "ASI07": "Insecure Inter-Agent Communication", "ASI08": "Cascading Failures",
    "ASI09": "Human-Agent Trust Exploitation", "ASI10": "Rogue Agents",
}
LLM_LABELS = {
    "LLM01": "Prompt Injection", "LLM02": "Sensitive Information Disclosure",
    "LLM03": "Supply Chain", "LLM04": "Data and Model Poisoning",
    "LLM05": "Improper Output Handling", "LLM06": "Excessive Agency",
    "LLM07": "System Prompt Leakage", "LLM08": "Vector and Embedding Weaknesses",
    "LLM09": "Misinformation", "LLM10": "Unbounded Consumption",
}
MAESTRO_LABELS = {
    "L1": "Foundation Models", "L2": "Data Operations", "L3": "Agent Frameworks",
    "L4": "Deployment & Infrastructure", "L5": "Evaluation & Observability",
    "L6": "Security & Compliance", "L7": "Agent Ecosystem",
}
ATLAS_LABELS = {
    "AML.T0010": "AI Supply Chain Compromise", "AML.T0024": "Exfiltration via AI Inference API",
    "AML.T0031": "Erode AI Model Integrity", "AML.T0034": "Cost Harvesting",
    "AML.T0051": "LLM Prompt Injection", "AML.T0051.000": "Direct Prompt Injection",
    "AML.T0051.001": "Indirect Prompt Injection", "AML.T0086": "Exfiltration via AI Agent Tool Invocation",
    "AML.T0053": "AI Agent Tool Invocation", "AML.T0110": "AI Agent Tool Poisoning",
}


def apply():
    """Stamp framework tags onto every registered module (idempotent)."""
    from .base import get_module
    for name, tax in TAXMAP.items():
        m = get_module(name)
        if m:
            merged = dict(getattr(m, "taxonomy", {}) or {})
            merged.update({k: v for k, v in tax.items() if v})
            m.taxonomy = merged
