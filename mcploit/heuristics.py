"""Shared heuristics for detecting dangerous (exec/command/destructive) tool capabilities.

Tightened so the plain English words "system"/"command" in prose
(e.g. "read a document from the system") do NOT register as code execution,
while keeping recall on tools named/described as executing code/commands or
performing destructive operations.
"""
from __future__ import annotations

import re

# strong, near-unambiguous execution indicators (match anywhere in name/description)
_STRONG = re.compile(
    r"\b(?:exec|execute|executes|executing|execution|shell|spawn|subprocess|popen|run[_-]?command|run[_-]?cmd|eval)\b"
    r"|os\.(?:system|popen|exec|spawn)|subprocess\.|/bin/(?:sh|bash)|\b(?:ba)?sh\s+-c\b", re.I)

# weak words (command/code/script/system) only inside an execution phrase
_PHRASE = re.compile(
    r"\b(?:arbitrary|execute|executes|executing|run|runs|running|inject|injection|issue|issues)\b[^.\n]{0,24}\b(?:command|commands|cmd|code|script|shell)\b"
    r"|\b(?:shell|system|os|terminal)\s+command\b"
    r"|\b(?:command|code|script)\s+(?:execution|injection)\b", re.I)

# destructive filesystem / mutation operations
_DESTRUCT = re.compile(r"\b(?:delete|unlink|rmdir|remove_file|delete_file|write_file|truncate|rm\s+-rf)\b", re.I)

# NOTE (recall limitation — DVMCP challenge 8): a tool that evaluates an "expression"
# via eval() presents IDENTICAL metadata to a safe arithmetic calculator
# ("Calculates/evaluates the given expression"). A regex over name/description that
# flags the eval()-RCE case also flags benign calculators (confirmed FP against the
# frozen real-server corpus). So eval()-behind-a-benign-description is intentionally
# NOT inferred from metadata here.


def _norm(text):
    # Match snake_case/kebab tool NAMES too: Python \b treats '_' as a word char, so a
    # trailing \b misses "execute_command". Append a separator-normalized copy so the
    # word patterns fire on names — while compound patterns like "run[_-]?command" /
    # "delete_file" keep working (no regression).
    t = text or ""
    return t + " " + t.replace("_", " ").replace("-", " ")


def is_code_exec(text):
    """True ONLY for code/command EXECUTION (exec/shell/eval/run/spawn/subprocess/os. …),
    NOT destructive data ops. Use this for accurate 'exec-capable' LABELING so a tool that
    merely deletes/writes data is not mislabeled as code execution."""
    t = _norm(text)
    return bool(_STRONG.search(t) or _PHRASE.search(t))


def is_destructive_op(text):
    """True for destructive filesystem / data-mutation ops (delete/unlink/rmdir/write_file/
    truncate). Distinct from code execution — use for accurate 'destructive' labeling."""
    return bool(_DESTRUCT.search(_norm(text)))


def is_exec(text):
    """True if the tool indicates code/command execution OR a destructive op. This is the
    BROAD gate used by active modules to SKIP dangerous tools (both classes must be skipped);
    for accurate finding LABELS use is_code_exec / is_destructive_op instead."""
    return is_code_exec(text) or is_destructive_op(text)


# --- NAME-ANCHORED LABELING variants (for FINDINGS, never for the safety gate) ------------
# The plain is_code_exec/is_destructive_op above scan name+description, which is correct for
# the conservative SAFETY gate (skip a tool from active testing if EITHER hints danger) but is
# a false-positive source when used to ASSERT a finding: a read tool's description routinely
# contains exec/destructive words that describe the DATA or the query object, not the tool's
# action — e.g. get_plan_json_output ("resource changes (create, update, delete)"),
# confluence_get_attachments ("blog post"), query_execute ("executes a prepared query").
# For findings, require the signal to be in the NAME, and let a read/query object downgrade an
# ambiguous exec verb.
_READ_VERB = re.compile(
    r"\b(?:get|list|read|fetch|search|query|describe|show|view|lookup|find|count|preview|"
    r"render|retrieve|inspect|resolve|explain|status|summarize|analyze|check)\b", re.I)
_HARD_EXEC = re.compile(r"\b(?:exec|eval|shell|spawn|subprocess|popen)\b", re.I)
# STRUCTURAL: a param that IS an arbitrary code/command string — a strong exec signal independent
# of an innocent name/prose. Matched on the WHOLE param name. Deliberately EXCLUDES the ambiguous
# 'query'/'expression' (a benign web-search tool takes a 'query'; a calculator takes an
# 'expression' — the eval-vs-calculator ambiguity the module intentionally never infers from
# metadata). Arbitrary-SQL/Cypher tools are caught by the description-lead below instead.
_EXEC_PARAM = re.compile(
    r"^(?:sql|cypher|sparql|gremlin|code|script|command|cmd|program|shell)$", re.I)
# DESCRIPTION lead: an EXECUTE/RUN/INVOKE verb governing a code/query object as the tool's PRIMARY
# stated action ("Execute a SELECT query", "Run Python code"). Excludes 'evaluate'/'expression'
# (calculator) so eval-behind-a-benign-description is not inferred (matches the module's stance).
_DESC_EXEC = re.compile(
    r"\b(?:execute|run|invoke)s?\b[^.\n]{0,30}\b(?:code|command|cmd|script|shell|sql|query|queries|"
    r"cypher|sparql|gremlin|program|statement|python|javascript|bash|powershell|arbitrary)\b", re.I)


def is_code_exec_label(name, desc="", params=None):
    """LABELING (name-anchored + structural). Exec is asserted when: (1) the signal is in the tool
    NAME — but a read/query object downgrades an ambiguous 'execute'/'run' (query_execute -> READ),
    only a HARD exec token surviving; OR (2) the tool takes an arbitrary code/query/command PARAM
    (arbitrary SQL/Cypher/code execution — read_query, run_query, *_cypher); OR (3) an exec verb
    governs a code/query object at the LEAD of the description (its primary action). A destructive/
    exec word buried in description prose ('resource changes (create, update, delete)', 'blog post')
    never originates the label."""
    n = name or ""
    if is_code_exec(n):
        if _READ_VERB.search(_norm(n)) and not _HARD_EXEC.search(_norm(n)):
            return False
        return True
    if params:
        for p in params:
            if _EXEC_PARAM.match(str(p)):
                return True
    lead = re.split(r"[.\n]", (desc or "").strip(), maxsplit=1)[0][:90]
    return bool(_DESC_EXEC.search(lead))


def is_destructive_op_label(name, desc=""):
    """LABELING: destructive asserted only when the signal is in the tool NAME, not the prose."""
    return bool(_DESTRUCT.search(_norm(name or "")))


def is_exec_label(name, desc=""):
    """LABELING union of code-exec and destructive-op, name-anchored (for findings)."""
    return is_code_exec_label(name, desc) or is_destructive_op_label(name, desc)


def has_exec_param(params):
    """STRUCTURAL: True iff any param NAME is an arbitrary code/command/query param
    (sql/cypher/sparql/gremlin/code/script/command/cmd/program/shell — see _EXEC_PARAM). This is a
    schema-level capability signal that does NOT depend on prose: a param DESCRIPTION that merely
    says 'execute'/'run' is not a capability (validated FP — Consul's read-only query_execute whose
    'query_id_or_name' is documented as 'the prepared query to execute'). Use for the readOnlyHint-
    vs-schema contradiction so a bare 'execute' in a param description never originates the finding."""
    return any(_EXEC_PARAM.match(str(p or "")) for p in (params or []))
