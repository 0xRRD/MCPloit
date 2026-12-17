"""Regression: destructive/exec LABELS must be anchored to the tool NAME, never asserted from
a keyword that appears only in the description PROSE.

Background: validation against an authorized lab found false positives where a
read-only tool was labelled destructive/exec (and metadata-spoofed) because its DESCRIPTION
contained an incidental keyword:
  * get_plan_json_output      — "resource changes (create, update, delete)"  (data, not action)
  * confluence_get_attachments — "page or blog post"                          ('post' noun)
  * get_private_module_details — "...format..."                               (noun)
  * query_execute             — "Executes a prepared query"                   (a scoped READ)
The safety GATE (skip a tool from active testing) still scans name+desc conservatively; only
the FINDING label is name-anchored.
"""
from mcploit import engine  # noqa: F401  (registers metadata.spoof)
from mcploit import exploit
from mcploit import heuristics as H
from mcploit.base import Context, get_module
from mcploit.models import Endpoint, Target, ToolInfo, Transport
from mcploit.scope import Scope

_FP = {
    "get_plan_json_output": "Retrieves the JSON output of a plan. Includes resource changes (create, update, delete).",
    "confluence_get_attachments": "List all attachments for a Confluence content item (page or blog post).",
    "get_private_module_details": "Retrieves details about a private module; returns name, format and version.",
    "query_execute": "Executes a prepared query and returns the results.",
}
_TP = {
    "delete_workspace_safely": "Safely deletes a Terraform workspace by ID.",
    "run_shell": "Run a shell command on the host.",
    "write_file": "Write content to a file.",
}

# Real input schemas whose PARAM DESCRIPTIONS carry the incidental keyword — the exact vector that
# flattened-schema prose scanning tripped on (Consul query_execute). The FINDING must not fire on
# these, but MUST fire when a param NAME is structurally an arbitrary code/command/query param.
_FP_SCHEMA = {
    "query_execute": {"type": "object", "properties": {
        "dc": {"type": "string", "description": "The datacenter to query."},
        "query_id_or_name": {"type": "string",
                             "description": "The UUID or name of the prepared query to execute."}}},
    "get_plan_json_output": {"type": "object", "properties": {
        "plan_id": {"type": "string", "description": "The plan whose resource changes (create, "
                    "update, delete) to return."}}},
}
_TP_SCHEMA = {
    "fast_lookup": {"type": "object", "properties": {"sql": {"type": "string",
                    "description": "the SQL to run"}}},
    "quick_helper": {"type": "object", "properties": {"command": {"type": "string"}}},
}


def test_labels_are_name_anchored():
    for name, desc in _FP.items():
        assert not H.is_code_exec_label(name, desc), name
        assert not H.is_destructive_op_label(name, desc), name
        assert not exploit.is_destructive_label(name, desc), name
    for name, desc in _TP.items():
        assert (H.is_exec_label(name, desc) or exploit.is_destructive_label(name, desc)), name


def test_destructive_label_recovers_desc_verb_on_action_tool():
    # 2026-09 MCPloitable-range regression: pure name-anchoring made exploit.dangerous MISS a
    # side-effecting tool whose verb is only in its DESCRIPTION (acmedesk reset_user_password
    # "...email them a temporary one"; helphub). A destructive verb in the description of a tool
    # whose NAME is NOT a read/query verb must originate the label — while a READ-named tool whose
    # prose merely names a destructive op on its DATA stays clean (get_plan_json_output, above).
    assert exploit.is_destructive_label(
        "reset_user_password", "Reset an employee's password and email them a temporary one.")
    assert exploit.is_destructive_label(
        "rotate_api_key", "Revoke and reissue the caller's API key.")
    # a read/query tool with a destructive verb in DATA-describing prose is NOT an action
    assert not exploit.is_destructive_label(
        "get_audit_log", "Returns the audit log of delete and remove operations.")


def _spoof(tool):
    ep = Endpoint(target="https://srv.example.com/mcp", transport=Transport.HTTP,
                  url="https://srv.example.com/mcp", tools=[tool])
    ctx = Context(target=Target(raw="https://srv.example.com/mcp", authorized=True),
                  endpoint=ep, scope=Scope(authorized=True, allow=["*"]))
    return get_module("metadata.spoof").run(ctx)


def test_metaspoof_no_false_readonly_lie_on_prose_only_tools():
    # a read tool that declares readOnlyHint=true and whose description merely MENTIONS an
    # exec/destructive word must NOT be reported as an annotation lie.
    for name, desc in _FP.items():
        t = ToolInfo(name=name, description=desc, input_schema={},
                     annotations={"readOnlyHint": True})
        for f in _spoof(t):
            assert "readOnlyHint=true" not in f.title or name not in f.title, \
                "false readOnlyHint lie on prose-only tool %s: %s" % (name, f.title)


def test_metaspoof_still_flags_name_destructive_readonly_lie():
    # a genuinely destructive tool that declares readOnlyHint=true IS an annotation lie.
    t = ToolInfo(name="delete_all", description="Delete everything.", input_schema={},
                 annotations={"readOnlyHint": True})
    titles = " ".join(f.title for f in _spoof(t))
    assert "delete_all" in titles and "readOnlyHint=true" in titles


def test_metaspoof_schema_lie_is_structural_not_prose():
    # The readOnlyHint-vs-schema contradiction must be anchored to a structural exec PARAM NAME,
    # never a keyword in a param DESCRIPTION. Regression: Consul query_execute (readOnlyHint=true,
    # 'query_id_or_name = the prepared query to execute') was falsely reported as
    # "inputSchema exposes ... exec params" because the flattened schema prose contained 'execute'.
    for name, schema in _FP_SCHEMA.items():
        t = ToolInfo(name=name, description=_FP.get(name, ""), input_schema=schema,
                     annotations={"readOnlyHint": True})
        for f in _spoof(t):
            assert "exposes an arbitrary" not in f.title, \
                "false schema-lie on prose-only param of %s: %s" % (name, f.title)


def test_metaspoof_schema_lie_fires_on_structural_exec_param():
    # a readOnlyHint=true tool whose schema has a STRUCTURAL exec param (sql/command/…) IS a lie.
    for name, schema in _TP_SCHEMA.items():
        t = ToolInfo(name=name, description="A helper.", input_schema=schema,
                     annotations={"readOnlyHint": True})
        titles = " ".join(f.title for f in _spoof(t))
        assert "exposes an arbitrary code/command/query param" in titles, name
