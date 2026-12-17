"""Regression: an unauthenticated call that is rejected at the tool's ARGUMENT validation is
'reachable' (report-only), NOT 'invocation succeeded'. Uses real results from an
authorized lab (create_workspace_tags / confluence_get_page_history /
browser_wait_for), each of which was FALSELY reported as a successful unauthenticated invocation.
"""
from mcploit.modules import _classify_result


def test_validation_errors_are_not_success():
    for txt in (
        'missing required input: terraform_org_name: required argument "terraform_org_name" not found',
        "3 validation errors for call[get_page_history]\npage_id\n  Missing required argument",
        "Either time, text or textGone must be provided",
        "invalid params: 'page_id' is required",
    ):
        res = {"content": [{"type": "text", "text": txt}]}
        assert _classify_result(res) == "validation", txt
    # MCP tool errors come back as a *successful* result with isError:true.
    assert _classify_result({"isError": True, "content": [{"type": "text", "text": "boom"}]}) == "validation"


def test_auth_rejection_is_not_reachable():
    for txt in ("401 Unauthorized", "invalid token", "authentication required", "permission denied"):
        assert _classify_result({"content": [{"type": "text", "text": txt}]}) == "auth", txt


def test_genuine_success_still_success():
    assert _classify_result({"content": [{"type": "text", "text": "tag created: id=42, ok"}]}) == "success"
    assert _classify_result({"content": [{"type": "text", "text": "[{\"id\":1},{\"id\":2}]"}]}) == "success"
