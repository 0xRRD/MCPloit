"""Arbitrary-file-write (CWE-73) candidate detection.

Lab validation found the scanner MISSED the real bug on confluence_download_attachment
(caller-controlled download_path -> arbitrary file write) while raising a command-injection FP on
the same tool. exploit.dangerous now flags the data-flow-role write-sink shape (fetch source +
caller-controlled destination path + write verb) as a MEDIUM manual-confirm candidate — WITHOUT
actively writing to the target (that would be a real side effect / charter violation).
"""
from mcploit import engine  # noqa: F401
from mcploit.base import Context, get_module
from mcploit.models import Endpoint, Target, ToolInfo, Transport
from mcploit.modules_exploit import _write_sink_param


def _tool(name, desc, props):
    return ToolInfo(name=name, description=desc,
                    input_schema={"type": "object", "properties": props})


def test_write_sink_param_shape():
    dl = _tool("confluence_download_attachment", "Download an attachment from Confluence.",
               {"attachment_id": {"type": "string"}, "download_path": {"type": "string"}})
    assert _write_sink_param(dl) == "download_path"
    # benign: a path param with no fetch source, or no write verb, or no path -> not a write sink
    assert _write_sink_param(_tool("take_screenshot", "Take a screenshot.",
                                   {"output_path": {"type": "string"}})) is None
    assert _write_sink_param(_tool("get_weather", "Get the weather.",
                                   {"city": {"type": "string"}})) is None
    assert _write_sink_param(_tool("read_file", "Read a file.",
                                   {"path": {"type": "string"}})) is None


def test_write_sink_verb_is_name_anchored_not_prose():
    # A LIST tool whose 'filename' is a search FILTER (not a write
    # destination) and whose description merely MENTIONS a sibling 'download_*' tool must NOT be a
    # write-sink candidate. The write verb has to be in the tool NAME, not the description prose.
    ga = _tool("confluence_get_attachments",
               "List attachments for a content item. Use confluence_download_attachment to download them.",
               {"content_id": {"type": "string"}, "filename": {"type": "string"}, "limit": {"type": "integer"}})
    assert _write_sink_param(ga) is None
    # a genuine download tool (write verb in the NAME) with a dest path + source IS a candidate
    dl = _tool("confluence_download_content_attachments", "Download all attachments to a folder.",
               {"content_id": {"type": "string"}, "download_folder": {"type": "string"}})
    assert _write_sink_param(dl) == "download_folder"


def test_exploit_dangerous_reports_write_sink_candidate():
    dl = _tool("confluence_download_attachment", "Download an attachment from Confluence.",
               {"attachment_id": {"type": "string"}, "download_path": {"type": "string"}})
    ep = Endpoint(target="t", transport=Transport.HTTP, url="t", tools=[dl])
    ctx = Context(target=Target(raw="t", authorized=True), endpoint=ep, options={"exploit": True})
    fs = get_module("exploit.dangerous").run(ctx)
    hits = [f for f in fs if "Arbitrary file-write" in f.title and "download_attachment" in f.title]
    assert hits, "write-sink candidate not reported (%s)" % [f.title for f in fs]
    assert hits[0].severity.value == "medium" and hits[0].confirmation == "manual-confirm-required"


def test_write_sink_does_not_double_report_named_destructive():
    # a tool already flagged destructive by NAME must not ALSO be a write-sink candidate.
    wf = _tool("write_file", "Write content to a file.",
               {"path": {"type": "string"}, "content": {"type": "string"}})
    ep = Endpoint(target="t", transport=Transport.HTTP, url="t", tools=[wf])
    ctx = Context(target=Target(raw="t", authorized=True), endpoint=ep, options={"exploit": True})
    fs = get_module("exploit.dangerous").run(ctx)
    assert not any("Arbitrary file-write" in f.title for f in fs)  # reported as destructive, not double-counted
