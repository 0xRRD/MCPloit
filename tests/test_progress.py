"""Live scan-progress on stderr for terminal `run` (so slow SSE scans don't look
frozen). Structured formats and stdout must stay byte-clean."""
import io
import json
import os
import subprocess
import sys

from mcploit import cli

_REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _run(*extra):
    return subprocess.run(
        [sys.executable, "-m", "mcploit.cli", "run", "python3 lab/mini_mcp_server.py",
         "--stdio", "--authorized", *extra],
        capture_output=True, text=True, timeout=90, cwd=_REPO)


def test_terminal_streams_progress_to_stderr_report_to_stdout():
    r = _run()
    assert "scanning" in r.stderr and "scanned" in r.stderr        # progress banner + summary
    assert "MCPloit —" in r.stdout                                 # report still on stdout
    assert "scanning" not in r.stdout                              # progress never pollutes stdout


def test_json_format_has_no_progress_and_valid_stdout():
    r = _run("--format", "json")
    assert "scanning" not in r.stderr                              # gated off for structured output
    json.loads(r.stdout)                                           # stdout is pristine JSON


def test_no_progress_flag_suppresses_banner():
    r = _run("--no-progress")
    assert "scanning" not in r.stderr
    assert "MCPloit —" in r.stdout                                 # report unaffected


def test_scanprogress_tty_path_writes_live_line():
    p = cli._ScanProgress("stdio:x")
    p.tty = True                                                   # force the interactive branch
    buf, old = io.StringIO(), sys.stderr
    sys.stderr = buf
    try:
        p("discover", {"modules": 3, "tools": 2})
        p("module-start", {"module": "toolshadow"})
        p("finding", {})
        p("module-done", {})
        p("module-start", {"module": "linejump"})
        p.finish()
    finally:
        sys.stderr = old
    s = buf.getvalue()
    assert "scanning stdio:x — 3 modules" in s
    assert "\r" in s and "toolshadow" in s
    assert "scanned 1 modules, 1 findings" in s
