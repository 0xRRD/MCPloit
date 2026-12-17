"""Safety-envelope follow-ups from the self-audit:
  G2 — warn when --authorized has no --scope-file (network scope unrestricted).
  G3 — schema.fuzz uses a positive read-only allowlist; mutating tools are never fuzzed.
(G4 — aux HTTP reads are size-capped — is a mechanical `r.read(N)` change, covered by
the full suite continuing to pass.)
"""
import io
import sys

from mcploit import cli
from mcploit.exploit import is_destructive
from mcploit.heuristics import is_exec
from mcploit.modules_fuzz import _READONLY, _UNSAFE


class _Args:
    def __init__(self, **k):
        self.__dict__.update(k)


def _fuzzable(name):
    # mirror the module's full target filter: positive allowlist + all 3 negative gates
    return (bool(_READONLY.search(name)) and not is_exec(name)
            and not _UNSAFE.search(name) and not is_destructive(name))


def test_g3_fuzz_allows_safe_read_tools():
    for n in ("word_count", "lookup", "ping", "get_status", "list_tables", "search_docs", "calculate"):
        assert _fuzzable(n), n


def test_g3_fuzz_never_targets_mutating_or_exec_tools():
    for n in ("delete_file", "send_email", "create_user", "write_query", "drop_table",
              "execute_command", "deploy_release", "transfer_funds", "update_record"):
        assert not _fuzzable(n), n


def _warn(**k):
    buf, old = io.StringIO(), sys.stderr
    sys.stderr = buf
    try:
        cli._warn_open_scope(_Args(**k))
    finally:
        sys.stderr = old
    return buf.getvalue()


def test_g2_warns_only_on_open_network_scope():
    assert "UNRESTRICTED" in _warn(authorized=True, scope_file=None, stdio=False)   # network + no scope-file
    assert _warn(authorized=True, scope_file="scope.json", stdio=False) == ""       # allowlist present
    assert _warn(authorized=True, scope_file=None, stdio=True) == ""                # stdio = local launch
    assert _warn(authorized=False, scope_file=None, stdio=False) == ""              # unauthorized never scans
