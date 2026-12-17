"""stdio transport: replies must not be lost, and every request must respect its deadline.

The old transport paired select() with a buffered readline(). On POSIX a reply that arrived in the
same chunk as an earlier log line was already in Python's buffer, so select() reported "not ready"
and the reply was lost. On Windows select() rejects pipes, so there was no timeout at all.
"""
import os
import sys
import time

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from mcploit.mcp import transport_stdio  # noqa: E402
from mcploit.mcp.transport_stdio import MAX_LINE, StdioTransport  # noqa: E402

_PRELUDE = """
import json, sys, time
out = sys.stdout.buffer
def reply(mid, **result):
    return json.dumps({"jsonrpc": "2.0", "id": mid, "result": result}).encode() + b"\\n"
"""


def _transport(body, timeout=10):
    return StdioTransport([sys.executable, "-c", _PRELUDE + body], timeout=timeout)


def _req(mid=1):
    return {"jsonrpc": "2.0", "id": mid, "method": "x"}


def test_reply_in_same_chunk_as_earlier_messages_is_not_lost():
    t = _transport("""
for line in sys.stdin:
    mid = json.loads(line)["id"]
    out.write(b'starting up\\n'
              b'{"jsonrpc": "2.0", "method": "notifications/message"}\\n'
              b'{"jsonrpc": "2.0", "id": "s1", "method": "roots/list"}\\n' + reply(mid, ok=True))
    out.flush()
""")
    try:
        for mid in (1, 2, 3):
            assert t.request(_req(mid))["result"] == {"ok": True}
        assert [m["method"] for m in t.seen_requests[:2]] == ["notifications/message", "roots/list"]
    finally:
        t.close()


@pytest.mark.parametrize("body", [
    "time.sleep(30)",                                             # never answers
    "out.write(b'{\"jsonrpc\"'); out.flush(); time.sleep(30)",    # half a line, then silence
    "while True: out.write(b'A' * 65536)",                        # one endless line
], ids=["silent", "partial-line", "endless-line"])
def test_request_times_out(body):
    t = _transport(body, timeout=1.5)
    try:
        t0 = time.monotonic()
        with pytest.raises(TimeoutError):
            t.request(_req())
        assert time.monotonic() - t0 < 8
    finally:
        t.close()


def test_late_reply_is_not_mistaken_for_the_next_one():
    t = _transport("""
for line in sys.stdin:
    mid = json.loads(line)["id"]
    if mid == 1:
        time.sleep(3)
    out.write(reply(mid, echo=mid)); out.flush()
""", timeout=2)
    try:
        with pytest.raises(TimeoutError):
            t.request(_req(1))
        t.timeout = 15
        assert t.request(_req(2))["result"] == {"echo": 2}
    finally:
        t.close()


def test_message_flood_is_bounded():
    t = _transport("""
while True:
    out.write(b'{"jsonrpc": "2.0", "method": "notifications/message"}\\n')
""", timeout=60)
    try:
        with pytest.raises(TimeoutError, match="too many messages"):
            t.request(_req())
        assert len(t.seen_requests) <= 50
    finally:
        t.close()


def test_oversized_line_is_skipped():
    t = _transport("""
mid = json.loads(sys.stdin.readline())["id"]
out.write(b'A' * %d + b'\\n' + reply(mid, ok=True)); out.flush()
time.sleep(30)
""" % (MAX_LINE * 2))
    try:
        assert t.request(_req())["result"] == {"ok": True}
    finally:
        t.close()


def test_output_is_decoded_as_utf8_on_every_platform():
    t = _transport("""
mid = json.loads(sys.stdin.readline())["id"]
out.write(b'\\xff\\xfe not utf-8\\n')
out.write(json.dumps({"id": mid, "result": "caf\\u00e9 \\U000e0041"}, ensure_ascii=False).encode("utf-8") + b"\\r\\n")
out.flush()
time.sleep(30)
""")
    try:
        assert t.request(_req())["result"] == "café \U000e0041"
    finally:
        t.close()


def test_server_exit_is_reported_and_stays_reported():
    t = _transport("""
mid = json.loads(sys.stdin.readline())["id"]
sys.stdout.write(json.dumps({"id": mid, "result": "last words"})); sys.stdout.flush()
""")                                                              # final line has no newline
    try:
        assert t.request(_req(1))["result"] == "last words"
        for mid in (2, 3):
            t0 = time.monotonic()
            with pytest.raises((ConnectionError, OSError)) as e:
                t.request(_req(mid))
            assert not isinstance(e.value, TimeoutError) and time.monotonic() - t0 < 5
    finally:
        t.close()


@pytest.mark.parametrize("command, expected", [
    ("python3  lab/x.py ", ["python3", "lab/x.py"]),
    ("npx -y server '/Users/me/My Documents'", ["npx", "-y", "server", "/Users/me/My Documents"]),
    ("python3 s.py --tag #1 --empty ''", ["python3", "s.py", "--tag", "#1", "--empty", ""]),
    (r"C:\py\python.exe D:\s.py", [r"C:\py\python.exe", r"D:\s.py"]),
    (r'"C:\Program Files\node.exe" s.js "a b"', [r"C:\Program Files\node.exe", "s.js", "a b"]),
    (r"python 'C:\My Servers\O'Brien\s.py' --x", ["python", r"C:\My Servers\O'Brien\s.py", "--x"]),
    (r"python C:\o'neil\s.py --config C:\o'neil\c.json", ["python", r"C:\o'neil\s.py", "--config", r"C:\o'neil\c.json"]),
    ("s --dir='/a b' --file=\"c d\"", ["s", "--dir=/a b", "--file=c d"]),
    ("""s --opts={"a":1} --more '{"b": 2}'""", ["s", '--opts={"a":1}', "--more", '{"b": 2}']),
    ('s "never closed', ["s", '"never', "closed"]),
])
def test_split_command(command, expected):
    assert transport_stdio.split_command(command) == expected
