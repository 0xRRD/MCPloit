"""stdio transport: launch the MCP server as a subprocess and exchange
newline-delimited JSON-RPC over stdin/stdout. Hardened against hostile servers:
per-request deadline, max line size, bounded read-ahead, and a cap on unrelated messages.

A reader thread owns stdout. select() cannot do this job: on Windows it rejects pipes (so there
was no timeout), and on POSIX it cannot see lines already sitting in Python's read buffer (so a
reply that arrived together with an earlier log line or server request was lost).
"""
from __future__ import annotations

import json
import os
import queue
import re
import subprocess
import threading
import time

MAX_LINE = 1_000_000      # bytes per line (a giant single line is truncated, then skipped)
MAX_MSGS = 10_000         # unrelated messages tolerated before giving up (notification flood)
_READ_AHEAD = 64          # lines buffered before the server is made to wait


# An argument wrapped in quotes (also after `--name=`), else a run of non-spaces taken exactly as written.
_ARGUMENT = re.compile(r"""(?P<name>[^\s"'=]+=)?(?P<quote>["'])(?P<text>.*?)(?P=quote)(?=\s|$)|\S+""")


def split_command(command: str) -> list[str]:
    """Split a launch command into arguments. Quotes group only when they wrap a whole argument, so
    backslashes, apostrophes in a path and inline JSON such as --opts={"a":1} pass through unchanged."""
    return [(m["name"] or "") + m["text"] if m["quote"] else m[0] for m in _ARGUMENT.finditer(command)]


def _pump(stdout, lines: queue.Queue, closed: threading.Event) -> None:
    """Reader thread: queue each line of `stdout`, then None at end of stream.

    Reads the descriptor directly so a blocked read never holds Python's buffer lock, and takes
    `stdout` itself so the descriptor stays open for as long as it is being read.
    """
    def put(item) -> bool:
        while not closed.is_set():
            try:
                lines.put(item, timeout=0.2)
                return True
            except queue.Full:
                continue
        return False

    buf = bytearray()
    while not closed.is_set():
        try:
            chunk = os.read(stdout.fileno(), 65536)
        except (OSError, ValueError):
            break
        if not chunk:
            break
        *complete, rest = chunk.split(b"\n")
        for part in complete:
            buf += part[:MAX_LINE - len(buf)]
            if not put(bytes(buf)):
                return
            buf.clear()
        buf += rest[:MAX_LINE - len(buf)]
    if buf:
        put(bytes(buf))
    put(None)


class StdioTransport:
    name = "stdio"

    def __init__(self, command: list[str], timeout: float = 10.0):
        self.command = command
        self.timeout = timeout
        self.seen_requests = []   # server-initiated requests observed (e.g. sampling/createMessage)
        self.proc = subprocess.Popen(
            command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        )
        self._lines: queue.Queue = queue.Queue(maxsize=_READ_AHEAD)
        self._closed = threading.Event()
        self._eof = False
        threading.Thread(target=_pump, args=(self.proc.stdout, self._lines, self._closed),
                         name="mcploit-stdio-reader", daemon=True).start()

    def _next_line(self, deadline: float) -> str:
        if self._eof:
            raise ConnectionError("MCP stdio server closed the stream")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("stdio read timed out")
        try:
            line = self._lines.get(timeout=remaining)
        except queue.Empty:
            raise TimeoutError("stdio read timed out") from None
        if line is None:
            self._eof = True
            raise ConnectionError("MCP stdio server closed the stream")
        return line.decode("utf-8", errors="replace").strip()   # MCP stdio is UTF-8 by spec

    def request(self, msg: dict) -> dict:
        self._send(msg)
        want = msg.get("id")
        deadline = time.monotonic() + self.timeout
        for _ in range(MAX_MSGS):
            line = self._next_line(deadline)
            if not line:
                continue
            try:
                resp = json.loads(line)
            except json.JSONDecodeError:
                continue                     # tolerate stray / truncated non-JSON lines
            if not isinstance(resp, dict):
                continue                     # tolerate non-object JSON lines (bare string/array logs)
            if resp.get("method") and len(self.seen_requests) < 50:
                self.seen_requests.append(resp)
            if resp.get("id") == want:
                return resp
        raise TimeoutError("stdio: too many messages without a matching id")

    def notify(self, msg: dict) -> None:
        self._send(msg)

    def _send(self, msg: dict) -> None:
        self.proc.stdin.write(json.dumps(msg, separators=(",", ":")).encode("utf-8") + b"\n")
        self.proc.stdin.flush()

    def close(self) -> None:
        self._closed.set()
        for fn in (lambda: self.proc.stdin.close(), self.proc.terminate):
            try:
                fn()
            except Exception:
                pass
