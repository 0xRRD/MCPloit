"""Legacy HTTP+SSE transport (MCP 2024-11-05): GET the SSE stream, read the
`endpoint` event for the POST URI, POST messages there, and match responses that
arrive as SSE `message` events by JSON-RPC id. Stdlib only (urllib + threading).
"""
from __future__ import annotations

import json
import queue
import socket
import threading
import time
import urllib.request
from urllib.parse import urljoin

from ..scope import open_target, same_host

MAX_LINE = 1_000_000
MAX_BYTES = 8_000_000
MAX_EVENTS = 5_000


class SseTransport:
    name = "sse"

    def __init__(self, url, timeout=10.0):
        self.url = url
        self.timeout = timeout
        self.endpoint = self.rejected = None
        self._responses = queue.Queue()
        self._ready = threading.Event()
        self._stop = threading.Event()
        req = urllib.request.Request(url, headers={"Accept": "text/event-stream", "User-Agent": "MCPloit"})
        self._resp = open_target(req, timeout=timeout)  # noqa: S310 (authorized)
        self._reader = threading.Thread(target=self._read_loop, daemon=True)
        self._reader.start()
        if not self._ready.wait(timeout):
            raise TimeoutError("no SSE 'endpoint' event received")
        if self.rejected:
            raise ConnectionError("the server named a message endpoint on another host, not contacted: " + self.rejected)
        if self.endpoint is None:
            raise ConnectionError("SSE stream closed before endpoint event")

    def _read_loop(self):
        event, data = None, []
        total, events = 0, 0
        while not self._stop.is_set():
            if total > MAX_BYTES or events > MAX_EVENTS:
                break
            try:
                raw = self._resp.readline(MAX_LINE)
            except socket.timeout:
                continue
            except Exception:
                break
            if not raw:
                break
            total += len(raw)
            line = raw.decode("utf-8", "replace").rstrip("\r\n")
            if line == "":
                if data:
                    payload = "\n".join(data)
                    if event == "endpoint":
                        endpoint = urljoin(self.url, payload.strip())
                        if same_host(self.url, endpoint):       # the server may not send us to another host
                            self.endpoint = endpoint
                        else:
                            self.rejected = endpoint
                        self._ready.set()
                    else:  # default event type is "message"
                        events += 1
                        try:
                            self._responses.put(json.loads(payload))
                        except json.JSONDecodeError:
                            pass
                event, data = None, []
                continue
            if line.startswith(":"):
                continue
            if line.startswith("event:"):
                event = line[6:].strip()
            elif line.startswith("data:"):
                data.append(line[5:].lstrip())
        self._ready.set()  # unblock __init__ even on early close

    def _post(self, msg):
        body = json.dumps(msg).encode()
        req = urllib.request.Request(self.endpoint, data=body, method="POST",
                                     headers={"Content-Type": "application/json", "User-Agent": "MCPloit"})
        open_target(req, timeout=self.timeout).read()  # noqa: S310

    def request(self, msg):
        self._post(msg)
        want = msg.get("id")
        deadline = time.monotonic() + self.timeout
        while time.monotonic() < deadline:
            try:
                m = self._responses.get(timeout=0.5)
            except queue.Empty:
                continue
            if isinstance(m, dict) and m.get("id") == want:
                return m
        raise TimeoutError("no SSE response for id " + str(want))

    def notify(self, msg):
        self._post(msg)

    def close(self):
        self._stop.set()
        try:                                  # wake the reader first, or close() waits for its read to time out
            self._resp.fp.raw._sock.shutdown(socket.SHUT_RDWR)
        except (AttributeError, OSError):
            pass
        try:
            self._resp.close()
        except Exception:
            pass
