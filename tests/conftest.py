"""Shared test helpers for race-free local servers.

The port-binding e2e tests used fixed ports + a fixed `time.sleep` for readiness, which
flaked intermittently under load (request issued before the server finished binding ->
connection refused). These helpers remove both race sources: an ephemeral free port and a
readiness poll instead of a blind sleep.
"""
import os
import socket
import time

import pytest


@pytest.fixture(scope="session", autouse=True)
def _isolate_local_state(tmp_path_factory):
    """Redirect the two on-disk state stores to a PER-WORKER temp dir.

    `webui._STATE` (scan store) and `state._DIR` (rug-pull baselines) are fixed paths under
    ~/.mcploit. Their whole-file read-modify-write is atomic only per-process, so xdist workers
    (separate processes) racing on the shared file could lose a write. Isolating per worker removes
    that cross-process race AND stops the suite from polluting the operator's real ~/.mcploit."""
    worker = os.environ.get("PYTEST_XDIST_WORKER", "gw0")
    base = tmp_path_factory.mktemp("mcploit-state-" + worker)
    try:
        import mcploit.webui as webui
        webui._STATE = str(base / "webui-state.json")
        webui._STATE_CACHE = {"mtime": None, "data": None}
    except Exception:
        pass
    try:
        import mcploit.state as state
        state._DIR = str(base / "baselines")
    except Exception:
        pass
    yield


def free_port():
    """Return an ephemeral 127.0.0.1 port that was free a moment ago.

    Tiny TOCTOU window between close and re-bind, but vastly safer than a hardcoded port
    (which collides deterministically across modules / re-runs)."""
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def wait_ready(*ports, timeout=10.0):
    """Block until each 127.0.0.1:port accepts a TCP connection, or raise after `timeout`."""
    deadline = time.time() + timeout
    for port in ports:
        while True:
            try:
                socket.create_connection(("127.0.0.1", port), 0.3).close()
                break
            except OSError:
                if time.time() >= deadline:
                    raise RuntimeError("server on 127.0.0.1:%d not ready within %ss" % (port, timeout))
                time.sleep(0.05)
