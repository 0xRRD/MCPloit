"""`mcploit clients` finds the VS Code user config on Windows."""
import json

from mcploit import client_discovery


def test_vs_code_user_config_under_appdata(tmp_path, monkeypatch):
    monkeypatch.setenv("APPDATA", str(tmp_path))
    cfg = tmp_path / "Code" / "User" / "mcp.json"
    cfg.parent.mkdir(parents=True)
    cfg.write_text(json.dumps({"servers": {"demo": {"command": "python", "args": ["server.py"]}}}), encoding="utf-8")
    found = [s for s in client_discovery.discover_clients() if s["config"].startswith(str(tmp_path))]
    assert [(s["client"], s["name"], s["launch"]) for s in found] == [("VS Code", "demo", "python server.py")]
