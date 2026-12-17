"""Regression guard for the accuracy + robustness benchmark (scripts/benchmark.py).

Fails the build if a clean server starts raising MEDIUM+ findings (false-positive
regression), if recall on a labeled vulnerability class drops, or if a hostile
server crashes/hangs the scanner.
"""
import importlib.util
import os

_HARNESS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        "scripts", "benchmark.py")


def _load():
    spec = importlib.util.spec_from_file_location("mcploit_bench", _HARNESS)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_accuracy_and_robustness_benchmark():
    res = _load().evaluate()
    assert res["clean_fp"] == 0, ("clean-server MEDIUM+ false positives", res["rows"])
    assert res["recall_pct"] >= 100.0, ("recall miss on labeled classes",
                                        [r.get("miss") for r in res["rows"] if r.get("miss")])
    assert res["crashed"] == [], ("scanner crashed on", res["crashed"])
    assert res["robust"][0] == res["robust"][1], ("a robustness target was not handled cleanly", res["rows"])
