"""AI-adaptive scan tier (opt-in, off by default).

"LLM proposes, deterministic oracle disposes." The model only targets whitelisted benign
oracle templates at parameters (touchpoint 1, ai/generate.py) and adds advisory analysis to
already-confirmed findings (touchpoint 2, ai/analyze.py). The safety filter (ai/safety.py) and
the deterministic oracle templates + sanitizer (ai/oracles.py, ai/analyze.py) own every verdict.

Nothing here runs unless --ai-exploit is set on an
authorized target; the module is registered via mcploit/modules_ai_exploit.py.
"""
