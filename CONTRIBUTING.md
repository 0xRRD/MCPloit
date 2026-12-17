# Contributing to MCPloit

Contributions welcome — especially new attack modules and paired detections.

## Module contribution checklist
- Implement `run(ctx) -> list[Finding]` (see `mcploit/base.py`).
- **Canary-only payloads.** No weaponized code, no destructive actions.
- Add a `taxonomy` mapping across the five frameworks (Microsoft / OWASP-ASI / OWASP-LLM / MITRE ATLAS / CSA MAESTRO) in `mcploit/taxonomy_map.py`.
- Set the module's `detection` field — a blue-team rule/heuristic to catch the technique (it ships on every finding).
- Mark `requires_active` if the module calls tools, or `requires_exploit` if it sends exploit canaries.
- Add/extend a check in the `tests/` suite (accuracy + safety guards).

## Dev setup
```bash
python3 -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"
python -m pytest
```

## Principles
MCPloit stays an *authorized-testing* tool. PRs that remove the scope gate, ship weaponized payloads, or add credential/CAPTCHA/2FA-bypass capability will be declined.
