"""Regression: boolean/operator DIFFERENTIAL is graded 'suspected' (an indication); only a
positive query oracle (error-based / time-based) is CONFIRMED. Validated against
an authorized lab, where boolean-differential SQLi/NoSQLi intermittently false-positived on tools
that forward a typed id to an upstream HTTP API (no database behind them)."""
from mcploit.modules_exploit import _injection_confirmed


def test_positive_oracles_confirm():
    for t in ("error-based", "error-based (CastError)", "time-based", "error-based (mongoose)"):
        assert _injection_confirmed(t) is True, t


def test_differential_is_only_suspected():
    for t in ("boolean-based", "operator-object", "string ($where JS)",
              "boolean-differential / operator-object", "boolean-differential / string ($where JS)"):
        assert _injection_confirmed(t) is False, t
