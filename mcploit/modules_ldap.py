"""exploit.ldap — canary-proven LDAP injection (gated --exploit).

An untrusted tool parameter flows into an RFC 4515 search filter (or RFC 4514 DN), so LDAP
metacharacters ( ) & | * \\ are parsed as filter SYNTAX rather than a literal value — auth bypass /
directory disclosure. See
research/mcp-vuln-detection/results/LDAP_Injection.json. PortSwigger warns naive difference-based LDAP
tests are FP-prone, so EVERY raw-metachar payload is sent with its RFC-4515-ESCAPED twin as the benign
control and a finding requires the escaped twin to behave correctly:

  Oracle A (primary) — 3-way boolean-differential. PAYLOAD '*' (always-true wildcard), SPECIFIC control
  (a benign non-matching literal), ESCAPED control '\\2a' (the literal '*'). Confirm IFF the payload
  response diverges from BOTH controls (after the injected value is stripped, so reflection can't
  fake it) AND the escaped twin collapses back to the specific case (escaped == specific). Both facts
  must hold together — that excludes reflection, a coincidental 500, and a pre-escaping (safe) sink.

  Oracle B (secondary) — error-differential. An unbalanced ')(' elicits an LDAP-namespaced filter/DN
  parse error the escaped twin '\\29\\28' does not (Bad search filter / filterError 87 /
  InvalidSearchFilterException / LDAPInvalidFilterError / ldap.FILTER_ERROR / ldapjs 'unbalanced
  parentheses' / invalidDNSyntax 34). The signature is LDAP-specific, so SQL/NoSQL/shell errors don't
  cross-fire (an LDAP sink treats a SQL quote as a literal; a SQL sink treats ')(' as a literal).

Non-destructive: only read-only SEARCH filters and single parse-error probes are sent — never a MODIFY/
ADD/DELETE/MODRDN write, a blind char-by-char enumeration loop, a real auth-bypass completion, an
alternate-DN-branch injection, or an unbounded-subtree DoS scan.
"""
from __future__ import annotations

import re

from . import exploit
from .base import Module, register
from .models import Severity
from .modules_exploit import _cid, _client, _f, _tools


@register
class ExploitLDAP(Module):
    name = "exploit.ldap"
    severity = "high"
    requires_exploit = True
    safe = True
    description = ("Prove a tool parameter reaches an LDAP search filter/DN (auth bypass / directory disclosure) "
                   "via a 3-way boolean differential (wildcard vs a specific literal vs its RFC-4515-escaped twin) "
                   "or an LDAP-namespaced parse error the escaped twin does not trigger. Read-only search probes "
                   "only — no writes, blind enumeration, or auth-bypass completion.")
    taxonomy = {"ms": "LDAP injection", "owasp_asi": "ASI05", "owasp_llm": "LLM06",
                "atlas": "AML.T0051", "maestro": "L4"}
    detection = ("Inject a wildcard '*' with a specific benign literal and its escaped twin '\\2a'; a finding needs "
                 "the wildcard response to diverge from BOTH while the escaped twin matches the specific case, OR an "
                 "unbalanced ')(' to elicit an LDAP-specific filter/DN parse error the escaped '\\29\\28' does not.")

    _PARAM = re.compile(
        r"^(user|username|uid|cn|dn|login|account|acct|group|ou|search|filter|member|principal|"
        r"samaccountname|sn|givenname|mail|email|directory|query|q|name|role)$", re.I)
    _LDAP_TOOL = re.compile(
        r"ldap|directory|active[_ -]?directory|\bad\b|login|auth|authenticate|signin|search|lookup|"
        r"find|user|group|member|principal|whois|people", re.I)
    _MAX_TOOLS = 12
    _MAX_PARAMS = 2

    # LDAP-namespaced filter/DN parse errors ONLY — chosen NOT to cross-fire with SQL ('syntax error'),
    # NoSQL ('unknown operator: $'), shell, or template signatures.
    _LDAP_ERR = re.compile(
        r"Bad search filter|LDAP_FILTER_ERROR|\bFILTER_ERROR\b|filterError|"
        r"The search filter is invalid|InvalidSearchFilterException|"
        r"LDAPInvalidFilterError|malformed filter|"
        r"invalid DN syntax|INVALID_DN_SYNTAX|LDAPInvalidDNSyntax|InvalidNameException|"
        r"unbalanced parentheses|"
        r"ldap_(?:search|list|read)\(\)|"
        r"LdapException|DirectoryServicesCOMException|"
        r"ldap\.(?:FILTER_ERROR|INVALID_DN_SYNTAX)|"
        r"(?:error|result) code (?:87|34)\b", re.I)

    @staticmethod
    def _norm(s, *strip):
        s = s or ""
        for p in strip:
            if p:
                s = s.replace(p, "")
        return re.sub(r"\s+", " ", s.strip().lower())[:2000]

    def _params(self, tool):
        props = ((getattr(tool, "input_schema", {}) or {}).get("properties", {}) or {})
        strs = [str(n) for n, spec in props.items()
                if ((spec or {}).get("type") or "string") == "string"]
        strs.sort(key=lambda n: 0 if self._PARAM.match(n) else 1)
        return strs

    def _call(self, cl, t, p, value, ep):
        return exploit.attempt(cl, t.name, exploit.build_args(t, p, value), "ldap", ep.target)

    def _probe_tool(self, cl, t, params, ep):
        for p in params[:self._MAX_PARAMS]:
            # Oracle A: 3-way boolean-differential (wildcard vs specific literal vs escaped twin).
            spec = "zznx" + _cid()                    # a benign, non-matching specific literal
            rpay = self._norm(self._call(cl, t, p, "*", ep), "*")
            rspec = self._norm(self._call(cl, t, p, spec, ep), spec)
            resc = self._norm(self._call(cl, t, p, "\\2a", ep), "\\2a", "*")
            if rpay and rpay != rspec and rpay != resc and resc == rspec:
                return (p, Severity.HIGH, "boolean-differential",
                        "wildcard '*' returned a different result set than a specific literal, while the "
                        "RFC-4515-escaped twin '\\2a' collapsed back to the specific case")
            # Oracle B: error-differential (unbalanced ')(' vs its escaped twin).
            rprobe = self._call(cl, t, p, ")(", ep) or ""
            resc2 = self._call(cl, t, p, "\\29\\28", ep) or ""
            mp = self._LDAP_ERR.search(rprobe)
            if mp and not self._LDAP_ERR.search(resc2):
                return (p, Severity.HIGH, "error-differential",
                        "an unbalanced ')(' elicited " + mp.group(0)[:40] + " that the escaped twin '\\29\\28' did not")
        return None

    def run(self, ctx):
        ep = ctx.endpoint
        if not ep or ep.capabilities.get("error"):
            return []
        out = []
        try:
            cl = _client(ctx)
            probed = 0
            for t in _tools(ctx, cl):
                name, desc = (t.name or ""), (t.description or "")
                if exploit.is_destructive(name, desc) or exploit.writes_state(name):
                    continue
                params = self._params(t)
                if not params:
                    continue
                if not (self._LDAP_TOOL.search(name + " " + desc) or any(self._PARAM.match(p) for p in params)):
                    continue
                if probed >= self._MAX_TOOLS:
                    break
                probed += 1
                hit = self._probe_tool(cl, t, params, ep)
                if hit:
                    p, sev, how, ev = hit
                    out.append(_f(self.name,
                                  "LDAP injection in tool '" + name + "' (" + how + ")", sev,
                                  "Tool '" + name + "' passes parameter '" + p + "' into an LDAP search filter/DN "
                                  "without escaping: " + ev + ". An attacker can rewrite the filter's boolean logic "
                                  "to bypass authentication or read directory entries they should not see. Only "
                                  "read-only search probes were sent — no write, enumeration loop, or auth-bypass "
                                  "completion.",
                                  "%s(%s): %s" % (name, p, how), self.taxonomy, ep.target,
                                  "Escape every LDAP metacharacter in untrusted values per RFC 4515 (search filters) "
                                  "and RFC 4514 (DNs) — e.g. LdapFilterEncode / escape_filter_chars — or use a "
                                  "parameterized filter API; never concatenate raw input into a filter or DN.",
                                  self.detection,
                                  "LDAP injection — authentication bypass and directory-data disclosure; with a DN "
                                  "sink, redirection of binds/searches to higher-privilege objects."))
            cl.close()
        except Exception:
            pass
        return out
