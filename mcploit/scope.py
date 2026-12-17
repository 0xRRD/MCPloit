"""Authorization / scope gate. Fail-closed by design.

MCPloit refuses to run unless the operator passes --authorized AND the target is
inside an explicit allowlist (scope file). This is the load-bearing safety
control: it keeps an offensive framework on the right side of authorized testing.
"""
from __future__ import annotations

import ipaddress
import urllib.error
import urllib.request
from functools import lru_cache
from urllib.parse import urlsplit


class ScopeError(Exception):
    pass


class Scope:
    def __init__(self, authorized: bool = False, allow: list[str] | None = None):
        self.authorized = authorized
        self.allow = allow or []

    @classmethod
    def from_file(cls, path: str, authorized: bool = True) -> "Scope":
        items: list[str] = []
        try:
            with open(path, "r", encoding="utf-8-sig") as fh:
                for line in fh:
                    line = line.strip()
                    if line and not line.startswith("#"):
                        items.append(line)
        except (OSError, UnicodeDecodeError) as exc:
            raise ScopeError(f"cannot read the scope file '{path}': {exc}") from exc
        return cls(authorized=authorized, allow=items)

    def require(self) -> None:
        if not self.authorized:
            raise ScopeError(
                "Refusing to run: pass --authorized (and --scope-file to limit which network hosts may be contacted). "
                "MCPloit only tests systems you are explicitly authorized to assess."
            )

    def is_open(self) -> bool:
        """True when the allowlist is unrestricted (contains '*'). Acceptable for a
        single human-typed target, but MUST be refused before probing machine-
        generated internet candidates (a hunt --probe) — otherwise 'discovered a
        target' silently becomes 'authorized to scan it'."""
        return "*" in (self.allow or [])

    @staticmethod
    def _host(s: str) -> str:
        # Parse the authority with a real URL parser so NOTHING in the path, query, fragment or
        # user-info can spoof the host: 'http://good.com//evil.com', 'http://good.com?@evil.com' and
        # 'http://good.com#@evil.com' all resolve to good.com; 'user@example.com' to example.com;
        # '[::1]:8080' to ::1. A bare 'host[:port]' gets a '//' so urlsplit reads it as an authority
        # rather than a scheme. Fail closed (empty host) on anything unparseable.
        s = (s or "").strip()
        if "//" not in s:
            s = "//" + s
        try:
            return (urlsplit(s).hostname or "").lower()
        except Exception:
            return ""

    def contains(self, target: str) -> bool:
        if not self.allow:
            return False  # fail closed
        host = self._host(target)
        for entry in self.allow:
            if entry == "*" or entry == target:
                return True
            try:
                net = ipaddress.ip_network(entry, strict=False)
                if ipaddress.ip_address(host) in net:
                    return True
            except ValueError:
                # Hostname entry: match the target's HOST exactly, or as a
                # dot-delimited subdomain of it — never a bare substring. An
                # allow-list of 'example.com' must NOT authorise 'notexample.com'
                # or 'example.com.evil.net' (that would be a scope escape). The
                # entry is normalised to its host too (tolerates a bare host,
                # 'host:port', or a full URL).
                ehost = self._host(entry)
                if ehost and (host == ehost or host.endswith("." + ehost)):
                    return True
        return False


def same_host(a: str, b: str) -> bool:
    host = Scope._host(a)
    return bool(host) and host == Scope._host(b)


class _SameHostRedirects(urllib.request.HTTPRedirectHandler):
    """The operator authorized one host, so a target must not be able to send MCPloit to another."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not same_host(req.full_url, newurl):
            raise urllib.error.HTTPError(req.full_url, code, "redirect to another host not followed: " + newurl,
                                         headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


@lru_cache(maxsize=None)
def _opener():
    return urllib.request.build_opener(_SameHostRedirects)


def open_target(req, timeout):
    """urlopen() for anything sent to a target: follows redirects only within the same host."""
    return _opener().open(req, timeout=timeout)
