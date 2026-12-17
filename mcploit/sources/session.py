"""One shared HTTP session for all OSINT sources (stdlib urllib only).

Centralizes transport, rate-limiting (politeness to the third-party ENGINE, not the
target), retry/backoff on 429/403, a hostile-response body cap, and an on-disk TTL cache
so no source re-implements HTTP. API keys are injected into outbound requests only and are
NEVER cached, returned, or logged (callers pass a key-free `cache_key`).
"""
from __future__ import annotations

import hashlib
import json
import os
import time
import urllib.error
import urllib.request

_CACHE_DIR = os.path.expanduser("~/.mcploit/cache")
_MAX_BODY = 5_000_000   # cap a hostile API response (same idiom as modules_oauth._get_json)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Never auto-follow redirects. An active source (wellknown) must re-validate every
    redirect hop against the SSRF/scope guard itself before moving — otherwise an in-scope
    host could 302 -> 169.254.169.254 and turn discovery into an SSRF primitive."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class SourceSession:
    def __init__(self, keys=None, limiter=None, timeout: float = 15.0, retries: int = 2,
                 cache_ttl: int = 3600, no_cache: bool = False):
        self.keys = keys
        self.limiter = limiter
        self.timeout = timeout
        self.retries = retries
        self.cache_ttl = cache_ttl
        self.no_cache = no_cache

    def _cache_file(self, source, key) -> str:
        return os.path.join(_CACHE_DIR, source or "_", hashlib.sha1(key.encode()).hexdigest() + ".json")

    def _cache_get(self, source, key):
        if self.no_cache or not self.cache_ttl:
            return None
        try:
            with open(self._cache_file(source, key), encoding="utf-8") as f:
                blob = json.load(f)
            if (time.time() - blob.get("ts", 0)) <= blob.get("ttl", 0):
                return blob.get("data")
        except Exception:
            return None
        return None

    def _cache_put(self, source, key, data):
        if self.no_cache or not self.cache_ttl:
            return
        try:
            d = os.path.join(_CACHE_DIR, source or "_")
            os.makedirs(d, exist_ok=True)
            with open(self._cache_file(source, key), "w", encoding="utf-8") as f:
                json.dump({"ts": time.time(), "ttl": self.cache_ttl, "data": data}, f)
        except Exception:
            pass

    def _request(self, url, data=None, headers=None, method=None):
        if self.limiter:
            self.limiter.acquire()
        hdrs = {"User-Agent": "MCPloit", "Accept": "application/json"}
        if headers:
            hdrs.update(headers)
        body = None
        if data is not None:
            body = data if isinstance(data, (bytes, bytearray)) else json.dumps(data).encode()
        for attempt in range(self.retries + 1):
            try:
                req = urllib.request.Request(url, data=body, headers=hdrs, method=method)
                with urllib.request.urlopen(req, timeout=self.timeout) as r:  # noqa: S310
                    return r.read(_MAX_BODY).decode("utf-8", "replace")
            except urllib.error.HTTPError as e:
                if e.code in (429, 403) and attempt < self.retries:
                    try:
                        ra = int(e.headers.get("Retry-After", "0") or 0) if e.headers else 0
                    except Exception:
                        ra = 0
                    time.sleep(min(max(ra, 1), 10))
                    continue
                return None
            except Exception:
                if attempt < self.retries:
                    time.sleep(0.5 * (attempt + 1))
                    continue
                return None
        return None

    def get_json(self, url, headers=None, source=None, cache_key=None):
        ck = cache_key or url
        cached = self._cache_get(source, ck)
        if cached is not None:
            return cached
        txt = self._request(url, headers=headers)
        if txt is None:
            return None
        try:
            obj = json.loads(txt)
        except Exception:
            return None
        self._cache_put(source, ck, obj)
        return obj

    def post_json(self, url, data, headers=None, source=None):
        txt = self._request(url, data=data, headers=headers, method="POST")
        if txt is None:
            return None
        try:
            return json.loads(txt)
        except Exception:
            return None

    def fetch_raw(self, url, headers=None, method="GET", follow_redirects=False, data=None):
        """Low-level fetch that surfaces status + headers + body and (by default) does NOT
        auto-follow redirects, so an ACTIVE source can (a) read a 401 WWW-Authenticate
        header, (b) POST a no-credential probe body, and (c) re-validate each redirect hop
        against its SSRF/scope guard before following it. Returns {"status", "headers"
        (lower-cased keys), "text", "url"} or None on network failure. Uncached by design
        (active probes are not OSINT cache artifacts); the RateLimiter still applies."""
        if self.limiter:
            self.limiter.acquire()
        hdrs = {"User-Agent": "MCPloit", "Accept": "application/json"}
        if headers:
            hdrs.update(headers)
        body = None
        if data is not None:
            body = data if isinstance(data, (bytes, bytearray)) else json.dumps(data).encode()
        opener = (urllib.request.build_opener() if follow_redirects
                  else urllib.request.build_opener(_NoRedirect))
        try:
            req = urllib.request.Request(url, data=body, headers=hdrs, method=method)
            with opener.open(req, timeout=self.timeout) as r:  # noqa: S310
                return {"status": getattr(r, "status", 200) or 200,
                        "headers": {k.lower(): v for k, v in (r.headers or {}).items()},
                        "text": r.read(_MAX_BODY).decode("utf-8", "replace"),
                        "url": r.geturl()}
        except urllib.error.HTTPError as e:
            try:
                body = e.read(_MAX_BODY).decode("utf-8", "replace")
            except Exception:
                body = None
            return {"status": e.code,
                    "headers": {k.lower(): v for k, v in (e.headers or {}).items()},
                    "text": body, "url": url}
        except Exception:
            return None
