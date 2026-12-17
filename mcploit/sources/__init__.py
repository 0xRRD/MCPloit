"""OSINT discovery sources for MCPloit.

Importing this package registers every built-in DiscoverySource via @register_source
(side-effect imports, mirroring engine.py's modules_* block). The DiscoverySource ABC and
registry live in mcploit.base (next to Module); this package holds the concrete engines,
the shared session/keys, the normalizer (dedupe + SSRF reject) and the runner.
"""
from __future__ import annotations

from . import registry as _registry   # noqa: F401
from . import search as _search        # noqa: F401
from . import ct_log as _ct_log        # noqa: F401
from . import wellknown as _wellknown  # noqa: F401
from . import vcs_leak as _vcs_leak    # noqa: F401
