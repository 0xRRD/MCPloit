"""Locations of the data files that ship inside the package."""
from __future__ import annotations

import os

_PKG = os.path.dirname(os.path.abspath(__file__))
UI_INDEX = os.path.join(_PKG, "ui", "index.html")


def packs(kind: str) -> str:
    """Folder of built-in packs: signatures, payloads, profiles, fingerprints or allowlists."""
    return os.path.join(_PKG, "packs", kind)


def local(kind: str) -> list[str]:
    """The operator's own folders for a kind of pack: ~/.mcploit/<kind>, then ./.mcploit/<kind>.
    Run from the home folder these are the same place, which must be read only once."""
    dirs = [os.path.expanduser("~/.mcploit/" + kind), os.path.join(os.getcwd(), ".mcploit", kind)]
    return list({os.path.normcase(os.path.realpath(d)): d for d in dirs}.values())
