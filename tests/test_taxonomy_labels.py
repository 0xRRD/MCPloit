"""Every MITRE ATLAS id a finding can carry has a name to show beside it."""
import glob
import json
import os

from mcploit import engine, paths  # noqa: F401  (engine registers the modules)
from mcploit.base import all_modules
from mcploit.catalog import DETAIL
from mcploit.taxonomy_map import ATLAS_LABELS, POC_TAX, TAXMAP


def _ids():
    for tax in [*TAXMAP.values(), *POC_TAX.values(), *(d.get("tax", {}) for d in DETAIL.values()),
                *(m.taxonomy for m in all_modules())]:
        yield tax.get("atlas")
    for path in glob.glob(os.path.join(paths.packs("signatures"), "*.json")):
        with open(path, encoding="utf-8") as fh:
            pack = json.load(fh)
        for entry in [pack.get("info", {}), *pack["rules"]]:
            yield entry.get("taxonomy", {}).get("atlas")


def test_every_atlas_id_in_use_has_a_label():
    used = {i for i in _ids() if i}
    assert {"AML.T0031", "AML.T0034", "AML.T0053"} <= used
    assert not used - set(ATLAS_LABELS)
