"""Regression lock-in: the command-injection oracle must confirm ONLY on the shell-computed
product (positive attribution), never on a URL-encoded reflection of the injected id.

Background: validation of MCPloit against an authorized lab found a
FALSE 'OS command execution' on `confluence_download_attachment` — the tool places the
attachment id into an HTTP URL and reflects it URL-ENCODED in a 404 error; the arithmetic
`$((27*71))` came back UN-evaluated (product 1917 absent) and only the alphanumeric token
survived, tripping the old bare-token fallback branch. Requiring the computed product fixes it.
"""
from mcploit.ai import oracles


def test_cmd_oracle_confirms_only_on_computed_product():
    probes = oracles.probes_for("cmd-arith")
    assert probes
    for pr in probes:
        tok = pr.proof[:14]                      # proof = "MCPL"+cid(10 hex) + str(product)

        # (a) genuine execution: a real shell evaluated $((A*B)) -> token+product present.
        assert pr.confirm(pr.proof), "must confirm when the computed product appears"

        # (b) the live false positive: id reflected URL-ENCODED into an HTTP-error string,
        #     arithmetic un-evaluated, only the token survives the encoding.
        fp = ('{"success": false, "error": "Error downloading attachment: 404 Client Error: '
              'Not Found for url: http://confluence-fixture:8080/rest/api/content/'
              '%s%%20%%3C/dev/null;%%20echo%%20%s$((27*71))%%20;"}' % (tok, tok))
        assert not pr.confirm(fp), "must NOT confirm on a URL-encoded reflection (no product)"

        # (c) a bare token echoed back with no computed product is reflection, not execution.
        assert not pr.confirm("echoed attachment id %s -> not found" % tok)

        # (d) benign output never confirms.
        assert not pr.confirm("totally benign output")


def test_cmd_oracle_rejects_literal_payload_reflection():
    # A tool that echoes the *raw* payload verbatim (incl. the un-evaluated $((...))) must not
    # confirm — the product is only ever produced by a shell that evaluates the arithmetic.
    for pr in oracles.probes_for("cmd-arith"):
        assert not pr.confirm(pr.payload), "raw payload reflection must not confirm"
