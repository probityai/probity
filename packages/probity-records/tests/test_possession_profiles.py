"""The binding profile in the possession record: what a verifier admits, what the record names, and the label it prints."""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any

import pytest
from probity_records.possession import (
    ARGUMENTS_BOUND,
    BINDING_LABELS,
    BINDING_PROFILES,
    possession_label,
    possession_record_problem,
)
from probity_records.verified_identities_vectors import judge, replica_nonce

VECTORS = Path(__file__).resolve().parents[1] / "vectors" / "shared" / "verified_identities.json"
ROWS = {r["id"]: r for r in json.loads(VECTORS.read_text())}
JKT = "d8Me3uJ82jhdsCstWyVMr3_I2ueeTYG5agM1-2r1_bY"
DPOP = {"binding": "dpop-content-digest", "freshness": "clock", "iat": 1, "jkt": JKT, "jti": "j-1", "method": "dpop"}


def test_plain_dpop_is_admitted_only_when_the_caller_admits_it_and_labelled_arguments_not_bound() -> None:
    assert ROWS["VP2"]["expected"] == {"refused": "dpop_content_unbound"} == judge(ROWS["VP2"])
    proof = ROWS["VP1"]["expected"]["proof"]
    assert proof["binding"] == "dpop" and proof["freshness"] == "clock"
    record = {k: proof[k] for k in ("binding", "freshness", "iat", "jkt", "jti", "method")}
    assert possession_label(record) == "holder-bound, arguments not bound; no freshness challenge"
    assert "dpop" not in ARGUMENTS_BOUND
    assert ROWS["VP3"]["expected"] == {"refused": "possession_binding_not_admitted"}
    assert ROWS["VP4"]["expected"] == {"refused": "possession_binding_not_admitted"}


def test_a_record_names_binding_and_freshness_and_a_mismatched_pair_is_refused() -> None:
    cnf = {"jkt": JKT}
    assert possession_record_problem(DPOP, cnf) is None
    assert possession_record_problem({**DPOP, "binding": "mtls"}, cnf) == "possession_binding_invalid"
    assert possession_record_problem({**DPOP, "binding": "bearer"}, cnf) == "possession_binding_invalid"
    assert possession_record_problem({**DPOP, "binding": ["dpop"]}, cnf) == "possession_binding_invalid"
    assert possession_record_problem({**DPOP, "freshness": "soon"}, cnf) == "possession_record_malformed"
    without = {k: v for k, v in DPOP.items() if k != "freshness"}
    assert possession_record_problem(without, cnf) == "possession_record_malformed"
    httpsig = {**DPOP, "binding": "httpsig-content-digest", "method": "httpsig"}
    assert possession_record_problem(httpsig, cnf) is None
    bare = {k: v for k, v in httpsig.items() if k not in ("binding", "freshness")}
    assert possession_record_problem(bare, cnf) == "possession_record_malformed"
    mtls = {"binding": "mtls", "method": "mtls", "x5t#S256": "A" * 43}
    assert possession_record_problem(mtls, {"x5t#S256": "A" * 43}) is None
    assert possession_record_problem({**mtls, "freshness": "clock"}, {"x5t#S256": "A" * 43}) == \
        "possession_record_malformed"


def test_a_record_before_0_17_reads_binding_not_recorded() -> None:
    old = {k: v for k, v in DPOP.items() if k not in ("binding", "freshness")}
    assert possession_record_problem(old, {"jkt": JKT}) is None
    assert possession_label(old) == "holder-bound, binding not recorded"
    assert possession_label({"method": "mtls", "x5t#S256": "A" * 43}) == "holder-bound, binding not recorded"
    with pytest.raises(ValueError):
        possession_label({"method": "httpsig", "iat": 1, "jkt": JKT, "jti": "j"})


def test_every_label_is_the_table_word_for_word() -> None:
    assert BINDING_LABELS == {
        "dpop-content-digest": "holder-bound, arguments bound (DPoP and the content digest claim)",
        "httpsig-content-digest": "holder-bound, arguments bound (RFC 9421 signature over content-digest, RFC 9530)",
        "mtls": "holder-bound, arguments bound to the TLS channel (mutual TLS, RFC 8705); not bound past the TLS "
                "terminator",
        "dpop": "holder-bound, arguments not bound",
        "bearer": "not holder-bound",
    }
    assert set(BINDING_PROFILES) == set(BINDING_LABELS)
    assert possession_label(None) == "not holder-bound"
    assert possession_label({**DPOP, "freshness": "server-nonce"}) == (
        "holder-bound, arguments bound (DPoP and the content digest claim); fresh by server nonce, at most 15 s")
    assert possession_label({"binding": "mtls", "method": "mtls", "x5t#S256": "A" * 43}) == BINDING_LABELS["mtls"]


@pytest.mark.parametrize(("vid", "code"), [("VP5", "httpsig_content_mismatch"), ("VP6", "dpop_content_mismatch"),
                                          ("VP7", "mtls_certificate_not_confirmed")])
def test_what_each_profile_refuses_when_an_intermediary_swaps_the_body(vid: str, code: str) -> None:
    row: dict[str, Any] = ROWS[vid]
    assert row["expected"] == {"refused": code} == judge(row)
    if vid == "VP7":  # a swap past a TLS terminator the deployment trusts is not visible to this library: say so
        assert "outside what any reader of the request can see" in row["description"]
        assert "not bound past the TLS terminator" in BINDING_LABELS["mtls"]


@pytest.mark.parametrize("life", ["15.0", "1.0", "15.5"])
def test_a_nonce_life_written_as_a_float_is_refused(life: str) -> None:
    """A vector's ``verifier.nonce.lifeS`` is an int; 15.0 is refused here and by the TypeScript ``vectorNonce``."""
    key = base64.b64encode(bytes([7]) * 32).decode()
    text = '{"nonce": {"keysB64": ["%s"], "server": "gw", "replica": "gw-a", "lifeS": %s}}'
    nonce = replica_nonce(json.loads(text % (key, "15")))
    assert nonce is not None and nonce.life_s == 15
    with pytest.raises(ValueError, match="a nonce lives 1 to 15 s"):
        replica_nonce(json.loads(text % (key, life)))


GRANTS = Path(__file__).resolve().parents[1] / "vectors" / "shared" / "grants.json"


def _possession_records(journal: list[str]) -> dict[str, Any]:
    """Each authorize line's possession record, by line number from 1, read from the signed lines alone."""
    found: dict[str, Any] = {}
    for n, line in enumerate(journal, 1):
        pred = json.loads(base64.b64decode(json.loads(line)["payload"]))["predicate"]
        authority = pred.get("authority")
        if pred.get("phase") == "authorize" and isinstance(authority, dict) and "possession" in authority:
            found[str(n)] = authority["possession"]
    return found


def test_every_record_row_prints_its_label_word_for_word() -> None:
    """A second reader derives the printed label of each record-level row from the record alone (design section 4);
    a record no reader admits has no label. The record rows are GV31 to GV52 of grants.json."""
    rows = json.loads(GRANTS.read_text())
    assert {f"GV{n}" for n in range(31, 53)} <= {r["id"] for r in rows}
    for row in rows:
        records = _possession_records(row["journal"])
        assert sorted(row["possessionLabels"]) == sorted(records), row["id"]
        for n, record in records.items():
            try:
                label: str | None = possession_label(record)
            except ValueError:
                label = None
            assert row["possessionLabels"][n] == label, (row["id"], n)
    by_id = {r["id"]: r for r in rows}
    for vid in ("GV50", "GV51"):
        assert by_id[vid]["expected"]["failures"][0] == "line_1:possession_binding_invalid"
    assert by_id["GV52"]["expected"]["failures"][0] == "line_1:possession_record_malformed"
