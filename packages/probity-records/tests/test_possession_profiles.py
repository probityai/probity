"""The binding profile in the possession record: what a verifier admits, what the record names, and the label it prints."""

from __future__ import annotations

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
from probity_records.verified_identities_vectors import judge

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
