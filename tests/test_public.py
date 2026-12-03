"""Public smoke tests for the OPAQUE envelope."""

from __future__ import annotations

import hashlib

import pytest

from opaquepake import (
    ENVELOPE_LEN,
    KEY_LEN,
    MAX_PW,
    MIN_PW,
    NONCE_LEN,
    P,
    STAGES,
    blind,
    finalize,
    make_envelope,
    make_proof,
    masking_key,
    open_login_session,
    parameters,
    register,
    verify_login,
)

PASSWORD = b"correct horse battery"
SERVER_SECRET = b"server-secret"
CLIENT_SECRET = b"client-secret"
BLIND = 0x1F2E3D4C5B6A7988


def enrol(name="alice", password=PASSWORD, blind_value=BLIND):
    return register(name, password, SERVER_SECRET, CLIENT_SECRET, blind_value)


def test_password_and_blind_bounds() -> None:
    with pytest.raises(ValueError):
        blind(b"short", BLIND)
    with pytest.raises(ValueError):
        blind(b"x" * (MAX_PW + 1), BLIND)
    assert blind(PASSWORD, BLIND) > 1
    with pytest.raises(ValueError):
        blind(PASSWORD, 1)
    with pytest.raises(ValueError):
        blind(PASSWORD, P)
    enrolled = enrol()
    assert len(enrolled["record"]["envelope"]) == ENVELOPE_LEN
    assert parameters()["min_pw"] == MIN_PW == 8


def test_record_shape_and_key_window() -> None:
    enrolled = enrol()
    good = enrolled["record"]
    for broken in (
        dict(good, envelope=good["envelope"][:-1]),
        dict(good, envelope=good["envelope"] + b"\x00" * 20),
        dict(good, oprf_key=0),
        dict(good, oprf_key=P),
        dict(good, masking_key=good["masking_key"][:8]),
    ):
        verdict = verify_login(broken, "alice", enrolled["rw"], enrolled["proof"])
        assert (verdict["stage"], verdict["reason"]) == ("record", "bad_record")
    assert verify_login(good, "alice", enrolled["rw"], enrolled["proof"])["state"] == (
        "authenticated"
    )


def test_masking_label_and_per_user_key() -> None:
    enrolled = enrol()
    assert masking_key(enrolled["rw"]) == hashlib.sha256(
        b"mask|" + enrolled["rw"]
    ).digest()
    left = enrol("alice")["record"]["oprf_key"]
    right = enrol("bob")["record"]["oprf_key"]
    assert left != right
    other = enrol("alice", b"another password")["record"]
    assert other["masking_key"] != enrolled["record"]["masking_key"]
    with pytest.raises(ValueError):
        register("alice", PASSWORD, SERVER_SECRET, CLIENT_SECRET, 1)


def test_envelope_and_proof_bind_both_public_values() -> None:
    enrolled = enrol()
    rw = enrolled["rw"]
    client = enrolled["client_public"]
    server = enrolled["server_public"]
    first = make_envelope(rw, client, server)
    assert len(first["nonce"]) == NONCE_LEN
    assert first["tag"] != make_envelope(rw, client, b"\x00" * KEY_LEN)["tag"]
    assert first["tag"] != make_envelope(rw, b"\x00" * KEY_LEN, server)["tag"]
    proof = make_proof(rw, first["nonce"], client, server)
    assert proof != make_proof(rw, b"\x00" * NONCE_LEN, client, server)
    assert proof == make_proof(rw, first["nonce"], client, server)


def test_tail_comparison_and_record_binding() -> None:
    enrolled = enrol()
    record = enrolled["record"]
    bent = enrolled["proof"][:-1] + bytes([enrolled["proof"][-1] ^ 0x01])
    verdict = verify_login(record, "alice", enrolled["rw"], bent)
    assert (verdict["stage"], verdict["reason"]) == ("proof", "bad_proof")
    crossed = verify_login(record, "bob", enrolled["rw"], enrolled["proof"])
    assert (crossed["stage"], crossed["reason"]) == ("record", "record_mismatch")
    session = open_login_session(record, "alice", enrolled["rw"], enrolled["proof"])
    assert session["stages"] == STAGES and session["session"] is not None
    assert finalize is not None and enrolled["rw"] == enrol()["rw"]