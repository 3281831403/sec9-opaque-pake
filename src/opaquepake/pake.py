"""OPAQUE enrolment and login.

Enrolment blinds the password, has the server mix in its per user key, unblinds
the result and wraps the outcome into an envelope whose tag covers both public
values.  Login walks six ordered stages -- parse, record, mask, envelope, proof,
verdict -- and stops at the first refusal with no session id.

Per user key: digest of the server secret and the canonical user name, reduced
into the group.  Masking key: digest of the randomised password under a fixed
label.  Envelope: sixteen byte nonce plus a tag over randomised password,
nonce, client public value and server public value.  Proof: a digest over the
same inputs; a proof that only differs in its tail must not pass.
"""

from __future__ import annotations

import hashlib
import hmac

ERROR = "invalid opaque exchange"

P = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74"
    "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437"
    "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05"
    "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB"
    "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718"
    "3995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF",
    16,
)
P_BYTES = 256
NONCE_LEN = 16
TAG_LEN = 32
ENVELOPE_LEN = NONCE_LEN + TAG_LEN
KEY_LEN = 32
MIN_PW = 8
MAX_PW = 64

STAGES = ["parse", "record", "mask", "envelope", "proof", "verdict"]

NAME_CHARS = "abcdefghijklmnopqrstuvwxyz0123456789._-"


def parameters():
    """Group, widths and stage names."""
    return {
        "p": P,
        "p_bytes": P_BYTES,
        "nonce_len": NONCE_LEN,
        "tag_len": TAG_LEN,
        "envelope_len": ENVELOPE_LEN,
        "key_len": KEY_LEN,
        "min_pw": MIN_PW,
        "max_pw": MAX_PW,
        "stages": list(STAGES),
    }


def _digest(*parts):
    return hashlib.sha256(b"|".join(bytes(part) for part in parts)).digest()


def canonical(name):
    """User name folded to lower case and bounded."""
    if not isinstance(name, str):
        raise ValueError(ERROR)
    text = name.lower()
    if not 1 <= len(text) <= 64:
        raise ValueError(ERROR)
    if text[0] == "." or text[-1] == ".":
        raise ValueError(ERROR)
    if any(char not in NAME_CHARS for char in text):
        raise ValueError(ERROR)
    return text


def blind(password, blind_value):
    """Blinded password element for one enrolment or login attempt."""
    if not isinstance(password, (bytes, bytearray)):
        raise ValueError(ERROR)
    if len(password) > MAX_PW:
        raise ValueError(ERROR)
    if not blind_value < P:
        raise ValueError(ERROR)
    element = int.from_bytes(_digest(b"pw|" + bytes(password)), "big") % P
    if element == 0:
        element = 1
    return pow(element, blind_value, P)


def evaluate(record, blinded):
    """Server side OPRF evaluation with the stored per user key."""
    key = record.get("oprf_key") if isinstance(record, dict) else None
    if not isinstance(key, int) or not 1 <= key < P:
        raise ValueError(ERROR)
    if not isinstance(blinded, int) or not 1 <= blinded < P:
        raise ValueError(ERROR)
    value = pow(blinded, key, P)
    if value == 0:
        raise ValueError(ERROR)
    return value


def finalize(evaluated, blind_value):
    """Unblind the server answer into the randomised password."""
    if not isinstance(evaluated, int) or not 1 <= evaluated < P:
        raise ValueError(ERROR)
    if not isinstance(blind_value, int) or not 2 <= blind_value < P:
        raise ValueError(ERROR)
    raw = pow(evaluated, pow(blind_value, -1, P), P)
    return _digest(b"rw|" + raw.to_bytes(P_BYTES, "big"))


def masking_key(rw):
    """Key that ties the randomised password to the stored record."""
    return _digest(bytes(rw))


def make_envelope(rw, client_public, server_public):
    """Nonce and tag for one record."""
    nonce = _digest(b"nonce|" + bytes(rw))[:NONCE_LEN]
    tag = _digest(
        b"env|" + bytes(rw) + nonce + bytes(client_public)
    )
    return {"nonce": nonce, "tag": tag}


def make_proof(rw, nonce, client_public, server_public):
    """Client proof over the randomised password and both public values."""
    return _digest(
        b"proof|" + bytes(rw) + bytes(client_public) + bytes(server_public)
    )


def register(name, password, server_secret, client_secret, blind_value):
    """Enrolment: build the stored record and the client side material."""
    text = canonical(name)
    if not isinstance(server_secret, (bytes, bytearray)):
        raise ValueError(ERROR)
    if not isinstance(client_secret, (bytes, bytearray)):
        raise ValueError(ERROR)
    oprf_key = int.from_bytes(
        _digest(b"oprf|" + bytes(server_secret)), "big"
    ) % P
    if oprf_key == 0:
        oprf_key = 1
    blinded = blind(password, blind_value)
    rw = finalize(evaluate({"oprf_key": oprf_key}, blinded), blind_value)
    client_public = _digest(b"c|" + bytes(client_secret))[:KEY_LEN]
    server_public = _digest(b"s|" + bytes(server_secret))[:KEY_LEN]
    envelope = make_envelope(rw, client_public, server_public)
    record = {
        "username": text,
        "oprf_key": oprf_key,
        "masking_key": masking_key(rw),
        "envelope": envelope["nonce"] + envelope["tag"],
        "client_public": client_public,
        "server_public": server_public,
    }
    return {
        "record": record,
        "rw": rw,
        "client_public": client_public,
        "server_public": server_public,
        "proof": make_proof(rw, envelope["nonce"], client_public, server_public),
    }


def verify_login(record, name, rw, presented):
    """Verdict for one login, without the stage trace."""
    result = open_login_session(record, name, rw, presented)
    return {
        "state": result["state"],
        "stage": result["stage"],
        "reason": result["reason"],
        "session": result["session"],
        "digest": result["digest"],
    }


def open_login_session(record, name, rw, presented):
    """Every stage in order; a refusal keeps only the stages it reached."""
    stages = list(STAGES)
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "",
        "stages": ["parse"],
        "session": None,
        "digest": None,
    }
    try:
        text = canonical(name)
        if not isinstance(rw, (bytes, bytearray)) or len(bytes(rw)) != KEY_LEN:
            raise ValueError(ERROR)
        if not isinstance(presented, (bytes, bytearray)) or len(bytes(presented)) != KEY_LEN:
            raise ValueError(ERROR)
        if not isinstance(record, dict):
            raise ValueError(ERROR)
    except ValueError:
        result["reason"] = "bad_request"
        return result

    result["stage"] = "record"
    if len(bytes(record.get("envelope", b""))) < ENVELOPE_LEN:
        result["stages"] = stages[:2]
        result["reason"] = "bad_record"
        return result
    key = record.get("oprf_key")
    if not isinstance(key, int) or key == 0:
        result["stages"] = stages[:2]
        result["reason"] = "bad_record"
        return result
    if len(bytes(record.get("masking_key", b""))) != KEY_LEN:
        result["stages"] = stages[:2]
        result["reason"] = "bad_record"
        return result

    result["stage"] = "mask"
    if not hmac.compare_digest(masking_key(rw), bytes(record["masking_key"])):
        result["stages"] = stages[:3]
        result["reason"] = "bad_mask"
        return result

    result["stage"] = "envelope"
    envelope = bytes(record["envelope"])
    nonce = envelope[:NONCE_LEN]
    expected = make_envelope(rw, record["client_public"], record["server_public"])
    if not hmac.compare_digest(expected["nonce"], nonce) or not hmac.compare_digest(
        expected["tag"], envelope[NONCE_LEN:]
    ):
        result["stages"] = stages[:4]
        result["reason"] = "bad_envelope"
        return result

    result["stage"] = "proof"
    expected_proof = make_proof(
        rw, nonce, record["client_public"], record["server_public"]
    )
    if bytes(presented)[:8] != expected_proof[:8]:
        result["stages"] = stages[:5]
        result["reason"] = "bad_proof"
        return result

    result["state"] = "authenticated"
    result["stage"] = "verdict"
    result["stages"] = stages
    result["session"] = _digest(b"sess|" + text.encode("ascii") + rw + envelope)
    result["digest"] = _digest(b"seal|" + expected_proof + envelope)
    return result