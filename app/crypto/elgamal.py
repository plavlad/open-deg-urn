"""Exponential ElGamal encryption, Chaum-Pedersen OR-proofs, Sum-to-1 ZKP, and ballot hashing."""

from __future__ import annotations

import hashlib
import json
from typing import Any

from .secp256k1 import (
    G,
    INF,
    N,
    Point,
    hash_to_scalar,
    hex_to_scalar,
    point_add,
    point_sub,
    random_scalar,
    scalar_mul,
    scalar_to_hex,
)


def encrypt_slot(pk: Point, bit: int, r: int | None = None) -> tuple[Point, Point, int]:
    """Encrypt bit in {0, 1} as (r*G, bit*G + r*PK)."""
    if bit not in (0, 1):
        raise ValueError("Vote bit must be 0 or 1")
    rand = r if r is not None else random_scalar()
    a = scalar_mul(rand, G)
    b = scalar_mul(rand, pk)
    if bit == 1:
        b = point_add(b, G)
    return a, b, rand


def prove_bit_or(pk: Point, a: Point, b: Point, bit: int, r: int) -> dict[str, str]:
    """Disjunctive Chaum-Pedersen ZKP proving encrypted slot holds 0 or 1."""
    if bit not in (0, 1):
        raise ValueError("bit must be 0 or 1")
    pk_hex = pk.to_hex()
    a_hex = a.to_hex()
    b_hex = b.to_hex()

    if bit == 0:
        c1 = random_scalar()
        z1 = random_scalar()
        u1 = point_sub(scalar_mul(z1, G), scalar_mul(c1, a))
        v1 = point_sub(scalar_mul(z1, pk), scalar_mul(c1, point_sub(b, G)))
        w = random_scalar()
        u0 = scalar_mul(w, G)
        v0 = scalar_mul(w, pk)
        c = hash_to_scalar(
            "BIT-OR", pk_hex, a_hex, b_hex, u0.to_hex(), v0.to_hex(), u1.to_hex(), v1.to_hex()
        )
        c0 = (c - c1) % N
        z0 = (w + c0 * r) % N
    else:
        c0 = random_scalar()
        z0 = random_scalar()
        u0 = point_sub(scalar_mul(z0, G), scalar_mul(c0, a))
        v0 = point_sub(scalar_mul(z0, pk), scalar_mul(c0, b))
        w = random_scalar()
        u1 = scalar_mul(w, G)
        v1 = scalar_mul(w, pk)
        c = hash_to_scalar(
            "BIT-OR", pk_hex, a_hex, b_hex, u0.to_hex(), v0.to_hex(), u1.to_hex(), v1.to_hex()
        )
        c1 = (c - c0) % N
        z1 = (w + c1 * r) % N

    return {
        "c0": scalar_to_hex(c0),
        "c1": scalar_to_hex(c1),
        "z0": scalar_to_hex(z0),
        "z1": scalar_to_hex(z1),
    }


def verify_bit_or(pk_hex: str, a_hex: str, b_hex: str, proof: dict[str, str]) -> bool:
    """Verify Disjunctive Chaum-Pedersen ZKP for slot in {0, 1}."""
    try:
        pk = Point.from_hex(pk_hex)
        a = Point.from_hex(a_hex)
        b = Point.from_hex(b_hex)
        if pk.is_infinity or a.is_infinity or b.is_infinity:
            return False
        c0 = hex_to_scalar(proof["c0"])
        c1 = hex_to_scalar(proof["c1"])
        z0 = hex_to_scalar(proof["z0"])
        z1 = hex_to_scalar(proof["z1"])

        u0 = point_sub(scalar_mul(z0, G), scalar_mul(c0, a))
        v0 = point_sub(scalar_mul(z0, pk), scalar_mul(c0, b))
        u1 = point_sub(scalar_mul(z1, G), scalar_mul(c1, a))
        v1 = point_sub(scalar_mul(z1, pk), scalar_mul(c1, point_sub(b, G)))

        c = hash_to_scalar(
            "BIT-OR", pk_hex, a_hex, b_hex, u0.to_hex(), v0.to_hex(), u1.to_hex(), v1.to_hex()
        )
        return ((c0 + c1) % N) == c
    except (KeyError, ValueError, TypeError):
        return False


def prove_sum_one(pk: Point, a_sum: Point, b_sum: Point, r_sum: int) -> dict[str, str]:
    """Chaum-Pedersen proof that (a_sum, b_sum - G) has discrete log r_sum."""
    w = random_scalar()
    u = scalar_mul(w, G)
    v = scalar_mul(w, pk)
    c = hash_to_scalar(
        "SUM-ONE", pk.to_hex(), a_sum.to_hex(), b_sum.to_hex(), u.to_hex(), v.to_hex()
    )
    z = (w + c * r_sum) % N
    return {"c": scalar_to_hex(c), "z": scalar_to_hex(z)}


def verify_sum_one(pk_hex: str, a_sum: Point, b_sum: Point, proof: dict[str, str]) -> bool:
    """Verify Chaum-Pedersen proof that encrypted slots sum to exactly 1 vote."""
    try:
        pk = Point.from_hex(pk_hex)
        c = hex_to_scalar(proof["c"])
        z = hex_to_scalar(proof["z"])
        u = point_sub(scalar_mul(z, G), scalar_mul(c, a_sum))
        v = point_sub(scalar_mul(z, pk), scalar_mul(c, point_sub(b_sum, G)))
        expected = hash_to_scalar(
            "SUM-ONE", pk_hex, a_sum.to_hex(), b_sum.to_hex(), u.to_hex(), v.to_hex()
        )
        return expected == c
    except (KeyError, ValueError, TypeError):
        return False


def canonical_ballot_bytes(ballot_payload: dict[str, Any]) -> bytes:
    """Canonical serialization of encrypted ballot used to compute the public tracking hash."""
    core = {
        "election_id": ballot_payload["election_id"],
        "slots": [
            {
                "A": slot["A"],
                "B": slot["B"],
                "proof": {
                    "c0": slot["proof"]["c0"],
                    "c1": slot["proof"]["c1"],
                    "z0": slot["proof"]["z0"],
                    "z1": slot["proof"]["z1"],
                },
            }
            for slot in ballot_payload["slots"]
        ],
        "sum_proof": {
            "c": ballot_payload["sum_proof"]["c"],
            "z": ballot_payload["sum_proof"]["z"],
        },
    }
    return json.dumps(core, sort_keys=True, separators=(",", ":")).encode("utf-8")


def compute_ballot_hash(ballot_payload: dict[str, Any]) -> str:
    """Compute the SHA-256 verification code of an encrypted ballot (never leaks choice)."""
    return hashlib.sha256(canonical_ballot_bytes(ballot_payload)).hexdigest()


def create_encrypted_ballot(
    election_id: str,
    pk_hex: str,
    candidate_count: int,
    chosen_index: int,
) -> tuple[dict[str, Any], list[str]]:
    """Encrypt a complete ballot with ZKP proofs; returns (ballot_payload, secret_randomness_hex_list)."""
    if chosen_index < 0 or chosen_index >= candidate_count:
        raise ValueError("Invalid candidate index")
    pk = Point.from_hex(pk_hex)

    slots = []
    randomness_list: list[str] = []
    a_sum = INF
    b_sum = INF
    r_sum = 0

    for idx in range(candidate_count):
        bit = 1 if idx == chosen_index else 0
        a, b, r = encrypt_slot(pk, bit)
        proof = prove_bit_or(pk, a, b, bit, r)
        slots.append({"A": a.to_hex(), "B": b.to_hex(), "proof": proof})
        randomness_list.append(scalar_to_hex(r))
        a_sum = point_add(a_sum, a)
        b_sum = point_add(b_sum, b)
        r_sum = (r_sum + r) % N

    sum_proof = prove_sum_one(pk, a_sum, b_sum, r_sum)
    payload: dict[str, Any] = {
        "election_id": election_id,
        "slots": slots,
        "sum_proof": sum_proof,
    }
    payload["ballot_hash"] = compute_ballot_hash(payload)
    return payload, randomness_list


def verify_ballot_zkp(
    ballot_payload: dict[str, Any],
    expected_election_id: str,
    pk_hex: str,
    candidate_count: int,
) -> tuple[bool, str]:
    """Verify ballot hash integrity, all bit OR-proofs, and sum-to-1 ZKP."""
    try:
        if ballot_payload.get("election_id") != expected_election_id:
            return False, "Несовпадение идентификатора голосования"
        slots = ballot_payload.get("slots")
        if not isinstance(slots, list) or len(slots) != candidate_count:
            return False, "Некорректное количество слотов кандидатов"
        computed_hash = compute_ballot_hash(ballot_payload)
        if ballot_payload.get("ballot_hash") != computed_hash:
            return False, "Хэш бюллетеня не совпадает с содержимым"

        a_sum = INF
        b_sum = INF
        for idx, slot in enumerate(slots):
            if not verify_bit_or(pk_hex, slot["A"], slot["B"], slot["proof"]):
                return False, f"Невалидное ZKP-доказательство бита для слота {idx}"
            a_sum = point_add(a_sum, Point.from_hex(slot["A"]))
            b_sum = point_add(b_sum, Point.from_hex(slot["B"]))

        if not verify_sum_one(pk_hex, a_sum, b_sum, ballot_payload["sum_proof"]):
            return False, "Невалидное ZKP-доказательство суммы голосов = 1"
        return True, "OK"
    except (KeyError, ValueError, TypeError) as exc:
        return False, f"Ошибка структуры бюллетеня: {exc}"


def verify_ballot_with_randomness(
    ballot_payload: dict[str, Any],
    pk_hex: str,
    randomness_hex_list: list[str],
) -> int | None:
    """
    Private local check (e.g. Benaloh audit or personal secret check):
    given the voter's private randomness r_0..r_{M-1}, determine which candidate index
    is encrypted inside the ballot, or return None if the randomness does not match.
    """
    slots = ballot_payload.get("slots", [])
    if len(slots) != len(randomness_hex_list):
        return None
    pk = Point.from_hex(pk_hex)
    chosen: int | None = None
    for idx, (slot, r_hex) in enumerate(zip(slots, randomness_hex_list)):
        r = hex_to_scalar(r_hex)
        a_expected, b0_expected, _ = encrypt_slot(pk, 0, r=r)
        _, b1_expected, _ = encrypt_slot(pk, 1, r=r)
        if slot["A"] != a_expected.to_hex():
            return None
        if slot["B"] == b1_expected.to_hex():
            if chosen is not None:
                return None
            chosen = idx
        elif slot["B"] != b0_expected.to_hex():
            return None
    return chosen
