"""Shamir threshold key sharing and verifiable Chaum-Pedersen partial decryption."""

from __future__ import annotations

from dataclasses import dataclass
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


@dataclass(frozen=True)
class TrusteeKey:
    index: int  # 1-based Shamir evaluation x-coordinate
    name: str
    role: str
    share: int
    public_key_hex: str


def generate_threshold_keys(
    trustee_specs: list[tuple[str, str]],
    threshold: int,
) -> tuple[str, list[TrusteeKey]]:
    """
    Generate a t-of-n Shamir secret sharing over secp256k1 scalar field.
    Returns (election_pk_hex, list_of_trustees).
    """
    n_trustees = len(trustee_specs)
    if threshold < 1 or threshold > n_trustees:
        raise ValueError("Invalid threshold parameters")

    # Polynomial f(x) = a0 + a1*x + ... + a_{t-1}*x^{t-1} mod N
    coeffs = [random_scalar() for _ in range(threshold)]
    election_sk = coeffs[0]
    election_pk_hex = scalar_mul(election_sk, G).to_hex()

    trustees: list[TrusteeKey] = []
    for idx, (name, role) in enumerate(trustee_specs, start=1):
        share = 0
        x_pow = 1
        for coeff in coeffs:
            share = (share + coeff * x_pow) % N
            x_pow = (x_pow * idx) % N
        pk_i = scalar_mul(share, G).to_hex()
        trustees.append(
            TrusteeKey(
                index=idx,
                name=name,
                role=role,
                share=share,
                public_key_hex=pk_i,
            )
        )
    return election_pk_hex, trustees


def prove_partial_decryption(
    trustee: TrusteeKey,
    a_sums: list[Point],
) -> dict[str, Any]:
    """
    Compute partial decryptions D_j = share * A_sum_j for every candidate slot
    along with Chaum-Pedersen DLEQ proofs that log_G(PK_i) == log_{A_sum_j}(D_j).
    """
    slots_out = []
    for a_sum in a_sums:
        d_pt = scalar_mul(trustee.share, a_sum)
        w = random_scalar()
        u = scalar_mul(w, G)
        v = scalar_mul(w, a_sum)
        c = hash_to_scalar(
            "PARTIAL-DEC",
            str(trustee.index),
            trustee.public_key_hex,
            a_sum.to_hex(),
            d_pt.to_hex(),
            u.to_hex(),
            v.to_hex(),
        )
        z = (w + c * trustee.share) % N
        slots_out.append(
            {
                "D": d_pt.to_hex(),
                "proof": {"c": scalar_to_hex(c), "z": scalar_to_hex(z)},
            }
        )
    return {
        "trustee_index": trustee.index,
        "trustee_name": trustee.name,
        "trustee_role": trustee.role,
        "public_key": trustee.public_key_hex,
        "slots": slots_out,
    }


def verify_partial_decryption(
    partial: dict[str, Any],
    a_sums: list[Point],
) -> bool:
    """Verify all Chaum-Pedersen DLEQ proofs for a trustee's partial decryption."""
    try:
        pk_i = Point.from_hex(partial["public_key"])
        t_idx = str(partial["trustee_index"])
        slots = partial["slots"]
        if len(slots) != len(a_sums):
            return False
        for a_sum, slot in zip(a_sums, slots):
            d_pt = Point.from_hex(slot["D"])
            c = hex_to_scalar(slot["proof"]["c"])
            z = hex_to_scalar(slot["proof"]["z"])
            u = point_sub(scalar_mul(z, G), scalar_mul(c, pk_i))
            v = point_sub(scalar_mul(z, a_sum), scalar_mul(c, d_pt))
            expected = hash_to_scalar(
                "PARTIAL-DEC",
                t_idx,
                partial["public_key"],
                a_sum.to_hex(),
                slot["D"],
                u.to_hex(),
                v.to_hex(),
            )
            if expected != c:
                return False
        return True
    except (KeyError, ValueError, TypeError):
        return False


def lagrange_coefficients(indices: list[int]) -> dict[int, int]:
    """Compute Lagrange interpolation coefficients at x=0 modulo N."""
    coeffs: dict[int, int] = {}
    for x_i in indices:
        num = 1
        den = 1
        for x_m in indices:
            if x_m == x_i:
                continue
            num = (num * (-x_m % N)) % N
            den = (den * ((x_i - x_m) % N)) % N
        coeffs[x_i] = (num * pow(den, N - 2, N)) % N
    return coeffs


def combine_and_tally(
    a_sums: list[Point],
    b_sums: list[Point],
    partials: list[dict[str, Any]],
    max_votes: int,
) -> list[int]:
    """Verify partial decryptions, combine via Lagrange, and solve discrete log for vote counts."""
    if not partials:
        raise ValueError("No partial decryptions provided")
    for p in partials:
        if not verify_partial_decryption(p, a_sums):
            raise ValueError(f"Invalid partial decryption proof from trustee {p.get('trustee_index')}")

    indices = [int(p["trustee_index"]) for p in partials]
    if len(set(indices)) != len(indices):
        raise ValueError("Duplicate trustee indices")
    lambdas = lagrange_coefficients(indices)

    counts: list[int] = []
    for j in range(len(a_sums)):
        sk_a = INF
        for p in partials:
            t_idx = int(p["trustee_index"])
            d_pt = Point.from_hex(p["slots"][j]["D"])
            sk_a = point_add(sk_a, scalar_mul(lambdas[t_idx], d_pt))

        target = point_sub(b_sums[j], sk_a)
        found = solve_small_dlog(target, max_votes)
        if found is None:
            raise ValueError(f"Failed to recover vote count for candidate slot {j}")
        counts.append(found)
    return counts


def solve_small_dlog(target: Point, max_votes: int) -> int | None:
    """Solve k*G == target for 0 <= k <= max_votes."""
    cur = INF
    for k in range(max_votes + 1):
        if cur == target:
            return k
        cur = point_add(cur, G)
    return None
