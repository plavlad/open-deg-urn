"""RSA Blind Signatures (Chaum 1983) for cryptographic unlinkability between Auth (ESIA mock) and Urn."""

from __future__ import annotations

import hashlib
import math
import secrets
from dataclasses import dataclass


def _is_probable_prime(n: int, rounds: int = 24) -> bool:
    if n < 2:
        return False
    small_primes = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)
    for sp in small_primes:
        if n == sp:
            return True
        if n % sp == 0:
            return False
    d = n - 1
    s = 0
    while (d & 1) == 0:
        d >>= 1
        s += 1
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(s - 1):
            x = (x * x) % n
            if x == n - 1:
                break
        else:
            return False
    return True


def _generate_prime(bits: int) -> int:
    while True:
        candidate = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if _is_probable_prime(candidate):
            return candidate


@dataclass(frozen=True)
class BlindRSAKeyPair:
    n: int
    e: int
    d: int

    @property
    def n_hex(self) -> str:
        return format(self.n, "x")

    @property
    def e_hex(self) -> str:
        return format(self.e, "x")


def generate_blind_rsa_keypair(bits: int = 1024) -> BlindRSAKeyPair:
    """
    Generate an RSA keypair for blind token issuance.
    Uses 1024-bit modulus by default for instant startup/test speed (2048 supported via arg).
    """
    e = 65537
    half = bits // 2
    while True:
        p = _generate_prime(half)
        q = _generate_prime(bits - half)
        if p == q:
            continue
        n = p * q
        phi = (p - 1) * (q - 1)
        if math.gcd(e, phi) == 1 and n.bit_length() == bits:
            d = pow(e, -1, phi)
            return BlindRSAKeyPair(n=n, e=e, d=d)


def fdh_hash_to_int(token_hex: str, n: int) -> int:
    """
    Deterministic Full-Domain-Hash mapping token_hex into [2, n-1] coprime to n.
    Matches the JavaScript client implementation byte-for-byte.
    """
    byte_len = (n.bit_length() + 7) // 8
    blocks_needed = (byte_len + 31) // 32
    digest = bytearray()
    for counter in range(blocks_needed):
        h = hashlib.sha256()
        h.update(b"DEG-URN-BLIND-FDH-v1:")
        h.update(token_hex.encode("utf-8"))
        h.update(counter.to_bytes(4, "big"))
        digest.extend(h.digest())
    val = int.from_bytes(bytes(digest[:byte_len]), "big") % (n - 2) + 2
    while math.gcd(val, n) != 1:
        val = (val + 1) % n
        if val < 2:
            val = 2
    return val


def blind_token(token_hex: str, n: int, e: int) -> tuple[int, int]:
    """Client side: compute blinded message m_tilde = FDH(token) * b^e mod n and return (m_tilde, b)."""
    h = fdh_hash_to_int(token_hex, n)
    while True:
        b = secrets.randbelow(n - 3) + 2
        if math.gcd(b, n) == 1:
            break
    m_tilde = (h * pow(b, e, n)) % n
    return m_tilde, b


def sign_blinded(m_tilde: int, n: int, d: int) -> int:
    """Auth server side: blindly sign m_tilde without seeing token_hex."""
    if m_tilde <= 1 or m_tilde >= n or math.gcd(m_tilde, n) != 1:
        raise ValueError("Invalid blinded value")
    return pow(m_tilde, d, n)


def unblind_signature(s_tilde: int, b: int, n: int) -> int:
    """Client side: recover unblinded signature s = s_tilde * b^{-1} mod n."""
    b_inv = pow(b, -1, n)
    return (s_tilde * b_inv) % n


def verify_unblinded_token(token_hex: str, signature_int: int, n: int, e: int) -> bool:
    """Urn side: verify s^e == FDH(token) mod n."""
    if signature_int <= 1 or signature_int >= n:
        return False
    h = fdh_hash_to_int(token_hex, n)
    return pow(signature_int, e, n) == h
