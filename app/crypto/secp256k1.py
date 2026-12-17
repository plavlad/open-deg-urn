"""Pure-Python secp256k1 elliptic curve arithmetic, hashing, and Schnorr signatures."""

from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass

# secp256k1 domain parameters
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
A = 0
B = 7
GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8

INF_HEX = "00" * 33


@dataclass(frozen=True, slots=True)
class Point:
    """Affine point on secp256k1 (None coordinates represent point at infinity)."""

    x: int | None
    y: int | None

    @property
    def is_infinity(self) -> bool:
        return self.x is None or self.y is None

    def to_hex(self) -> str:
        """Encode as 33-byte SEC1 compressed hex string."""
        if self.is_infinity:
            return INF_HEX
        assert self.x is not None and self.y is not None
        prefix = "02" if (self.y & 1) == 0 else "03"
        return prefix + f"{self.x:064x}"

    @classmethod
    def from_hex(cls, hex_str: str) -> Point:
        """Decode a 33-byte SEC1 compressed hex point and verify it lies on secp256k1."""
        if not isinstance(hex_str, str) or len(hex_str) != 66:
            raise ValueError("Invalid compressed point length")
        if hex_str == INF_HEX:
            return INF
        prefix = hex_str[:2]
        if prefix not in ("02", "03"):
            raise ValueError("Invalid compressed point prefix")
        x = int(hex_str[2:], 16)
        if x >= P:
            raise ValueError("Point x-coordinate out of field")
        rhs = (pow(x, 3, P) + B) % P
        y = pow(rhs, (P + 1) // 4, P)
        if pow(y, 2, P) != rhs:
            raise ValueError("Point is not on secp256k1")
        is_odd = prefix == "03"
        if (y & 1) != int(is_odd):
            y = P - y
        return cls(x, y)


INF = Point(None, None)
G = Point(GX, GY)


def _jac_double(pt: tuple[int, int, int]) -> tuple[int, int, int]:
    x1, y1, z1 = pt
    if z1 == 0 or y1 == 0:
        return (0, 1, 0)
    ysq = (y1 * y1) % P
    s = (4 * x1 * ysq) % P
    m = (3 * x1 * x1) % P  # a == 0 for secp256k1
    x3 = (m * m - 2 * s) % P
    y3 = (m * (s - x3) - 8 * ysq * ysq) % P
    z3 = (2 * y1 * z1) % P
    return (x3, y3, z3)


def _jac_add(p1: tuple[int, int, int], p2: tuple[int, int, int]) -> tuple[int, int, int]:
    x1, y1, z1 = p1
    x2, y2, z2 = p2
    if z1 == 0:
        return p2
    if z2 == 0:
        return p1
    z1z1 = (z1 * z1) % P
    z2z2 = (z2 * z2) % P
    u1 = (x1 * z2z2) % P
    u2 = (x2 * z1z1) % P
    s1 = (y1 * z2 * z2z2) % P
    s2 = (y2 * z1 * z1z1) % P
    if u1 == u2:
        if s1 != s2:
            return (0, 1, 0)
        return _jac_double(p1)
    h = (u2 - u1) % P
    i = (4 * h * h) % P
    j = (h * i) % P
    r = (2 * (s2 - s1)) % P
    v = (u1 * i) % P
    x3 = (r * r - j - 2 * v) % P
    y3 = (r * (v - x3) - 2 * s1 * j) % P
    z3 = (((z1 + z2) * (z1 + z2) - z1z1 - z2z2) * h) % P
    return (x3, y3, z3)


def _to_jac(pt: Point) -> tuple[int, int, int]:
    if pt.is_infinity:
        return (0, 1, 0)
    assert pt.x is not None and pt.y is not None
    return (pt.x, pt.y, 1)


def _from_jac(pt: tuple[int, int, int]) -> Point:
    x, y, z = pt
    if z == 0:
        return INF
    z_inv = pow(z, P - 2, P)
    z_inv2 = (z_inv * z_inv) % P
    z_inv3 = (z_inv2 * z_inv) % P
    return Point((x * z_inv2) % P, (y * z_inv3) % P)


def point_add(p1: Point, p2: Point) -> Point:
    """Add two secp256k1 points."""
    if p1.is_infinity:
        return p2
    if p2.is_infinity:
        return p1
    return _from_jac(_jac_add(_to_jac(p1), _to_jac(p2)))


def point_neg(p1: Point) -> Point:
    """Negate a secp256k1 point."""
    if p1.is_infinity:
        return INF
    assert p1.x is not None and p1.y is not None
    return Point(p1.x, (P - p1.y) % P)


def point_sub(p1: Point, p2: Point) -> Point:
    """Compute p1 - p2."""
    return point_add(p1, point_neg(p2))


def scalar_mul(k: int, pt: Point = G) -> Point:
    """Multiply a point by scalar k mod N."""
    k = k % N
    if k == 0 or pt.is_infinity:
        return INF
    acc = (0, 1, 0)
    addend = _to_jac(pt)
    while k:
        if k & 1:
            acc = _jac_add(acc, addend)
        addend = _jac_double(addend)
        k >>= 1
    return _from_jac(acc)


def random_scalar() -> int:
    """Generate a cryptographically secure random scalar in [1, N-1]."""
    return secrets.randbelow(N - 1) + 1


def scalar_to_hex(k: int) -> str:
    """Encode scalar mod N as 64-char lowercase hex."""
    return f"{(k % N):064x}"


def hex_to_scalar(hex_str: str) -> int:
    """Decode 64-char hex scalar and verify it is in [0, N-1]."""
    if not isinstance(hex_str, str) or len(hex_str) != 64:
        raise ValueError("Invalid scalar hex length")
    val = int(hex_str, 16)
    if val >= N:
        raise ValueError("Scalar >= group order N")
    return val


def hash_to_scalar(tag: str, *parts: str | bytes) -> int:
    """Domain-separated SHA-256 hash reduced modulo N (never returns 0)."""
    h = hashlib.sha256()
    h.update(f"DEG-URN-v1:{tag}:".encode("utf-8"))
    for part in parts:
        raw = part.encode("utf-8") if isinstance(part, str) else part
        h.update(len(raw).to_bytes(4, "big"))
        h.update(raw)
    val = int.from_bytes(h.digest(), "big") % N
    return val if val != 0 else 1


def schnorr_sign(sk: int, message: bytes) -> dict[str, str]:
    """Create a Schnorr signature over arbitrary message bytes."""
    pk_hex = scalar_mul(sk, G).to_hex()
    k = random_scalar()
    r_pt = scalar_mul(k, G)
    r_hex = r_pt.to_hex()
    e = hash_to_scalar("SCHNORR", r_hex, pk_hex, message)
    s = (k + e * sk) % N
    return {"R": r_hex, "s": scalar_to_hex(s)}


def schnorr_verify(pk_hex: str, message: bytes, signature: dict[str, str]) -> bool:
    """Verify a Schnorr signature against a compressed public key hex."""
    try:
        pk = Point.from_hex(pk_hex)
        r_pt = Point.from_hex(signature["R"])
        s = hex_to_scalar(signature["s"])
        e = hash_to_scalar("SCHNORR", signature["R"], pk_hex, message)
        lhs = scalar_mul(s, G)
        rhs = point_add(r_pt, scalar_mul(e, pk))
        return lhs == rhs
    except (KeyError, ValueError, TypeError):
        return False
