"""RFC 6962-style domain-separated SHA-256 Merkle tree with inclusion and consistency proofs."""

from __future__ import annotations

import hashlib


def hash_leaf(data: bytes) -> bytes:
    """Hash a leaf with 0x00 domain prefix."""
    return hashlib.sha256(b"\x00" + data).digest()


def hash_children(left: bytes, right: bytes) -> bytes:
    """Hash two child nodes with 0x01 domain prefix."""
    return hashlib.sha256(b"\x01" + left + right).digest()


def empty_root() -> bytes:
    """Hash of an empty Merkle tree."""
    return hashlib.sha256(b"").digest()


def _largest_power_of_two_less_than(n: int) -> int:
    k = 1
    while (k << 1) < n:
        k <<= 1
    return k


def compute_root(leaves: list[bytes]) -> bytes:
    """Compute the RFC 6962 Merkle Tree Hash (MTH) over raw leaf bytes."""
    n = len(leaves)
    if n == 0:
        return empty_root()
    if n == 1:
        return hash_leaf(leaves[0])
    k = _largest_power_of_two_less_than(n)
    return hash_children(compute_root(leaves[:k]), compute_root(leaves[k:]))


def inclusion_proof(leaves: list[bytes], index: int) -> list[str]:
    """Generate RFC 6962 Merkle audit path (list of hex sibling hashes) for leaf at index."""
    n = len(leaves)
    if index < 0 or index >= n:
        raise IndexError("Leaf index out of bounds")
    return [h.hex() for h in _audit_path(index, leaves)]


def _audit_path(m: int, leaves: list[bytes]) -> list[bytes]:
    n = len(leaves)
    if n <= 1:
        return []
    k = _largest_power_of_two_less_than(n)
    if m < k:
        return _audit_path(m, leaves[:k]) + [compute_root(leaves[k:])]
    return _audit_path(m - k, leaves[k:]) + [compute_root(leaves[:k])]


def verify_inclusion(leaf_data: bytes, index: int, total: int, proof_hex: list[str], expected_root_hex: str) -> bool:
    """Verify an RFC 6962 Merkle inclusion proof for leaf_data at index in tree of size total."""
    if total <= 0 or index < 0 or index >= total:
        return False
    try:
        proof = [bytes.fromhex(h) for h in proof_hex]
        if any(len(h) != 32 for h in proof):
            return False
        calculated = _eval_inclusion(hash_leaf(leaf_data), index, total, proof)
        return calculated is not None and calculated.hex() == expected_root_hex
    except ValueError:
        return False


def _eval_inclusion(leaf_hash: bytes, index: int, total: int, proof: list[bytes]) -> bytes | None:
    if total == 1:
        return leaf_hash if not proof else None
    if not proof:
        return None
    fn = index
    sn = total - 1
    r = leaf_hash
    for p in proof:
        if sn == 0:
            return None
        if (fn & 1) == 1 or fn == sn:
            r = hash_children(p, r)
            while fn != 0 and (fn & 1) == 0:
                fn >>= 1
                sn >>= 1
        else:
            r = hash_children(r, p)
        fn >>= 1
        sn >>= 1
    return r if sn == 0 else None


def consistency_proof(leaves: list[bytes], old_size: int) -> list[str]:
    """Generate RFC 6962 consistency proof showing tree[:old_size] is a prefix of leaves."""
    n = len(leaves)
    if old_size <= 0 or old_size > n:
        raise ValueError("Invalid old_size for consistency proof")
    if old_size == n:
        return []
    return [h.hex() for h in _subproof(old_size, leaves, complete=True)]


def _subproof(m: int, leaves: list[bytes], complete: bool) -> list[bytes]:
    n = len(leaves)
    if m == n:
        return [] if complete else [compute_root(leaves)]
    k = _largest_power_of_two_less_than(n)
    if m <= k:
        return _subproof(m, leaves[:k], complete) + [compute_root(leaves[k:])]
    return _subproof(m - k, leaves[k:], False) + [compute_root(leaves[:k])]


def verify_consistency(old_size: int, new_size: int, old_root_hex: str, new_root_hex: str, proof_hex: list[str]) -> bool:
    """Verify RFC 6962 append-only consistency proof between two Merkle snapshots."""
    if old_size <= 0 or old_size > new_size:
        return False
    if old_size == new_size:
        return old_root_hex == new_root_hex and len(proof_hex) == 0
    if not proof_hex:
        return False
    try:
        proof = [bytes.fromhex(h) for h in proof_hex]
        if any(len(h) != 32 for h in proof):
            return False
        old_root = bytes.fromhex(old_root_hex)
        new_root = bytes.fromhex(new_root_hex)
    except ValueError:
        return False

    fn = old_size - 1
    sn = new_size - 1
    while (fn & 1) == 1:
        fn >>= 1
        sn >>= 1

    idx = 0
    if fn == 0 and old_size == (1 << (old_size.bit_length() - 1)):
        fr = old_root
        sr = old_root
    else:
        fr = proof[0]
        sr = proof[0]
        idx = 1

    for c in proof[idx:]:
        if sn == 0:
            return False
        if (fn & 1) == 1 or fn == sn:
            fr = hash_children(c, fr)
            sr = hash_children(c, sr)
            while fn != 0 and (fn & 1) == 0:
                fn >>= 1
                sn >>= 1
        else:
            sr = hash_children(sr, c)
        fn >>= 1
        sn >>= 1

    return sn == 0 and fr == old_root and sr == new_root
