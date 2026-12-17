"""Unit tests for secp256k1, ElGamal+ZKP, Blind RSA, Threshold Decryption, and RFC 6962 Merkle Tree."""

import hashlib
import subprocess
import json
from pathlib import Path

from app.crypto.blind_rsa import (
    blind_token,
    generate_blind_rsa_keypair,
    sign_blinded,
    unblind_signature,
    verify_unblinded_token,
)
from app.crypto.elgamal import (
    compute_ballot_hash,
    create_encrypted_ballot,
    verify_ballot_with_randomness,
    verify_ballot_zkp,
)
from app.crypto.merkle import (
    compute_root,
    consistency_proof,
    inclusion_proof,
    verify_consistency,
    verify_inclusion,
)
from app.crypto.secp256k1 import (
    G,
    INF,
    Point,
    point_add,
    random_scalar,
    scalar_mul,
    scalar_to_hex,
    schnorr_sign,
    schnorr_verify,
)
from app.crypto.threshold import (
    combine_and_tally,
    generate_threshold_keys,
    prove_partial_decryption,
    verify_partial_decryption,
)


def test_secp256k1_and_schnorr():
    sk = random_scalar()
    pk = scalar_mul(sk, G)
    pk_decoded = Point.from_hex(pk.to_hex())
    assert pk_decoded == pk

    msg = b"test-urn-snapshot-payload"
    sig = schnorr_sign(sk, msg)
    assert schnorr_verify(pk.to_hex(), msg, sig)
    assert not schnorr_verify(pk.to_hex(), b"tampered", sig)


def test_elgamal_ballot_zkp_and_secrecy():
    pk_hex, _ = generate_threshold_keys([("A", "r1"), ("B", "r2")], threshold=2)
    b1, r1 = create_encrypted_ballot("el-1", pk_hex, 4, 1)
    b2, r2 = create_encrypted_ballot("el-1", pk_hex, 4, 1)

    # Identical choice produces completely distinct ciphertexts and hashes
    assert b1["ballot_hash"] != b2["ballot_hash"]
    assert verify_ballot_zkp(b1, "el-1", pk_hex, 4) == (True, "OK")
    assert verify_ballot_with_randomness(b1, pk_hex, r1) == 1
    assert verify_ballot_with_randomness(b1, pk_hex, r2) is None

    # Tampering a proof invalidates ZKP
    tampered = json.loads(json.dumps(b1))
    tampered["slots"][0]["proof"]["z0"] = scalar_to_hex(12345)
    tampered["ballot_hash"] = compute_ballot_hash(tampered)
    ok, _ = verify_ballot_zkp(tampered, "el-1", pk_hex, 4)
    assert not ok


def test_blind_rsa_unlinkability_flow():
    kp = generate_blind_rsa_keypair(bits=1024)
    token = scalar_to_hex(random_scalar())
    m_tilde, b = blind_token(token, kp.n, kp.e)
    s_tilde = sign_blinded(m_tilde, kp.n, kp.d)
    sig = unblind_signature(s_tilde, b, kp.n)
    assert verify_unblinded_token(token, sig, kp.n, kp.e)
    assert not verify_unblinded_token(scalar_to_hex(random_scalar()), sig, kp.n, kp.e)


def test_threshold_homomorphic_tally():
    pk_hex, trustees = generate_threshold_keys(
        [("T1", "A"), ("T2", "B"), ("T3", "C")], threshold=2
    )
    choices = [0, 2, 0, 3, 2, 0]
    a_sums = [INF] * 4
    b_sums = [INF] * 4
    for ch in choices:
        ballot, _ = create_encrypted_ballot("el-t", pk_hex, 4, ch)
        for j, slot in enumerate(ballot["slots"]):
            a_sums[j] = point_add(a_sums[j], Point.from_hex(slot["A"]))
            b_sums[j] = point_add(b_sums[j], Point.from_hex(slot["B"]))

    # Any 2 of 3 trustees decrypt the sum cleanly without decrypting individual ballots
    p1 = prove_partial_decryption(trustees[0], a_sums)
    p3 = prove_partial_decryption(trustees[2], a_sums)
    assert verify_partial_decryption(p1, a_sums)
    assert verify_partial_decryption(p3, a_sums)

    counts = combine_and_tally(a_sums, b_sums, [p1, p3], max_votes=len(choices))
    assert counts == [3, 0, 2, 1]


def test_merkle_inclusion_and_consistency_all_sizes():
    leaves = [hashlib.sha256(f"ballot-{i}".encode()).digest() for i in range(18)]
    for size in range(1, len(leaves) + 1):
        sub = leaves[:size]
        root_hex = compute_root(sub).hex()
        for idx in range(size):
            proof = inclusion_proof(sub, idx)
            assert verify_inclusion(sub[idx], idx, size, proof, root_hex)
            assert not verify_inclusion(b"wrong-leaf", idx, size, proof, root_hex)
        for old_size in range(1, size + 1):
            old_root = compute_root(leaves[:old_size]).hex()
            c_proof = consistency_proof(sub, old_size)
            assert verify_consistency(old_size, size, old_root, root_hex, c_proof)


def test_js_crypto_matches_python_byte_for_byte():
    """Verify Node.js execution of app/static/crypto.js interoperates seamlessly with Python."""
    pk_hex, _ = generate_threshold_keys([("A", "r1"), ("B", "r2")], threshold=2)
    ballot, randomness = create_encrypted_ballot("el-interop", pk_hex, 4, 2)
    kp = generate_blind_rsa_keypair(bits=1024)
    leaves = [bytes.fromhex(ballot["ballot_hash"]), hashlib.sha256(b"other").digest()]
    root_hex = compute_root(leaves).hex()
    inc_proof = inclusion_proof(leaves, 0)

    crypto_js_path = Path("app/static/crypto.js").resolve()
    node_script = f"""
    const fs = require('fs');
    const vm = require('vm');
    const crypto = require('crypto');
    const window = {{}};
    const code = fs.readFileSync({json.dumps(str(crypto_js_path))}, 'utf8');
    const ctx = vm.createContext({{
      window,
      crypto: crypto.webcrypto,
      TextEncoder,
      Uint8Array,
      DataView,
      BigInt,
      JSON,
      Array,
      String,
      Number,
      Error,
    }});
    vm.runInContext(code, ctx);
    (async () => {{
      const DC = ctx.window.DegCrypto;
      const pyBallot = {json.dumps(ballot)};
      const zkp = await DC.verifyBallotZkp(pyBallot, "el-interop", {json.dumps(pk_hex)}, 4);
      if (!zkp.ok) throw new Error("JS failed to verify Python ZKP: " + zkp.reason);

      const opened = DC.verifyBallotWithRandomness(pyBallot, {json.dumps(pk_hex)}, {json.dumps(randomness)});
      if (opened !== 2) throw new Error("JS failed to verify randomness opening");

      const incOk = await DC.verifyMerkleInclusion(
        DC.hexToBytes(pyBallot.ballot_hash), 0, 2, {json.dumps(inc_proof)}, {json.dumps(root_hex)}
      );
      if (!incOk) throw new Error("JS failed Merkle inclusion proof");

      const jsCreated = await DC.createEncryptedBallot("el-interop", {json.dumps(pk_hex)}, 4, 3);
      const tok = DC.scalarToHex(DC.randomScalar());
      const blinded = await DC.blindToken(tok, {json.dumps(kp.n_hex)}, {json.dumps(kp.e_hex)});
      console.log(JSON.stringify({{
        jsBallot: jsCreated.ballot,
        tokenHex: tok,
        mTildeHex: blinded.mTildeHex,
        blindingFactor: blinded.blindingFactor.toString(),
      }}));
    }})().catch(e => {{ console.error(e); process.exit(1); }});
    """
    proc = subprocess.run(["node", "-e", node_script], capture_output=True, text=True, check=True)
    js_out = json.loads(proc.stdout.strip())

    # Python verifies JS-created ballot ZKP & hash
    assert verify_ballot_zkp(js_out["jsBallot"], "el-interop", pk_hex, 4) == (True, "OK")

    # Python blindly signs JS-blinded token, JS unblinds? Verify Python unblind with b matches
    m_tilde = int(js_out["mTildeHex"], 16)
    s_tilde = sign_blinded(m_tilde, kp.n, kp.d)
    sig = unblind_signature(s_tilde, int(js_out["blindingFactor"]), kp.n)
    assert verify_unblinded_token(js_out["tokenHex"], sig, kp.n, kp.e)


def test_js_full_ledger_audit_matches_python(tmp_path: Path):
    """Run verifyFullLedgerClient in Node.js against a real closed & tallied election export."""
    from app.service import close_and_tally, ensure_demo_election, get_public_ledger

    db_file = tmp_path / "js_audit.sqlite3"
    ensure_demo_election(db_file, rsa_bits=1024, seed_initial_votes=True)
    close_and_tally(db_file)
    ledger = get_public_ledger(db_file)
    pinned = ledger["snapshots"][1]

    crypto_js_path = Path("app/static/crypto.js").resolve()
    node_script = f"""
    const fs = require('fs');
    const vm = require('vm');
    const crypto = require('crypto');
    const window = {{}};
    const code = fs.readFileSync({json.dumps(str(crypto_js_path))}, 'utf8');
    const ctx = vm.createContext({{
      window,
      crypto: crypto.webcrypto,
      TextEncoder,
      Uint8Array,
      DataView,
      BigInt,
      JSON,
      Array,
      String,
      Number,
      Error,
    }});
    vm.runInContext(code, ctx);
    (async () => {{
      const report = await ctx.window.DegCrypto.verifyFullLedgerClient(
        {json.dumps(ledger)},
        {json.dumps(pinned)}
      );
      if (!report.valid) {{
        console.error(report);
        process.exit(1);
      }}
      console.log(JSON.stringify(report));
    }})().catch(e => {{ console.error(e); process.exit(1); }});
    """
    proc = subprocess.run(["node", "-e", node_script], capture_output=True, text=True, check=True)
    js_report = json.loads(proc.stdout.strip())
    assert js_report["valid"] is True
    assert len(js_report["checks"]) == 5
