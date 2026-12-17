"""End-to-end API, DB contour separation, tamper detection, and CLI verifier tests."""

import json
from pathlib import Path

from fastapi.testclient import TestClient

from app.crypto.blind_rsa import blind_token, unblind_signature
from app.crypto.elgamal import create_encrypted_ballot
from app.crypto.secp256k1 import random_scalar, scalar_to_hex
from app.main import create_app
from app.verifier import main as verifier_cli_main, verify_full_ledger


def _make_client(tmp_path: Path) -> TestClient:
    db_file = tmp_path / "test_urn.sqlite3"
    app = create_app(db_path=db_file, rsa_bits=1024)
    return TestClient(app)


def test_full_e2e_voting_audit_and_tamper_detection(tmp_path: Path):
    with _make_client(tmp_path) as client:
        el = client.get("/api/election").json()
        assert el["ballot_count"] == 3  # seeded initial votes (ivanov=0, petrova=2, sidorov=0)
        assert el["status"] == "OPEN"

        # 1. Voter kuznetsova casts vote for candidate 1 via Blind RSA + client-side ElGamal
        rsa_n = int(el["rsa_n_hex"], 16)
        rsa_e = int(el["rsa_e_hex"], 16)
        token_hex = scalar_to_hex(random_scalar())
        m_tilde, b = blind_token(token_hex, rsa_n, rsa_e)

        sign_res = client.post(
            "/api/auth/blind-sign",
            json={"login": "kuznetsova", "passcode": "4444", "blinded_message_hex": format(m_tilde, "x")},
        )
        assert sign_res.status_code == 200
        sig_int = unblind_signature(int(sign_res.json()["blinded_signature_hex"], 16), b, rsa_n)

        # Double-voting attempt in Contour 1 must be rejected
        dup_sign = client.post(
            "/api/auth/blind-sign",
            json={"login": "kuznetsova", "passcode": "4444", "blinded_message_hex": format(m_tilde, "x")},
        )
        assert dup_sign.status_code == 403

        ballot, _ = create_encrypted_ballot(
            el["election_id"], el["election_pk_hex"], len(el["candidates"]), 1
        )
        cast_res = client.post(
            "/api/urn/cast",
            json={"ballot": ballot, "token_hex": token_hex, "token_signature_hex": format(sig_int, "x")},
        )
        assert cast_res.status_code == 200
        cast_data = cast_res.json()
        assert cast_data["ballot_count"] == 4

        # Token replay must be rejected by Contour 2
        replay = client.post(
            "/api/urn/cast",
            json={"ballot": ballot, "token_hex": token_hex, "token_signature_hex": format(sig_int, "x")},
        )
        assert replay.status_code == 403

        # 2. DB Contour separation check
        contours = client.get("/api/architecture/contours").json()
        assert contours["contour_1_auth_db"]["contains_ballot_link"] is False
        assert contours["contour_2_urn_db"]["contains_voter_identity"] is False

        # 3. Pin snapshot, then cast one more vote and check consistency proof
        ledger_mid = client.get("/api/ledger/export").json()
        pinned = ledger_mid["latest_snapshot"]

        # Register new voter and vote for candidate 1
        reg = client.post(
            "/api/auth/register",
            json={"login": "testuser", "full_name": "Тестов Тест", "passcode": "9999"},
        )
        assert reg.status_code == 200
        tok2 = scalar_to_hex(random_scalar())
        mt2, b2 = blind_token(tok2, rsa_n, rsa_e)
        s2_tilde = client.post(
            "/api/auth/blind-sign",
            json={"login": "testuser", "passcode": "9999", "blinded_message_hex": format(mt2, "x")},
        ).json()["blinded_signature_hex"]
        s2 = unblind_signature(int(s2_tilde, 16), b2, rsa_n)
        ballot2, _ = create_encrypted_ballot(
            el["election_id"], el["election_pk_hex"], len(el["candidates"]), 1
        )
        assert client.post(
            "/api/urn/cast",
            json={"ballot": ballot2, "token_hex": tok2, "token_signature_hex": format(s2, "x")},
        ).status_code == 200

        cons = client.get(f"/api/urn/consistency?old_count={pinned['ballot_count']}").json()
        assert cons["old_count"] == 4
        assert cons["new_count"] == 5

        # 4. Close election & verify threshold tally [2, 2, 1, 0]
        tally_res = client.post("/api/urn/close-tally", json={"trustee_indices": [1, 3]})
        assert tally_res.status_code == 200
        assert tally_res.json()["counts"] == [2, 2, 1, 0]

        ledger_full = client.get("/api/ledger/export").json()
        report = verify_full_ledger(ledger_full, pinned_snapshot=pinned)
        assert report["valid"] is True

        # 5. CLI verifier check on exported snapshot file
        snap_file = tmp_path / "exported_ledger.json"
        snap_file.write_text(json.dumps(ledger_full), encoding="utf-8")
        exit_code = verifier_cli_main(["--file", str(snap_file), "--ballot-hash", ballot2["ballot_hash"]])
        assert exit_code == 0

        # 6. Tamper simulation: forge tally -> verifier catches it -> restore -> valid again
        tamper = client.post("/api/demo/tamper", json={"mode": "forge_tally"})
        assert tamper.status_code == 200
        tampered_ledger = client.get("/api/ledger/export").json()
        bad_report = verify_full_ledger(tampered_ledger, pinned_snapshot=pinned)
        assert bad_report["valid"] is False

        restore = client.post("/api/demo/restore")
        assert restore.status_code == 200 and restore.json()["restored"] is True
        restored_report = verify_full_ledger(client.get("/api/ledger/export").json(), pinned_snapshot=pinned)
        assert restored_report["valid"] is True

        # 7. Tamper simulation: modify_ballot & inject_invalid_zkp
        for mode in ("modify_ballot", "delete_ballot", "inject_invalid_zkp"):
            assert client.post("/api/demo/tamper", json={"mode": mode}).status_code == 200
            rep = verify_full_ledger(client.get("/api/ledger/export").json(), pinned_snapshot=pinned)
            assert rep["valid"] is False
            assert client.post("/api/demo/restore").status_code == 200

        # 8. Split-view simulation
        sv = client.post("/api/demo/split-view").json()
        assert sv["both_signatures_valid"] is True
        assert sv["view_a"]["merkle_root"] != sv["view_b"]["merkle_root"]


def test_admin_mode_auth_and_per_hash_impact_tracing(tmp_path: Path):
    with _make_client(tmp_path) as client:
        # Unauthorized requests are rejected
        assert client.get("/api/admin/hash-impacts").status_code == 401
        assert client.post("/api/admin/login", json={"login": "admin", "password": "wrong"}).status_code == 403

        # Login with demo admin/admin
        login_res = client.post("/api/admin/login", json={"login": "admin", "password": "admin"})
        assert login_res.status_code == 200
        token = login_res.json()["token"]
        assert token

        impacts_res = client.get("/api/admin/hash-impacts", headers={"X-Admin-Token": token})
        assert impacts_res.status_code == 200
        data = impacts_res.json()

        impacts = data["hash_impacts"]
        assert len(impacts) == 3
        for idx, item in enumerate(impacts):
            assert item["zkp_valid"] is True
            assert item["merkle_impact"]["count_before"] == idx
            assert item["merkle_impact"]["count_after"] == idx + 1
            assert item["merkle_impact"]["root_before"] != item["merkle_impact"]["root_after"]
            assert item["merkle_impact"]["snapshot"]["matches_step_root"] is True
            assert item["avalanche_simulation"]["root_changed"] is True
            if idx > 0:
                # Chaining: root_before[idx] == root_after[idx-1]
                assert item["merkle_impact"]["root_before"] == impacts[idx - 1]["merkle_impact"]["root_after"]
                # Chaining homomorphic sums across steps
                for j in range(len(item["homomorphic_impact"])):
                    assert (
                        item["homomorphic_impact"][j]["a_sum_before"]
                        == impacts[idx - 1]["homomorphic_impact"][j]["a_sum_after"]
                    )
                    assert (
                        item["homomorphic_impact"][j]["b_sum_before"]
                        == impacts[idx - 1]["homomorphic_impact"][j]["b_sum_after"]
                    )
        # Final root matches summary
        assert impacts[-1]["merkle_impact"]["root_after"] == data["summary"]["current_merkle_root"]
        assert len(data["voters"]) == 8

        # Voter login check
        assert client.post("/api/auth/login", json={"login": "kuznetsova", "passcode": "bad"}).status_code == 403
        v_login = client.post("/api/auth/login", json={"login": "kuznetsova", "passcode": "4444"})
        assert v_login.status_code == 200
        assert v_login.json()["has_voted"] is False

        # Wipe database completely to zero (admin only)
        assert client.post("/api/admin/wipe-db").status_code == 401
        wipe_res = client.post("/api/admin/wipe-db", headers={"X-Admin-Token": token})
        assert wipe_res.status_code == 200
        wipe_data = wipe_res.json()
        assert wipe_data["wiped"] is True
        new_token = wipe_data["token"]

        after_wipe = client.get("/api/admin/hash-impacts", headers={"X-Admin-Token": new_token}).json()
        assert after_wipe["summary"]["voters_total"] == 0
        assert after_wipe["summary"]["ballots_in_urn"] == 0
        assert after_wipe["voters"] == []
        assert after_wipe["hash_impacts"] == []
        assert after_wipe["status"] == "OPEN"
