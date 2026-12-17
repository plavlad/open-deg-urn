"""Core election service: isolated Auth (blind token issuer), Electronic Urn, Merkle snapshots, and Tally."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .crypto.blind_rsa import generate_blind_rsa_keypair, sign_blinded, verify_unblinded_token
from .crypto.elgamal import create_encrypted_ballot, verify_ballot_zkp
from .crypto.merkle import (
    compute_root,
    consistency_proof,
    hash_leaf,
    inclusion_proof,
)
from .crypto.secp256k1 import (
    G,
    INF,
    Point,
    hex_to_scalar,
    point_add,
    random_scalar,
    scalar_mul,
    scalar_to_hex,
    schnorr_sign,
    schnorr_verify,
)
from .crypto.threshold import (
    TrusteeKey,
    combine_and_tally,
    generate_threshold_keys,
    prove_partial_decryption,
)
from .db import get_conn, init_db

DEFAULT_ELECTION_ID = "deg-2026-district-7"

DEMO_CANDIDATES = [
    {"id": 0, "name": "Волков Владислав Эдуардович", "party": "к.ю.н., заведующий кафедрой теории и истории государства и права", "program": ""},
    {"id": 1, "name": "Морозов Дмитрий Алексеевич", "party": "Партия развития", "program": "Модернизация транспорта и городской среды"},
    {"id": 2, "name": "Лебедева Елена Викторовна", "party": "Экологический альянс", "program": "Зелёные зоны и переработка отходов"},
    {"id": 3, "name": "Волков Артём Игоревич", "party": "Независимый кандидат", "program": "Правовое просвещение и открытый ДЭГ"},
]

DEMO_VOTERS = [
    ("ivanov", "Иванов Иван Петрович", "142-***-*** 11", "1111"),
    ("petrova", "Петрова Мария Андреевна", "285-***-*** 42", "2222"),
    ("sidorov", "Сидоров Алексей Николаевич", "319-***-*** 07", "3333"),
    ("kuznetsova", "Кузнецова Ольга Дмитриевна", "404-***-*** 88", "4444"),
    ("smirnov", "Смирнов Кирилл Владимирович", "512-***-*** 19", "5555"),
    ("novikova", "Новикова Дарья Сергеевна", "677-***-*** 63", "6666"),
    ("fedorov", "Фёдоров Максим Олегович", "731-***-*** 25", "7777"),
    ("popova", "Попова Екатерина Ивановна", "890-***-*** 54", "8888"),
]

TRUSTEE_SPECS = [
    ("Избирательная комиссия (ТИК)", "Организатор выборов"),
    ("Общественная палата", "Наблюдательный орган"),
    ("Независимый крипто-аудитор", "Ассоциация юристов и криптографов"),
]


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _snapshot_canonical_bytes(
    election_id: str,
    ballot_count: int,
    merkle_root: str,
    prev_snapshot_hash: str,
    created_at: str,
) -> bytes:
    payload = {
        "election_id": election_id,
        "ballot_count": ballot_count,
        "merkle_root": merkle_root,
        "prev_snapshot_hash": prev_snapshot_hash,
        "created_at": created_at,
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _compute_snapshot_hash(canonical_bytes: bytes) -> str:
    return hashlib.sha256(canonical_bytes).hexdigest()


def ensure_demo_election(
    db_path: Path,
    election_id: str = DEFAULT_ELECTION_ID,
    rsa_bits: int = 2048,
    seed_initial_votes: bool = True,
    seed_voters: bool = True,
) -> None:
    """Create demo election, threshold keys, blind RSA issuer, optional voters, and optional initial ballots."""
    init_db(db_path)
    with get_conn(db_path) as conn:
        existing = conn.execute("SELECT id FROM elections WHERE id = ?", (election_id,)).fetchone()
        if existing is not None:
            return

        election_pk_hex, trustees = generate_threshold_keys(TRUSTEE_SPECS, threshold=2)
        urn_sk = random_scalar()
        urn_pk_hex = scalar_mul(urn_sk, G).to_hex()
        rsa_kp = generate_blind_rsa_keypair(bits=rsa_bits)
        now = _utc_now()

        conn.execute(
            """
            INSERT INTO elections (
                id, title, description, candidates_json, election_pk_hex,
                urn_sign_pk_hex, urn_sign_sk_hex, rsa_n_hex, rsa_e_hex, rsa_d_hex,
                threshold, status, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'OPEN', ?)
            """,
            (
                election_id,
                "Выборы депутата Совета округа № 7 (демо-стенд ДЭГ)",
                "Учебная модель сквозной криптографической проверки электронной урны (E2E-V): "
                "слепые подписи ЕСИА, шифрование Эль-Гамаля, ZKP, дерево Меркла и пороговый подсчёт.",
                json.dumps(DEMO_CANDIDATES, ensure_ascii=False),
                election_pk_hex,
                urn_pk_hex,
                scalar_to_hex(urn_sk),
                rsa_kp.n_hex,
                rsa_kp.e_hex,
                rsa_kp.d if isinstance(rsa_kp.d, str) else format(rsa_kp.d, "x"),
                2,
                now,
            ),
        )

        for t in trustees:
            conn.execute(
                """
                INSERT INTO trustees (election_id, trustee_index, name, role, share_hex, public_key_hex)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (election_id, t.index, t.name, t.role, scalar_to_hex(t.share), t.public_key_hex),
            )

        if seed_voters:
            for login, full_name, snils, passcode in DEMO_VOTERS:
                conn.execute(
                    """
                    INSERT INTO voters (election_id, login, full_name, snils_masked, passcode, has_voted)
                    VALUES (?, ?, ?, ?, ?, 0)
                    """,
                    (election_id, login, full_name, snils, passcode),
                )

        # Initial empty snapshot (genesis)
        empty_mroot = compute_root([]).hex()
        genesis_prev = "0" * 64
        canon = _snapshot_canonical_bytes(election_id, 0, empty_mroot, genesis_prev, now)
        snap_hash = _compute_snapshot_hash(canon)
        sig = schnorr_sign(urn_sk, canon)
        conn.execute(
            """
            INSERT INTO snapshots (
                election_id, ballot_count, merkle_root, prev_snapshot_hash,
                snapshot_hash, signature_json, created_at
            ) VALUES (?, 0, ?, ?, ?, ?, ?)
            """,
            (election_id, empty_mroot, genesis_prev, snap_hash, json.dumps(sig), now),
        )

    # Seed 3 realistic initial ballots using real blind signatures & ZKP so the open bank is immediately rich
    if seed_initial_votes and seed_voters:
        from .crypto.blind_rsa import blind_token, unblind_signature

        initial_choices = [
            ("ivanov", "1111", 0),
            ("petrova", "2222", 2),
            ("sidorov", "3333", 0),
        ]
        params = get_public_params(db_path, election_id)
        rsa_n = int(params["rsa_n_hex"], 16)
        rsa_e = int(params["rsa_e_hex"], 16)
        for login, passcode, choice_idx in initial_choices:
            token_hex = scalar_to_hex(random_scalar())
            m_tilde, b = blind_token(token_hex, rsa_n, rsa_e)
            s_tilde_hex = issue_blind_token(db_path, election_id, login, passcode, format(m_tilde, "x"))
            sig_int = unblind_signature(int(s_tilde_hex, 16), b, rsa_n)
            ballot, _ = create_encrypted_ballot(
                election_id, params["election_pk_hex"], len(params["candidates"]), choice_idx
            )
            cast_ballot(db_path, election_id, ballot, token_hex, format(sig_int, "x"))


def reset_demo_election(
    db_path: Path,
    election_id: str = DEFAULT_ELECTION_ID,
    rsa_bits: int = 2048,
    seed_initial_votes: bool = True,
    seed_voters: bool = True,
) -> None:
    """Drop and recreate the demo election cleanly."""
    init_db(db_path)
    with get_conn(db_path) as conn:
        conn.execute("DELETE FROM elections WHERE id = ?", (election_id,))
    ensure_demo_election(
        db_path,
        election_id=election_id,
        rsa_bits=rsa_bits,
        seed_initial_votes=seed_initial_votes,
        seed_voters=seed_voters,
    )


def wipe_database_to_zero(
    db_path: Path,
    election_id: str = DEFAULT_ELECTION_ID,
    rsa_bits: int = 2048,
) -> dict[str, Any]:
    """Completely wipe all voters, ballots, tokens, snapshots, and tallies down to zero."""
    init_db(db_path)
    with get_conn(db_path) as conn:
        for table in (
            "tamper_backups",
            "tally_results",
            "snapshots",
            "ballots",
            "spent_tokens",
            "voters",
            "trustees",
            "elections",
        ):
            conn.execute(f"DELETE FROM {table}")
    ensure_demo_election(
        db_path,
        election_id=election_id,
        rsa_bits=rsa_bits,
        seed_initial_votes=False,
        seed_voters=False,
    )
    return {
        "wiped": True,
        "token": _derive_admin_token(db_path, election_id),
        "message": "База данных полностью очищена до нуля (0 пользователей, 0 голосов).",
    }


def get_public_params(db_path: Path, election_id: str = DEFAULT_ELECTION_ID) -> dict[str, Any]:
    """Return public election parameters, keys, trustees, and candidates (never exposes secrets)."""
    with get_conn(db_path) as conn:
        row = conn.execute("SELECT * FROM elections WHERE id = ?", (election_id,)).fetchone()
        if row is None:
            raise KeyError("Выборы не найдены")
        trustee_rows = conn.execute(
            "SELECT trustee_index, name, role, public_key_hex FROM trustees WHERE election_id = ? ORDER BY trustee_index",
            (election_id,),
        ).fetchall()
        ballot_count = conn.execute(
            "SELECT COUNT(*) AS cnt FROM ballots WHERE election_id = ?", (election_id,)
        ).fetchone()["cnt"]
        tamper_row = conn.execute(
            "SELECT tamper_kind, created_at FROM tamper_backups WHERE election_id = ?", (election_id,)
        ).fetchone()

    return {
        "election_id": row["id"],
        "title": row["title"],
        "description": row["description"],
        "status": row["status"],
        "threshold": row["threshold"],
        "candidates": json.loads(row["candidates_json"]),
        "election_pk_hex": row["election_pk_hex"],
        "urn_sign_pk_hex": row["urn_sign_pk_hex"],
        "rsa_n_hex": row["rsa_n_hex"],
        "rsa_e_hex": row["rsa_e_hex"],
        "trustees": [dict(r) for r in trustee_rows],
        "ballot_count": ballot_count,
        "tamper_active": dict(tamper_row) if tamper_row else None,
        "created_at": row["created_at"],
    }


def list_demo_voters(db_path: Path, election_id: str = DEFAULT_ELECTION_ID) -> list[dict[str, Any]]:
    """List voters in Contour 1 (Auth/ESIA mock). Notice: zero link to ballots."""
    with get_conn(db_path) as conn:
        rows = conn.execute(
            """
            SELECT login, full_name, snils_masked, has_voted, voted_at
            FROM voters WHERE election_id = ? ORDER BY id
            """,
            (election_id,),
        ).fetchall()
    return [dict(r) for r in rows]


def register_voter(
    db_path: Path,
    election_id: str,
    login: str,
    full_name: str,
    snils_masked: str,
    passcode: str,
) -> dict[str, Any]:
    """Register a new voter in Contour 1 (mock ESIA account)."""
    clean_login = login.strip().lower()
    if not clean_login or not full_name.strip() or not passcode.strip():
        raise ValueError("Заполните логин, ФИО и код доступа")
    with get_conn(db_path) as conn:
        exists = conn.execute(
            "SELECT 1 FROM voters WHERE election_id = ? AND login = ?", (election_id, clean_login)
        ).fetchone()
        if exists:
            raise ValueError("Избиратель с таким логином уже зарегистрирован")
        conn.execute(
            """
            INSERT INTO voters (election_id, login, full_name, snils_masked, passcode, has_voted)
            VALUES (?, ?, ?, ?, ?, 0)
            """,
            (election_id, clean_login, full_name.strip(), snils_masked.strip() or "999-***-*** 00", passcode.strip()),
        )
    return {"login": clean_login, "full_name": full_name.strip(), "has_voted": False}


def login_voter(
    db_path: Path,
    election_id: str,
    login: str,
    passcode: str,
) -> dict[str, Any]:
    """Authenticate voter in Contour 1 (Mock ESIA) without issuing a ballot yet."""
    clean_login = login.strip().lower()
    with get_conn(db_path) as conn:
        voter = conn.execute(
            """
            SELECT login, full_name, snils_masked, passcode, has_voted, voted_at
            FROM voters WHERE election_id = ? AND login = ?
            """,
            (election_id, clean_login),
        ).fetchone()
    if voter is None or voter["passcode"] != passcode:
        raise PermissionError("Неверный логин или пароль")
    return {
        "login": voter["login"],
        "full_name": voter["full_name"],
        "snils_masked": voter["snils_masked"],
        "has_voted": bool(voter["has_voted"]),
        "voted_at": voter["voted_at"],
    }


def issue_blind_token(
    db_path: Path,
    election_id: str,
    login: str,
    passcode: str,
    blinded_message_hex: str,
) -> str:
    """
    Contour 1 (Mock ESIA): Authenticate voter, atomically mark has_voted=1,
    and return RSA blind signature over blinded_message_hex.
    """
    with get_conn(db_path) as conn:
        election = conn.execute(
            "SELECT status, rsa_n_hex, rsa_d_hex FROM elections WHERE id = ?", (election_id,)
        ).fetchone()
        if election is None:
            raise KeyError("Выборы не найдены")
        if election["status"] != "OPEN":
            raise ValueError("Голосование уже закрыто")

        voter = conn.execute(
            "SELECT id, passcode, has_voted FROM voters WHERE election_id = ? AND login = ?",
            (election_id, login.strip().lower()),
        ).fetchone()
        if voter is None or voter["passcode"] != passcode:
            raise PermissionError("Неверный логин или код доступа ЛК")
        if voter["has_voted"] != 0:
            raise PermissionError("Избиратель уже получил бюллетень (повторное голосование запрещено)")

        rsa_n = int(election["rsa_n_hex"], 16)
        rsa_d = int(election["rsa_d_hex"], 16)
        m_tilde = int(blinded_message_hex, 16)
        s_tilde = sign_blinded(m_tilde, rsa_n, rsa_d)

        now = _utc_now()
        updated = conn.execute(
            "UPDATE voters SET has_voted = 1, voted_at = ? WHERE id = ? AND has_voted = 0",
            (now, voter["id"]),
        )
        if updated.rowcount != 1:
            raise PermissionError("Конфликт выдачи бюллетеня: голос уже учтён")

    return format(s_tilde, "x")


def _get_ordered_leaf_bytes(conn, election_id: str) -> list[bytes]:
    rows = conn.execute(
        "SELECT ballot_hash FROM ballots WHERE election_id = ? ORDER BY seq_index ASC",
        (election_id,),
    ).fetchall()
    return [bytes.fromhex(r["ballot_hash"]) for r in rows]


def _append_snapshot(conn, election_id: str, urn_sk_hex: str, leaves: list[bytes], now: str) -> dict[str, Any]:
    prev = conn.execute(
        "SELECT snapshot_hash FROM snapshots WHERE election_id = ? ORDER BY id DESC LIMIT 1",
        (election_id,),
    ).fetchone()
    prev_hash = prev["snapshot_hash"] if prev else ("0" * 64)
    mroot = compute_root(leaves).hex()
    count = len(leaves)
    canon = _snapshot_canonical_bytes(election_id, count, mroot, prev_hash, now)
    snap_hash = _compute_snapshot_hash(canon)
    sig = schnorr_sign(hex_to_scalar(urn_sk_hex), canon)
    cur = conn.execute(
        """
        INSERT INTO snapshots (
            election_id, ballot_count, merkle_root, prev_snapshot_hash,
            snapshot_hash, signature_json, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (election_id, count, mroot, prev_hash, snap_hash, json.dumps(sig), now),
    )
    return {
        "id": cur.lastrowid,
        "ballot_count": count,
        "merkle_root": mroot,
        "prev_snapshot_hash": prev_hash,
        "snapshot_hash": snap_hash,
        "signature": sig,
        "created_at": now,
    }


def cast_ballot(
    db_path: Path,
    election_id: str,
    ballot_payload: dict[str, Any],
    token_hex: str,
    token_signature_hex: str,
) -> dict[str, Any]:
    """
    Contour 2 (Electronic Urn): Accept anonymous encrypted ballot after verifying:
      1. Election is OPEN
      2. Unblinded RSA signature over token_hex is valid
      3. Token was never spent before
      4. Ballot hash and all ZKP proofs (bit OR-proofs + sum-to-1) are valid
    Appends ballot to Merkle urn and records a new signed snapshot.
    """
    with get_conn(db_path) as conn:
        election = conn.execute("SELECT * FROM elections WHERE id = ?", (election_id,)).fetchone()
        if election is None:
            raise KeyError("Выборы не найдены")
        if election["status"] != "OPEN":
            raise ValueError("Голосование уже закрыто")

        rsa_n = int(election["rsa_n_hex"], 16)
        rsa_e = int(election["rsa_e_hex"], 16)
        try:
            sig_int = int(token_signature_hex, 16)
        except ValueError as exc:
            raise PermissionError("Некорректный формат слепой подписи") from exc

        if not verify_unblinded_token(token_hex, sig_int, rsa_n, rsa_e):
            raise PermissionError("Недействительная слепая подпись допуска")

        token_hash = hashlib.sha256(token_hex.encode("utf-8")).hexdigest()
        already_spent = conn.execute(
            "SELECT 1 FROM spent_tokens WHERE token_hash = ?", (token_hash,)
        ).fetchone()
        if already_spent is not None:
            raise PermissionError("Этот анонимный токен уже использован")

        candidates = json.loads(election["candidates_json"])
        ok_zkp, reason = verify_ballot_zkp(
            ballot_payload, election_id, election["election_pk_hex"], len(candidates)
        )
        if not ok_zkp:
            raise ValueError(f"Бюллетень отклонён криптопроверкой: {reason}")

        ballot_hash = ballot_payload["ballot_hash"]
        dup_ballot = conn.execute(
            "SELECT 1 FROM ballots WHERE election_id = ? AND ballot_hash = ?",
            (election_id, ballot_hash),
        ).fetchone()
        if dup_ballot is not None:
            raise ValueError("Дублирующийся хэш бюллетеня")

        now = _utc_now()
        conn.execute(
            "INSERT INTO spent_tokens (token_hash, election_id, accepted_at) VALUES (?, ?, ?)",
            (token_hash, election_id, now),
        )

        max_seq_row = conn.execute(
            "SELECT COALESCE(MAX(seq_index), -1) AS max_seq FROM ballots WHERE election_id = ?",
            (election_id,),
        ).fetchone()
        seq_index = int(max_seq_row["max_seq"]) + 1

        conn.execute(
            """
            INSERT INTO ballots (seq_index, election_id, ballot_hash, ballot_json, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (seq_index, election_id, ballot_hash, json.dumps(ballot_payload, separators=(",", ":")), now),
        )

        leaves = _get_ordered_leaf_bytes(conn, election_id)
        snapshot = _append_snapshot(conn, election_id, election["urn_sign_sk_hex"], leaves, now)
        proof = inclusion_proof(leaves, seq_index)

    return {
        "seq_index": seq_index,
        "ballot_hash": ballot_hash,
        "merkle_root": snapshot["merkle_root"],
        "ballot_count": snapshot["ballot_count"],
        "inclusion_proof": proof,
        "snapshot": snapshot,
    }


def get_public_ledger(db_path: Path, election_id: str = DEFAULT_ELECTION_ID) -> dict[str, Any]:
    """Return full public Open Bank / Bulletin Board export for independent verification."""
    params = get_public_params(db_path, election_id)
    with get_conn(db_path) as conn:
        ballot_rows = conn.execute(
            """
            SELECT seq_index, ballot_hash, ballot_json, created_at
            FROM ballots WHERE election_id = ? ORDER BY seq_index ASC
            """,
            (election_id,),
        ).fetchall()
        snapshot_rows = conn.execute(
            """
            SELECT id, ballot_count, merkle_root, prev_snapshot_hash, snapshot_hash, signature_json, created_at
            FROM snapshots WHERE election_id = ? ORDER BY id ASC
            """,
            (election_id,),
        ).fetchall()
        tally_row = conn.execute(
            "SELECT * FROM tally_results WHERE election_id = ?", (election_id,)
        ).fetchone()

    leaves = [bytes.fromhex(r["ballot_hash"]) for r in ballot_rows]
    computed_root = compute_root(leaves).hex()

    ballots = []
    for r in ballot_rows:
        ballots.append(
            {
                "seq_index": r["seq_index"],
                "ballot_hash": r["ballot_hash"],
                "ballot": json.loads(r["ballot_json"]),
                "created_at": r["created_at"],
            }
        )

    snapshots = []
    for r in snapshot_rows:
        snapshots.append(
            {
                "id": r["id"],
                "ballot_count": r["ballot_count"],
                "merkle_root": r["merkle_root"],
                "prev_snapshot_hash": r["prev_snapshot_hash"],
                "snapshot_hash": r["snapshot_hash"],
                "signature": json.loads(r["signature_json"]),
                "created_at": r["created_at"],
            }
        )

    tally = None
    if tally_row is not None:
        tally = {
            "merkle_root": tally_row["merkle_root"],
            "ballot_count": tally_row["ballot_count"],
            "counts": json.loads(tally_row["counts_json"]),
            "a_sums": json.loads(tally_row["a_sums_json"]),
            "b_sums": json.loads(tally_row["b_sums_json"]),
            "partials": json.loads(tally_row["partials_json"]),
            "published_at": tally_row["published_at"],
        }

    return {
        "election": params,
        "computed_merkle_root": computed_root,
        "ballots": ballots,
        "snapshots": snapshots,
        "latest_snapshot": snapshots[-1] if snapshots else None,
        "tally": tally,
    }


def lookup_ballot_proof(
    db_path: Path, election_id: str, ballot_hash: str
) -> dict[str, Any]:
    """Look up a ballot by its public verification hash and return its Merkle inclusion proof."""
    clean_hash = ballot_hash.strip().lower()
    with get_conn(db_path) as conn:
        ballot_rows = conn.execute(
            "SELECT seq_index, ballot_hash, ballot_json, created_at FROM ballots WHERE election_id = ? ORDER BY seq_index ASC",
            (election_id,),
        ).fetchall()
        latest_snap = conn.execute(
            """
            SELECT id, ballot_count, merkle_root, prev_snapshot_hash, snapshot_hash, signature_json, created_at
            FROM snapshots WHERE election_id = ? ORDER BY id DESC LIMIT 1
            """,
            (election_id,),
        ).fetchone()

    leaves = [bytes.fromhex(r["ballot_hash"]) for r in ballot_rows]
    target_row = next((r for r in ballot_rows if r["ballot_hash"] == clean_hash), None)
    if target_row is None:
        raise KeyError("Бюллетень с таким проверочным кодом не найден в урне")

    idx = int(target_row["seq_index"])
    # Note: if seq_index was tampered/reordered, find position in ordered rows
    pos = next(i for i, r in enumerate(ballot_rows) if r["ballot_hash"] == clean_hash)
    proof = inclusion_proof(leaves, pos)
    computed_root = compute_root(leaves).hex()

    return {
        "seq_index": idx,
        "position": pos,
        "total": len(leaves),
        "ballot_hash": clean_hash,
        "ballot": json.loads(target_row["ballot_json"]),
        "created_at": target_row["created_at"],
        "inclusion_proof": proof,
        "computed_merkle_root": computed_root,
        "latest_snapshot": {
            "id": latest_snap["id"],
            "ballot_count": latest_snap["ballot_count"],
            "merkle_root": latest_snap["merkle_root"],
            "prev_snapshot_hash": latest_snap["prev_snapshot_hash"],
            "snapshot_hash": latest_snap["snapshot_hash"],
            "signature": json.loads(latest_snap["signature_json"]),
            "created_at": latest_snap["created_at"],
        }
        if latest_snap
        else None,
    }


def get_consistency_proof_between(
    db_path: Path, election_id: str, old_count: int
) -> dict[str, Any]:
    """Return RFC 6962 consistency proof from old_count to current urn size."""
    with get_conn(db_path) as conn:
        leaves = _get_ordered_leaf_bytes(conn, election_id)
    new_count = len(leaves)
    if old_count <= 0 or old_count > new_count:
        raise ValueError(f"Некорректный размер снимка old_count={old_count} при текущем размере {new_count}")
    proof = consistency_proof(leaves, old_count)
    return {
        "old_count": old_count,
        "new_count": new_count,
        "old_root": compute_root(leaves[:old_count]).hex(),
        "new_root": compute_root(leaves).hex(),
        "consistency_proof": proof,
    }


def close_and_tally(
    db_path: Path,
    election_id: str = DEFAULT_ELECTION_ID,
    trustee_indices: list[int] | None = None,
) -> dict[str, Any]:
    """Close election, aggregate ciphertexts homomorphically, and publish threshold decryption + proofs."""
    with get_conn(db_path) as conn:
        election = conn.execute("SELECT * FROM elections WHERE id = ?", (election_id,)).fetchone()
        if election is None:
            raise KeyError("Выборы не найдены")
        candidates = json.loads(election["candidates_json"])
        m_count = len(candidates)
        threshold = int(election["threshold"])

        ballot_rows = conn.execute(
            "SELECT ballot_hash, ballot_json FROM ballots WHERE election_id = ? ORDER BY seq_index ASC",
            (election_id,),
        ).fetchall()

        leaves = [bytes.fromhex(r["ballot_hash"]) for r in ballot_rows]
        mroot = compute_root(leaves).hex()

        a_sums = [INF for _ in range(m_count)]
        b_sums = [INF for _ in range(m_count)]
        for r in ballot_rows:
            b_obj = json.loads(r["ballot_json"])
            for j, slot in enumerate(b_obj["slots"]):
                a_sums[j] = point_add(a_sums[j], Point.from_hex(slot["A"]))
                b_sums[j] = point_add(b_sums[j], Point.from_hex(slot["B"]))

        trustee_rows = conn.execute(
            "SELECT trustee_index, name, role, share_hex, public_key_hex FROM trustees WHERE election_id = ? ORDER BY trustee_index",
            (election_id,),
        ).fetchall()

        if trustee_indices is None:
            selected_rows = trustee_rows[:threshold]
        else:
            wanted = set(trustee_indices)
            selected_rows = [r for r in trustee_rows if r["trustee_index"] in wanted]
            if len(selected_rows) < threshold:
                raise ValueError(f"Требуется минимум {threshold} хранителей ключа для расшифровки итогов")

        partials = []
        for tr in selected_rows:
            tkey = TrusteeKey(
                index=int(tr["trustee_index"]),
                name=tr["name"],
                role=tr["role"],
                share=hex_to_scalar(tr["share_hex"]),
                public_key_hex=tr["public_key_hex"],
            )
            partials.append(prove_partial_decryption(tkey, a_sums))

        counts = combine_and_tally(a_sums, b_sums, partials, max_votes=max(len(ballot_rows), 1))
        now = _utc_now()
        a_sums_hex = [pt.to_hex() for pt in a_sums]
        b_sums_hex = [pt.to_hex() for pt in b_sums]

        conn.execute("UPDATE elections SET status = 'CLOSED' WHERE id = ?", (election_id,))
        conn.execute(
            """
            INSERT OR REPLACE INTO tally_results (
                election_id, merkle_root, ballot_count, counts_json,
                a_sums_json, b_sums_json, partials_json, published_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                election_id,
                mroot,
                len(ballot_rows),
                json.dumps(counts),
                json.dumps(a_sums_hex),
                json.dumps(b_sums_hex),
                json.dumps(partials),
                now,
            ),
        )

    return {
        "election_id": election_id,
        "merkle_root": mroot,
        "ballot_count": len(ballot_rows),
        "counts": counts,
        "a_sums": a_sums_hex,
        "b_sums": b_sums_hex,
        "partials": partials,
        "published_at": now,
    }


def get_contour_separation_view(db_path: Path, election_id: str = DEFAULT_ELECTION_ID) -> dict[str, Any]:
    """Return side-by-side schema/sample view demonstrating DB isolation between Auth and Urn."""
    with get_conn(db_path) as conn:
        voters = conn.execute(
            "SELECT id, login, full_name, snils_masked, has_voted, voted_at FROM voters WHERE election_id = ? ORDER BY id",
            (election_id,),
        ).fetchall()
        ballots = conn.execute(
            "SELECT seq_index, ballot_hash, created_at FROM ballots WHERE election_id = ? ORDER BY seq_index",
            (election_id,),
        ).fetchall()
        spent = conn.execute(
            "SELECT COUNT(*) AS cnt FROM spent_tokens WHERE election_id = ?", (election_id,)
        ).fetchone()["cnt"]
    return {
        "contour_1_auth_db": {
            "table": "voters",
            "columns": ["id", "login", "full_name", "snils_masked", "has_voted", "voted_at"],
            "contains_ballot_link": False,
            "rows": [dict(r) for r in voters],
        },
        "contour_2_urn_db": {
            "table": "ballots",
            "columns": ["seq_index", "ballot_hash", "ballot_json", "created_at"],
            "contains_voter_identity": False,
            "spent_anonymous_tokens_count": spent,
            "rows": [dict(r) for r in ballots],
        },
    }


# ---------------------------------------------------------------------------
# Reversible Tampering / Attack Demonstration Sandbox (for Electoral Law Defense)
# ---------------------------------------------------------------------------

def _save_backup_if_needed(conn, election_id: str, tamper_kind: str) -> None:
    existing = conn.execute(
        "SELECT 1 FROM tamper_backups WHERE election_id = ?", (election_id,)
    ).fetchone()
    if existing is not None:
        return
    election_row = dict(conn.execute("SELECT * FROM elections WHERE id = ?", (election_id,)).fetchone())
    ballot_rows = [
        dict(r)
        for r in conn.execute(
            "SELECT * FROM ballots WHERE election_id = ? ORDER BY seq_index", (election_id,)
        ).fetchall()
    ]
    snap_rows = [
        dict(r)
        for r in conn.execute(
            "SELECT * FROM snapshots WHERE election_id = ? ORDER BY id", (election_id,)
        ).fetchall()
    ]
    tally_row = conn.execute("SELECT * FROM tally_results WHERE election_id = ?", (election_id,)).fetchone()
    backup = {
        "status": election_row["status"],
        "ballots": ballot_rows,
        "snapshots": snap_rows,
        "tally": dict(tally_row) if tally_row else None,
    }
    conn.execute(
        "INSERT INTO tamper_backups (election_id, backup_json, tamper_kind, created_at) VALUES (?, ?, ?, ?)",
        (election_id, json.dumps(backup), tamper_kind, _utc_now()),
    )


def simulate_tamper(
    db_path: Path,
    election_id: str,
    mode: str,
) -> dict[str, Any]:
    """
    Demonstrate real cryptographic detection of electoral fraud:
      - 'modify_ballot': silently replace a stored ballot in SQLite without updating snapshots
      - 'delete_ballot': delete the last ballot in SQLite
      - 'inject_invalid_zkp': inject a forged +100 vote ballot bypassing API checks
      - 'forge_tally': alter published counts without valid threshold decryption proof
    Always saves a clean backup first so restore_tamper_backup() reverts cleanly.
    """
    valid_modes = {"modify_ballot", "delete_ballot", "inject_invalid_zkp", "forge_tally"}
    if mode not in valid_modes:
        raise ValueError(f"Неизвестный режим симуляции: {mode}")

    with get_conn(db_path) as conn:
        election = conn.execute("SELECT * FROM elections WHERE id = ?", (election_id,)).fetchone()
        if election is None:
            raise KeyError("Выборы не найдены")
        _save_backup_if_needed(conn, election_id, mode)

        ballots = conn.execute(
            "SELECT * FROM ballots WHERE election_id = ? ORDER BY seq_index ASC", (election_id,)
        ).fetchall()

        if mode == "modify_ballot":
            if not ballots:
                raise ValueError("В урне нет бюллетеней для демонстрации подмены")
            target = ballots[0]
            candidates = json.loads(election["candidates_json"])
            forged, _ = create_encrypted_ballot(
                election_id, election["election_pk_hex"], len(candidates), len(candidates) - 1
            )
            conn.execute(
                "UPDATE ballots SET ballot_hash = ?, ballot_json = ? WHERE election_id = ? AND seq_index = ?",
                (
                    forged["ballot_hash"],
                    json.dumps(forged, separators=(",", ":")),
                    election_id,
                    target["seq_index"],
                ),
            )
            msg = f"Бюллетень #{target['seq_index']} в БД подменён на другой шифротекст! Подписанный снимок теперь НЕ совпадает с фактическим Merkle Root."

        elif mode == "delete_ballot":
            if not ballots:
                raise ValueError("В урне нет бюллетеней для удаления")
            last = ballots[-1]
            conn.execute(
                "DELETE FROM ballots WHERE election_id = ? AND seq_index = ?",
                (election_id, last["seq_index"]),
            )
            msg = f"Бюллетень #{last['seq_index']} удалён из БД задним числом! Расхождение числа записей и Merkle Root фиксируется мгновенно."

        elif mode == "inject_invalid_zkp":
            candidates = json.loads(election["candidates_json"])
            forged, _ = create_encrypted_ballot(
                election_id, election["election_pk_hex"], len(candidates), 0
            )
            # Corrupt ZKP in slot 0 to simulate +100 vote injection / tampered proof
            forged["slots"][0]["proof"]["z0"] = scalar_to_hex((hex_to_scalar(forged["slots"][0]["proof"]["z0"]) + 1))
            from .crypto.elgamal import compute_ballot_hash

            forged["ballot_hash"] = compute_ballot_hash(forged)
            next_seq = (int(ballots[-1]["seq_index"]) + 1) if ballots else 0
            conn.execute(
                "INSERT INTO ballots (seq_index, election_id, ballot_hash, ballot_json, created_at) VALUES (?, ?, ?, ?, ?)",
                (next_seq, election_id, forged["ballot_hash"], json.dumps(forged, separators=(",", ":")), _utc_now()),
            )
            msg = f"В БД в обход API вброшен бюллетень #{next_seq} со сломанным ZKP! Независимый верификатор сразу выявляет невалидное доказательство."

        else:  # forge_tally
            tally_row = conn.execute(
                "SELECT * FROM tally_results WHERE election_id = ?", (election_id,)
            ).fetchone()
            if tally_row is None:
                # Auto-close first inside a clean backup if tally not published yet
                raise ValueError("Сначала закройте голосование и опубликуйте итоги, чтобы показать их подделку")
            counts = json.loads(tally_row["counts_json"])
            forged_counts = list(counts)
            forged_counts[0] = forged_counts[0] + 5
            if len(forged_counts) > 1 and forged_counts[1] > 0:
                forged_counts[1] = max(0, forged_counts[1] - 1)
            conn.execute(
                "UPDATE tally_results SET counts_json = ? WHERE election_id = ?",
                (json.dumps(forged_counts), election_id),
            )
            msg = "В итоговом протоколе вручную приписано +5 голосов первому кандидату! Проверка Chaum–Pedersen и суммы голосов мгновенно разоблачает подлог."

    return {"mode": mode, "message": msg}


def simulate_split_view(db_path: Path, election_id: str) -> dict[str, Any]:
    """
    Generate two conflicting signed Urn snapshots (View A vs View B) at the same ballot_count
    to demonstrate how independent observer mirrors detect server equivocation.
    """
    with get_conn(db_path) as conn:
        election = conn.execute("SELECT * FROM elections WHERE id = ?", (election_id,)).fetchone()
        if election is None:
            raise KeyError("Выборы не найдены")
        urn_sk = hex_to_scalar(election["urn_sign_sk_hex"])
        latest = conn.execute(
            "SELECT * FROM snapshots WHERE election_id = ? ORDER BY id DESC LIMIT 1", (election_id,)
        ).fetchone()
        if latest is None:
            raise ValueError("Нет снимков урны")

        # Create an alternative fork Merkle root for the same ballot_count
        alt_leaf = hashlib.sha256(b"FORKED-SHADOW-BALLOT").digest()
        alt_root = compute_root([alt_leaf] * max(1, int(latest["ballot_count"]))).hex()
        now = _utc_now()
        canon_b = _snapshot_canonical_bytes(
            election_id, int(latest["ballot_count"]), alt_root, latest["prev_snapshot_hash"], now
        )
        snap_b = {
            "id": latest["id"],
            "ballot_count": int(latest["ballot_count"]),
            "merkle_root": alt_root,
            "prev_snapshot_hash": latest["prev_snapshot_hash"],
            "snapshot_hash": _compute_snapshot_hash(canon_b),
            "signature": schnorr_sign(urn_sk, canon_b),
            "created_at": now,
        }
        snap_a = {
            "id": latest["id"],
            "ballot_count": int(latest["ballot_count"]),
            "merkle_root": latest["merkle_root"],
            "prev_snapshot_hash": latest["prev_snapshot_hash"],
            "snapshot_hash": latest["snapshot_hash"],
            "signature": json.loads(latest["signature_json"]),
            "created_at": latest["created_at"],
        }
    return {
        "view_a": snap_a,
        "view_b": snap_b,
        "urn_sign_pk_hex": election["urn_sign_pk_hex"],
        "both_signatures_valid": (
            schnorr_verify(
                election["urn_sign_pk_hex"],
                _snapshot_canonical_bytes(
                    election_id,
                    snap_a["ballot_count"],
                    snap_a["merkle_root"],
                    snap_a["prev_snapshot_hash"],
                    snap_a["created_at"],
                ),
                snap_a["signature"],
            )
            and schnorr_verify(
                election["urn_sign_pk_hex"],
                _snapshot_canonical_bytes(
                    election_id,
                    snap_b["ballot_count"],
                    snap_b["merkle_root"],
                    snap_b["prev_snapshot_hash"],
                    snap_b["created_at"],
                ),
                snap_b["signature"],
            )
        ),
    }


def restore_tamper_backup(db_path: Path, election_id: str) -> dict[str, Any]:
    """Restore clean pre-tamper state from tamper_backups."""
    with get_conn(db_path) as conn:
        row = conn.execute(
            "SELECT backup_json FROM tamper_backups WHERE election_id = ?", (election_id,)
        ).fetchone()
        if row is None:
            return {"restored": False, "message": "Активной симуляции подмены нет"}
        backup = json.loads(row["backup_json"])
        conn.execute("UPDATE elections SET status = ? WHERE id = ?", (backup["status"], election_id))
        conn.execute("DELETE FROM ballots WHERE election_id = ?", (election_id,))
        for b in backup["ballots"]:
            conn.execute(
                """
                INSERT INTO ballots (seq_index, election_id, ballot_hash, ballot_json, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (b["seq_index"], b["election_id"], b["ballot_hash"], b["ballot_json"], b["created_at"]),
            )
        conn.execute("DELETE FROM snapshots WHERE election_id = ?", (election_id,))
        for s in backup["snapshots"]:
            conn.execute(
                """
                INSERT INTO snapshots (
                    id, election_id, ballot_count, merkle_root, prev_snapshot_hash,
                    snapshot_hash, signature_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    s["id"],
                    s["election_id"],
                    s["ballot_count"],
                    s["merkle_root"],
                    s["prev_snapshot_hash"],
                    s["snapshot_hash"],
                    s["signature_json"],
                    s["created_at"],
                ),
            )
        conn.execute("DELETE FROM tally_results WHERE election_id = ?", (election_id,))
        if backup["tally"]:
            t = backup["tally"]
            conn.execute(
                """
                INSERT INTO tally_results (
                    election_id, merkle_root, ballot_count, counts_json,
                    a_sums_json, b_sums_json, partials_json, published_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    t["election_id"],
                    t["merkle_root"],
                    t["ballot_count"],
                    t["counts_json"],
                    t["a_sums_json"],
                    t["b_sums_json"],
                    t["partials_json"],
                    t["published_at"],
                ),
            )
        conn.execute("DELETE FROM tamper_backups WHERE election_id = ?", (election_id,))
    return {"restored": True, "message": "Целостное состояние урны восстановлено"}


# ---------------------------------------------------------------------------
# Admin Mode (Demo login admin/admin + per-hash impact tracing)
# ---------------------------------------------------------------------------

def _admin_credentials() -> tuple[str, str]:
    return (
        os.environ.get("ADMIN_LOGIN", "admin"),
        os.environ.get("ADMIN_PASSWORD", "admin"),
    )


def _derive_admin_token(db_path: Path, election_id: str) -> str:
    with get_conn(db_path) as conn:
        row = conn.execute(
            "SELECT urn_sign_sk_hex FROM elections WHERE id = ?", (election_id,)
        ).fetchone()
        secret = row["urn_sign_sk_hex"] if row else "deg-demo-admin-secret"
    return hmac.new(secret.encode("utf-8"), b"DEG-DEMO-ADMIN-SESSION-v1", hashlib.sha256).hexdigest()


def login_admin(db_path: Path, election_id: str, login: str, password: str) -> dict[str, Any]:
    """Authenticate demo administrator (default: admin / admin)."""
    expected_login, expected_password = _admin_credentials()
    if login.strip() != expected_login or password != expected_password:
        raise PermissionError("Неверный логин или пароль администратора (для демо: admin / admin)")
    return {
        "authenticated": True,
        "login": expected_login,
        "role": "Администратор криптографического мониторинга",
        "token": _derive_admin_token(db_path, election_id),
    }


def verify_admin_token(db_path: Path, election_id: str, token: str | None) -> bool:
    """Validate X-Admin-Token header using constant-time HMAC comparison."""
    if not token:
        return False
    expected = _derive_admin_token(db_path, election_id)
    return hmac.compare_digest(token.strip(), expected)


def get_admin_hash_impacts(db_path: Path, election_id: str = DEFAULT_ELECTION_ID) -> dict[str, Any]:
    """
    Build a chronological trace for every ballot hash in the urn, showing:
      - How each hash altered the Merkle Root (before -> after, leaf hash, inclusion path, snapshot)
      - How each encrypted ballot shifted the homomorphic aggregate sums (A_sum, B_sum) per candidate slot
      - Avalanche effect if 1 bit of this hash were altered
      - Zero disclosure of voter identity or candidate choice
    """
    with get_conn(db_path) as conn:
        election = conn.execute("SELECT * FROM elections WHERE id = ?", (election_id,)).fetchone()
        if election is None:
            raise KeyError("Выборы не найдены")
        candidates = json.loads(election["candidates_json"])
        m_count = len(candidates)

        ballot_rows = conn.execute(
            "SELECT seq_index, ballot_hash, ballot_json, created_at FROM ballots WHERE election_id = ? ORDER BY seq_index ASC",
            (election_id,),
        ).fetchall()
        snapshot_rows = conn.execute(
            "SELECT id, ballot_count, merkle_root, snapshot_hash, signature_json, created_at FROM snapshots WHERE election_id = ? ORDER BY id ASC",
            (election_id,),
        ).fetchall()
        voters_total = conn.execute(
            "SELECT COUNT(*) AS cnt FROM voters WHERE election_id = ?", (election_id,)
        ).fetchone()["cnt"]
        voters_voted = conn.execute(
            "SELECT COUNT(*) AS cnt FROM voters WHERE election_id = ? AND has_voted = 1", (election_id,)
        ).fetchone()["cnt"]
        spent_tokens = conn.execute(
            "SELECT COUNT(*) AS cnt FROM spent_tokens WHERE election_id = ?", (election_id,)
        ).fetchone()["cnt"]
        voter_rows = conn.execute(
            "SELECT id, login, full_name, snils_masked, has_voted, voted_at FROM voters WHERE election_id = ? ORDER BY id ASC",
            (election_id,),
        ).fetchall()

    snap_by_count = {int(s["ballot_count"]): dict(s) for s in snapshot_rows}
    leaves = [bytes.fromhex(r["ballot_hash"]) for r in ballot_rows]
    current_full_root = compute_root(leaves).hex()

    a_running = [INF for _ in range(m_count)]
    b_running = [INF for _ in range(m_count)]
    impacts: list[dict[str, Any]] = []

    for pos, row in enumerate(ballot_rows):
        b_hash = row["ballot_hash"]
        b_obj = json.loads(row["ballot_json"])
        ok_zkp, zkp_reason = verify_ballot_zkp(
            b_obj, election_id, election["election_pk_hex"], m_count
        )

        root_before = compute_root(leaves[:pos]).hex()
        root_after = compute_root(leaves[: pos + 1]).hex()
        leaf_hash_hex = hash_leaf(leaves[pos]).hex()
        inc_path = inclusion_proof(leaves, pos)

        # Simulate 1-bit flip in this ballot hash to demonstrate avalanche effect on Merkle Root
        forged_leaves = list(leaves)
        first_byte_flipped = bytes([forged_leaves[pos][0] ^ 0x01]) + forged_leaves[pos][1:]
        forged_leaves[pos] = first_byte_flipped
        forged_leaf_hash = hash_leaf(first_byte_flipped).hex()
        forged_full_root = compute_root(forged_leaves).hex()

        slot_deltas = []
        for j, slot in enumerate(b_obj["slots"]):
            a_pt = Point.from_hex(slot["A"])
            b_pt = Point.from_hex(slot["B"])
            a_before_hex = a_running[j].to_hex()
            b_before_hex = b_running[j].to_hex()
            a_running[j] = point_add(a_running[j], a_pt)
            b_running[j] = point_add(b_running[j], b_pt)
            slot_deltas.append(
                {
                    "candidate_index": j,
                    "candidate_name": candidates[j]["name"],
                    "ballot_A": slot["A"],
                    "ballot_B": slot["B"],
                    "a_sum_before": a_before_hex,
                    "a_sum_after": a_running[j].to_hex(),
                    "b_sum_before": b_before_hex,
                    "b_sum_after": b_running[j].to_hex(),
                }
            )

        snap = snap_by_count.get(pos + 1)
        snap_info = None
        if snap is not None:
            sig_obj = json.loads(snap["signature_json"])
            snap_info = {
                "snapshot_id": snap["id"],
                "snapshot_hash": snap["snapshot_hash"],
                "snapshot_merkle_root": snap["merkle_root"],
                "matches_step_root": snap["merkle_root"] == root_after,
                "signature_s": sig_obj["s"],
            }

        impacts.append(
            {
                "position": pos,
                "seq_index": row["seq_index"],
                "ballot_hash": b_hash,
                "leaf_hash": leaf_hash_hex,
                "created_at": row["created_at"],
                "zkp_valid": ok_zkp,
                "zkp_detail": zkp_reason,
                "merkle_impact": {
                    "count_before": pos,
                    "count_after": pos + 1,
                    "root_before": root_before,
                    "root_after": root_after,
                    "inclusion_path_to_current_root": inc_path,
                    "snapshot": snap_info,
                },
                "homomorphic_impact": slot_deltas,
                "avalanche_simulation": {
                    "flipped_ballot_hash": first_byte_flipped.hex(),
                    "forged_leaf_hash": forged_leaf_hash,
                    "actual_current_root": current_full_root,
                    "forged_current_root": forged_full_root,
                    "root_changed": current_full_root != forged_full_root,
                },
                "privacy_guarantee": {
                    "voter_identity": "СКРЫТО (слепая подпись RSA)",
                    "selected_candidate": "ЗАШИФРОВАНО (Exponential ElGamal + ZKP)",
                },
            }
        )

    return {
        "election_id": election_id,
        "status": election["status"],
        "summary": {
            "voters_total": voters_total,
            "voters_voted_in_lk": voters_voted,
            "spent_anonymous_tokens": spent_tokens,
            "ballots_in_urn": len(ballot_rows),
            "current_merkle_root": current_full_root,
            "final_a_sums": [p.to_hex() for p in a_running],
            "final_b_sums": [p.to_hex() for p in b_running],
        },
        "candidates": candidates,
        "voters": [
            {
                "id": v["id"],
                "login": v["login"],
                "full_name": v["full_name"],
                "snils_masked": v["snils_masked"],
                "has_voted": bool(v["has_voted"]),
                "voted_at": v["voted_at"],
            }
            for v in voter_rows
        ],
        "hash_impacts": impacts,
    }
