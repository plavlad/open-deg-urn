"""Standalone Zero-Trust Independent Verifier (library + CLI) for Open DEG Urn snapshots."""

from __future__ import annotations

import argparse
import json
import sys
import urllib.request
from typing import Any

from .crypto.elgamal import verify_ballot_zkp
from .crypto.merkle import compute_root, consistency_proof, verify_consistency, verify_inclusion
from .crypto.secp256k1 import INF, Point, point_add, schnorr_verify
from .crypto.threshold import combine_and_tally, verify_partial_decryption


def _snapshot_canonical_bytes(election_id: str, snap: dict[str, Any]) -> bytes:
    payload = {
        "election_id": election_id,
        "ballot_count": snap["ballot_count"],
        "merkle_root": snap["merkle_root"],
        "prev_snapshot_hash": snap["prev_snapshot_hash"],
        "created_at": snap["created_at"],
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def verify_full_ledger(
    ledger: dict[str, Any],
    pinned_snapshot: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """
    Independently verify every cryptographic invariant of an exported Urn ledger:
      1. Merkle Root recomputed from all ballots matches latest signed snapshot.
      2. Urn Schnorr signatures & prev_snapshot_hash chain are valid on all snapshots.
      3. Optional pinned observer snapshot is consistent (no split-view / history rewrite).
      4. Every ballot's canonical SHA-256 hash, bit OR-proofs, and sum-to-1 ZKP are valid.
      5. If tally is published: homomorphic sums match ballots, threshold Chaum-Pedersen
         partial decryption proofs are valid, and Lagrange tally matches published counts.
    """
    election = ledger["election"]
    election_id = election["election_id"]
    pk_hex = election["election_pk_hex"]
    urn_sign_pk = election["urn_sign_pk_hex"]
    m_count = len(election["candidates"])
    ballots = ledger.get("ballots", [])
    snapshots = ledger.get("snapshots", [])
    tally = ledger.get("tally")

    checks: list[dict[str, Any]] = []
    errors: list[str] = []

    # 1. Recompute Merkle Root from ballots
    leaves = [bytes.fromhex(b["ballot_hash"]) for b in ballots]
    actual_root = compute_root(leaves).hex()
    latest = snapshots[-1] if snapshots else None

    if latest is None:
        errors.append("Отсутствуют подписанные снимки урны")
        checks.append({"name": "Подписанный снимок урны", "ok": False, "detail": "Снимки отсутствуют"})
    else:
        count_ok = latest["ballot_count"] == len(ballots)
        root_ok = latest["merkle_root"] == actual_root
        merkle_ok = count_ok and root_ok
        if not merkle_ok:
            errors.append(
                f"Расхождение урны с последним снимком: в снимке {latest['ballot_count']} зап. "
                f"(root {latest['merkle_root'][:12]}...), фактически {len(ballots)} зап. (root {actual_root[:12]}...)"
            )
        checks.append(
            {
                "name": "Целостность дерева Меркла",
                "ok": merkle_ok,
                "detail": (
                    f"Корень совпадает ({actual_root[:16]}..., записей: {len(ballots)})"
                    if merkle_ok
                    else f"НАРУШЕНИЕ: снимок={latest['merkle_root'][:12]}... ({latest['ballot_count']}), факт={actual_root[:12]}... ({len(ballots)})"
                ),
            }
        )

    # 2. Verify snapshot hash-chain & Schnorr signatures
    chain_ok = True
    prev_expected = "0" * 64
    for s in snapshots:
        canon = _snapshot_canonical_bytes(election_id, s)
        sig_ok = schnorr_verify(urn_sign_pk, canon, s["signature"])
        if s["prev_snapshot_hash"] != prev_expected or not sig_ok:
            chain_ok = False
            errors.append(f"Нарушена подпись или цепочка снимка #{s['id']}")
            break
        prev_expected = s["snapshot_hash"]
    checks.append(
        {
            "name": "Подписи и цепочка снимков урны",
            "ok": chain_ok and bool(snapshots),
            "detail": f"Проверено снимков: {len(snapshots)}" if chain_ok else "Подпись или цепочка снимков нарушена",
        }
    )

    # 3. Check against optional pinned observer snapshot (anti-split-view)
    if pinned_snapshot is not None and latest is not None:
        p_count = int(pinned_snapshot["ballot_count"])
        p_root = pinned_snapshot["merkle_root"]
        p_sig_ok = schnorr_verify(
            urn_sign_pk, _snapshot_canonical_bytes(election_id, pinned_snapshot), pinned_snapshot["signature"]
        )
        if not p_sig_ok:
            pin_ok = False
            pin_detail = "Подпись сохранённого снимка наблюдателя невалидна"
        elif p_count > len(ballots):
            pin_ok = False
            pin_detail = f"Уменьшилось число записей (было {p_count}, стало {len(ballots)}) — возможно удаление!"
        elif p_count == 0:
            pin_ok = True
            pin_detail = "Начальный пустой снимок согласован с текущей урной"
        else:
            prefix_root = compute_root(leaves[:p_count]).hex()
            if prefix_root != p_root:
                pin_ok = False
                pin_detail = "ОБНАРУЖЕНА ПОДМЕНА ИСТОРИИ / SPLIT-VIEW: корень старого снимка не совпадает с префиксом текущей урны!"
            else:
                c_proof = consistency_proof(leaves, p_count)
                pin_ok = verify_consistency(p_count, len(leaves), p_root, actual_root, c_proof)
                pin_detail = (
                    f"Append-only consistency proof подтверждён ({p_count} → {len(leaves)})"
                    if pin_ok
                    else "Consistency proof не прошёл"
                )
        if not pin_ok:
            errors.append(pin_detail)
        checks.append({"name": "Сверка со снимком наблюдателя (anti-split-view)", "ok": pin_ok, "detail": pin_detail})

    # 4. Verify all ballots ZKP & canonical hashes
    zkp_failures: list[str] = []
    for item in ballots:
        b = item["ballot"]
        ok_b, reason = verify_ballot_zkp(b, election_id, pk_hex, m_count)
        if not ok_b or b.get("ballot_hash") != item["ballot_hash"]:
            zkp_failures.append(f"#{item['seq_index']}: {reason}")
    zkp_ok = len(zkp_failures) == 0
    if not zkp_ok:
        errors.append("Ошибки ZKP бюллетеней: " + "; ".join(zkp_failures))
    checks.append(
        {
            "name": "ZKP-доказательства всех бюллетеней (0/1 и сумма=1)",
            "ok": zkp_ok,
            "detail": (
                f"Все {len(ballots)} бюллетеней математически валидны"
                if zkp_ok
                else f"Найдено нарушений: {len(zkp_failures)} ({zkp_failures[0]})"
            ),
        }
    )

    # 5. Verify Tally & Chaum-Pedersen proofs if published
    if tally is not None:
        tally_ok = True
        tally_detail = ""
        if tally["merkle_root"] != actual_root or tally["ballot_count"] != len(ballots):
            tally_ok = False
            tally_detail = "Корень Меркла или число бюллетеней в итогах не соответствует урне!"
        else:
            a_sums = [INF for _ in range(m_count)]
            b_sums = [INF for _ in range(m_count)]
            for item in ballots:
                for j, slot in enumerate(item["ballot"]["slots"]):
                    a_sums[j] = point_add(a_sums[j], Point.from_hex(slot["A"]))
                    b_sums[j] = point_add(b_sums[j], Point.from_hex(slot["B"]))

            if [p.to_hex() for p in a_sums] != tally["a_sums"] or [p.to_hex() for p in b_sums] != tally["b_sums"]:
                tally_ok = False
                tally_detail = "Гомоморфная сумма шифротекстов не совпадает с опубликованной в итогах!"
            else:
                partials = tally["partials"]
                if len(partials) < int(election["threshold"]):
                    tally_ok = False
                    tally_detail = "Недостаточно долей расшифровки хранителей ключа"
                elif not all(verify_partial_decryption(p, a_sums) for p in partials):
                    tally_ok = False
                    tally_detail = "Поддельное или невалидное DLEQ-доказательство расшифровки!"
                else:
                    try:
                        recovered = combine_and_tally(
                            a_sums, b_sums, partials, max_votes=max(len(ballots), 1)
                        )
                        if recovered != tally["counts"]:
                            tally_ok = False
                            tally_detail = (
                                f"ПОДЛОГ ИТОГОВ: криптографическая сумма={recovered}, "
                                f"опубликовано={tally['counts']}"
                            )
                        else:
                            tally_detail = f"Итоги {recovered} полностью доказаны (Chaum–Pedersen + гомоморфная сумма)"
                    except ValueError as exc:
                        tally_ok = False
                        tally_detail = str(exc)

        if not tally_ok:
            errors.append(tally_detail)
        checks.append({"name": "Проверка итогов и расшифровки", "ok": tally_ok, "detail": tally_detail})

    return {
        "valid": len(errors) == 0,
        "computed_merkle_root": actual_root,
        "ballot_count": len(ballots),
        "checks": checks,
        "errors": errors,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Независимый криптографический проверяющий модуль Открытой электронной урны ДЭГ"
    )
    src = parser.add_mutually_exclusive_group(required=True)
    src.add_argument("--url", help="URL сервера ДЭГ (например http://127.0.0.1:8000)")
    src.add_argument("--file", help="Путь к экспортированному JSON-снимку урны")
    parser.add_argument("--ballot-hash", help="Необязательно: проверить включение конкретного кода бюллетеня")
    args = parser.parse_args(argv)

    if args.url:
        base = args.url.rstrip("/")
        with urllib.request.urlopen(f"{base}/api/ledger/export") as resp:
            ledger = json.loads(resp.read().decode("utf-8"))
    else:
        with open(args.file, "r", encoding="utf-8") as fh:
            ledger = json.load(fh)

    report = verify_full_ledger(ledger)
    print(json.dumps(report, ensure_ascii=False, indent=2))

    if args.ballot_hash:
        target = args.ballot_hash.strip().lower()
        ballots = ledger.get("ballots", [])
        leaves = [bytes.fromhex(b["ballot_hash"]) for b in ballots]
        pos = next((i for i, b in enumerate(ballots) if b["ballot_hash"] == target), None)
        if pos is None:
            print(f"\n[FAIL] Бюллетень {target} НЕ найден в урне!", file=sys.stderr)
            return 2
        from .crypto.merkle import inclusion_proof

        proof = inclusion_proof(leaves, pos)
        inc_ok = verify_inclusion(
            bytes.fromhex(target), pos, len(leaves), proof, report["computed_merkle_root"]
        )
        print(f"\nInclusion check for {target} (pos={pos}): {'OK' if inc_ok else 'FAIL'}")
        if not inc_ok:
            return 2

    return 0 if report["valid"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
