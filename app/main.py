"""FastAPI application for Open DEG Urn monitoring and E2E verification."""

from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Header, HTTPException, Query
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .db import default_db_path
from .service import (
    DEFAULT_ELECTION_ID,
    cast_ballot,
    close_and_tally,
    ensure_demo_election,
    get_admin_hash_impacts,
    get_consistency_proof_between,
    get_contour_separation_view,
    get_public_ledger,
    get_public_params,
    list_demo_voters,
    login_admin,
    login_voter,
    lookup_ballot_proof,
    register_voter,
    reset_demo_election,
    restore_tamper_backup,
    simulate_split_view,
    simulate_tamper,
    issue_blind_token,
    verify_admin_token,
    wipe_database_to_zero,
)
from .verifier import verify_full_ledger

STATIC_DIR = Path(__file__).parent / "static"


class RegisterVoterReq(BaseModel):
    login: str = Field(..., min_length=2, max_length=40)
    full_name: str = Field(..., min_length=2, max_length=120)
    snils_masked: str = Field(default="900-***-*** 01", max_length=32)
    passcode: str = Field(..., min_length=2, max_length=32)


class BlindSignReq(BaseModel):
    login: str
    passcode: str
    blinded_message_hex: str


class VoterLoginReq(BaseModel):
    login: str
    passcode: str


class CastBallotReq(BaseModel):
    ballot: dict[str, Any]
    token_hex: str
    token_signature_hex: str


class CloseTallyReq(BaseModel):
    trustee_indices: list[int] | None = None


class TamperReq(BaseModel):
    mode: str


class VerifyLedgerReq(BaseModel):
    ledger: dict[str, Any] | None = None
    pinned_snapshot: dict[str, Any] | None = None


class AdminLoginReq(BaseModel):
    login: str
    password: str


def create_app(db_path: Path | None = None, rsa_bits: int = 2048) -> FastAPI:
    target_db = db_path or default_db_path()

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        ensure_demo_election(target_db, rsa_bits=rsa_bits)
        yield

    application = FastAPI(
        title="Открытая проверка электронной урны (ДЭГ)",
        description="Криптографический мониторинг и сквозная проверка ДЭГ без раскрытия голосов",
        version="0.1.0",
        lifespan=lifespan,
    )
    application.state.db_path = target_db
    application.state.rsa_bits = rsa_bits

    @application.get("/")
    def index():
        return FileResponse(STATIC_DIR / "index.html")

    @application.get("/api/health")
    def health():
        return {"status": "ok"}

    @application.get("/api/election")
    def api_election():
        try:
            return get_public_params(target_db, DEFAULT_ELECTION_ID)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    # --- Contour 1: Mock ESIA / Personal Account ---
    @application.get("/api/auth/voters")
    def api_voters():
        return {"voters": list_demo_voters(target_db, DEFAULT_ELECTION_ID)}

    @application.post("/api/auth/register")
    def api_register_voter(req: RegisterVoterReq):
        try:
            return register_voter(
                target_db, DEFAULT_ELECTION_ID, req.login, req.full_name, req.snils_masked, req.passcode
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @application.post("/api/auth/login")
    def api_login_voter(req: VoterLoginReq):
        try:
            return login_voter(target_db, DEFAULT_ELECTION_ID, req.login, req.passcode)
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

    @application.post("/api/auth/blind-sign")
    def api_blind_sign(req: BlindSignReq):
        try:
            s_tilde_hex = issue_blind_token(
                target_db, DEFAULT_ELECTION_ID, req.login, req.passcode, req.blinded_message_hex
            )
            return {"blinded_signature_hex": s_tilde_hex}
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except (KeyError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    # --- Contour 2: Public Electronic Urn & Open Bank ---
    @application.post("/api/urn/cast")
    def api_cast_ballot(req: CastBallotReq):
        try:
            return cast_ballot(
                target_db,
                DEFAULT_ELECTION_ID,
                req.ballot,
                req.token_hex,
                req.token_signature_hex,
            )
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except (KeyError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @application.get("/api/ledger/export")
    def api_ledger_export():
        return get_public_ledger(target_db, DEFAULT_ELECTION_ID)

    @application.get("/api/urn/ballot/{ballot_hash}")
    def api_lookup_ballot(ballot_hash: str):
        try:
            return lookup_ballot_proof(target_db, DEFAULT_ELECTION_ID, ballot_hash)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @application.get("/api/urn/consistency")
    def api_consistency(old_count: int = Query(..., ge=1)):
        try:
            return get_consistency_proof_between(target_db, DEFAULT_ELECTION_ID, old_count)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @application.get("/api/architecture/contours")
    def api_contours():
        return get_contour_separation_view(target_db, DEFAULT_ELECTION_ID)

    @application.post("/api/urn/close-tally")
    def api_close_tally(req: CloseTallyReq):
        try:
            return close_and_tally(target_db, DEFAULT_ELECTION_ID, req.trustee_indices)
        except (KeyError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @application.post("/api/verifier/check")
    def api_verify_ledger(req: VerifyLedgerReq):
        ledger = req.ledger or get_public_ledger(target_db, DEFAULT_ELECTION_ID)
        return verify_full_ledger(ledger, pinned_snapshot=req.pinned_snapshot)

    # --- Electoral Law Demo / Attack Simulation Sandbox ---
    @application.post("/api/demo/tamper")
    def api_demo_tamper(req: TamperReq):
        try:
            return simulate_tamper(target_db, DEFAULT_ELECTION_ID, req.mode)
        except (KeyError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @application.post("/api/demo/split-view")
    def api_demo_split_view():
        try:
            return simulate_split_view(target_db, DEFAULT_ELECTION_ID)
        except (KeyError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @application.post("/api/demo/restore")
    def api_demo_restore():
        return restore_tamper_backup(target_db, DEFAULT_ELECTION_ID)

    @application.post("/api/demo/reset")
    def api_demo_reset():
        reset_demo_election(target_db, DEFAULT_ELECTION_ID, rsa_bits=application.state.rsa_bits)
        return {"reset": True, "message": "Демо-стенд полностью пересоздан с новыми криптоключами"}

    # --- Admin Mode (Demo auth admin/admin + per-hash impact tracing) ---
    @application.post("/api/admin/login")
    def api_admin_login(req: AdminLoginReq):
        try:
            return login_admin(target_db, DEFAULT_ELECTION_ID, req.login, req.password)
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

    @application.get("/api/admin/hash-impacts")
    def api_admin_hash_impacts(x_admin_token: str | None = Header(default=None, alias="X-Admin-Token")):
        if not verify_admin_token(target_db, DEFAULT_ELECTION_ID, x_admin_token):
            raise HTTPException(status_code=401, detail="Требуется авторизация в режиме администратора")
        try:
            return get_admin_hash_impacts(target_db, DEFAULT_ELECTION_ID)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @application.post("/api/admin/wipe-db")
    def api_admin_wipe_db(x_admin_token: str | None = Header(default=None, alias="X-Admin-Token")):
        if not verify_admin_token(target_db, DEFAULT_ELECTION_ID, x_admin_token):
            raise HTTPException(status_code=401, detail="Требуется авторизация в режиме администратора")
        return wipe_database_to_zero(target_db, DEFAULT_ELECTION_ID, rsa_bits=application.state.rsa_bits)

    application.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")
    return application


app = create_app()
