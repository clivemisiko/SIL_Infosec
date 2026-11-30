"""Sample API 2: Insurance claims.

Shows the authorisation rules that scanners rarely catch and AI coding
assistants often leave out (they are reused in Section 1B as test cases):
* object-level authorisation: a claim is visible only to the person who
  submitted it, or to a claims officer. Anyone else gets 404, not 403, so
  claim ids cannot be probed for existence (OWASP API1: BOLA/IDOR);
* segregation of duties: a claims officer cannot approve a claim they
  submitted themselves;
* a state machine: only "submitted" claims can be decided, and the decision
  takes a row lock so two officers cannot decide the same claim at once;
* server-controlled fields: status, submitted_by and reviewer can never be
  set by the client (mass assignment).
"""

from __future__ import annotations

import uuid
from contextlib import asynccontextmanager
from decimal import Decimal
from typing import Literal

from fastapi import Depends, FastAPI, HTTPException, Request, status
from pydantic import BaseModel, ConfigDict, Field

from sil_common.audit import audit
from sil_common.auth import Principal, require_roles
from sil_common.db import connect, wait_for_database

SCHEMA = """
CREATE TABLE IF NOT EXISTS claims (
    id             uuid PRIMARY KEY,
    patient_ref    uuid           NOT NULL,
    provider_code  text           NOT NULL,
    icd10_code     text           NOT NULL,
    amount_kes     numeric(12, 2) NOT NULL CHECK (amount_kes > 0),
    status         text           NOT NULL DEFAULT 'submitted'
                   CHECK (status IN ('submitted', 'approved', 'rejected')),
    submitted_by   text           NOT NULL,
    reviewed_by    text,
    review_note    text,
    created_at     timestamptz    NOT NULL DEFAULT now(),
    CHECK (reviewed_by IS NULL OR reviewed_by <> submitted_by)
);
CREATE INDEX IF NOT EXISTS ix_claims_submitted_by ON claims (submitted_by);
"""

OFFICER = "claims-officer"


@asynccontextmanager
async def lifespan(_: FastAPI):
    wait_for_database()
    with connect() as conn:
        conn.execute(SCHEMA)
    yield


app = FastAPI(title="Claims API", version="1.0.0", lifespan=lifespan, docs_url=None, redoc_url=None)
any_staff = require_roles("clinician", OFFICER)
officer_only = require_roles(OFFICER)


class ClaimIn(BaseModel):
    # extra="forbid": a client sending {"status": "approved"} gets 422, not an approved claim.
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    patient_ref: uuid.UUID
    provider_code: str = Field(pattern=r"^[A-Z0-9-]{3,20}$")
    icd10_code: str = Field(pattern=r"^[A-TV-Z]\d{2}(\.\d{1,2})?$")
    amount_kes: Decimal = Field(gt=0, le=Decimal("10000000"), max_digits=12, decimal_places=2)


class DecisionIn(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    decision: Literal["approved", "rejected"]
    note: str = Field(default="", max_length=500)


class ClaimOut(BaseModel):
    id: uuid.UUID
    patient_ref: uuid.UUID
    provider_code: str
    icd10_code: str
    amount_kes: Decimal
    status: str
    submitted_by: str
    reviewed_by: str | None


def _rid(request: Request) -> str | None:
    return request.headers.get("x-request-id")


def _visible_to(row: dict, who: Principal) -> bool:
    return row["submitted_by"] == who.sub or OFFICER in who.roles


@app.get("/health", include_in_schema=False)
def health() -> dict:
    with connect() as conn:
        conn.execute("SELECT 1")
    return {"status": "ok"}


@app.post("/claims", response_model=ClaimOut, status_code=status.HTTP_201_CREATED)
def submit_claim(body: ClaimIn, request: Request, who: Principal = Depends(any_staff)):
    with connect() as conn:
        row = conn.execute(
            "INSERT INTO claims (id, patient_ref, provider_code, icd10_code, amount_kes, submitted_by)"
            " VALUES (%s, %s, %s, %s, %s, %s) RETURNING *",
            (uuid.uuid4(), body.patient_ref, body.provider_code, body.icd10_code, body.amount_kes, who.sub),
        ).fetchone()
    audit("claim.submit", request_id=_rid(request), actor=who.sub, outcome="success", claim_id=str(row["id"]))
    return row


@app.get("/claims", response_model=list[ClaimOut])
def list_claims(request: Request, limit: int = 20, who: Principal = Depends(any_staff)):
    limit = max(1, min(limit, 50))
    with connect() as conn:
        if OFFICER in who.roles:
            rows = conn.execute("SELECT * FROM claims ORDER BY created_at DESC LIMIT %s", (limit,)).fetchall()
        else:  # the ownership filter is in the query itself, not applied afterwards
            rows = conn.execute(
                "SELECT * FROM claims WHERE submitted_by = %s ORDER BY created_at DESC LIMIT %s", (who.sub, limit)
            ).fetchall()
    audit("claim.list", request_id=_rid(request), actor=who.sub, outcome="success", count=len(rows))
    return rows


@app.get("/claims/{claim_id}", response_model=ClaimOut)
def get_claim(claim_id: uuid.UUID, request: Request, who: Principal = Depends(any_staff)):
    with connect() as conn:
        row = conn.execute("SELECT * FROM claims WHERE id = %s", (claim_id,)).fetchone()
    if row is None or not _visible_to(row, who):
        # Same answer for "does not exist" and "not yours": no existence oracle.
        outcome = "not_found" if row is None else "denied_not_owner"
        audit("claim.read", request_id=_rid(request), actor=who.sub, outcome=outcome, claim_id=str(claim_id))
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Claim not found")
    audit("claim.read", request_id=_rid(request), actor=who.sub, outcome="success", claim_id=str(claim_id))
    return row


@app.post("/claims/{claim_id}/decision", response_model=ClaimOut)
def decide_claim(claim_id: uuid.UUID, body: DecisionIn, request: Request, who: Principal = Depends(officer_only)):
    with connect() as conn, conn.transaction():
        row = conn.execute("SELECT * FROM claims WHERE id = %s FOR UPDATE", (claim_id,)).fetchone()
        if row is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Claim not found")
        if row["submitted_by"] == who.sub:
            audit(
                "claim.decide",
                request_id=_rid(request),
                actor=who.sub,
                outcome="denied_segregation_of_duties",
                claim_id=str(claim_id),
            )
            raise HTTPException(status.HTTP_403_FORBIDDEN, "You cannot decide a claim you submitted")
        if row["status"] != "submitted":
            raise HTTPException(status.HTTP_409_CONFLICT, f"Claim is already {row['status']}")
        row = conn.execute(
            "UPDATE claims SET status = %s, reviewed_by = %s, review_note = %s WHERE id = %s RETURNING *",
            (body.decision, who.sub, body.note, claim_id),
        ).fetchone()
    audit(
        "claim.decide",
        request_id=_rid(request),
        actor=who.sub,
        outcome="success",
        claim_id=str(claim_id),
        decision=body.decision,
    )
    return row
