"""Sample API 1: Patients.

Shows secure handling of identifiable health data:
* clinician role required for every patient endpoint;
* national ID and phone are encrypted at rest, looked up through a keyed
  blind index, and always masked in responses;
* lookups by national ID use a POST body, never a URL query string, so the
  identifier does not end up in WAF, gateway or proxy access logs;
* strict input schemas (unknown fields rejected, formats validated);
* an audit event for every read and write, containing ids only.
"""

from __future__ import annotations

import uuid
from contextlib import asynccontextmanager
from datetime import date

from fastapi import Depends, FastAPI, HTTPException, Request, status
from pydantic import BaseModel, ConfigDict, Field

from sil_common.audit import audit
from sil_common.auth import Principal, require_roles
from sil_common.crypto import blind_index, decrypt, encrypt, mask
from sil_common.db import connect, wait_for_database

SCHEMA = """
CREATE TABLE IF NOT EXISTS patients (
    id                uuid PRIMARY KEY,
    full_name         text        NOT NULL,
    national_id_enc   text        NOT NULL,
    national_id_idx   char(64)    NOT NULL UNIQUE,
    phone_enc         text,
    date_of_birth     date        NOT NULL,
    created_by        text        NOT NULL,
    created_at        timestamptz NOT NULL DEFAULT now()
);
"""

SEED = [
    ("Achieng Otieno", "23456789", "+254712345678", date(1988, 4, 12)),
    ("Brian Kamau", "34567890", "+254722000111", date(1975, 11, 3)),
]


@asynccontextmanager
async def lifespan(_: FastAPI):
    wait_for_database()
    with connect() as conn:
        conn.execute(SCHEMA)
        if conn.execute("SELECT count(*) AS n FROM patients").fetchone()["n"] == 0:
            for name, nid, phone, dob in SEED:
                conn.execute(
                    "INSERT INTO patients (id, full_name, national_id_enc, national_id_idx, phone_enc,"
                    " date_of_birth, created_by) VALUES (%s, %s, %s, %s, %s, %s, 'seed')",
                    (uuid.uuid4(), name, encrypt(nid), blind_index(nid), encrypt(phone), dob),
                )
    yield


# Interactive docs are off: this is an internal API behind a gateway.
app = FastAPI(title="Patients API", version="1.0.0", lifespan=lifespan, docs_url=None, redoc_url=None)
clinician = require_roles("clinician")


class PatientIn(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    full_name: str = Field(min_length=2, max_length=120, pattern=r"^[A-Za-z][A-Za-z' .-]+$")
    national_id: str = Field(pattern=r"^\d{7,8}$")
    phone: str | None = Field(default=None, pattern=r"^\+254(7|1)\d{8}$")
    date_of_birth: date


class PatientLookup(BaseModel):
    model_config = ConfigDict(extra="forbid")
    national_id: str = Field(pattern=r"^\d{7,8}$")


class PatientOut(BaseModel):
    id: uuid.UUID
    full_name: str
    national_id_masked: str
    phone_masked: str | None
    date_of_birth: date


def _out(row: dict) -> PatientOut:
    phone = decrypt(row["phone_enc"]) if row["phone_enc"] else None
    return PatientOut(
        id=row["id"],
        full_name=row["full_name"],
        national_id_masked=mask(decrypt(row["national_id_enc"])),
        phone_masked=mask(phone) if phone else None,
        date_of_birth=row["date_of_birth"],
    )


def _rid(request: Request) -> str | None:
    return request.headers.get("x-request-id")


@app.get("/health", include_in_schema=False)
def health() -> dict:
    with connect() as conn:
        conn.execute("SELECT 1")
    return {"status": "ok"}


@app.get("/patients", response_model=list[PatientOut])
def list_patients(request: Request, limit: int = 20, who: Principal = Depends(clinician)):
    limit = max(1, min(limit, 50))  # bounded page size: no bulk export through the API
    with connect() as conn:
        rows = conn.execute("SELECT * FROM patients ORDER BY created_at LIMIT %s", (limit,)).fetchall()
    audit("patient.list", request_id=_rid(request), actor=who.sub, outcome="success", count=len(rows))
    return [_out(r) for r in rows]


@app.get("/patients/{patient_id}", response_model=PatientOut)
def get_patient(patient_id: uuid.UUID, request: Request, who: Principal = Depends(clinician)):
    with connect() as conn:
        row = conn.execute("SELECT * FROM patients WHERE id = %s", (patient_id,)).fetchone()
    audit(
        "patient.read",
        request_id=_rid(request),
        actor=who.sub,
        outcome="success" if row else "not_found",
        patient_id=str(patient_id),
    )
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Patient not found")
    return _out(row)


@app.post("/patients/search", response_model=PatientOut)
def find_by_national_id(body: PatientLookup, request: Request, who: Principal = Depends(clinician)):
    with connect() as conn:
        row = conn.execute(
            "SELECT * FROM patients WHERE national_id_idx = %s", (blind_index(body.national_id),)
        ).fetchone()
    audit("patient.search", request_id=_rid(request), actor=who.sub, outcome="success" if row else "not_found")
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Patient not found")
    return _out(row)


@app.post("/patients", response_model=PatientOut, status_code=status.HTTP_201_CREATED)
def create_patient(body: PatientIn, request: Request, who: Principal = Depends(clinician)):
    pid = uuid.uuid4()
    with connect() as conn:
        exists = conn.execute(
            "SELECT 1 FROM patients WHERE national_id_idx = %s", (blind_index(body.national_id),)
        ).fetchone()
        if exists:
            audit("patient.create", request_id=_rid(request), actor=who.sub, outcome="duplicate")
            raise HTTPException(status.HTTP_409_CONFLICT, "A patient with this national ID already exists")
        row = conn.execute(
            "INSERT INTO patients (id, full_name, national_id_enc, national_id_idx, phone_enc,"
            " date_of_birth, created_by) VALUES (%s, %s, %s, %s, %s, %s, %s) RETURNING *",
            (
                pid,
                body.full_name,
                encrypt(body.national_id),
                blind_index(body.national_id),
                encrypt(body.phone) if body.phone else None,
                body.date_of_birth,
                who.sub,
            ),
        ).fetchone()
    audit("patient.create", request_id=_rid(request), actor=who.sub, outcome="success", patient_id=str(pid))
    return _out(row)
