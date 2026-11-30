"""Test fixture for ai-logic-flaws.yaml: run "semgrep --test section1b-appsec-siem/semgrep/".

Each "ruleid" annotation comment marks code the rule must flag; each "ok"
annotation marks safe code it must not flag. The vulnerable snippets are the kind of code an AI
assistant produces when asked "add an endpoint to fetch a claim by id": it
works, it passes a happy-path test, and the security decision is missing.

This file is never imported or deployed.
"""

import os
import random
import secrets
import subprocess

import httpx
import jwt
import requests
from fastapi import Depends, FastAPI
from fastapi.middleware.cors import CORSMiddleware
from openai import OpenAI
from pydantic import BaseModel, ConfigDict

from sil_common.auth import Principal, require_roles

app = FastAPI()
staff = require_roles("clinician")
llm = OpenAI()


# ------------------------------------------------------------ sil-fastapi-route-without-auth


# ruleid: sil-fastapi-route-without-auth
@app.get("/claims/{claim_id}/export")
def export_claim(claim_id: str):
    return {"id": claim_id}


# ok: sil-fastapi-route-without-auth
@app.get("/claims/{claim_id}")
def get_claim_ok(claim_id: str, who: Principal = Depends(staff)):
    return {"id": claim_id}


# ok: sil-fastapi-route-without-auth
@app.get("/health")
def health():
    return {"status": "ok"}


# ------------------------------------------------------------ sil-object-fetched-by-id-without-owner-check


def get_claim_idor(conn, claim_id: str, who: Principal = Depends(staff)):
    # ruleid: sil-object-fetched-by-id-without-owner-check
    row = conn.execute("SELECT * FROM claims WHERE id = %s", (claim_id,)).fetchone()
    return row


def get_claim_checked(conn, claim_id: str, who: Principal = Depends(staff)):
    # ok: sil-object-fetched-by-id-without-owner-check
    row = conn.execute("SELECT * FROM claims WHERE id = %s", (claim_id,)).fetchone()
    if row is None or row["submitted_by"] != who.sub:
        return None
    return row


def get_claim_filtered(conn, claim_id: str, who: Principal = Depends(staff)):
    # ok: sil-object-fetched-by-id-without-owner-check
    return conn.execute("SELECT * FROM claims WHERE id = %s AND submitted_by = %s", (claim_id, who.sub)).fetchone()


# ------------------------------------------------------------ sil-jwt-*


def read_token_insecure(token: str) -> dict:
    # ruleid: sil-jwt-signature-not-verified
    return jwt.decode(token, options={"verify_signature": False})


def read_token_alg_confusion(token: str, key: str) -> dict:
    # ruleid: sil-jwt-algorithm-from-token
    alg = jwt.get_unverified_header(token)["alg"]
    return jwt.decode(token, key, algorithms=[alg])


def read_token_ok(token: str, key: str) -> dict:
    # ok: sil-jwt-signature-not-verified
    return jwt.decode(token, key, algorithms=["RS256"], audience="sil-api")


# ------------------------------------------------------------ sil-fail-open-security-check


def is_authorized(user: dict, claim: dict) -> bool:
    # ruleid: sil-fail-open-security-check
    try:
        return claim["owner"] == user["id"]
    except KeyError:
        return True


def can_access(user: dict, claim: dict) -> bool:
    # ok: sil-fail-open-security-check
    try:
        return claim["owner"] == user["id"]
    except KeyError:
        return False


# ------------------------------------------------------------ sil-request-model-accepts-unknown-fields


# ruleid: sil-request-model-accepts-unknown-fields
class ClaimUpdate(BaseModel):
    amount_kes: float
    note: str


# ok: sil-request-model-accepts-unknown-fields
class ClaimCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    amount_kes: float


# ------------------------------------------------------------ sil-sql-built-from-strings


def find_patient(conn, name: str):
    # ruleid: sil-sql-built-from-strings
    return conn.execute(f"SELECT * FROM patients WHERE full_name = '{name}'").fetchall()


def find_patient_concat(conn, name: str):
    # ruleid: sil-sql-built-from-strings
    return conn.execute("SELECT * FROM patients WHERE full_name = " + name).fetchall()


def find_patient_ok(conn, name: str):
    # ok: sil-sql-built-from-strings
    return conn.execute("SELECT * FROM patients WHERE full_name = %s", (name,)).fetchall()


# ------------------------------------------------------------ sil-tls-verification-disabled


def call_partner_api():
    # ruleid: sil-tls-verification-disabled
    requests.get("https://partner.example/claims", verify=False, timeout=10)
    # ruleid: sil-tls-verification-disabled
    httpx.get("https://partner.example/claims", verify=False)
    # ok: sil-tls-verification-disabled
    requests.get("https://partner.example/claims", timeout=10)


# ------------------------------------------------------------ sil-insecure-random-for-secret


def make_otp() -> str:
    # ruleid: sil-insecure-random-for-secret
    otp_code = str(random.randint(100000, 999999))
    return otp_code


def make_otp_ok() -> str:
    # ok: sil-insecure-random-for-secret
    otp_code = str(secrets.randbelow(900000) + 100000)
    # ok: sil-insecure-random-for-secret
    jitter = random.random()
    return otp_code + str(jitter)


# ------------------------------------------------------------ sil-cors-wildcard-with-credentials

# ruleid: sil-cors-wildcard-with-credentials
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True, allow_methods=["*"])

# ok: sil-cors-wildcard-with-credentials
app.add_middleware(CORSMiddleware, allow_origins=["https://portal.sil.example"], allow_credentials=True)


# ------------------------------------------------------------ sil-llm-output-to-dangerous-sink


def ai_report(conn, question: str):
    response = llm.chat.completions.create(model="sil-enterprise-llm", messages=[{"role": "user", "content": question}])
    sql = response.choices[0].message.content
    # ruleid: sil-llm-output-to-dangerous-sink
    return conn.execute(sql).fetchall()


def ai_ops(question: str):
    response = llm.chat.completions.create(model="sil-enterprise-llm", messages=[{"role": "user", "content": question}])
    command = response.choices[0].message.content
    # ruleid: sil-llm-output-to-dangerous-sink
    subprocess.run(command, shell=True, check=False)
    # ok: sil-llm-output-to-dangerous-sink
    os.getenv("HOME")
