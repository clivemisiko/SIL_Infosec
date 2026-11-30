"""Field-level protection for the most sensitive identifiers.

* ``encrypt`` / ``decrypt``: authenticated encryption (Fernet = AES-128-CBC +
  HMAC-SHA256) for values that must be recoverable, such as a national ID.
* ``blind_index``: keyed HMAC-SHA256 so a value can be looked up by equality
  ("find the patient with ID 12345678") without storing it in clear or using
  a plain hash that could be brute-forced (an 8-digit ID has only 10^8 values).

Lab simplification: keys are derived from environment variables. In
production the data key is generated and wrapped by Cloud KMS (envelope
encryption) and the HMAC key lives in Secret Manager; neither is ever in an
environment file.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
from functools import lru_cache

from cryptography.fernet import Fernet


def _derive(label: str) -> bytes:
    secret = os.environ.get("FIELD_ENCRYPTION_SECRET")
    if not secret or len(secret) < 24:
        raise RuntimeError("FIELD_ENCRYPTION_SECRET must be set (at least 24 characters)")
    return hashlib.sha256(f"{label}:{secret}".encode()).digest()


@lru_cache
def _fernet() -> Fernet:
    return Fernet(base64.urlsafe_b64encode(_derive("enc")))


def encrypt(value: str) -> str:
    return _fernet().encrypt(value.encode()).decode()


def decrypt(token: str) -> str:
    return _fernet().decrypt(token.encode()).decode()


def blind_index(value: str) -> str:
    return hmac.new(_derive("idx"), value.strip().encode(), hashlib.sha256).hexdigest()


def mask(value: str, visible: int = 4) -> str:
    """Show only the last ``visible`` characters: 23456789 -> ****6789."""
    return "*" * max(0, len(value) - visible) + value[-visible:]
