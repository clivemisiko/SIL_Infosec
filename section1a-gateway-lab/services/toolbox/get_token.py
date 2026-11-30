"""Print an access token for a lab user.

    docker compose run --rm toolbox get_token.py alice

Tokens are requested from inside the Docker network, so the issuer in the
token (http://keycloak:8080/realms/sil) is the same URL the gateway and the
services use to fetch signing keys.

The password grant is used here only because it makes a scripted demo
possible. Real users sign in with Authorization Code + PKCE in a browser.
"""

from __future__ import annotations

import os
import sys

import httpx

TOKEN_URL = os.environ.get("TOKEN_URL", "http://keycloak:8080/realms/sil/protocol/openid-connect/token")
CLIENT_ID = os.environ.get("CLIENT_ID", "sil-portal")


def get_token(username: str) -> str:
    password = os.environ["LAB_USER_PASSWORD"]
    response = httpx.post(
        TOKEN_URL,
        data={
            "grant_type": "password",
            "client_id": CLIENT_ID,
            "username": username,
            "password": password,
            "scope": "openid",
        },
        timeout=10,
    )
    response.raise_for_status()
    return response.json()["access_token"]


if __name__ == "__main__":
    print(get_token(sys.argv[1] if len(sys.argv) > 1 else "alice"))
