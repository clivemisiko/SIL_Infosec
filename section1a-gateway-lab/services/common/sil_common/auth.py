"""Token verification for every service behind the gateway.

The gateway (APISIX openid-connect) already rejects missing, expired or
badly signed tokens. Services verify again anyway (zero trust: a request that
reaches a service by any other path, or a misconfigured route, is still
checked) and they are the only place that knows which *role* an endpoint
needs, so authorisation lives here.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from functools import lru_cache

import jwt
from fastapi import Depends, HTTPException, Request, status

ISSUER = os.environ.get("OIDC_ISSUER", "http://keycloak:8080/realms/sil")
AUDIENCE = os.environ.get("OIDC_AUDIENCE", "sil-api")
JWKS_URL = os.environ.get("OIDC_JWKS_URL", f"{ISSUER}/protocol/openid-connect/certs")


@dataclass(frozen=True)
class Principal:
    sub: str
    username: str
    roles: frozenset[str]


@lru_cache
def _jwks_client() -> jwt.PyJWKClient:
    # Keys are cached and refreshed when an unknown "kid" appears (key rotation).
    return jwt.PyJWKClient(JWKS_URL, cache_keys=True, lifespan=300)


def _unauthorized(detail: str) -> HTTPException:
    return HTTPException(status.HTTP_401_UNAUTHORIZED, detail=detail, headers={"WWW-Authenticate": "Bearer"})


def current_principal(request: Request) -> Principal:
    header = request.headers.get("authorization", "")
    scheme, _, token = header.partition(" ")
    if scheme.lower() != "bearer" or not token:
        raise _unauthorized("Missing bearer token")
    try:
        key = _jwks_client().get_signing_key_from_jwt(token).key
        claims = jwt.decode(
            token,
            key,
            algorithms=["RS256"],  # pinned: never trust the token's own "alg"
            audience=AUDIENCE,
            issuer=ISSUER,
            options={"require": ["exp", "iat", "sub", "iss", "aud"]},
            leeway=30,
        )
    except jwt.PyJWTError as exc:
        raise _unauthorized(f"Invalid token: {type(exc).__name__}") from exc
    roles = frozenset(claims.get("realm_access", {}).get("roles", []))
    return Principal(sub=claims["sub"], username=claims.get("preferred_username", ""), roles=roles)


def require_roles(*allowed: str):
    """FastAPI dependency: the caller must hold at least one of ``allowed``."""

    def checker(principal: Principal = Depends(current_principal)) -> Principal:
        if not principal.roles.intersection(allowed):
            raise HTTPException(status.HTTP_403_FORBIDDEN, detail="Insufficient role")
        return principal

    return checker
