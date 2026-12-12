"""Entra signature verification and server-mapped identity, isolated from vendor-risk auth."""

import base64
import hashlib
import hmac
import json
import secrets
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlencode, urlparse
from uuid import UUID

from fastapi import HTTPException, Request
from jwt import PyJWKClient, decode
from sqlalchemy import text

from evidenceguard_api.database import AppDatabase
from evidenceguard_domain.context import ActorContext, Role
from evidenceguard_domain.inventory import InventoryDeniedError
from evidenceguard_persistence.db import transaction
from evidenceguard_persistence.inventory import current_grant


@dataclass(frozen=True)
class EntraSettings:
    tenant_id: UUID
    client_id: UUID
    api_audience: str
    workspace_tenant_id: UUID | None = None
    redirect_uri: str = "http://localhost:8000/inventory/auth/callback"

    def __post_init__(self) -> None:
        parsed = urlparse(self.redirect_uri)
        if not (
            parsed.scheme == "https"
            or (parsed.scheme == "http" and parsed.hostname in {"localhost", "127.0.0.1"})
        ):
            raise ValueError("invalid_entra_redirect")
        if not self.api_audience or len(self.api_audience) > 256:
            raise ValueError("invalid_entra_audience")

    @property
    def issuer(self) -> str:
        return f"https://login.microsoftonline.com/{self.tenant_id}/v2.0"


class EntraIdentity:
    def __init__(
        self,
        database: AppDatabase,
        settings: EntraSettings,
        key_resolver: Callable[[str], Any] | None = None,
    ) -> None:
        self.database = database
        self.settings = settings
        jwks = PyJWKClient(
            f"https://login.microsoftonline.com/{settings.tenant_id}/discovery/v2.0/keys",
            timeout=10,
            cache_jwk_set=True,
            lifespan=300,
        )
        self.key_resolver = key_resolver or (lambda token: jwks.get_signing_key_from_jwt(token).key)

    def verify(self, token: str, *, browser: bool = False) -> dict[str, Any]:
        if not isinstance(token, str) or not 1 <= len(token) <= 16384:
            raise InventoryDeniedError()
        claims: dict[str, Any] | None = None
        try:
            claims = decode(
                token,
                self.key_resolver(token),
                algorithms=["RS256"],
                audience=str(self.settings.client_id) if browser else self.settings.api_audience,
                issuer=self.settings.issuer,
                options={"require": ["exp", "iat", "nbf", "iss", "aud", "tid", "oid"]},
            )
            if claims["tid"] != str(self.settings.tenant_id) or claims.get("ver") != "2.0":
                claims = None
            else:
                UUID(claims["oid"])
        except Exception:
            claims = None
        if claims is None:
            raise InventoryDeniedError()
        return claims

    def mapped_actor(self, claims: dict[str, Any]) -> ActorContext:
        with transaction(self.database.session_factory()) as session:
            row = (
                session.execute(
                    text("""SELECT g.tenant_id,g.actor_id,u.role FROM inventory.grants g
                JOIN public.users u ON u.tenant_id=g.tenant_id AND u.id=g.actor_id
                WHERE g.entra_oid=:oid AND g.tenant_id=:tenant AND g.enabled"""),
                    {
                        "oid": UUID(claims["oid"]),
                        "tenant": self.settings.workspace_tenant_id or self.settings.tenant_id,
                    },
                )
                .mappings()
                .one_or_none()
            )
            if row is None:
                raise InventoryDeniedError()
            actor = ActorContext(
                tenant_id=row["tenant_id"], actor_id=row["actor_id"], role=Role(row["role"])
            )
            current_grant(session, actor)
            return actor

    def __call__(self, request: Request) -> ActorContext:
        headers = request.headers.getlist("authorization")
        if len(headers) != 1 or not headers[0].startswith("Bearer "):
            raise HTTPException(status_code=401)
        return self.mapped_actor(self.verify(headers[0][7:]))

    def begin_login(self) -> tuple[str, str]:
        state = secrets.token_urlsafe(32)
        nonce = secrets.token_urlsafe(32)
        verifier = secrets.token_urlsafe(48)
        challenge = (
            base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
            .decode()
            .rstrip("=")
        )
        with transaction(self.database.session_factory()) as session:
            session.execute(
                text("DELETE FROM inventory.auth_requests WHERE expires_at<clock_timestamp()")
            )
            session.execute(
                text("""INSERT INTO inventory.auth_requests
                (state_sha256,nonce_sha256,verifier,expires_at)
                VALUES(:state,:nonce,:verifier,clock_timestamp()+interval '5 minutes')"""),
                {
                    "state": hashlib.sha256(state.encode()).hexdigest(),
                    "nonce": hashlib.sha256(nonce.encode()).hexdigest(),
                    "verifier": verifier,
                },
            )
        query = urlencode(
            {
                "client_id": str(self.settings.client_id),
                "response_type": "code",
                "redirect_uri": self.settings.redirect_uri,
                "response_mode": "query",
                "scope": "openid profile",
                "state": state,
                "nonce": nonce,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
            }
        )
        return (
            f"https://login.microsoftonline.com/{self.settings.tenant_id}/oauth2/v2.0/authorize?{query}",
            state,
        )

    def finish_login(
        self,
        state: str,
        code: str,
        cookie_state: str,
        exchange: Callable[[dict[str, str]], dict[str, Any]] | None = None,
    ) -> str:
        if (
            not state
            or not code
            or len(state) > 128
            or len(code) > 16384
            or not hmac.compare_digest(state, cookie_state)
        ):
            raise InventoryDeniedError()
        with transaction(self.database.session_factory()) as session:
            row = (
                session.execute(
                    text("""DELETE FROM inventory.auth_requests WHERE state_sha256=:state
                AND expires_at>clock_timestamp() RETURNING verifier,nonce_sha256"""),
                    {"state": hashlib.sha256(state.encode()).hexdigest()},
                )
                .mappings()
                .one_or_none()
            )
        if row is None:
            raise InventoryDeniedError()
        fields = {
            "client_id": str(self.settings.client_id),
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": self.settings.redirect_uri,
            "code_verifier": row["verifier"],
        }
        tokens = (exchange or self._exchange)(fields)
        claims = self.verify(tokens.get("id_token", ""), browser=True)
        if not hmac.compare_digest(
            hashlib.sha256(str(claims.get("nonce", "")).encode()).hexdigest(), row["nonce_sha256"]
        ):
            raise InventoryDeniedError()
        actor = self.mapped_actor(claims)
        token = secrets.token_urlsafe(32)
        with transaction(self.database.session_factory()) as session:
            current_grant(session, actor)
            session.execute(
                text("""INSERT INTO inventory.sessions
                (secret_sha256,tenant_id,actor_id,expires_at,auth_mode)
                VALUES(:sha,:t,:actor,
                LEAST(to_timestamp(:exp),clock_timestamp()+interval '8 hours'),'entra')"""),
                {
                    "sha": hashlib.sha256(token.encode()).hexdigest(),
                    "t": actor.tenant_id,
                    "actor": actor.actor_id,
                    "exp": claims["exp"],
                },
            )
        return token

    def _exchange(self, fields: dict[str, str]) -> dict[str, Any]:
        from http.client import HTTPSConnection

        connection = HTTPSConnection("login.microsoftonline.com", timeout=15)
        try:
            connection.request(
                "POST",
                f"/{self.settings.tenant_id}/oauth2/v2.0/token",
                body=urlencode(fields),
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
            response = connection.getresponse()
            body = response.read(131073)
            if response.status != 200 or len(body) > 131072:
                raise InventoryDeniedError()
            result: dict[str, Any] = json.loads(body)
            return result
        finally:
            connection.close()
