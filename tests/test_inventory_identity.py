"""Entra JWT verification uses real signatures and an offline injected public key."""

from datetime import UTC, datetime, timedelta
from typing import Any, cast
from uuid import uuid4

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from evidenceguard_api.database import AppDatabase
from evidenceguard_api.inventory_identity import EntraIdentity, EntraSettings
from evidenceguard_domain.inventory import InventoryDeniedError


@pytest.fixture(scope="module")
def signing_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture
def identity(signing_key: rsa.RSAPrivateKey) -> EntraIdentity:
    return EntraIdentity(
        cast(AppDatabase, None),
        EntraSettings(tenant_id=uuid4(), client_id=uuid4(), api_audience="api://inventory"),
        key_resolver=lambda _token: signing_key.public_key(),
    )


def claims_for(identity: EntraIdentity) -> dict[str, Any]:
    now = datetime.now(UTC)
    return {
        "iss": identity.settings.issuer,
        "aud": identity.settings.api_audience,
        "tid": str(identity.settings.tenant_id),
        "oid": str(uuid4()),
        "ver": "2.0",
        "iat": now - timedelta(seconds=5),
        "nbf": now - timedelta(seconds=5),
        "exp": now + timedelta(minutes=5),
    }


def test_signed_api_and_browser_tokens_have_distinct_audiences(
    identity: EntraIdentity, signing_key: rsa.RSAPrivateKey
) -> None:
    claims = claims_for(identity)
    token = jwt.encode(claims, signing_key, algorithm="RS256")
    assert identity.verify(token)["oid"] == claims["oid"]
    with pytest.raises(InventoryDeniedError):
        identity.verify(token, browser=True)
    claims["aud"] = str(identity.settings.client_id)
    browser_token = jwt.encode(claims, signing_key, algorithm="RS256")
    assert identity.verify(browser_token, browser=True)["tid"] == claims["tid"]
    with pytest.raises(InventoryDeniedError):
        identity.verify(browser_token)


@pytest.mark.parametrize("missing", ["iss", "aud", "tid", "oid", "iat", "nbf", "exp"])
def test_required_claims_fail_closed(
    identity: EntraIdentity, signing_key: rsa.RSAPrivateKey, missing: str
) -> None:
    claims = claims_for(identity)
    del claims[missing]
    with pytest.raises(InventoryDeniedError, match=r"^inventory_access_denied$"):
        identity.verify(jwt.encode(claims, signing_key, algorithm="RS256"))


@pytest.mark.parametrize(
    "update",
    [
        {"iss": "https://issuer.invalid/v2.0"},
        {"aud": "api://other"},
        {"tid": str(uuid4())},
        {"oid": "invalid-object-id"},
        {"ver": "1.0"},
        {"exp": datetime.now(UTC) - timedelta(minutes=1)},
        {"nbf": datetime.now(UTC) + timedelta(hours=1)},
        {"iat": datetime.now(UTC) + timedelta(hours=1)},
    ],
)
def test_invalid_identity_or_time_claims_fail_closed(
    identity: EntraIdentity, signing_key: rsa.RSAPrivateKey, update: dict[str, Any]
) -> None:
    with pytest.raises(InventoryDeniedError):
        identity.verify(
            jwt.encode(dict(claims_for(identity), **update), signing_key, algorithm="RS256")
        )


def test_bad_signatures_algorithms_and_resolver_failure_fail_closed(
    identity: EntraIdentity, signing_key: rsa.RSAPrivateKey
) -> None:
    other_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    tokens = [
        jwt.encode(claims_for(identity), other_key, algorithm="RS256"),
        jwt.encode(
            claims_for(identity), "synthetic-test-key-never-a-credential", algorithm="HS256"
        ),
        "malformed",
        "x" * 16385,
        "",
    ]
    for token in tokens:
        with pytest.raises(InventoryDeniedError):
            identity.verify(token)

    def unavailable(_token: str) -> Any:
        raise RuntimeError("offline_key_resolver")

    identity.key_resolver = unavailable
    with pytest.raises(InventoryDeniedError):
        identity.verify(jwt.encode(claims_for(identity), signing_key, algorithm="RS256"))
