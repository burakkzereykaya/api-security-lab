import copy
import hashlib
import hmac
import json
import time

import jwt
import pytest
from fastapi.testclient import TestClient

from app import main


@pytest.fixture
def client():
    main.NESTED_SETTINGS_DB.clear()
    main.NESTED_SETTINGS_DB.update(copy.deepcopy(main.NESTED_SETTINGS_DEFAULTS))
    with TestClient(main.app) as test_client:
        yield test_client


def test_deep_merge_can_override_nested_security_fields_but_secure_route_filters_them(client):
    payload = {
        "settings": {
            "profile": {"theme": "dark"},
            "security": {"role": "admin", "is_admin": True},
        }
    }

    vulnerable = client.patch("/api/v1/users/2/settings/vulnerable", json=payload)
    assert vulnerable.status_code == 200
    assert vulnerable.json()["settings"]["security"] == {"role": "admin", "is_admin": True}

    main.NESTED_SETTINGS_DB.clear()
    main.NESTED_SETTINGS_DB.update(copy.deepcopy(main.NESTED_SETTINGS_DEFAULTS))
    secure = client.patch("/api/v1/users/2/settings/secure", json=payload)
    assert secure.status_code == 200
    assert secure.json()["settings"]["profile"]["theme"] == "dark"
    assert secure.json()["settings"]["security"] == {"role": "user", "is_admin": False}


def test_jwt_verifier_accepts_missing_or_expired_exp_only_on_vulnerable_route(client):
    tokens = [
        jwt.encode({"sub": "burak"}, main.WEAK_SECRET, algorithm="HS256"),
        jwt.encode({"sub": "burak", "exp": int(time.time()) - 60}, main.WEAK_SECRET, algorithm="HS256"),
    ]
    for token in tokens:
        body = {"token": token}
        assert client.post("/api/v1/jwt/exp/verify/vulnerable", json=body).status_code == 200
        assert client.post("/api/v1/jwt/exp/verify/secure", json=body).status_code == 401

    valid = jwt.encode({"sub": "burak", "exp": int(time.time()) + 60}, main.WEAK_SECRET, algorithm="HS256")
    assert client.post("/api/v1/jwt/exp/verify/secure", json={"token": valid}).status_code == 200


def test_batch_bola_exposes_other_user_only_on_vulnerable_route(client):
    headers = {"X-Authorization": "Bearer 2"}
    body = {"user_ids": [1]}

    vulnerable = client.post("/api/v1/batch/users/vulnerable", json=body, headers=headers)
    assert vulnerable.status_code == 200
    assert vulnerable.json()["users"][0]["username"] == "admin"

    secure = client.post("/api/v1/batch/users/secure", json=body, headers=headers)
    assert secure.status_code == 403
    own_user = client.post(
        "/api/v1/batch/users/secure", json={"user_ids": [2]}, headers=headers
    )
    assert own_user.status_code == 200
    assert own_user.json()["users"][0]["id"] == 2


@pytest.mark.parametrize("content_type", [None, "text/plain"])
def test_content_type_is_required_only_on_secure_endpoint(client, content_type):
    headers = {"Content-Type": content_type} if content_type else {}
    raw_body = '{"message":"hello"}'

    vulnerable = client.post(
        "/api/v1/content-type/check/vulnerable", content=raw_body, headers=headers
    )
    secure = client.post(
        "/api/v1/content-type/check/secure", content=raw_body, headers=headers
    )
    assert vulnerable.status_code == 200
    assert secure.status_code == 415

    valid = client.post(
        "/api/v1/content-type/check/secure",
        content=raw_body,
        headers={"Content-Type": "application/json"},
    )
    assert valid.status_code == 200


def test_reset_endpoint_enumerates_accounts_only_when_vulnerable(client):
    known = {"email": "burak@keensafe.local"}
    unknown = {"email": "missing@keensafe.local"}

    vulnerable_known = client.post("/api/v1/auth/reset/request/vulnerable", json=known)
    vulnerable_unknown = client.post("/api/v1/auth/reset/request/vulnerable", json=unknown)
    assert vulnerable_known.status_code == 200
    assert vulnerable_unknown.status_code == 404
    assert vulnerable_known.json()["message"] != vulnerable_unknown.json()["detail"]

    secure_known = client.post("/api/v1/auth/reset/request/secure", json=known)
    secure_unknown = client.post("/api/v1/auth/reset/request/secure", json=unknown)
    assert secure_known.status_code == secure_unknown.status_code == 200
    assert secure_known.json() == secure_unknown.json()


def test_webhook_hmac_is_missing_on_vulnerable_and_required_on_secure_route(client):
    raw_body = json.dumps({"event": "invoice.paid"}, separators=(",", ":")).encode()
    vulnerable = client.post(
        "/api/v1/webhooks/events/vulnerable",
        content=raw_body,
        headers={"Content-Type": "application/json"},
    )
    unsigned_secure = client.post(
        "/api/v1/webhooks/events/secure",
        content=raw_body,
        headers={"Content-Type": "application/json"},
    )
    assert vulnerable.status_code == 200
    assert unsigned_secure.status_code == 401

    digest = hmac.new(
        main.WEBHOOK_HMAC_SECRET.encode(), raw_body, hashlib.sha256
    ).hexdigest()
    signed_secure = client.post(
        "/api/v1/webhooks/events/secure",
        content=raw_body,
        headers={
            "Content-Type": "application/json",
            "X-Webhook-Signature": f"sha256={digest}",
        },
    )
    assert signed_secure.status_code == 200
