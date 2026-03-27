import pytest
import sqlite3
import time
from datetime import datetime, timezone, timedelta
from server import (
    app,
    initDb,
    ensureInitialKeys,
    generateRsaPrivateKey,
    serializePrivateKeyToPem,
    deserializePrivateKeyFromPem,
    rsaPublicKeyToJwk,
    storeKeyInDb,
    getKeyFromDb,
    getAllValidKeys,
)

@pytest.fixture(autouse=True)
def setup_db(tmp_path, monkeypatch):
    """Use a temporary SQLite DB for all tests."""
    test_db = tmp_path / "test.db"
    monkeypatch.setattr("server.DB_FILENAME", str(test_db))

    initDb()
    ensureInitialKeys()
    yield


def test_generate_rsa_private_key():
    key = generateRsaPrivateKey()
    assert key.key_size == 2048
    assert key.public_key() is not None


def test_serialize_deserialize_roundtrip():
    key = generateRsaPrivateKey()
    pem = serializePrivateKeyToPem(key)
    key2 = deserializePrivateKeyFromPem(pem)
    assert key2.private_numbers() == key.private_numbers()


def test_store_and_fetch_key():
    key = generateRsaPrivateKey()
    exp = int(time.time()) + 1000
    kid = storeKeyInDb(key, exp)

    row = getKeyFromDb(expired=False)
    assert row is not None
    assert str(row["kid"]) == str(kid)


def test_get_all_valid_keys():
    keys = getAllValidKeys()
    assert len(keys) >= 1
    for row in keys:
        assert row["exp"] > int(time.time())


def test_rsa_public_key_to_jwk():
    key = generateRsaPrivateKey()
    pub = key.public_key()
    jwk = rsaPublicKeyToJwk(pub, "123")

    assert jwk["kty"] == "RSA"
    assert jwk["alg"] == "RS256"
    assert jwk["kid"] == "123"
    assert "n" in jwk and "e" in jwk


def test_auth_valid_token():
    client = app.test_client()
    res = client.post("/auth", json={"username": "alice"})
    assert res.status_code == 200
    token = res.json["token"]
    assert token.count(".") == 2  # JWT format


def test_auth_expired_token():
    client = app.test_client()
    res = client.post("/auth?expired")
    assert res.status_code == 200
    token = res.json["token"]

    # Decode header to check expiration
    import jwt
    header = jwt.get_unverified_header(token)
    payload = jwt.decode(token, options={"verify_signature": False})
    assert payload["exp"] < int(time.time())


def test_jwks_endpoint():
    client = app.test_client()
    res = client.get("/.well-known/jwks.json")
    assert res.status_code == 200
    keys = res.json["keys"]
    assert isinstance(keys, list)
    assert len(keys) >= 1
    assert "n" in keys[0]
    assert "e" in keys[0]