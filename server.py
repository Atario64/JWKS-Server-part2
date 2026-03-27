import base64
import sqlite3
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from flask import Flask, jsonify, request
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization

DB_FILENAME = str(Path(__file__).parent / "totally_not_my_privateKeys.db")
print("DB PATH:", DB_FILENAME)

app = Flask(__name__)

#Connects to the private keys and returns an object row, listed by kid
def getDbConnection():
    conn = sqlite3.connect(DB_FILENAME)
    #writes it as row["kid"]
    conn.row_factory = sqlite3.Row
    return conn

#Making the key table if it doesn't already exist
def initDb():
    conn = getDbConnection()
    try:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS keys(
                kid INTEGER PRIMARY KEY AUTOINCREMENT,
                key BLOB NOT NULL,
                exp INTEGER NOT NULL
            )
            """
        )
        #Ensuring the table is actually saved properly
        conn.commit()
    finally:
        #Close it regardless of outcome incase of connection leaks
        conn.close()

#Uses 2048 bit RSA to make a new signing key
def generateRsaPrivateKey():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)

#Convert an RSA private key into PEM bytes 
def serializePrivateKeyToPem(privateKey):
    return privateKey.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )

#Converts PEM bytes back into an RSA private key
def deserializePrivateKeyFromPem(pemBytes):
    return serialization.load_pem_private_key(pemBytes, password=None)

#Storing both the private RSA key and an expiration timestamp into the SQLite db
def storeKeyInDb(privateKey, expTs):
    pem = serializePrivateKeyToPem(privateKey)
    conn = getDbConnection()
    #Using try here to prevent issues on failure.
    try:
        cur = conn.execute(
            "INSERT INTO keys(key, exp) VALUES(?, ?)",
            (pem, expTs),
        )
        conn.commit()
        #Returning the kid of newest key for easy reference
        return cur.lastrowid
    finally:
        conn.close()

#Makes an expired and not expired key
def ensureInitialKeys():
    now = int(time.time())
    oneHour = now + 3600

    conn = getDbConnection()
    try:
        expiredCount = conn.execute(
            "SELECT COUNT(*) AS c FROM keys WHERE exp <= ?",
            (now,),
        ).fetchone()["c"]

        validCount = conn.execute(
            "SELECT COUNT(*) AS c FROM keys WHERE exp >= ?",
            (oneHour,),
        ).fetchone()["c"]
    finally:
        conn.close()

    if expiredCount == 0:
        priv = generateRsaPrivateKey()
        storeKeyInDb(priv, now - 60)

    if validCount == 0:
        priv = generateRsaPrivateKey()
        storeKeyInDb(priv, oneHour)

#Grabs either the expired key or one closest to expiring that is still valid
def getKeyFromDb(expired):
    now = int(time.time())
    conn = getDbConnection()
    try:
        if expired:
            #grabs the most recently expired key (And no others)
            row = conn.execute(
                "SELECT kid, key, exp FROM keys WHERE exp <= ? ORDER BY exp DESC LIMIT 1",
                (now,),
            ).fetchone()
        else:
            #Inverse the logic to find a valid key
            row = conn.execute(
                "SELECT kid, key, exp FROM keys WHERE exp > ? ORDER BY exp ASC LIMIT 1",
                (now,),
            ).fetchone()
    finally:
        conn.close()
    return row

#Grab every key that is still valid
def getAllValidKeys():
    now = int(time.time())
    conn = getDbConnection()
    try:
        #No limit for this one
        rows = conn.execute(
            "SELECT kid, key, exp FROM keys WHERE exp > ?",
            (now,),
        ).fetchall()
    finally:
        conn.close()
    return rows

#Makes the public key and kid into a JWK
def rsaPublicKeyToJwk(publicKey, kid):
    #Pull the modulus and exponent and convert them to bytes
    numbers = publicKey.public_numbers()
    nBytes = numbers.n.to_bytes((numbers.n.bit_length() + 7) // 8, "big")
    eBytes = numbers.e.to_bytes((numbers.e.bit_length() + 7) // 8, "big")
    
    #The construction of the JWK dictionary
    return {
        "kty": "RSA",
        "use": "sig",
        "alg": "RS256",
        "kid": kid,
        "n": base64.urlsafe_b64encode(nBytes).decode().rstrip("="),
        "e": base64.urlsafe_b64encode(eBytes).decode().rstrip("="),
    }

#Verifying the JWT with the RSA public key
def validateJwt(token):
    header = jwt.get_unverified_header(token)
    kid = header.get("kid")
    if not kid:
        raise ValueError("Missing kid")

    conn = getDbConnection()
    try:
        #Find the private key with a matching kid
        row = conn.execute("SELECT key FROM keys WHERE kid = ?", (kid,)).fetchone()
    finally:
        conn.close()

    if row is None:
        raise ValueError("Unknown kid")

    privateKey = deserializePrivateKeyFromPem(row["key"])
    publicKey = privateKey.public_key()

    pem = publicKey.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    #Verify the signature
    return jwt.decode(token, pem, algorithms=["RS256"])


@app.post("/auth")
def auth():
    authHeader = request.headers.get("Authorization")

    #Determines if the key requested for should be expired
    expired = "expired" in request.args
    row = getKeyFromDb(expired)
    #Failsafe if there somehow isn't a key
    if row is None:
        return jsonify({"error": "No key available"}), 500

    kid = str(row["kid"])
    privateKey = deserializePrivateKeyFromPem(row["key"])

    now = datetime.now(timezone.utc)
    #Set the expiration time 
    exp = now - timedelta(minutes=5) if expired else now + timedelta(minutes=5)

    body = request.get_json(silent=True) or {}
    username = body.get("username", "userABC")
    #The JWT payload
    payload = {
        "sub": username,
        "iat": int(now.timestamp()),
        "exp": int(exp.timestamp()),
    }
    #Puts everything together in a signed JWT string
    token = jwt.encode(
        payload,
        privateKey,
        algorithm="RS256",
        headers={"kid": kid},
    )

    if isinstance(token, bytes):
        token = token.decode()

    return jsonify({"token": token})


@app.get("/.well-known/jwks.json")
def jwks():
    keys = []
    #Makes the JWKS document by getting the private key, public key, and converts them into JWK format
    for row in getAllValidKeys():
        privateKey = deserializePrivateKeyFromPem(row["key"])
        publicKey = privateKey.public_key()
        keys.append(rsaPublicKeyToJwk(publicKey, str(row["kid"])))
    return jsonify({"keys": keys})

#Runs the program on port 8080
if __name__ == "__main__":
    initDb()
    ensureInitialKeys()
    app.run(host="0.0.0.0", port=8080, debug=True)
