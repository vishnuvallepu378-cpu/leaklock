import base64
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import sqlite3
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from dotenv import load_dotenv
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from .db import get_db

load_dotenv()

GENESIS_HASH = "0" * 64
EMAIL_RE = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")
GOOGLE_CLIENT_ID_RE = re.compile(r"^\d+-[a-zA-Z0-9_-]+\.apps\.googleusercontent\.com$")

app = FastAPI(title="Leak Lock Python API")


@app.exception_handler(HTTPException)
async def http_exception_handler(request: Request, exc: HTTPException):
    message = exc.detail if isinstance(exc.detail, str) else str(exc.detail)
    return JSONResponse(status_code=exc.status_code, content={"error": message})


@app.middleware("http")
async def decode_encoded_payload(request: Request, call_next):
    if request.method in {"POST", "PATCH", "PUT"}:
        content_type = request.headers.get("content-type", "")
        if "application/json" in content_type:
            try:
                body = await request.json()
                if isinstance(body, dict) and isinstance(body.get("encodedPayload"), str):
                    decoded = base64.b64decode(body["encodedPayload"], validate=True).decode("utf-8")
                    body = json.loads(decoded)
                    request._body = json.dumps(body).encode("utf-8")
            except Exception:
                return JSONResponse(
                    status_code=400,
                    content={"error": "Malformed encoded request payload."},
                )
    response = await call_next(request)
    response.headers["Cache-Control"] = "no-store"
    return response


def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    derived = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt.encode("utf-8"),
        n=16384,
        r=8,
        p=1,
        dklen=64,
    ).hex()
    return f"scrypt${salt}${derived}"


def verify_password(password: str, stored_hash: str | None) -> bool:
    if not stored_hash or not stored_hash.startswith("scrypt$"):
        return False
    parts = stored_hash.split("$")
    if len(parts) != 3:
        return False
    _, salt, hex_digest = parts
    try:
        derived = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt.encode("utf-8"),
            n=16384,
            r=8,
            p=1,
            dklen=64,
        )
        stored = bytes.fromhex(hex_digest)
        return hmac.compare_digest(derived, stored)
    except Exception:
        return False


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


_runtime_audit_key: bytes | None = None


def audit_key() -> bytes:
    global _runtime_audit_key
    configured = os.getenv("AUDIT_ENCRYPTION_KEY", "").strip()
    if configured:
        return hashlib.sha256(configured.encode("utf-8")).digest()
    if _runtime_audit_key is None:
        _runtime_audit_key = secrets.token_bytes(32)
    return _runtime_audit_key


def encrypt_audit_payload(payload: dict[str, Any]) -> str:
    iv = secrets.token_bytes(12)
    ciphertext = AESGCM(audit_key()).encrypt(
        iv, json.dumps(payload, separators=(",", ":")).encode("utf-8"), None
    )
    return f"aes256gcm${iv.hex()}${ciphertext[-16:].hex()}${ciphertext[:-16].hex()}"


def decrypt_audit_payload(envelope: str) -> dict[str, Any] | None:
    parts = envelope.split("$")
    if len(parts) != 4 or parts[0] != "aes256gcm":
        return None
    try:
        iv = bytes.fromhex(parts[1])
        tag = bytes.fromhex(parts[2])
        ciphertext = bytes.fromhex(parts[3])
        plaintext = AESGCM(audit_key()).decrypt(iv, ciphertext + tag, None)
        return json.loads(plaintext.decode("utf-8"))
    except Exception:
        return None


def append_audit_log(
    db: sqlite3.Connection,
    user_id: int | None,
    action: str,
    details: dict[str, Any],
    query_id: int | None = None,
) -> dict[str, Any]:
    latest = db.execute(
        "SELECT current_hash FROM audit_logs ORDER BY id DESC LIMIT 1"
    ).fetchone()
    previous_hash = latest["current_hash"] if latest else GENESIS_HASH
    timestamp = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    encrypted = encrypt_audit_payload(details)
    canonical = json.dumps(
        [previous_hash, user_id, query_id, action, encrypted, timestamp],
        separators=(",", ":"),
    )
    current_hash = sha256_hex(canonical)
    cursor = db.execute(
        """
        INSERT INTO audit_logs
        (user_id, query_id, action, encrypted_payload, timestamp, previous_hash, current_hash)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (user_id, query_id, action, encrypted, timestamp, previous_hash, current_hash),
    )
    db.commit()
    return {
        "id": cursor.lastrowid,
        "previousHash": previous_hash,
        "currentHash": current_hash,
        "timestamp": timestamp,
    }


def verify_audit_hash_chain(db: sqlite3.Connection) -> dict[str, Any]:
    rows = db.execute(
        """
        SELECT id, user_id, query_id, action, encrypted_payload, timestamp,
               previous_hash, current_hash
        FROM audit_logs ORDER BY id ASC
        """
    ).fetchall()
    expected_prev = GENESIS_HASH
    verified = 0
    for row in rows:
        if row["previous_hash"] != expected_prev:
            return {
                "valid": False,
                "totalRecords": len(rows),
                "verifiedRecords": verified,
                "brokenLogId": row["id"],
                "failureReason": f"Previous hash mismatch at audit record #{row['id']}.",
                "checkedAt": datetime.now(timezone.utc).isoformat(),
            }
        canonical = json.dumps(
            [
                row["previous_hash"],
                row["user_id"],
                row["query_id"],
                row["action"],
                row["encrypted_payload"],
                row["timestamp"],
            ],
            separators=(",", ":"),
        )
        if row["current_hash"] != sha256_hex(canonical):
            return {
                "valid": False,
                "totalRecords": len(rows),
                "verifiedRecords": verified,
                "brokenLogId": row["id"],
                "failureReason": f"SHA-256 digest mismatch detected at audit record #{row['id']}.",
                "checkedAt": datetime.now(timezone.utc).isoformat(),
            }
        expected_prev = row["current_hash"]
        verified += 1
    return {
        "valid": True,
        "totalRecords": len(rows),
        "verifiedRecords": verified,
        "brokenLogId": None,
        "failureReason": None,
        "checkedAt": datetime.now(timezone.utc).isoformat(),
    }


def sanitized_audit_logs(db: sqlite3.Connection, limit: int = 100) -> list[dict[str, Any]]:
    rows = db.execute(
        """
        SELECT a.id, a.user_id, u.email AS user_email, u.full_name AS user_name,
               a.query_id, a.action, a.encrypted_payload, a.timestamp,
               a.previous_hash, a.current_hash
        FROM audit_logs a
        LEFT JOIN users u ON u.id = a.user_id
        ORDER BY a.id DESC LIMIT ?
        """,
        (limit,),
    ).fetchall()
    output = []
    for row in rows:
        decrypted = decrypt_audit_payload(row["encrypted_payload"])
        envelope_parts = row["encrypted_payload"].split("$")
        preview = (
            f"aes256gcm:{envelope_parts[1][:10]}…:{envelope_parts[3][:12]}…"
            if len(envelope_parts) == 4
            else "encrypted-envelope"
        )
        summary = {}
        if decrypted:
            summary = {
                key: value
                for key, value in decrypted.items()
                if not re.search(r"pass|secret|token|result|noisy", key, re.I)
            }
        output.append(
            {
                "id": row["id"],
                "userId": row["user_id"],
                "userEmail": row["user_email"],
                "userName": row["user_name"],
                "queryId": row["query_id"],
                "action": row["action"],
                "timestamp": row["timestamp"],
                "previousHash": row["previous_hash"],
                "currentHash": row["current_hash"],
                "encryptedEnvelopePreview": preview,
                "summary": summary,
            }
        )
    return output


class AuthenticatedUser(dict):
    pass


def client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def require_auth(request: Request) -> dict[str, Any]:
    header = request.headers.get("authorization", "")
    if not header.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Authentication required. Sign in to continue.")
    raw_token = header[len("Bearer ") :].strip()
    if not raw_token:
        raise HTTPException(status_code=401, detail="Invalid authorization token.")

    db = get_db()
    token_hash = sha256_hex(raw_token)
    row = db.execute(
        """
        SELECT s.id AS session_id, s.expires_at, s.revoked_at,
               u.id AS user_id, u.email, u.full_name, u.is_active,
               r.name AS role_name
        FROM user_sessions s
        INNER JOIN users u ON u.id = s.user_id
        INNER JOIN roles r ON r.id = u.role_id
        WHERE s.token_hash = ?
        """,
        (token_hash,),
    ).fetchone()
    if not row:
        raise HTTPException(status_code=401, detail="Session not recognized. Please sign in again.")
    if row["revoked_at"]:
        raise HTTPException(status_code=401, detail="Session has been revoked. Please sign in again.")
    expires = datetime.fromisoformat(row["expires_at"].replace("Z", "+00:00"))
    if expires.tzinfo is None:
        expires = expires.replace(tzinfo=timezone.utc)
    if expires <= datetime.now(timezone.utc):
        db.execute(
            "UPDATE user_sessions SET revoked_at = datetime('now') WHERE id = ?",
            (row["session_id"],),
        )
        db.commit()
        raise HTTPException(status_code=401, detail="Session expired. Please sign in again.")
    if not row["is_active"]:
        raise HTTPException(status_code=403, detail="Account has been deactivated by an administrator.")
    return {
        "id": row["user_id"],
        "email": row["email"],
        "fullName": row["full_name"],
        "role": row["role_name"],
        "sessionId": row["session_id"],
    }


def require_admin(auth: dict[str, Any] = Depends(require_auth)) -> dict[str, Any]:
    if auth["role"] != "Admin":
        raise HTTPException(status_code=403, detail="Administrator privileges required for this action.")
    return auth


@app.get("/api/health")
def health():
    return {"status": "ok", "service": "Leak Lock"}


def format_user(db: sqlite3.Connection, user_id: int) -> dict[str, Any] | None:
    row = db.execute(
        """
        SELECT u.id, u.full_name, u.email, u.auth_provider, u.is_active,
               u.email_verified, u.avatar_url, u.created_at, r.name AS role_name
        FROM users u INNER JOIN roles r ON r.id = u.role_id WHERE u.id = ?
        """,
        (user_id,),
    ).fetchone()
    if not row:
        return None
    return {
        "id": row["id"],
        "fullName": row["full_name"],
        "email": row["email"],
        "role": row["role_name"],
        "authProvider": row["auth_provider"],
        "isActive": bool(row["is_active"]),
        "emailVerified": bool(row["email_verified"]),
        "avatarUrl": row["avatar_url"],
        "createdAt": row["created_at"],
    }


def create_session(
    db: sqlite3.Connection,
    user_id: int,
    remember_me: bool,
    ip: str,
    user_agent: str,
) -> dict[str, Any]:
    raw_token = secrets.token_hex(32)
    token_hash = sha256_hex(raw_token)
    ttl = timedelta(days=30 if remember_me else 0)
    if not remember_me:
        ttl = timedelta(hours=12)
    expires_at = (datetime.now(timezone.utc) + ttl).isoformat().replace("+00:00", "Z")
    db.execute(
        """
        INSERT INTO user_sessions
        (user_id, token_hash, remember_me, ip_address, user_agent, expires_at)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (user_id, token_hash, 1 if remember_me else 0, ip, user_agent[:200], expires_at),
    )
    db.commit()
    return {"token": raw_token, "expiresAt": expires_at}


def google_config() -> tuple[str | None, bool]:
    raw = os.getenv("GOOGLE_CLIENT_ID", "").strip().strip("\"'")
    if not raw:
        return None, False
    if not GOOGLE_CLIENT_ID_RE.match(raw):
        return None, True
    return raw, False


def verify_server_admin_passcode(db: sqlite3.Connection, passcode: Any) -> dict[str, Any]:
    configured_env = os.getenv("LEAKLOCK_ADMIN_PASSCODE", "").strip()
    row = db.execute(
        "SELECT setting_value FROM system_settings WHERE setting_key = 'admin_setup_passcode_hash'"
    ).fetchone()
    if row and row["setting_value"]:
        if not isinstance(passcode, str) or not verify_password(passcode.strip(), row["setting_value"]):
            return {"configured": True, "valid": False, "error": "Invalid Server Admin Passcode."}
        return {"configured": True, "valid": True}
    if configured_env:
        if not isinstance(passcode, str):
            return {"configured": True, "valid": False, "error": "Server Admin Passcode is required."}
        if not hmac.compare_digest(passcode.strip(), configured_env):
            return {"configured": True, "valid": False, "error": "Invalid Server Admin Passcode."}
        return {"configured": True, "valid": True}
    return {"configured": False, "valid": False}


@app.get("/api/auth/config")
def auth_config():
    db = get_db()
    admin_count = db.execute(
        """
        SELECT COUNT(*) AS cnt FROM users u
        INNER JOIN roles r ON r.id = u.role_id WHERE r.name = 'Admin'
        """
    ).fetchone()["cnt"]
    google_client_id, invalid = google_config()
    db_passcode = db.execute(
        "SELECT setting_value FROM system_settings WHERE setting_key = 'admin_setup_passcode_hash'"
    ).fetchone()
    return {
        "googleClientId": google_client_id,
        "googleClientIdInvalid": invalid,
        "hasAdminAccount": admin_count > 0,
        "adminPasscodeConfigured": bool(
            (db_passcode and db_passcode["setting_value"])
            or os.getenv("LEAKLOCK_ADMIN_PASSCODE", "").strip()
        ),
    }


@app.post("/api/auth/register", status_code=201)
async def register(request: Request):
    body = await request.json()
    full_name = body.get("fullName")
    email = body.get("email")
    password = body.get("password")
    if not isinstance(full_name, str) or not 2 <= len(full_name.strip()) <= 100:
        raise HTTPException(status_code=400, detail="Full name must be between 2 and 100 characters.")
    if not isinstance(email, str) or not EMAIL_RE.match(email.strip().lower()):
        raise HTTPException(status_code=400, detail="Enter a valid email address.")
    if not isinstance(password, str) or len(password) < 8:
        raise HTTPException(status_code=400, detail="Password must be at least 8 characters long.")
    if not re.search(r"[A-Z]", password) or not re.search(r"[a-z]", password) or not re.search(r"[0-9]", password):
        raise HTTPException(status_code=400, detail="Password must contain uppercase, lowercase, and numeric characters.")
    if not body.get("acceptTerms"):
        raise HTTPException(status_code=400, detail="You must accept the Privacy Policy and Terms of Use.")

    db = get_db()
    normalized_email = email.strip().lower()
    if db.execute("SELECT id FROM users WHERE email = ?", (normalized_email,)).fetchone():
        raise HTTPException(status_code=409, detail="An account with this email already exists.")
    role = db.execute("SELECT id FROM roles WHERE name = 'User'").fetchone()
    verification_token = secrets.token_hex(16)
    cursor = db.execute(
        """
        INSERT INTO users
        (full_name, email, password_hash, role_id, auth_provider, is_active, email_verified, verification_token)
        VALUES (?, ?, ?, ?, 'local', 1, 0, ?)
        """,
        (full_name.strip(), normalized_email, hash_password(password), role["id"], verification_token),
    )
    user_id = cursor.lastrowid
    db.execute(
        """
        INSERT INTO privacy_budgets (user_id, total_epsilon, used_epsilon, max_query_epsilon)
        VALUES (?, 5.0, 0.0, 1.0)
        """,
        (user_id,),
    )
    db.commit()
    append_audit_log(
        db,
        user_id,
        "USER_REGISTERED",
        {"outcome": "Created", "email": normalized_email, "role": "User", "ip": client_ip(request)},
    )
    session = create_session(db, user_id, False, client_ip(request), request.headers.get("user-agent", ""))
    return {
        "message": "Account registered. Please verify your email using the verification code.",
        "token": session["token"],
        "expiresAt": session["expiresAt"],
        "verificationToken": verification_token,
        "user": format_user(db, user_id),
    }


@app.post("/api/auth/verify-email")
async def verify_email(request: Request):
    body = await request.json()
    email = body.get("email")
    token = body.get("token")
    if not isinstance(email, str) or not isinstance(token, str) or not token.strip():
        raise HTTPException(status_code=400, detail="Email and verification token are required.")
    db = get_db()
    user = db.execute(
        "SELECT id, verification_token, email_verified FROM users WHERE email = ?",
        (email.strip().lower(),),
    ).fetchone()
    if not user:
        raise HTTPException(status_code=404, detail="Account not found.")
    if user["email_verified"]:
        return {"message": "Email address is already verified.", "emailVerified": True}
    if not user["verification_token"] or user["verification_token"] != token.strip():
        raise HTTPException(status_code=400, detail="Invalid email verification token.")
    db.execute(
        "UPDATE users SET email_verified = 1, verification_token = NULL, updated_at = datetime('now') WHERE id = ?",
        (user["id"],),
    )
    db.commit()
    append_audit_log(
        db,
        user["id"],
        "EMAIL_VERIFIED",
        {"outcome": "Verified", "ip": client_ip(request)},
    )
    return {"message": "Email address verified successfully.", "emailVerified": True}


@app.post("/api/auth/login")
async def login(request: Request):
    body = await request.json()
    email = body.get("email")
    password = body.get("password")
    if not isinstance(email, str) or not isinstance(password, str):
        raise HTTPException(status_code=400, detail="Email and password are required.")
    db = get_db()
    normalized_email = email.strip().lower()
    user = db.execute(
        "SELECT id, password_hash, is_active, auth_provider FROM users WHERE email = ?",
        (normalized_email,),
    ).fetchone()
    if not user or not verify_password(password, user["password_hash"]):
        raise HTTPException(status_code=401, detail="Invalid email address or password.")
    if not user["is_active"]:
        raise HTTPException(status_code=403, detail="Your account has been deactivated. Contact an administrator.")
    session = create_session(
        db,
        user["id"],
        bool(body.get("rememberMe")),
        client_ip(request),
        request.headers.get("user-agent", ""),
    )
    append_audit_log(
        db,
        user["id"],
        "USER_LOGIN",
        {"outcome": "Success", "provider": "local", "ip": client_ip(request)},
    )
    return {"token": session["token"], "expiresAt": session["expiresAt"], "user": format_user(db, user["id"])}


async def claim_admin(request: Request):
    body = await request.json()
    db = get_db()
    existing_admin = db.execute(
        """
        SELECT COUNT(*) AS cnt FROM users u
        INNER JOIN roles r ON r.id = u.role_id WHERE r.name = 'Admin'
        """
    ).fetchone()["cnt"]
    passcode_check = verify_server_admin_passcode(db, body.get("passcode"))
    if passcode_check["configured"]:
        if not passcode_check["valid"]:
            raise HTTPException(status_code=401, detail=passcode_check["error"])
    elif existing_admin > 0:
        raise HTTPException(
            status_code=409,
            detail="An Administrator account is already claimed. Ask an existing Admin to assign your role or configure LEAKLOCK_ADMIN_PASSCODE.",
        )

    full_name = body.get("fullName")
    email = body.get("email")
    password = body.get("password")
    if not isinstance(full_name, str) or len(full_name.strip()) < 2:
        raise HTTPException(status_code=400, detail="Administrator full name is required.")
    if not isinstance(email, str) or not EMAIL_RE.match(email.strip().lower()):
        raise HTTPException(status_code=400, detail="Valid email address is required.")
    if not isinstance(password, str) or len(password) < 8:
        raise HTTPException(status_code=400, detail="Password must be at least 8 characters.")

    normalized_email = email.strip().lower()
    admin_role = db.execute("SELECT id FROM roles WHERE name = 'Admin'").fetchone()
    password_hash = hash_password(password)
    existing_user = db.execute("SELECT id FROM users WHERE email = ?", (normalized_email,)).fetchone()
    if existing_user:
        db.execute(
            """
            UPDATE users SET full_name = ?, password_hash = ?, role_id = ?, email_verified = 1,
            is_active = 1, updated_at = datetime('now') WHERE id = ?
            """,
            (full_name.strip(), password_hash, admin_role["id"], existing_user["id"]),
        )
        admin_id = existing_user["id"]
    else:
        cursor = db.execute(
            """
            INSERT INTO users
            (full_name, email, password_hash, role_id, auth_provider, is_active, email_verified)
            VALUES (?, ?, ?, ?, 'local', 1, 1)
            """,
            (full_name.strip(), normalized_email, password_hash, admin_role["id"]),
        )
        admin_id = cursor.lastrowid
        db.execute(
            """
            INSERT OR IGNORE INTO privacy_budgets
            (user_id, total_epsilon, used_epsilon, max_query_epsilon)
            VALUES (?, 5.0, 0.0, 1.0)
            """,
            (admin_id,),
        )
    db.commit()
    append_audit_log(
        db,
        admin_id,
        "ADMIN_BOOTSTRAP_CLAIMED",
        {"outcome": "Success", "email": normalized_email, "ip": client_ip(request)},
    )
    session = create_session(db, admin_id, False, client_ip(request), request.headers.get("user-agent", ""))
    return {
        "token": session["token"],
        "expiresAt": session["expiresAt"],
        "user": format_user(db, admin_id),
    }


@app.post("/api/auth/claim-admin", status_code=201)
async def claim_admin_route(request: Request):
    return await claim_admin(request)


@app.post("/api/auth/bootstrap", status_code=201)
async def bootstrap_route(request: Request):
    return await claim_admin(request)


@app.post("/api/auth/google")
async def google_login(request: Request):
    body = await request.json()
    client_id, invalid = google_config()
    if not client_id:
        message = (
            "Configured GOOGLE_CLIENT_ID is invalid. Set GOOGLE_CLIENT_ID to a Web OAuth 2.0 Client ID ending in .apps.googleusercontent.com."
            if invalid
            else "Google OAuth 2.0 is not configured on this server (missing GOOGLE_CLIENT_ID)."
        )
        raise HTTPException(status_code=503, detail=message)
    id_token = body.get("idToken")
    if not isinstance(id_token, str) or not id_token.strip():
        raise HTTPException(status_code=400, detail="Missing Google ID token.")
    try:
        async with httpx.AsyncClient(timeout=10) as client:
            response = await client.get(
                "https://oauth2.googleapis.com/tokeninfo",
                params={"id_token": id_token.strip()},
            )
        if response.status_code != 200:
            raise HTTPException(status_code=401, detail="Google ID token verification failed.")
        payload = response.json()
        if (
            payload.get("aud") != client_id
            or not payload.get("sub")
            or not payload.get("email")
            or str(payload.get("email_verified")).lower() != "true"
        ):
            raise HTTPException(status_code=401, detail="Google token audience or email verification failed.")
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(status_code=502, detail="Unable to verify Google token with identity provider.")

    db = get_db()
    normalized_email = payload["email"].lower()
    existing = db.execute(
        "SELECT id, is_active FROM users WHERE google_sub = ? OR email = ?",
        (payload["sub"], normalized_email),
    ).fetchone()
    if existing:
        if not existing["is_active"]:
            raise HTTPException(status_code=403, detail="Account deactivated by administrator.")
        db.execute(
            "UPDATE users SET google_sub = ?, email_verified = 1, updated_at = datetime('now') WHERE id = ?",
            (payload["sub"], existing["id"]),
        )
        user_id = existing["id"]
    else:
        role = db.execute("SELECT id FROM roles WHERE name = 'User'").fetchone()
        cursor = db.execute(
            """
            INSERT INTO users
            (full_name, email, password_hash, role_id, auth_provider, google_sub, is_active, email_verified)
            VALUES (?, ?, NULL, ?, 'google', ?, 1, 1)
            """,
            (
                payload.get("name") or normalized_email.split("@")[0],
                normalized_email,
                role["id"],
                payload["sub"],
            ),
        )
        user_id = cursor.lastrowid
        db.execute(
            """
            INSERT INTO privacy_budgets (user_id, total_epsilon, used_epsilon, max_query_epsilon)
            VALUES (?, 5.0, 0.0, 1.0)
            """,
            (user_id,),
        )
    db.commit()
    append_audit_log(
        db,
        user_id,
        "GOOGLE_OAUTH_LOGIN",
        {"outcome": "Success", "email": normalized_email, "ip": client_ip(request)},
    )
    session = create_session(db, user_id, False, client_ip(request), request.headers.get("user-agent", ""))
    return {"token": session["token"], "expiresAt": session["expiresAt"], "user": format_user(db, user_id)}


@app.post("/api/auth/forgot-password")
def forgot_password():
    raise HTTPException(
        status_code=403,
        detail="Self-service passcode resets are disabled. Only an Administrator can change or reset account passcodes.",
    )


@app.post("/api/auth/reset-password")
def reset_password():
    raise HTTPException(
        status_code=403,
        detail="Self-service passcode resets are disabled. Only an Administrator can change or reset account passcodes.",
    )


@app.post("/api/auth/request-passcode-reset")
async def request_passcode_reset(request: Request):
    body = await request.json()
    email = body.get("email")
    if not isinstance(email, str) or not EMAIL_RE.match(email.strip().lower()):
        raise HTTPException(status_code=400, detail="Enter a valid account email address.")
    db = get_db()
    normalized_email = email.strip().lower()
    user = db.execute(
        "SELECT id, is_active FROM users WHERE email = ?", (normalized_email,)
    ).fetchone()
    if user and user["is_active"]:
        existing = db.execute(
            """
            SELECT id FROM passcode_reset_requests
            WHERE user_id = ? AND status = 'Pending'
            AND created_at >= datetime('now', '-10 minutes')
            """,
            (user["id"],),
        ).fetchone()
        if not existing:
            reason = body.get("reason")
            clean_reason = str(reason).strip()[:200] if isinstance(reason, str) else ""
            db.execute(
                "INSERT INTO passcode_reset_requests (user_id, reason, status) VALUES (?, ?, 'Pending')",
                (user["id"], clean_reason or None),
            )
            db.commit()
            append_audit_log(
                db,
                user["id"],
                "PASSCODE_RESET_REQUESTED",
                {"outcome": "PendingAdminReview", "email": normalized_email, "ip": client_ip(request)},
            )
    return {
        "ok": True,
        "message": "Passcode reset request submitted. If an active account matches that email, an Administrator can now update your passcode from the Admin Console.",
    }


@app.post("/api/auth/admin-recover-passcode")
async def admin_recover_passcode(request: Request):
    body = await request.json()
    email = body.get("email")
    passcode = body.get("passcode")
    new_password = body.get("newPassword")
    if not isinstance(email, str) or not EMAIL_RE.match(email.strip().lower()):
        raise HTTPException(status_code=400, detail="Enter a valid account email address.")
    if not isinstance(new_password, str) or len(new_password) < 8:
        raise HTTPException(status_code=400, detail="New passcode must be at least 8 characters long.")
    if not re.search(r"[A-Z]", new_password) or not re.search(r"[a-z]", new_password) or not re.search(r"[0-9]", new_password):
        raise HTTPException(status_code=400, detail="New passcode must contain uppercase, lowercase, and numeric characters.")
    db = get_db()
    check = verify_server_admin_passcode(db, passcode)
    if not check["configured"] or not check["valid"]:
        raise HTTPException(
            status_code=401,
            detail=check["error"] if check["configured"] else "Server Admin Passcode is not configured on this server.",
        )
    normalized_email = email.strip().lower()
    target = db.execute(
        """
        SELECT u.id, u.is_active, r.name AS role
        FROM users u INNER JOIN roles r ON r.id = u.role_id WHERE u.email = ?
        """,
        (normalized_email,),
    ).fetchone()
    if not target or not target["is_active"]:
        raise HTTPException(status_code=404, detail="No active account found for that email address.")
    db.execute(
        "UPDATE users SET password_hash = ?, updated_at = datetime('now') WHERE id = ?",
        (hash_password(new_password), target["id"]),
    )
    db.execute(
        "UPDATE user_sessions SET revoked_at = datetime('now') WHERE user_id = ? AND revoked_at IS NULL",
        (target["id"],),
    )
    db.execute(
        """
        UPDATE passcode_reset_requests SET status = 'Resolved', resolved_by = ?, resolved_at = datetime('now')
        WHERE user_id = ? AND status = 'Pending'
        """,
        (target["id"], target["id"]),
    )
    db.commit()
    append_audit_log(
        db,
        target["id"],
        "ADMIN_PASSCODE_RECOVERED" if target["role"] == "Admin" else "USER_PASSCODE_RESET_WITH_ADMIN_PASSCODE",
        {"outcome": "Success", "email": normalized_email, "role": target["role"], "ip": client_ip(request)},
    )
    return {
        "ok": True,
        "role": target["role"],
        "message": f"{'Administrator' if target['role'] == 'Admin' else 'User'} passcode updated. Sign in with your new passcode.",
    }


@app.get("/api/auth/me")
def auth_me(auth: dict[str, Any] = Depends(require_auth)):
    db = get_db()
    sessions = db.execute(
        """
        SELECT id, remember_me, ip_address, user_agent, expires_at, created_at
        FROM user_sessions WHERE user_id = ? AND revoked_at IS NULL
        ORDER BY id DESC LIMIT 10
        """,
        (auth["id"],),
    ).fetchall()
    return {"user": format_user(db, auth["id"]), "activeSessions": [dict(row) for row in sessions]}


@app.post("/api/auth/change-password")
async def change_password(request: Request, auth: dict[str, Any] = Depends(require_auth)):
    db = get_db()
    if auth["role"] != "Admin":
        append_audit_log(db, auth["id"], "UNAUTHORIZED_PASSCODE_CHANGE_ATTEMPT", {"outcome": "Blocked", "ip": client_ip(request)})
        raise HTTPException(status_code=403, detail="Only an Administrator can change account passcodes.")
    body = await request.json()
    current_password = body.get("currentPassword")
    new_password = body.get("newPassword")
    if not isinstance(new_password, str) or len(new_password) < 8:
        raise HTTPException(status_code=400, detail="New passcode must be at least 8 characters long.")
    if not re.search(r"[A-Z]", new_password) or not re.search(r"[a-z]", new_password) or not re.search(r"[0-9]", new_password):
        raise HTTPException(status_code=400, detail="New passcode must contain uppercase, lowercase, and numeric characters.")
    user = db.execute("SELECT password_hash FROM users WHERE id = ?", (auth["id"],)).fetchone()
    if user["password_hash"] and not verify_password(str(current_password or ""), user["password_hash"]):
        raise HTTPException(status_code=401, detail="Current passcode is incorrect.")
    db.execute(
        "UPDATE users SET password_hash = ?, updated_at = datetime('now') WHERE id = ?",
        (hash_password(new_password), auth["id"]),
    )
    db.commit()
    append_audit_log(db, auth["id"], "ADMIN_PASSCODE_CHANGED", {"outcome": "Success", "ip": client_ip(request)})
    return {"message": "Administrator passcode updated successfully."}


@app.patch("/api/auth/profile")
async def update_profile(request: Request, auth: dict[str, Any] = Depends(require_auth)):
    body = await request.json()
    db = get_db()
    current = db.execute(
        "SELECT full_name, avatar_url FROM users WHERE id = ?", (auth["id"],)
    ).fetchone()
    next_name = current["full_name"]
    if "fullName" in body:
        if not isinstance(body["fullName"], str) or not 2 <= len(body["fullName"].strip()) <= 100:
            raise HTTPException(status_code=400, detail="Full name must be between 2 and 100 characters.")
        next_name = body["fullName"].strip()
    next_avatar = current["avatar_url"]
    if "avatarUrl" in body:
        avatar = body["avatarUrl"]
        if avatar is None or avatar == "":
            next_avatar = ""
        elif isinstance(avatar, str):
            avatar = avatar.strip()
            if avatar == "":
                next_avatar = ""
            elif re.match(r"^data:image/(png|jpeg|jpg|webp);base64,[A-Za-z0-9+/=]+$", avatar) and len(avatar) <= 600_000:
                next_avatar = avatar
            else:
                raise HTTPException(status_code=400, detail="Profile photo must be a PNG, JPEG, or WebP image under 450 KB.")
        else:
            raise HTTPException(status_code=400, detail="Invalid avatar format.")
    db.execute(
        "UPDATE users SET full_name = ?, avatar_url = ?, updated_at = datetime('now') WHERE id = ?",
        (next_name, next_avatar, auth["id"]),
    )
    db.commit()
    append_audit_log(
        db,
        auth["id"],
        "PROFILE_UPDATED",
        {"outcome": "Updated", "avatarChanged": "avatarUrl" in body, "ip": client_ip(request)},
    )
    return {"user": format_user(db, auth["id"])}


@app.post("/api/auth/logout")
def logout(request: Request, auth: dict[str, Any] = Depends(require_auth)):
    db = get_db()
    db.execute(
        "UPDATE user_sessions SET revoked_at = datetime('now') WHERE id = ?",
        (auth["sessionId"],),
    )
    db.commit()
    append_audit_log(db, auth["id"], "USER_LOGOUT", {"outcome": "Success", "ip": client_ip(request)})
    return {"message": "Signed out cleanly."}


FILTER_COLUMNS = {
    "department": ["Department A", "Department B", "Department C", "Department D"],
    "gender": ["Female", "Male"],
    "role_level": ["Associate", "Senior", "Manager", "Director"],
    "age_bracket": ["25-34", "35-44", "45-54", "55+"],
}
BANNED_PATTERN = re.compile(
    r";|--|/\*|\*/|\b(DROP|DELETE|UPDATE|INSERT|ALTER|CREATE|ATTACH|PRAGMA|UNION|EXEC|INTO|REPLACE|TRUNCATE|HAVING|GROUP\s+BY|ORDER\s+BY|LIMIT)\b",
    re.I,
)


def parse_query(raw: Any) -> tuple[dict[str, Any] | None, str | None]:
    if not isinstance(raw, str):
        return None, "Query text must be a string."
    trimmed = re.sub(r"\s+", " ", raw.strip())
    if not 10 <= len(trimmed) <= 400:
        return None, "Query must be between 10 and 400 characters."
    if BANNED_PATTERN.search(trimmed):
        return None, "SQL injection or disallowed statement syntax detected. Only single read-only SELECT aggregates are permitted."
    match = re.match(
        r"^SELECT\s+(COUNT|SUM|AVG|MIN|MAX)\s*\(\s*(\*|[a-z_]+)\s*\)\s+FROM\s+([a-z_]+)(?:\s+WHERE\s+(.+))?$",
        trimmed,
        re.I,
    )
    if not match:
        return None, 'Only parameterized single-aggregate queries on "employees" are allowed (e.g., SELECT AVG(salary) FROM employees WHERE department = \'Department A\'). Raw SELECT * row retrieval is blocked.'
    operation = match.group(1).upper()
    attribute = match.group(2).lower()
    table = match.group(3).lower()
    where = match.group(4)
    if table != "employees":
        return None, f'Access denied for table "{table}". Only "employees" is approved.'
    numeric = {"salary", "bonus", "performance_score", "tenure_years"}
    if attribute == "*":
        if operation != "COUNT":
            return None, 'Wildcard "*" is only allowed inside COUNT(*).'
    elif attribute not in numeric:
        return None, f'Attribute "{attribute}" is not an approved numeric aggregate target (salary, bonus, performance_score, tenure_years).'
    filters: dict[str, str] = {}
    if where:
        for clause in re.split(r"\s+AND\s+", where, flags=re.I):
            clause_match = re.match(r"^([a-z_]+)\s*=\s*'([^']+)'$", clause.strip(), re.I)
            if not clause_match:
                return None, "WHERE clause must use equality predicates joined by AND (e.g., department = 'Department A' AND gender = 'Female')."
            column = clause_match.group(1).lower()
            value = clause_match.group(2).strip()
            allowed = FILTER_COLUMNS.get(column)
            if not allowed:
                return None, f'Filter column "{column}" is not approved (allowed: department, gender, role_level, age_bracket).'
            matched = next((v for v in allowed if v.lower() == value.lower()), None)
            if not matched:
                return None, f'Invalid value "{value}" for "{column}". Allowed values: {", ".join(allowed)}.'
            if column in filters and filters[column] != matched:
                return None, f'Conflicting predicates on "{column}".'
            filters[column] = matched
    sorted_filters = sorted(filters)
    signature_filters = "&".join(f"{key}={filters[key]}" for key in sorted_filters)
    return {
        "rawText": trimmed,
        "dataset": "employees",
        "operation": operation,
        "attribute": attribute,
        "filters": filters,
        "normalizedSignature": f"{operation}({attribute})@employees[{signature_filters}]",
    }, None


def evaluate_cohort(db: sqlite3.Connection, parsed: dict[str, Any]) -> dict[str, Any]:
    clauses = []
    params = []
    for column in sorted(parsed["filters"]):
        clauses.append(f"{column} = ?")
        params.append(parsed["filters"][column])
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    attribute = "1" if parsed["attribute"] == "*" else parsed["attribute"]
    rows = db.execute(
        f"SELECT id, {attribute} AS val FROM protected_employees {where} ORDER BY id ASC",
        params,
    ).fetchall()
    return {
        "cohortSize": len(rows),
        "rowIds": [row["id"] for row in rows],
        "values": [float(row["val"]) for row in rows],
    }


def tokenize(text: str) -> set[str]:
    return set(re.findall(r"[a-z0-9_]+", text.lower()))


def jaccard(a: set[str], b: set[str]) -> float:
    if not a and not b:
        return 1.0
    union = a | b
    return len(a & b) / len(union) if union else 0.0


def set_overlap(a: set[int], b: set[int]) -> float:
    if not a or not b:
        return 0.0
    return len(a & b) / min(len(a), len(b))


def analyze_similarity(
    db: sqlite3.Connection,
    user_id: int,
    current: dict[str, Any],
    current_row_ids: list[int],
) -> dict[str, Any]:
    prior_rows = db.execute(
        """
        SELECT id, query_text, normalized_signature, operation_type, target_attribute,
               filter_predicate, cohort_size, status, created_at
        FROM queries WHERE user_id = ? AND deleted_at IS NULL
        ORDER BY id DESC LIMIT 40
        """,
        (user_id,),
    ).fetchall()
    current_tokens = tokenize(current["rawText"])
    current_set = set(current_row_ids)
    comparisons = []
    allowed_sets = []
    exact_repeat = False
    differencing = False
    differencing_reason = None

    for prior in prior_rows:
        prior_filters = json.loads(prior["filter_predicate"] or "{}")
        prior_parsed, _ = parse_query(prior["query_text"])
        prior_row_ids = evaluate_cohort(db, prior_parsed)["rowIds"] if prior_parsed else []
        prior_set = set(prior_row_ids)
        lexical = jaccard(current_tokens, tokenize(prior["query_text"]))
        structural = 0.0
        if prior["operation_type"] == current["operation"]:
            structural += 0.35
        if prior["target_attribute"] == current["attribute"]:
            structural += 0.35
        structural += 0.3 * jaccard(set(current["filters"]), set(prior_filters))
        subset = set_overlap(current_set, prior_set)
        composite = round(0.25 * lexical + 0.35 * structural + 0.4 * subset, 4)
        is_exact = prior["status"] == "Allowed" and prior["normalized_signature"] == current["normalizedSignature"]
        exact_repeat = exact_repeat or is_exact
        diff_flag = False
        if prior["status"] == "Allowed" and prior["target_attribute"] == current["attribute"]:
            intersection = len(current_set & prior_set)
            is_subset = (
                (intersection == len(current_set) and len(current_set) < len(prior_set))
                or (intersection == len(prior_set) and len(prior_set) < len(current_set))
            )
            size_delta = abs(len(prior_set) - len(current_set))
            if is_subset and 0 < size_delta <= 4:
                diff_flag = True
                differencing = True
                differencing_reason = (
                    f"Subset differencing detected against Query #{prior['id']}: "
                    f"cohort delta is only {size_delta} record(s), risking individual attribute reconstruction."
                )
            allowed_sets.append(
                {
                    "id": prior["id"],
                    "attr": prior["target_attribute"],
                    "rowSet": prior_set,
                }
            )
        comparisons.append(
            {
                "comparedQueryId": prior["id"],
                "comparedQueryText": prior["query_text"],
                "comparedStatus": prior["status"],
                "comparedCreatedAt": prior["created_at"],
                "lexicalSimilarity": round(lexical, 4),
                "structuralSimilarity": round(structural, 4),
                "subsetOverlapScore": round(subset, 4),
                "compositeSimilarity": composite,
                "differencingFlag": diff_flag,
                "isExactRepeat": is_exact,
            }
        )

    if not differencing and len(allowed_sets) >= 2:
        for i in range(len(allowed_sets)):
            for j in range(i + 1, len(allowed_sets)):
                qa, qb = allowed_sets[i], allowed_sets[j]
                if qa["attr"] != current["attribute"] or qb["attr"] != current["attribute"]:
                    continue
                superset = qa if len(qa["rowSet"]) >= len(qb["rowSet"]) else qb
                part = qb if superset is qa else qa
                part_in_super = part["rowSet"].issubset(superset["rowSet"])
                current_in_super = current_set.issubset(superset["rowSet"])
                if (
                    part_in_super
                    and current_in_super
                    and len(part["rowSet"]) < len(superset["rowSet"])
                    and len(current_set) < len(superset["rowSet"])
                    and not (part["rowSet"] & current_set)
                ):
                    uncovered = len(superset["rowSet"]) - len(part["rowSet"]) - len(current_set)
                    if uncovered <= 3:
                        differencing = True
                        differencing_reason = (
                            "Complementary partition leakage detected: combining "
                            f"Query #{superset['id']}, Query #{part['id']}, and this query "
                            f"partitions or isolates {uncovered} remaining record(s)."
                        )
                        for comparison in comparisons:
                            if comparison["comparedQueryId"] == part["id"]:
                                comparison["differencingFlag"] = True
                        break
            if differencing:
                break

    comparisons.sort(key=lambda item: item["compositeSimilarity"], reverse=True)
    top = comparisons[:5]
    return {
        "maxSimilarityScore": top[0]["compositeSimilarity"] if top else 0.0,
        "differencingDetected": differencing,
        "differencingReason": differencing_reason,
        "exactRepeatDetected": exact_repeat,
        "relatedQueries": top,
    }


def laplace(scale: float) -> float:
    u = secrets.SystemRandom().random() - 0.5
    u = max(-0.4999999, min(0.4999999, u))
    return -scale * (-1 if u < 0 else 1) * math.log(1 - 2 * abs(u))


def dp_result(operation: str, attribute: str, values: list[float], epsilon: float) -> dict[str, Any]:
    import math

    bounds = {
        "salary": (30000, 350000),
        "bonus": (0, 120000),
        "performance_score": (1, 5),
        "tenure_years": (0, 40),
    }.get(attribute)
    units = {
        "salary": "INR",
        "bonus": "INR",
        "performance_score": "points",
        "tenure_years": "years",
        "*": "records",
    }
    n = max(1, len(values))
    clamped = [max(bounds[0], min(bounds[1], v)) for v in values] if bounds else values
    sensitivity = 1.0
    if operation == "COUNT":
        raw = len(values)
    elif operation == "SUM":
        raw = sum(clamped)
        sensitivity = bounds[1] if bounds else 1
    elif operation == "AVG":
        raw = sum(clamped) / n
        sensitivity = (bounds[1] - bounds[0]) / n if bounds else 1 / n
    elif operation == "MIN":
        raw = min(clamped)
        sensitivity = (bounds[1] - bounds[0]) / max(2, math.sqrt(n)) if bounds else 1
    else:
        raw = max(clamped)
        sensitivity = (bounds[1] - bounds[0]) / max(2, math.sqrt(n)) if bounds else 1
    scale = sensitivity / epsilon
    noisy = raw + laplace(scale)
    if operation == "COUNT":
        noisy = max(0, round(noisy))
    elif bounds:
        if operation == "SUM":
            noisy = max(0, noisy)
        else:
            noisy = max(bounds[0], min(bounds[1], noisy))
        if attribute == "performance_score":
            noisy = round(noisy, 2)
        elif attribute == "tenure_years":
            noisy = round(noisy, 1)
        else:
            noisy = round(noisy)
    noisy_cohort = max(5, round(len(values) + laplace(1 / max(0.2, epsilon))))
    return {
        "noisyValue": noisy,
        "unit": units[attribute],
        "sensitivity": round(sensitivity, 4),
        "scaleB": round(scale, 4),
        "epsilonUsed": epsilon,
        "cohortSizeNoisy": noisy_cohort,
        "clampingBounds": list(bounds) if bounds else None,
        "mechanism": "Laplace Differential Privacy Mechanism",
    }


@app.get("/api/queries/schema-info")
def query_schema(auth: dict[str, Any] = Depends(require_auth)):
    return {
        "approvedTable": "employees",
        "operations": ["AVG", "COUNT", "SUM", "MIN", "MAX"],
        "attributes": [
            {"name": "salary", "label": "Annual Salary (INR)", "unit": "INR", "bounds": [30000, 350000]},
            {"name": "bonus", "label": "Annual Bonus (INR)", "unit": "INR", "bounds": [0, 120000]},
            {"name": "performance_score", "label": "Performance Rating", "unit": "points", "bounds": [1, 5]},
            {"name": "tenure_years", "label": "Tenure", "unit": "years", "bounds": [0, 40]},
        ],
        "filters": FILTER_COLUMNS,
        "presets": [
            {"label": "Dept A Mean Salary", "query": "SELECT AVG(salary) FROM employees WHERE department = 'Department A'", "epsilonCost": 0.5},
            {"label": "Dept A Female Mean Salary", "query": "SELECT AVG(salary) FROM employees WHERE department = 'Department A' AND gender = 'Female'", "epsilonCost": 0.5},
            {"label": "Dept A Male Mean Salary (Differencing Test)", "query": "SELECT AVG(salary) FROM employees WHERE department = 'Department A' AND gender = 'Male'", "epsilonCost": 0.5},
            {"label": "Small-Cohort Probe (Director Dept A)", "query": "SELECT AVG(salary) FROM employees WHERE department = 'Department A' AND role_level = 'Director'", "epsilonCost": 0.4},
            {"label": "Company-Wide Count", "query": "SELECT COUNT(*) FROM employees", "epsilonCost": 0.3},
        ],
    }


@app.post("/api/queries/submit")
async def submit_query(request: Request, auth: dict[str, Any] = Depends(require_auth)):
    started = time.time()
    body = await request.json()
    resolved = body.get("queryText")
    if isinstance(body.get("encodedQuery"), str) and body["encodedQuery"].strip():
        try:
            resolved = base64.b64decode(body["encodedQuery"].strip(), validate=True).decode("utf-8")
        except Exception:
            raise HTTPException(status_code=400, detail="Invalid encoded query payload.")
    try:
        epsilon = float(body.get("epsilonCost", 0.5))
    except (TypeError, ValueError):
        epsilon = float("nan")
    if not 0.1 <= epsilon <= 2.0:
        raise HTTPException(status_code=400, detail="Epsilon cost per query must be between 0.1 and 2.0.")

    db = get_db()
    user_id = auth["id"]
    budget = db.execute(
        "SELECT total_epsilon, used_epsilon, max_query_epsilon FROM privacy_budgets WHERE user_id = ?",
        (user_id,),
    ).fetchone()
    if not budget:
        raise HTTPException(status_code=404, detail="Privacy budget record not found.")
    remaining = round(max(0, budget["total_epsilon"] - budget["used_epsilon"]), 4)
    parsed, parse_error = parse_query(resolved)

    if parse_error:
        raw = resolved.strip()[:400] if isinstance(resolved, str) else ""
        cursor = db.execute(
            """
            INSERT INTO queries
            (user_id, dataset_name, query_text, normalized_signature, operation_type, target_attribute,
             filter_predicate, cohort_size, status, block_reason, similarity_score, risk_score, risk_level,
             epsilon_cost, noisy_result_json, recommended_action)
            VALUES (?, 'employees', ?, 'BLOCKED_INVALID_SYNTAX', 'INVALID', 'none', '{}', 0,
                    'Blocked', ?, 0, 95, 'Critical', 0, NULL, ?)
            """,
            (
                user_id,
                raw or "<empty>",
                parse_error,
                "Rewrite using approved single-aggregate SELECT syntax on employees.",
            ),
        )
        query_id = cursor.lastrowid
        db.execute(
            """
            INSERT INTO leakage_alerts
            (user_id, query_id, alert_type, severity, description, recommended_action)
            VALUES (?, ?, 'SQL_FIREWALL_BLOCK', 'Critical', ?, ?)
            """,
            (
                user_id,
                query_id,
                parse_error,
                "Use only approved single-aggregate queries on employees.",
            ),
        )
        db.execute(
            """
            INSERT INTO query_history
            (query_id, user_id, event_type, execution_ms, details)
            VALUES (?, ?, 'QUERY_BLOCKED_FIREWALL', ?, ?)
            """,
            (query_id, user_id, max(1, round((time.time() - started) * 1000)), parse_error),
        )
        db.commit()
        append_audit_log(
            db,
            user_id,
            "QUERY_BLOCKED_SQL_FIREWALL",
            {"outcome": "Blocked", "reason": parse_error, "ip": client_ip(request)},
            query_id,
        )
        return {
            "queryId": query_id,
            "status": "Blocked",
            "blockReason": parse_error,
            "riskScore": 95,
            "riskLevel": "Critical",
            "similarityScore": 0,
            "epsilonCost": 0,
            "recommendedAction": "Rewrite using approved single-aggregate SELECT syntax on employees.",
            "relatedQueries": [],
            "dpResult": None,
            "budget": {
                "totalEpsilon": budget["total_epsilon"],
                "usedEpsilon": budget["used_epsilon"],
                "remainingEpsilon": remaining,
            },
            "executionMs": max(1, round((time.time() - started) * 1000)),
        }

    evaluated = evaluate_cohort(db, parsed)
    similarity = analyze_similarity(db, user_id, parsed, evaluated["rowIds"])
    cohort_size = evaluated["cohortSize"]
    block_reason = None
    allowed = True
    alert = None

    if cohort_size == 0:
        allowed, block_reason = False, "Zero-record cohort matches these predicates. Empty cohorts cannot be queried."
        risk_score, risk_level = 45, "Medium"
        recommended = "Broaden filter predicates to match an active group of at least 5 records."
    elif cohort_size < 5:
        allowed = False
        block_reason = f"Small-cohort k-anonymity block: matching cohort has {cohort_size} record(s), below minimum threshold k = 5."
        risk_score, risk_level = 88, "Critical"
        recommended = "Remove narrow role or subgroup filters so the cohort contains at least 5 employees."
        alert = ("SMALL_COHORT_PROBE", "Critical", f"Blocked narrow aggregate targeting {cohort_size} record(s) (k < 5 threshold).", "Broaden query filters to enforce k-anonymity.")
    elif similarity["differencingDetected"]:
        allowed = False
        block_reason = similarity["differencingReason"] or "Cumulative differencing leakage attack detected across repeated queries."
        risk_score, risk_level = 92, "Critical"
        recommended = "Query blocked to prevent exact subgroup inference via partition subtraction."
        alert = ("CUMULATIVE_DIFFERENCING_ATTACK", "Critical", similarity["differencingReason"] or "Complementary partition differencing detected.", "Review analyst query sequence for complementary inference attempts.")
    elif similarity["exactRepeatDetected"]:
        allowed = False
        block_reason = "Repeated identical aggregate query blocked to prevent noise-averaging variance reduction."
        risk_score, risk_level = 82, "High"
        recommended = "Use your previously issued DP result from Query History instead of re-querying the same cohort."
        alert = ("REPEATED_AVERAGING_PROBE", "High", "Blocked repeated execution of an identical aggregate signature.", "Inspect repeated identical query attempts.")
    elif remaining + 1e-9 < epsilon:
        allowed = False
        block_reason = f"Insufficient remaining privacy budget ({remaining:.2f} ε available, {epsilon:.2f} ε required)."
        risk_score, risk_level = 76, "High"
        recommended = "Request an Administrator privacy budget increase or use a smaller epsilon per query."
        alert = ("PRIVACY_BUDGET_EXHAUSTED", "High", f"Query blocked because remaining budget ({remaining:.2f} ε) is below requested cost ({epsilon:.2f} ε).", "Wait for budget review by an Administrator.")
    else:
        cohort_penalty = 22 if cohort_size < 12 else 10 if cohort_size < 25 else 3
        sim_penalty = round(similarity["maxSimilarityScore"] * 38)
        eps_penalty = round(epsilon * 18)
        risk_score = min(72, max(8, cohort_penalty + sim_penalty + eps_penalty))
        risk_level = "High" if risk_score >= 60 else "Medium" if risk_score >= 35 else "Low"
        recommended = "Safe execution within calibrated Laplace privacy budget." if risk_level == "Low" else "Monitor cumulative cohort overlap on subsequent queries."

    cursor = db.execute(
        """
        INSERT INTO queries
        (user_id, dataset_name, query_text, normalized_signature, operation_type, target_attribute,
         filter_predicate, cohort_size, status, block_reason, similarity_score, risk_score, risk_level,
         epsilon_cost, noisy_result_json, recommended_action)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, NULL, ?)
        """,
        (
            user_id,
            parsed["dataset"],
            parsed["rawText"],
            parsed["normalizedSignature"],
            parsed["operation"],
            parsed["attribute"],
            json.dumps(parsed["filters"]),
            cohort_size,
            "Allowed" if allowed else "Blocked",
            block_reason,
            similarity["maxSimilarityScore"],
            risk_score,
            risk_level,
            recommended,
        ),
    )
    query_id = cursor.lastrowid
    for related in similarity["relatedQueries"]:
        db.execute(
            """
            INSERT INTO query_similarity
            (query_id, compared_query_id, lexical_similarity, structural_similarity,
             subset_overlap_score, composite_similarity, differencing_attack_flag)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                query_id,
                related["comparedQueryId"],
                related["lexicalSimilarity"],
                related["structuralSimilarity"],
                related["subsetOverlapScore"],
                related["compositeSimilarity"],
                1 if related["differencingFlag"] else 0,
            ),
        )

    noisy = None
    charged = 0.0
    if allowed:
        latest = db.execute(
            "SELECT total_epsilon, used_epsilon FROM privacy_budgets WHERE user_id = ?",
            (user_id,),
        ).fetchone()
        available = round(latest["total_epsilon"] - latest["used_epsilon"], 4)
        if available + 1e-9 < epsilon:
            allowed = False
            block_reason = f"Insufficient remaining privacy budget ({available:.2f} ε left, query requires {epsilon:.2f} ε)."
            db.execute(
                "UPDATE queries SET status = 'Blocked', block_reason = ?, epsilon_cost = 0 WHERE id = ?",
                (block_reason, query_id),
            )
        else:
            balance_before = available
            db.execute(
                """
                UPDATE privacy_budgets SET used_epsilon = ROUND(used_epsilon + ?, 4),
                updated_at = datetime('now')
                WHERE user_id = ? AND ROUND(total_epsilon - used_epsilon, 4) >= ?
                """,
                (epsilon, user_id, epsilon),
            )
            if db.execute("SELECT changes()").fetchone()[0] == 0:
                allowed = False
                block_reason = "Insufficient remaining privacy budget to execute query."
                db.execute(
                    "UPDATE queries SET status = 'Blocked', block_reason = ?, epsilon_cost = 0 WHERE id = ?",
                    (block_reason, query_id),
                )
            else:
                charged = epsilon
                noisy = dp_result(parsed["operation"], parsed["attribute"], evaluated["values"], epsilon)
                db.execute(
                    "UPDATE queries SET epsilon_cost = ?, noisy_result_json = ? WHERE id = ?",
                    (charged, json.dumps(noisy), query_id),
                )
                after = db.execute(
                    "SELECT total_epsilon, used_epsilon FROM privacy_budgets WHERE user_id = ?",
                    (user_id,),
                ).fetchone()
                db.execute(
                    """
                    INSERT INTO privacy_budget_transactions
                    (user_id, query_id, epsilon_delta, balance_before, balance_after, reason)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        user_id,
                        query_id,
                        epsilon,
                        balance_before,
                        round(max(0, after["total_epsilon"] - after["used_epsilon"]), 4),
                        f"{parsed['operation']}({parsed['attribute']}) on {parsed['dataset']}",
                    ),
                )

    if alert:
        db.execute(
            """
            INSERT INTO leakage_alerts
            (user_id, query_id, alert_type, severity, description, recommended_action)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (user_id, query_id, alert[0], alert[1], alert[2], alert[3]),
        )
    execution_ms = max(1, round((time.time() - started) * 1000))
    db.execute(
        """
        INSERT INTO query_history
        (query_id, user_id, event_type, execution_ms, details)
        VALUES (?, ?, ?, ?, ?)
        """,
        (
            query_id,
            user_id,
            "DP_QUERY_EXECUTED" if allowed else "QUERY_BLOCKED",
            execution_ms,
            block_reason or "Differentially private result returned",
        ),
    )
    db.commit()
    append_audit_log(
        db,
        user_id,
        "QUERY_ALLOWED_DP_EXECUTED" if allowed else "QUERY_BLOCKED_LEAKAGE_POLICY",
        {
            "outcome": "Allowed" if allowed else "Blocked",
            "riskLevel": risk_level,
            "riskScore": risk_score,
            "similarityScore": similarity["maxSimilarityScore"],
            "epsilonCost": charged,
            "targetAttribute": parsed["attribute"],
            "ip": client_ip(request),
        },
        query_id,
    )
    updated = db.execute(
        "SELECT total_epsilon, used_epsilon FROM privacy_budgets WHERE user_id = ?",
        (user_id,),
    ).fetchone()
    return {
        "queryId": query_id,
        "status": "Allowed" if allowed else "Blocked",
        "operation": parsed["operation"],
        "attribute": parsed["attribute"],
        "filters": parsed["filters"],
        "similarityScore": similarity["maxSimilarityScore"],
        "riskScore": risk_score,
        "riskLevel": risk_level,
        "epsilonCost": charged,
        "blockReason": block_reason,
        "recommendedAction": recommended,
        "relatedQueries": similarity["relatedQueries"],
        "dpResult": noisy,
        "budget": {
            "totalEpsilon": updated["total_epsilon"],
            "usedEpsilon": updated["used_epsilon"],
            "remainingEpsilon": round(max(0, updated["total_epsilon"] - updated["used_epsilon"]), 4),
        },
        "executionMs": execution_ms,
    }


@app.get("/api/queries/history")
def query_history(request: Request, auth: dict[str, Any] = Depends(require_auth)):
    db = get_db()
    search = (request.query_params.get("search") or "").strip()
    encoded_search = (request.query_params.get("encodedSearch") or "").strip()
    if encoded_search and len(encoded_search) <= 2048:
        try:
            search = base64.b64decode(encoded_search, validate=True).decode("utf-8").strip()
        except Exception:
            pass
    status = (request.query_params.get("status") or "ALL").strip()
    risk = (request.query_params.get("risk") or "ALL").strip()
    date_from = (request.query_params.get("dateFrom") or "").strip()
    date_to = (request.query_params.get("dateTo") or "").strip()
    page = max(1, int(request.query_params.get("page") or 1))
    page_size = min(50, max(5, int(request.query_params.get("pageSize") or 10)))
    offset = (page - 1) * page_size
    parts = ["q.user_id = ?", "q.deleted_at IS NULL"]
    params: list[Any] = [auth["id"]]
    if search:
        parts.append("(q.query_text LIKE ? OR q.target_attribute LIKE ?)")
        params += [f"%{search}%", f"%{search}%"]
    if status in {"Allowed", "Blocked"}:
        parts.append("q.status = ?")
        params.append(status)
    if risk in {"Low", "Medium", "High", "Critical"}:
        parts.append("q.risk_level = ?")
        params.append(risk)
    if date_from:
        parts.append("date(q.created_at) >= date(?)")
        params.append(date_from)
    if date_to:
        parts.append("date(q.created_at) <= date(?)")
        params.append(date_to)
    where = " AND ".join(parts)
    total = db.execute(f"SELECT COUNT(*) AS total FROM queries q WHERE {where}", params).fetchone()["total"]
    rows = db.execute(
        f"""
        SELECT q.id, q.dataset_name, q.query_text, q.operation_type, q.target_attribute,
               q.filter_predicate, q.status, q.block_reason, q.similarity_score,
               q.risk_score, q.risk_level, q.epsilon_cost, q.noisy_result_json,
               q.recommended_action, q.created_at
        FROM queries q WHERE {where}
        ORDER BY q.id DESC LIMIT ? OFFSET ?
        """,
        params + [page_size, offset],
    ).fetchall()
    items = []
    for row in rows:
        items.append(
            {
                "id": row["id"],
                "datasetName": row["dataset_name"],
                "queryText": row["query_text"],
                "operationType": row["operation_type"],
                "targetAttribute": row["target_attribute"],
                "filters": json.loads(row["filter_predicate"] or "{}"),
                "status": row["status"],
                "blockReason": row["block_reason"],
                "similarityScore": row["similarity_score"],
                "riskScore": row["risk_score"],
                "riskLevel": row["risk_level"],
                "epsilonCost": row["epsilon_cost"],
                "dpResult": json.loads(row["noisy_result_json"]) if row["noisy_result_json"] else None,
                "recommendedAction": row["recommended_action"],
                "createdAt": row["created_at"],
            }
        )
    return {
        "total": total,
        "page": page,
        "pageSize": page_size,
        "totalPages": max(1, (total + page_size - 1) // page_size),
        "items": items,
    }


@app.get("/api/queries/{query_id}")
def query_detail(query_id: int, auth: dict[str, Any] = Depends(require_auth)):
    if query_id <= 0:
        raise HTTPException(status_code=400, detail="Invalid query ID.")
    db = get_db()
    row = db.execute(
        """
        SELECT id, dataset_name, query_text, operation_type, target_attribute, filter_predicate,
               status, block_reason, similarity_score, risk_score, risk_level, epsilon_cost,
               noisy_result_json, recommended_action, created_at
        FROM queries WHERE id = ? AND user_id = ? AND deleted_at IS NULL
        """,
        (query_id, auth["id"]),
    ).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Query not found.")
    similarities = db.execute(
        """
        SELECT qs.compared_query_id,
               CASE WHEN q.deleted_at IS NULL THEN q.query_text
                    ELSE '[Deleted from history by administrator]' END AS query_text,
               q.status, qs.lexical_similarity, qs.structural_similarity,
               qs.subset_overlap_score, qs.composite_similarity, qs.differencing_attack_flag
        FROM query_similarity qs INNER JOIN queries q ON q.id = qs.compared_query_id
        WHERE qs.query_id = ? ORDER BY qs.composite_similarity DESC
        """,
        (query_id,),
    ).fetchall()
    return {
        "query": {
            "id": row["id"],
            "datasetName": row["dataset_name"],
            "queryText": row["query_text"],
            "operationType": row["operation_type"],
            "targetAttribute": row["target_attribute"],
            "filters": json.loads(row["filter_predicate"] or "{}"),
            "status": row["status"],
            "blockReason": row["block_reason"],
            "similarityScore": row["similarity_score"],
            "riskScore": row["risk_score"],
            "riskLevel": row["risk_level"],
            "epsilonCost": row["epsilon_cost"],
            "dpResult": json.loads(row["noisy_result_json"]) if row["noisy_result_json"] else None,
            "recommendedAction": row["recommended_action"],
            "createdAt": row["created_at"],
        },
        "similarities": [dict(item) for item in similarities],
    }


@app.get("/api/dashboard/summary")
def dashboard_summary(auth: dict[str, Any] = Depends(require_auth)):
    db = get_db()
    user_id = auth["id"]
    stats = db.execute(
        """
        SELECT COUNT(*) AS totalQueries,
               COALESCE(SUM(CASE WHEN status = 'Allowed' THEN 1 ELSE 0 END), 0) AS allowedQueries,
               COALESCE(SUM(CASE WHEN status = 'Blocked' THEN 1 ELSE 0 END), 0) AS blockedQueries,
               COALESCE(ROUND(AVG(risk_score), 1), 0) AS avgRiskScore,
               COALESCE(MAX(risk_score), 0) AS peakRiskScore
        FROM queries WHERE user_id = ? AND deleted_at IS NULL
        """,
        (user_id,),
    ).fetchone()
    budget = db.execute(
        "SELECT total_epsilon, used_epsilon FROM privacy_budgets WHERE user_id = ?",
        (user_id,),
    ).fetchone()
    total_eps = budget["total_epsilon"] if budget else 5.0
    used_eps = budget["used_epsilon"] if budget else 0.0
    remaining = round(max(0, total_eps - used_eps), 4)
    unread = db.execute(
        "SELECT COUNT(*) AS cnt FROM leakage_alerts WHERE user_id = ? AND is_read = 0",
        (user_id,),
    ).fetchone()["cnt"]
    daily = db.execute(
        """
        SELECT date(created_at) AS day, COUNT(*) AS total,
               COALESCE(SUM(CASE WHEN status = 'Allowed' THEN 1 ELSE 0 END), 0) AS allowed,
               COALESCE(SUM(CASE WHEN status = 'Blocked' THEN 1 ELSE 0 END), 0) AS blocked,
               COALESCE(ROUND(AVG(risk_score), 1), 0) AS avgRisk
        FROM queries WHERE user_id = ? AND deleted_at IS NULL
        GROUP BY date(created_at) ORDER BY day ASC LIMIT 14
        """,
        (user_id,),
    ).fetchall()
    risk = db.execute(
        """
        SELECT id, risk_score AS riskScore, similarity_score AS similarityScore,
               status, created_at AS createdAt
        FROM queries WHERE user_id = ? AND deleted_at IS NULL
        ORDER BY id DESC LIMIT 16
        """,
        (user_id,),
    ).fetchall()
    recent = db.execute(
        """
        SELECT id, query_text AS queryText, status, risk_level AS riskLevel,
               risk_score AS riskScore, similarity_score AS similarityScore,
               epsilon_cost AS epsilonCost, created_at AS createdAt
        FROM queries WHERE user_id = ? AND deleted_at IS NULL
        ORDER BY id DESC LIMIT 8
        """,
        (user_id,),
    ).fetchall()
    alerts = db.execute(
        """
        SELECT id, query_id AS queryId, alert_type AS alertType, severity, description,
               recommended_action AS recommendedAction, is_read AS isRead, created_at AS createdAt
        FROM leakage_alerts WHERE user_id = ? ORDER BY id DESC LIMIT 5
        """,
        (user_id,),
    ).fetchall()
    return {
        "kpis": {
            "totalQueries": stats["totalQueries"],
            "allowedQueries": stats["allowedQueries"],
            "blockedQueries": stats["blockedQueries"],
            "avgRiskScore": stats["avgRiskScore"],
            "peakRiskScore": stats["peakRiskScore"],
            "totalEpsilon": total_eps,
            "usedEpsilon": used_eps,
            "remainingEpsilon": remaining,
            "consumptionPct": round(used_eps / total_eps * 100, 1) if total_eps > 0 else 0,
            "unreadAlertCount": unread,
        },
        "charts": {
            "dailyActivity": [dict(row) for row in daily],
            "riskTrends": [dict(row) for row in reversed(risk)],
        },
        "recentQueries": [dict(row) for row in recent],
        "recentAlerts": [dict(row) for row in alerts],
    }


@app.get("/api/privacy/budget")
def privacy_budget(auth: dict[str, Any] = Depends(require_auth)):
    db = get_db()
    budget = db.execute(
        """
        SELECT total_epsilon, used_epsilon, max_query_epsilon, updated_at
        FROM privacy_budgets WHERE user_id = ?
        """,
        (auth["id"],),
    ).fetchone()
    if not budget:
        raise HTTPException(status_code=404, detail="Privacy budget record not found.")
    transactions = db.execute(
        """
        SELECT t.id, t.query_id AS queryId, t.epsilon_delta AS epsilonDelta,
               t.balance_before AS balanceBefore, t.balance_after AS balanceAfter,
               t.reason, t.created_at AS createdAt,
               CASE WHEN q.deleted_at IS NULL THEN q.query_text ELSE NULL END AS queryText
        FROM privacy_budget_transactions t
        LEFT JOIN queries q ON q.id = t.query_id
        WHERE t.user_id = ? ORDER BY t.id DESC LIMIT 50
        """,
        (auth["id"],),
    ).fetchall()
    remaining = round(max(0, budget["total_epsilon"] - budget["used_epsilon"]), 4)
    return {
        "budget": {
            "totalEpsilon": budget["total_epsilon"],
            "usedEpsilon": budget["used_epsilon"],
            "remainingEpsilon": remaining,
            "consumptionPct": round(budget["used_epsilon"] / budget["total_epsilon"] * 100, 1) if budget["total_epsilon"] > 0 else 0,
            "maxQueryEpsilon": budget["max_query_epsilon"],
            "updatedAt": budget["updated_at"],
        },
        "transactions": [dict(row) for row in transactions],
    }


@app.get("/api/alerts")
def alerts(auth: dict[str, Any] = Depends(require_auth)):
    db = get_db()
    rows = db.execute(
        """
        SELECT id, query_id AS queryId, alert_type AS alertType, severity, description,
               recommended_action AS recommendedAction, is_read AS isRead, created_at AS createdAt
        FROM leakage_alerts WHERE user_id = ? ORDER BY id DESC LIMIT 60
        """,
        (auth["id"],),
    ).fetchall()
    return {"alerts": [dict(row) for row in rows]}


@app.patch("/api/alerts/{alert_id}/read")
@app.post("/api/alerts/{alert_id}/read")
def mark_alert_read(alert_id: int, auth: dict[str, Any] = Depends(require_auth)):
    if alert_id <= 0:
        raise HTTPException(status_code=400, detail="Invalid alert ID.")
    db = get_db()
    cursor = db.execute(
        "UPDATE leakage_alerts SET is_read = 1 WHERE id = ? AND user_id = ?",
        (alert_id, auth["id"]),
    )
    db.commit()
    if cursor.rowcount == 0:
        raise HTTPException(status_code=404, detail="Alert not found.")
    return {"ok": True}


@app.post("/api/alerts/read-all")
def mark_all_alerts_read(auth: dict[str, Any] = Depends(require_auth)):
    db = get_db()
    db.execute(
        "UPDATE leakage_alerts SET is_read = 1 WHERE user_id = ? AND is_read = 0",
        (auth["id"],),
    )
    db.commit()
    return {"ok": True}


@app.get("/api/admin/overview")
def admin_overview(auth: dict[str, Any] = Depends(require_admin)):
    db = get_db()
    users = db.execute(
        """
        SELECT COUNT(*) AS totalUsers,
               COALESCE(SUM(CASE WHEN is_active = 1 THEN 1 ELSE 0 END), 0) AS activeUsers
        FROM users
        """
    ).fetchone()
    queries = db.execute(
        """
        SELECT COUNT(*) AS totalQueries,
               COALESCE(SUM(CASE WHEN status = 'Allowed' THEN 1 ELSE 0 END), 0) AS allowedQueries,
               COALESCE(SUM(CASE WHEN status = 'Blocked' THEN 1 ELSE 0 END), 0) AS blockedQueries
        FROM queries WHERE deleted_at IS NULL
        """
    ).fetchone()
    alerts = db.execute("SELECT COUNT(*) AS alertCount FROM leakage_alerts").fetchone()
    budgets = db.execute(
        "SELECT COALESCE(SUM(total_epsilon), 0) AS totalAllocated, COALESCE(SUM(used_epsilon), 0) AS totalConsumed FROM privacy_budgets"
    ).fetchone()
    user_rows = db.execute(
        """
        SELECT u.id, u.full_name AS fullName, u.email, r.name AS role,
               u.auth_provider AS authProvider, u.is_active AS isActive,
               u.email_verified AS emailVerified, u.created_at AS createdAt,
               pb.total_epsilon AS totalEpsilon, pb.used_epsilon AS usedEpsilon,
               (SELECT COUNT(*) FROM queries q WHERE q.user_id = u.id AND q.deleted_at IS NULL) AS queryCount,
               (SELECT COUNT(*) FROM queries q WHERE q.user_id = u.id AND q.status = 'Blocked' AND q.deleted_at IS NULL) AS blockedCount
        FROM users u INNER JOIN roles r ON r.id = u.role_id
        LEFT JOIN privacy_budgets pb ON pb.user_id = u.id
        ORDER BY u.id ASC
        """
    ).fetchall()
    recent_activity = db.execute(
        """
        SELECT q.id, u.email AS userEmail, q.dataset_name AS datasetName,
               q.operation_type AS operationType, q.target_attribute AS targetAttribute,
               q.status, q.similarity_score AS similarityScore, q.risk_score AS riskScore,
               q.risk_level AS riskLevel, q.epsilon_cost AS epsilonCost,
               q.block_reason AS blockReason, q.created_at AS createdAt
        FROM queries q INNER JOIN users u ON u.id = q.user_id
        WHERE q.deleted_at IS NULL ORDER BY q.id DESC LIMIT 40
        """
    ).fetchall()
    recent_alerts = db.execute(
        """
        SELECT a.id, u.email AS userEmail, a.query_id AS queryId, a.alert_type AS alertType,
               a.severity, a.description, a.recommended_action AS recommendedAction, a.created_at AS createdAt
        FROM leakage_alerts a INNER JOIN users u ON u.id = a.user_id
        ORDER BY a.id DESC LIMIT 30
        """
    ).fetchall()
    passcode_requests = db.execute(
        """
        SELECT pr.id, pr.user_id AS userId, u.email AS userEmail, u.full_name AS userName,
               r.name AS role, pr.reason, pr.created_at AS createdAt
        FROM passcode_reset_requests pr
        INNER JOIN users u ON u.id = pr.user_id
        INNER JOIN roles r ON r.id = u.role_id
        WHERE pr.status = 'Pending' ORDER BY pr.id DESC LIMIT 30
        """
    ).fetchall()
    return {
        "kpis": {
            "totalUsers": users["totalUsers"],
            "activeUsers": users["activeUsers"],
            "totalQueries": queries["totalQueries"],
            "allowedQueries": queries["allowedQueries"],
            "blockedQueries": queries["blockedQueries"],
            "detectedLeakageAttempts": queries["blockedQueries"],
            "totalEpsilonAllocated": round(budgets["totalAllocated"], 2),
            "totalEpsilonConsumed": round(budgets["totalConsumed"], 4),
            "securityAlertCount": alerts["alertCount"],
        },
        "users": [dict(row) for row in user_rows],
        "recentActivity": [dict(row) for row in recent_activity],
        "recentAlerts": [dict(row) for row in recent_alerts],
        "passcodeRequests": [dict(row) for row in passcode_requests],
    }


@app.patch("/api/admin/users/{user_id}/status")
async def admin_user_status(
    user_id: int,
    request: Request,
    auth: dict[str, Any] = Depends(require_admin),
):
    body = await request.json()
    is_active = body.get("isActive")
    if user_id <= 0 or not isinstance(is_active, bool):
        raise HTTPException(status_code=400, detail="Valid user ID and boolean isActive are required.")
    if user_id == auth["id"] and not is_active:
        raise HTTPException(status_code=400, detail="Administrators cannot deactivate their own active session account.")
    db = get_db()
    cursor = db.execute(
        "UPDATE users SET is_active = ?, updated_at = datetime('now') WHERE id = ?",
        (1 if is_active else 0, user_id),
    )
    if cursor.rowcount == 0:
        raise HTTPException(status_code=404, detail="User not found.")
    if not is_active:
        db.execute(
            "UPDATE user_sessions SET revoked_at = datetime('now') WHERE user_id = ? AND revoked_at IS NULL",
            (user_id,),
        )
    db.commit()
    append_audit_log(
        db,
        auth["id"],
        "ADMIN_USER_ACTIVATED" if is_active else "ADMIN_USER_DEACTIVATED",
        {"outcome": "Updated", "targetUserId": user_id, "ip": client_ip(request)},
    )
    return {"ok": True}


@app.patch("/api/admin/users/{user_id}/role")
async def admin_user_role(
    user_id: int,
    request: Request,
    auth: dict[str, Any] = Depends(require_admin),
):
    body = await request.json()
    role = body.get("role")
    if user_id <= 0 or role not in {"Admin", "User"}:
        raise HTTPException(status_code=400, detail='Valid user ID and role ("Admin" or "User") are required.')
    if user_id == auth["id"] and role != "Admin":
        raise HTTPException(status_code=400, detail="Administrators cannot demote themselves while signed in.")
    db = get_db()
    role_row = db.execute("SELECT id FROM roles WHERE name = ?", (role,)).fetchone()
    if not role_row:
        raise HTTPException(status_code=400, detail="Role not found.")
    cursor = db.execute(
        "UPDATE users SET role_id = ?, updated_at = datetime('now') WHERE id = ?",
        (role_row["id"], user_id),
    )
    if cursor.rowcount == 0:
        raise HTTPException(status_code=404, detail="User not found.")
    db.commit()
    append_audit_log(
        db,
        auth["id"],
        "ADMIN_ROLE_ASSIGNED",
        {"outcome": "Updated", "targetUserId": user_id, "newRole": role, "ip": client_ip(request)},
    )
    return {"ok": True}


@app.patch("/api/admin/users/{user_id}/budget")
async def admin_user_budget(
    user_id: int,
    request: Request,
    auth: dict[str, Any] = Depends(require_admin),
):
    body = await request.json()
    try:
        value = float(body.get("totalEpsilon"))
    except (TypeError, ValueError):
        value = -1
    if user_id <= 0 or not 1 <= value <= 50:
        raise HTTPException(status_code=400, detail="Total epsilon budget must be between 1.0 and 50.0.")
    db = get_db()
    current = db.execute(
        "SELECT total_epsilon, used_epsilon FROM privacy_budgets WHERE user_id = ?",
        (user_id,),
    ).fetchone()
    if not current:
        raise HTTPException(status_code=404, detail="Privacy budget record not found.")
    if value < current["used_epsilon"]:
        raise HTTPException(
            status_code=400,
            detail=f"Total budget cannot be less than already consumed epsilon ({current['used_epsilon']}).",
        )
    db.execute(
        "UPDATE privacy_budgets SET total_epsilon = ?, updated_at = datetime('now') WHERE user_id = ?",
        (value, user_id),
    )
    db.commit()
    append_audit_log(
        db,
        auth["id"],
        "ADMIN_PRIVACY_BUDGET_ADJUSTED",
        {"outcome": "Updated", "targetUserId": user_id, "newTotalEpsilon": value, "ip": client_ip(request)},
    )
    return {"ok": True}


@app.post("/api/admin/users/{user_id}/passcode")
async def admin_set_passcode(
    user_id: int,
    request: Request,
    auth: dict[str, Any] = Depends(require_admin),
):
    body = await request.json()
    new_passcode = body.get("newPasscode")
    if user_id <= 0:
        raise HTTPException(status_code=400, detail="Valid user ID is required.")
    if not isinstance(new_passcode, str) or len(new_passcode) < 8:
        raise HTTPException(status_code=400, detail="Passcode must be at least 8 characters long.")
    if not re.search(r"[A-Z]", new_passcode) or not re.search(r"[a-z]", new_passcode) or not re.search(r"[0-9]", new_passcode):
        raise HTTPException(status_code=400, detail="Passcode must contain uppercase, lowercase, and numeric characters.")
    db = get_db()
    target = db.execute("SELECT id, email FROM users WHERE id = ?", (user_id,)).fetchone()
    if not target:
        raise HTTPException(status_code=404, detail="User not found.")
    db.execute(
        "UPDATE users SET password_hash = ?, updated_at = datetime('now') WHERE id = ?",
        (hash_password(new_passcode), user_id),
    )
    if user_id != auth["id"]:
        db.execute(
            "UPDATE user_sessions SET revoked_at = datetime('now') WHERE user_id = ? AND revoked_at IS NULL",
            (user_id,),
        )
    db.execute(
        """
        UPDATE passcode_reset_requests SET status = 'Resolved', resolved_by = ?, resolved_at = datetime('now')
        WHERE user_id = ? AND status = 'Pending'
        """,
        (auth["id"], user_id),
    )
    db.commit()
    append_audit_log(
        db,
        auth["id"],
        "ADMIN_USER_PASSCODE_CHANGED",
        {"outcome": "Updated", "targetUserId": user_id, "targetEmail": target["email"], "ip": client_ip(request)},
    )
    return {"ok": True, "message": f"Passcode updated for {target['email']}."}


@app.post("/api/admin/passcode-requests/{request_id}/dismiss")
def dismiss_passcode_request(
    request_id: int,
    request: Request,
    auth: dict[str, Any] = Depends(require_admin),
):
    if request_id <= 0:
        raise HTTPException(status_code=400, detail="Valid request ID is required.")
    db = get_db()
    cursor = db.execute(
        """
        UPDATE passcode_reset_requests SET status = 'Dismissed', resolved_by = ?, resolved_at = datetime('now')
        WHERE id = ? AND status = 'Pending'
        """,
        (auth["id"], request_id),
    )
    db.commit()
    if cursor.rowcount == 0:
        raise HTTPException(status_code=404, detail="Pending passcode reset request not found.")
    append_audit_log(
        db,
        auth["id"],
        "ADMIN_PASSCODE_REQUEST_DISMISSED",
        {"outcome": "Dismissed", "requestId": request_id, "ip": client_ip(request)},
    )
    return {"ok": True}


@app.get("/api/admin/settings/admin-passcode")
def get_admin_passcode(auth: dict[str, Any] = Depends(require_admin)):
    db = get_db()
    row = db.execute(
        "SELECT updated_at FROM system_settings WHERE setting_key = 'admin_setup_passcode_hash'"
    ).fetchone()
    return {
        "envPasscodeActive": bool(os.getenv("LEAKLOCK_ADMIN_PASSCODE", "").strip()),
        "dbPasscodeSet": bool(row),
        "updatedAt": row["updated_at"] if row else None,
    }


@app.post("/api/admin/settings/admin-passcode")
async def set_admin_passcode(
    request: Request,
    auth: dict[str, Any] = Depends(require_admin),
):
    body = await request.json()
    new_passcode = body.get("newPasscode")
    if not isinstance(new_passcode, str) or len(new_passcode.strip()) < 8:
        raise HTTPException(status_code=400, detail="Server Admin Passcode must be at least 8 characters long.")
    db = get_db()
    passcode_hash = hash_password(new_passcode.strip())
    db.execute(
        """
        INSERT INTO system_settings (setting_key, setting_value, updated_at)
        VALUES ('admin_setup_passcode_hash', ?, datetime('now'))
        ON CONFLICT(setting_key) DO UPDATE SET
        setting_value = excluded.setting_value, updated_at = datetime('now')
        """,
        (passcode_hash,),
    )
    db.commit()
    append_audit_log(
        db,
        auth["id"],
        "ADMIN_SETUP_PASSCODE_UPDATED",
        {"outcome": "Updated", "ip": client_ip(request)},
    )
    return {
        "ok": True,
        "envPasscodeActive": bool(os.getenv("LEAKLOCK_ADMIN_PASSCODE", "").strip()),
        "dbPasscodeSet": True,
        "message": "Server Admin Passcode updated. The new passcode is now active.",
    }


@app.get("/api/admin/audit-logs")
def admin_audit_logs(auth: dict[str, Any] = Depends(require_admin)):
    db = get_db()
    return {
        "logs": sanitized_audit_logs(db, 100),
        "verification": verify_audit_hash_chain(db),
    }


@app.post("/api/admin/audit-logs/verify")
def verify_admin_audit(
    request: Request,
    auth: dict[str, Any] = Depends(require_admin),
):
    db = get_db()
    verification = verify_audit_hash_chain(db)
    append_audit_log(
        db,
        auth["id"],
        "AUDIT_INTEGRITY_VERIFICATION",
        {"outcome": "Verified" if verification["valid"] else "TamperDetected", "verifiedRecords": verification["verifiedRecords"], "ip": client_ip(request)},
    )
    return {"verification": verification}


@app.get("/api/admin/report")
def admin_report(request: Request, auth: dict[str, Any] = Depends(require_admin)):
    db = get_db()
    verification = verify_audit_hash_chain(db)
    overview = db.execute(
        """
        SELECT COUNT(*) AS totalQueries,
               COALESCE(SUM(CASE WHEN status = 'Allowed' THEN 1 ELSE 0 END), 0) AS allowedQueries,
               COALESCE(SUM(CASE WHEN status = 'Blocked' THEN 1 ELSE 0 END), 0) AS blockedQueries,
               COALESCE(ROUND(AVG(risk_score), 2), 0) AS meanRiskScore
        FROM queries WHERE deleted_at IS NULL
        """
    ).fetchone()
    append_audit_log(
        db,
        auth["id"],
        "ADMIN_REPORT_EXPORTED",
        {"outcome": "Exported", "ip": client_ip(request)},
    )
    return {
        "generatedAt": datetime.now(timezone.utc).isoformat(),
        "system": "Leak Lock — Differential Privacy & Leakage Detection",
        "auditIntegrity": verification,
        "metrics": dict(overview),
    }


@app.get("/api/admin/queries/history")
def admin_query_history(request: Request, auth: dict[str, Any] = Depends(require_admin)):
    db = get_db()
    search = (request.query_params.get("search") or "").strip()
    encoded_search = (request.query_params.get("encodedSearch") or "").strip()
    if encoded_search and len(encoded_search) <= 2048:
        try:
            search = base64.b64decode(encoded_search, validate=True).decode("utf-8").strip()
        except Exception:
            pass
    status = (request.query_params.get("status") or "ALL").strip()
    risk = (request.query_params.get("risk") or "ALL").strip()
    date_from = (request.query_params.get("dateFrom") or "").strip()
    date_to = (request.query_params.get("dateTo") or "").strip()
    page = max(1, int(request.query_params.get("page") or 1))
    page_size = min(50, max(5, int(request.query_params.get("pageSize") or 10)))
    offset = (page - 1) * page_size
    parts = ["q.deleted_at IS NULL"]
    params: list[Any] = []
    if search:
        parts.append("(q.query_text LIKE ? OR q.target_attribute LIKE ? OR u.email LIKE ? OR u.full_name LIKE ?)")
        params += [f"%{search}%", f"%{search}%", f"%{search}%", f"%{search}%"]
    if status in {"Allowed", "Blocked"}:
        parts.append("q.status = ?")
        params.append(status)
    if risk in {"Low", "Medium", "High", "Critical"}:
        parts.append("q.risk_level = ?")
        params.append(risk)
    if date_from:
        parts.append("date(q.created_at) >= date(?)")
        params.append(date_from)
    if date_to:
        parts.append("date(q.created_at) <= date(?)")
        params.append(date_to)
    where = " AND ".join(parts)
    total = db.execute(
        f"SELECT COUNT(*) AS total FROM queries q INNER JOIN users u ON u.id = q.user_id WHERE {where}",
        params,
    ).fetchone()["total"]
    rows = db.execute(
        f"""
        SELECT q.id, q.user_id, u.email AS user_email, u.full_name AS user_name,
               q.dataset_name, q.query_text, q.operation_type, q.target_attribute,
               q.filter_predicate, q.status, q.block_reason, q.similarity_score,
               q.risk_score, q.risk_level, q.epsilon_cost, q.noisy_result_json,
               q.recommended_action, q.created_at
        FROM queries q INNER JOIN users u ON u.id = q.user_id
        WHERE {where} ORDER BY q.id DESC LIMIT ? OFFSET ?
        """,
        params + [page_size, offset],
    ).fetchall()
    items = []
    for row in rows:
        own = row["user_id"] == auth["id"]
        items.append(
            {
                "id": row["id"],
                "userId": row["user_id"],
                "userEmail": row["user_email"],
                "userName": row["user_name"],
                "datasetName": row["dataset_name"],
                "queryText": row["query_text"],
                "operationType": row["operation_type"],
                "targetAttribute": row["target_attribute"],
                "filters": json.loads(row["filter_predicate"] or "{}"),
                "status": row["status"],
                "blockReason": row["block_reason"],
                "similarityScore": row["similarity_score"],
                "riskScore": row["risk_score"],
                "riskLevel": row["risk_level"],
                "epsilonCost": row["epsilon_cost"],
                "dpResult": json.loads(row["noisy_result_json"]) if own and row["noisy_result_json"] else None,
                "sensitiveResultRedacted": not own and bool(row["noisy_result_json"]),
                "recommendedAction": row["recommended_action"],
                "createdAt": row["created_at"],
            }
        )
    return {
        "total": total,
        "page": page,
        "pageSize": page_size,
        "totalPages": max(1, (total + page_size - 1) // page_size),
        "items": items,
    }


@app.get("/api/admin/queries/{query_id}")
def admin_query_detail(query_id: int, auth: dict[str, Any] = Depends(require_admin)):
    if query_id <= 0:
        raise HTTPException(status_code=400, detail="Invalid query ID.")
    db = get_db()
    row = db.execute(
        """
        SELECT q.id, q.user_id, u.email AS user_email, u.full_name AS user_name,
               q.dataset_name, q.query_text, q.operation_type, q.target_attribute,
               q.filter_predicate, q.status, q.block_reason, q.similarity_score,
               q.risk_score, q.risk_level, q.epsilon_cost, q.noisy_result_json,
               q.recommended_action, q.created_at
        FROM queries q INNER JOIN users u ON u.id = q.user_id
        WHERE q.id = ? AND q.deleted_at IS NULL
        """,
        (query_id,),
    ).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Query not found.")
    own = row["user_id"] == auth["id"]
    similarities = db.execute(
        """
        SELECT qs.compared_query_id,
               CASE WHEN q.deleted_at IS NULL THEN q.query_text
                    ELSE '[Deleted from history by administrator]' END AS query_text,
               q.status, qs.lexical_similarity, qs.structural_similarity,
               qs.subset_overlap_score, qs.composite_similarity, qs.differencing_attack_flag
        FROM query_similarity qs INNER JOIN queries q ON q.id = qs.compared_query_id
        WHERE qs.query_id = ? ORDER BY qs.composite_similarity DESC
        """,
        (query_id,),
    ).fetchall()
    return {
        "query": {
            "id": row["id"],
            "userId": row["user_id"],
            "userEmail": row["user_email"],
            "userName": row["user_name"],
            "datasetName": row["dataset_name"],
            "queryText": row["query_text"],
            "operationType": row["operation_type"],
            "targetAttribute": row["target_attribute"],
            "filters": json.loads(row["filter_predicate"] or "{}"),
            "status": row["status"],
            "blockReason": row["block_reason"],
            "similarityScore": row["similarity_score"],
            "riskScore": row["risk_score"],
            "riskLevel": row["risk_level"],
            "epsilonCost": row["epsilon_cost"],
            "dpResult": json.loads(row["noisy_result_json"]) if own and row["noisy_result_json"] else None,
            "sensitiveResultRedacted": not own and bool(row["noisy_result_json"]),
            "recommendedAction": row["recommended_action"],
            "createdAt": row["created_at"],
        },
        "similarities": [dict(item) for item in similarities],
    }


def delete_admin_query(query_id: int, request: Request, auth: dict[str, Any]) -> dict[str, Any]:
    if query_id <= 0:
        raise HTTPException(status_code=400, detail="Invalid query ID.")
    db = get_db()
    row = db.execute(
        "SELECT id FROM queries WHERE id = ? AND deleted_at IS NULL",
        (query_id,),
    ).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Active query history record not found.")
    db.execute(
        "UPDATE queries SET deleted_at = datetime('now'), deleted_by = ?, noisy_result_json = NULL WHERE id = ?",
        (auth["id"], query_id),
    )
    db.execute("DELETE FROM query_history WHERE query_id = ?", (query_id,))
    db.commit()
    append_audit_log(
        db,
        auth["id"],
        "ADMIN_QUERY_HISTORY_DELETED",
        {"outcome": "Deleted", "deletedQueryId": query_id, "ip": client_ip(request)},
        query_id,
    )
    return {"ok": True, "deletedId": query_id}


@app.delete("/api/admin/queries/{query_id}")
def delete_admin_query_delete(query_id: int, request: Request, auth: dict[str, Any] = Depends(require_admin)):
    return delete_admin_query(query_id, request, auth)


@app.post("/api/admin/queries/{query_id}/delete")
def delete_admin_query_post(query_id: int, request: Request, auth: dict[str, Any] = Depends(require_admin)):
    return delete_admin_query(query_id, request, auth)


@app.post("/api/admin/queries/delete-batch")
async def delete_admin_queries_batch(request: Request, auth: dict[str, Any] = Depends(require_admin)):
    body = await request.json()
    ids = body.get("ids")
    if not isinstance(ids, list) or not 1 <= len(ids) <= 100:
        raise HTTPException(status_code=400, detail="Provide between 1 and 100 query IDs to delete.")
    normalized = list(dict.fromkeys([int(value) for value in ids if isinstance(value, (int, float)) and float(value).is_integer() and int(value) > 0]))
    if not normalized or len(normalized) != len(ids):
        raise HTTPException(status_code=400, detail="All query IDs must be valid positive integers.")
    db = get_db()
    placeholders = ",".join("?" for _ in normalized)
    existing = db.execute(
        f"SELECT id FROM queries WHERE id IN ({placeholders}) AND deleted_at IS NULL",
        normalized,
    ).fetchall()
    if not existing:
        raise HTTPException(status_code=404, detail="No matching active query history records found.")
    active_ids = [row["id"] for row in existing]
    placeholders = ",".join("?" for _ in active_ids)
    db.execute(
        f"UPDATE queries SET deleted_at = datetime('now'), deleted_by = ?, noisy_result_json = NULL WHERE id IN ({placeholders})",
        [auth["id"]] + active_ids,
    )
    db.execute(
        f"DELETE FROM query_history WHERE query_id IN ({placeholders})",
        active_ids,
    )
    db.commit()
    append_audit_log(
        db,
        auth["id"],
        "ADMIN_QUERY_HISTORY_BATCH_DELETED",
        {"outcome": "Deleted", "deletedCount": len(active_ids), "deletedQueryIds": active_ids, "ip": client_ip(request)},
    )
    return {"ok": True, "deletedCount": len(active_ids), "deletedIds": active_ids}


DIST_DIR = Path(__file__).resolve().parent.parent / "dist"

if DIST_DIR.exists():
    app.mount("/assets", StaticFiles(directory=DIST_DIR / "assets"), name="assets")

    @app.get("/{full_path:path}")
    def serve_spa(full_path: str):
        candidate = DIST_DIR / full_path
        if full_path and candidate.is_file():
            return FileResponse(candidate)
        index_file = DIST_DIR / "index.html"
        if index_file.exists():
            return FileResponse(index_file)
        raise HTTPException(status_code=404, detail="Frontend build not found.")
