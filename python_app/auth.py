from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import os
import re
import secrets
from fastapi import Cookie, Depends, Header, HTTPException, Request, Response
from fastapi.responses import JSONResponse

from crypto_utils import generate_random_token, hash_password, sha256_hex, verify_password
from db import _db_lock, get_db

EMAIL_RE = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")
USERNAME_RE = re.compile(r"^[a-zA-Z0-9_.-]{3,32}$")
BRANCH_CODE_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,30}$")
SESSION_COOKIE_NAME = "leaklock_session"


def _branch_passcode_fp(db, passcode: str) -> str:
    row = db.execute(
        "SELECT setting_value FROM system_settings WHERE setting_key = 'branch_passcode_salt'"
    ).fetchone()
    if row and row[0]:
        salt = row[0]
    else:
        salt = secrets.token_hex(32)
        db.execute(
            "INSERT INTO system_settings (setting_key, setting_value) VALUES ('branch_passcode_salt', ?) ON CONFLICT (setting_key) DO NOTHING",
            [salt],
        )
        salt = db.execute(
            "SELECT setting_value FROM system_settings WHERE setting_key = 'branch_passcode_salt'"
        ).fetchone()[0]
    return hmac.new(salt.encode("utf-8"), passcode.strip().encode("utf-8"), hashlib.sha256).hexdigest()


compute_branch_passcode_fingerprint = _branch_passcode_fp


def create_user_session(
    db,
    user_id: int,
    remember_me: bool = False,
    ip_address: str = "unknown",
    user_agent: str = "",
) -> tuple[str, str]:
    raw_token = generate_random_token(32)
    token_hash = sha256_hex(raw_token)
    delta = timedelta(days=30) if remember_me else timedelta(hours=12)
    expires_at = (datetime.now(timezone.utc) + delta).isoformat()
    db.execute(
        """
        INSERT INTO user_sessions (user_id, token_hash, remember_me, ip_address, user_agent, expires_at)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        [user_id, token_hash, bool(remember_me), ip_address, (user_agent or "")[:200], expires_at],
    )
    return raw_token, expires_at


def attach_session_cookie(response: Response, raw_token: str, remember_me: bool = False) -> None:
    max_age = 30 * 24 * 60 * 60 if remember_me else 12 * 60 * 60
    is_prod = bool(os.environ.get("RENDER") or os.environ.get("ENVIRONMENT") == "production")
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=raw_token,
        httponly=True,
        samesite="lax",
        secure=is_prod,
        max_age=max_age,
        path="/",
    )


def revoke_session_token(token: str) -> None:
    if not token:
        return
    with _db_lock:
        get_db().execute(
            "UPDATE user_sessions SET revoked_at = CURRENT_TIMESTAMP WHERE token_hash = ? AND revoked_at IS NULL",
            [sha256_hex(token)],
        )


def _extract_token(authorization: str | None, cookie_token: str | None) -> str | None:
    if authorization and authorization.lower().startswith("bearer "):
        tok = authorization[7:].strip()
        if tok:
            return tok
    if cookie_token:
        return cookie_token.strip() or None
    return None


def authenticate_session_token(raw_token: str | None) -> tuple[dict | None, int, str | None]:
    if not raw_token:
        return None, 401, "Authentication required."

    token_hash = sha256_hex(raw_token)
    with _db_lock:
        row = get_db().execute(
            """
            SELECT s.id, s.expires_at,
                   u.id, u.username, u.full_name, u.email, r.name, u.is_active,
                   u.branch_id, b.name, b.code, COALESCE(u.avatar_url, ''), COALESCE(u.email_verified, TRUE),
                   b.deleted_at
            FROM user_sessions s
            INNER JOIN users u ON u.id = s.user_id
            INNER JOIN roles r ON r.id = u.role_id
            INNER JOIN branches b ON b.id = u.branch_id
            WHERE s.token_hash = ? AND s.revoked_at IS NULL
            """,
            [token_hash],
        ).fetchone()

    if not row:
        return None, 401, "Session invalid or expired."
    try:
        expires_dt = datetime.fromisoformat(row[1])
        if expires_dt.tzinfo is None:
            expires_dt = expires_dt.replace(tzinfo=timezone.utc)
        if expires_dt <= datetime.now(timezone.utc):
            return None, 401, "Session expired."
    except ValueError:
        return None, 401, "Session expired."

    if row[13] is not None:
        return None, 403, "This branch has been deleted by an administrator."
    if not row[7]:
        return None, 403, "Account deactivated by administrator."

    return {
        "sessionId": int(row[0]),
        "token": raw_token,
        "id": int(row[2]),
        "username": row[3],
        "fullName": row[4],
        "email": row[5],
        "role": row[6],
        "branchId": int(row[8]),
        "branchName": row[9],
        "branchCode": row[10],
        "avatarUrl": row[11],
        "emailVerified": bool(row[12]),
    }, 200, None


def get_current_user(
    authorization: str | None = Header(default=None),
    leaklock_session: str | None = Cookie(default=None),
) -> dict:
    raw_token = _extract_token(authorization, leaklock_session)
    user, status, detail = authenticate_session_token(raw_token)
    if not user:
        raise HTTPException(status_code=status, detail=detail or "Authentication required.")
    return user


def require_admin(current_user: dict = Depends(get_current_user)) -> dict:
    if current_user["role"] != "Admin":
        raise HTTPException(status_code=403, detail="Administrator access required.")
    return current_user


def verify_server_admin_passcode(passcode: str, branch_id: int | None = None) -> tuple[bool, bool, str | None]:
    with _db_lock:
        db = get_db()
        if branch_id is not None:
            brow = db.execute(
                "SELECT server_admin_passcode_hash FROM branches WHERE id = ?", [branch_id]
            ).fetchone()
            if brow and brow[0]:
                if not passcode or not verify_password(passcode.strip(), brow[0]):
                    return True, False, "Invalid Branch Server Admin Passcode."
                return True, True, None
        row = db.execute(
            "SELECT setting_value FROM system_settings WHERE setting_key = 'admin_setup_passcode_hash'"
        ).fetchone()
    if row and row[0]:
        if not passcode or not verify_password(passcode.strip(), row[0]):
            return True, False, "Invalid Server Admin Passcode."
        return True, True, None

    env_passcode = os.environ.get("LEAKLOCK_ADMIN_PASSCODE", "").strip()
    if env_passcode:
        if not passcode or not hmac.compare_digest(passcode.strip(), env_passcode):
            return True, False, "Invalid Server Admin Passcode."
        return True, True, None

    return False, False, "Server Admin Passcode is not configured on this server."


def register_user(
    username: str,
    full_name: str,
    email: str,
    password: str,
    branch_id: int = 1,
    ip_address: str = "unknown",
    user_agent: str = "",
) -> tuple[dict, int]:
    clean_username = (username or "").strip().lower()
    clean_name = (full_name or "").strip()
    clean_email = (email or "").strip().lower()

    if not USERNAME_RE.match(clean_username):
        return {"error": "Username must be 3-32 chars (letters, numbers, _, ., -)."}, 400
    if len(clean_name) < 2 or len(clean_name) > 100:
        return {"error": "Full name must be between 2 and 100 characters."}, 400
    if not EMAIL_RE.match(clean_email):
        return {"error": "Enter a valid email address."}, 400
    if (
        not isinstance(password, str)
        or len(password) < 8
        or not re.search(r"[A-Z]", password)
        or not re.search(r"[a-z]", password)
        or not re.search(r"[0-9]", password)
    ):
        return {"error": "Password must be >=8 chars with upper, lower, and numeric characters."}, 400

    pw_hash = hash_password(password)
    with _db_lock:
        db = get_db()
        brow = db.execute("SELECT id, name, code FROM branches WHERE id = ? AND deleted_at IS NULL", [branch_id]).fetchone()
        if not brow:
            return {"error": "Selected branch was not found."}, 400
        if db.execute("SELECT id FROM users WHERE LOWER(email) = ?", [clean_email]).fetchone():
            return {"error": "An account with this email already exists."}, 409
        if db.execute("SELECT id FROM users WHERE LOWER(username) = ?", [clean_username]).fetchone():
            return {"error": "An account with this username already exists."}, 409

        role_row = db.execute("SELECT id FROM roles WHERE name = 'User'").fetchone()
        new_user = db.execute(
            """
            INSERT INTO users (username, full_name, email, password_hash, role_id, branch_id, is_active)
            VALUES (?, ?, ?, ?, ?, ?, TRUE)
            RETURNING id
            """,
            [clean_username, clean_name, clean_email, pw_hash, role_row[0], brow[0]],
        ).fetchone()
        user_id = int(new_user[0])

        db.execute(
            """
            INSERT INTO privacy_budgets (user_id, total_epsilon, used_epsilon, max_query_epsilon)
            VALUES (?, 5.0, 0.0, 1.0)
            """,
            [user_id],
        )
        raw_token, expires_at = create_user_session(db, user_id, False, ip_address, user_agent)

    return {
        "token": raw_token,
        "expiresAt": expires_at,
        "user": {
            "id": user_id,
            "username": clean_username,
            "fullName": clean_name,
            "email": clean_email,
            "role": "User",
            "branchId": int(brow[0]),
            "branchName": brow[1],
            "branchCode": brow[2],
            "avatarUrl": "",
            "emailVerified": True,
        },
    }, 201


def admin_signup(data: dict, ip_address: str = "unknown", user_agent: str = "") -> tuple[dict, int]:
    clean_name = (data.get("fullName") or "").strip()
    clean_email = (data.get("email") or "").strip().lower()
    clean_username = (data.get("username") or clean_email.split("@")[0]).strip().lower()
    password = data.get("password") or ""
    create_branch = bool(data.get("createBranch"))

    if len(clean_name) < 2 or not EMAIL_RE.match(clean_email) or len(password) < 8:
        return {"error": "Valid full name, email, and >=8 char password are required."}, 400
    if not USERNAME_RE.match(clean_username):
        return {"error": "Invalid username format."}, 400

    with _db_lock:
        db = get_db()
        if db.execute(
            "SELECT id FROM users WHERE LOWER(email) = ? OR LOWER(username) = ?",
            [clean_email, clean_username],
        ).fetchone():
            return {"error": "An account with this email or username already exists."}, 409

        if create_branch:
            bname = (data.get("branchName") or "").strip()
            bcode = re.sub(r"[^a-z0-9_-]+", "-", (data.get("branchCode") or bname).strip().lower()).strip("-")[:30]
            bpass = (data.get("branchAdminPasscode") or data.get("passcode") or "").strip()
            if len(bname) < 2 or not BRANCH_CODE_RE.match(bcode) or len(bpass) < 8:
                return {"error": "Branch name, valid code, and unique >=8 char Server Admin Passcode required."}, 400
            if db.execute("SELECT id FROM branches WHERE code = ?", [bcode]).fetchone():
                return {"error": "Branch code already exists."}, 409
            fp = _branch_passcode_fp(db, bpass)
            if db.execute("SELECT id FROM branches WHERE server_admin_passcode_fp = ?", [fp]).fetchone():
                return {"error": "Every branch must have a unique Server Admin Passcode."}, 409
            brow = db.execute(
                """
                INSERT INTO branches (name, code, server_admin_passcode_hash, server_admin_passcode_fp)
                VALUES (?, ?, ?, ?)
                RETURNING id, name, code
                """,
                [bname, bcode, hash_password(bpass), fp],
            ).fetchone()
        else:
            bid = int(data.get("branchId") or 1)
            brow = db.execute("SELECT id, name, code FROM branches WHERE id = ? AND deleted_at IS NULL", [bid]).fetchone()
            if not brow:
                return {"error": "Selected branch not found."}, 400
            configured, valid, err = verify_server_admin_passcode(data.get("passcode", ""), bid)
            if configured and not valid:
                return {"error": err or "Invalid Server Admin Passcode."}, 401

        role_row = db.execute("SELECT id FROM roles WHERE name = 'Admin'").fetchone()
        new_user = db.execute(
            """
            INSERT INTO users (username, full_name, email, password_hash, role_id, branch_id, is_active)
            VALUES (?, ?, ?, ?, ?, ?, TRUE)
            RETURNING id
            """,
            [clean_username, clean_name, clean_email, hash_password(password), role_row[0], brow[0]],
        ).fetchone()
        uid = int(new_user[0])
        db.execute(
            "INSERT INTO privacy_budgets (user_id, total_epsilon, used_epsilon, max_query_epsilon) VALUES (?, 5.0, 0.0, 1.0)",
            [uid],
        )
        raw_token, expires_at = create_user_session(db, uid, False, ip_address, user_agent)

    return {
        "token": raw_token,
        "expiresAt": expires_at,
        "user": {
            "id": uid,
            "username": clean_username,
            "fullName": clean_name,
            "email": clean_email,
            "role": "Admin",
            "branchId": int(brow[0]),
            "branchName": brow[1],
            "branchCode": brow[2],
            "avatarUrl": "",
            "emailVerified": True,
        },
    }, 201


def login_user(
    identifier: str,
    password: str,
    branch_id: int | None = None,
    branch_code: str | None = None,
    remember_me: bool = False,
    ip_address: str = "unknown",
    user_agent: str = "",
) -> tuple[dict, int]:
    clean_id = (identifier or "").strip().lower()
    if not clean_id or not isinstance(password, str):
        return {"error": "Email/username and password are required."}, 400

    with _db_lock:
        db = get_db()
        row = db.execute(
            """
            SELECT u.id, u.username, u.full_name, u.email, u.password_hash, r.name, u.is_active,
                   u.branch_id, b.name, b.code, COALESCE(u.avatar_url, ''), COALESCE(u.email_verified, TRUE)
            FROM users u
            INNER JOIN roles r ON r.id = u.role_id
            INNER JOIN branches b ON b.id = u.branch_id
            WHERE LOWER(u.email) = ? OR LOWER(u.username) = ?
            """,
            [clean_id, clean_id],
        ).fetchone()

        if not row or not row[4] or not verify_password(password, row[4]):
            return {"error": "Invalid credentials. Check your Email/Username and Account Passcode."}, 401

        if branch_id is not None and int(row[7]) != int(branch_id):
            return {"error": "Credentials do not match the selected branch."}, 401
        if branch_code and str(row[9]).lower() != branch_code.strip().lower():
            return {"error": "Credentials do not match the selected branch."}, 401
        if not row[6]:
            return {"error": "Account deactivated by administrator."}, 403

        raw_token, expires_at = create_user_session(db, int(row[0]), remember_me, ip_address, user_agent)

    return {
        "token": raw_token,
        "expiresAt": expires_at,
        "user": {
            "id": int(row[0]),
            "username": row[1],
            "fullName": row[2],
            "email": row[3],
            "role": row[5],
            "branchId": int(row[7]),
            "branchName": row[8],
            "branchCode": row[9],
            "avatarUrl": row[10],
            "emailVerified": bool(row[11]),
        },
    }, 200


def json_with_session(payload: dict, status_code: int, remember_me: bool = False) -> JSONResponse:
    res = JSONResponse(content=payload, status_code=status_code)
    if status_code < 400 and isinstance(payload.get("token"), str):
        attach_session_cookie(res, payload["token"], remember_me)
    return res
