import base64
from functools import wraps
import json
import os
import re
import sys
import time

sys.path.insert(0, os.path.dirname(__file__))

from fastapi import HTTPException
from flask import Blueprint, Flask, g, jsonify, make_response, request, send_from_directory

import admin as fastapi_admin
import app as fastapi_app
from audit_logger import append_audit_log
from auth import (
    SESSION_COOKIE_NAME,
    admin_signup,
    authenticate_session_token,
    compute_branch_passcode_fingerprint,
    login_user,
    register_user,
    revoke_session_token,
    verify_server_admin_passcode,
)
from crypto_utils import hash_password, verify_password
from db import _db_lock, get_db, switch_active_database_file
from privacy import analyze_user_similarity, compute_dp_result, evaluate_cohort, parse_analytical_query

DIST_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "dist"))

app = Flask(__name__, static_folder=None)


@app.after_request
def _add_no_store(response):
    if request.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    return response


@app.errorhandler(HTTPException)
def _handle_http_exc(exc: HTTPException):
    return jsonify({"error": str(exc.detail)}), exc.status_code


def _json_body() -> dict:
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return {}
    enc = data.get("encodedPayload")
    if isinstance(enc, str):
        try:
            decoded = base64.b64decode(enc).decode("utf-8")
            parsed = json.loads(decoded)
            if isinstance(parsed, dict):
                return parsed
        except Exception:
            return {}
    return data


def _extract_raw_token() -> str | None:
    auth_header = request.headers.get("Authorization") or ""
    if auth_header.lower().startswith("bearer "):
        tok = auth_header[7:].strip()
        if tok:
            return tok
    cookie_tok = request.cookies.get(SESSION_COOKIE_NAME)
    if cookie_tok:
        return cookie_tok.strip() or None
    return None


def _require_auth(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        user, status, detail = authenticate_session_token(_extract_raw_token())
        if not user:
            return jsonify({"error": detail or "Authentication required."}), status
        g.current_user = user
        return fn(*args, **kwargs)

    return wrapper


def _require_admin(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        user, status, detail = authenticate_session_token(_extract_raw_token())
        if not user:
            return jsonify({"error": detail or "Authentication required."}), status
        if user["role"] != "Admin":
            return jsonify({"error": "Administrator access required."}), 403
        g.current_user = user
        return fn(*args, **kwargs)

    return wrapper


def _flask_with_session(payload: dict, status_code: int, remember_me: bool = False):
    resp = make_response(jsonify(payload), status_code)
    if status_code < 400 and isinstance(payload.get("token"), str):
        max_age = 30 * 24 * 60 * 60 if remember_me else 12 * 60 * 60
        is_prod = bool(os.environ.get("RENDER") or os.environ.get("ENVIRONMENT") == "production")
        resp.set_cookie(
            SESSION_COOKIE_NAME,
            value=payload["token"],
            httponly=True,
            samesite="Lax",
            secure=is_prod,
            max_age=max_age,
            path="/",
        )
    return resp


def _client_ip() -> str:
    return request.remote_addr or "unknown"


@app.get("/api/health")
def health():
    return jsonify({"status": "ok", "service": "LeakLock-Python-Flask-DuckDB"})


@app.get("/api/auth/config")
def api_auth_config():
    return jsonify(fastapi_app.auth_config())


@app.post("/api/auth/register")
def api_register():
    data = _json_body()
    payload, status = register_user(
        data.get("username", ""),
        data.get("fullName", ""),
        data.get("email", ""),
        data.get("password", ""),
        int(data.get("branchId") or 1),
        _client_ip(),
        request.headers.get("User-Agent", ""),
    )
    if status == 201:
        with _db_lock:
            append_audit_log(
                get_db(),
                payload["user"]["id"],
                None,
                "USER_REGISTERED",
                {"outcome": "Created", "email": payload["user"]["email"]},
            )
    return _flask_with_session(payload, status, remember_me=False)


@app.post("/api/auth/admin-signup")
@app.post("/api/auth/bootstrap")
@app.post("/api/auth/claim-admin")
def api_admin_signup():
    data = _json_body()
    payload, status = admin_signup(data, _client_ip(), request.headers.get("User-Agent", ""))
    if status == 201:
        with _db_lock:
            append_audit_log(
                get_db(),
                payload["user"]["id"],
                None,
                "ADMIN_BOOTSTRAP_CLAIMED",
                {"outcome": "Success", "branch": payload["user"]["branchCode"]},
            )
    return _flask_with_session(payload, status, remember_me=False)


@app.post("/api/auth/login")
def api_login():
    data = _json_body()
    identifier = data.get("identifier") or data.get("email") or ""
    branch_id = data.get("branchId")
    branch_code = data.get("branchCode")
    remember_me = bool(data.get("rememberMe"))
    payload, status = login_user(
        identifier,
        data.get("password", ""),
        int(branch_id) if branch_id else None,
        branch_code,
        remember_me,
        _client_ip(),
        request.headers.get("User-Agent", ""),
    )
    if status == 200:
        with _db_lock:
            append_audit_log(
                get_db(),
                payload["user"]["id"],
                None,
                "USER_LOGIN",
                {"outcome": "Success", "email": payload["user"]["email"]},
            )
    return _flask_with_session(payload, status, remember_me=remember_me)


@app.post("/api/auth/logout")
@_require_auth
def api_logout():
    user = g.current_user
    revoke_session_token(user["token"])
    with _db_lock:
        append_audit_log(
            get_db(),
            user["id"],
            None,
            "USER_LOGOUT",
            {"outcome": "Success", "email": user["email"]},
        )
    resp = make_response(jsonify({"ok": True, "message": "Signed out cleanly."}), 200)
    resp.delete_cookie(SESSION_COOKIE_NAME, path="/")
    return resp


@app.get("/api/auth/me")
@_require_auth
def api_me():
    user_payload = {k: v for k, v in g.current_user.items() if k not in ("token", "sessionId")}
    return jsonify({"user": user_payload})


@app.patch("/api/auth/profile")
@_require_auth
def api_update_profile():
    user = g.current_user
    data = _json_body()
    full_name = data.get("fullName")
    avatar_url = data.get("avatarUrl")

    with _db_lock:
        db = get_db()
        row = db.execute("SELECT full_name, COALESCE(avatar_url, '') FROM users WHERE id = ?", [user["id"]]).fetchone()
        next_name = row[0]
        next_avatar = row[1]

        if full_name is not None:
            if not isinstance(full_name, str) or len(full_name.strip()) < 2 or len(full_name.strip()) > 100:
                return jsonify({"error": "Full name must be between 2 and 100 characters."}), 400
            next_name = full_name.strip()

        if avatar_url is not None:
            if avatar_url in (None, ""):
                next_avatar = ""
            elif (
                isinstance(avatar_url, str)
                and re.match(r"^data:image/(png|jpeg|jpg|webp);base64,[A-Za-z0-9+/=]+$", avatar_url.strip())
                and len(avatar_url.strip()) <= 600_000
            ):
                next_avatar = avatar_url.strip()
            else:
                return jsonify({"error": "Profile photo must be PNG, JPEG, or WebP under 450 KB."}), 400

        db.execute(
            "UPDATE users SET full_name = ?, avatar_url = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
            [next_name, next_avatar, user["id"]],
        )
        append_audit_log(db, user["id"], None, "PROFILE_UPDATED", {"outcome": "Updated"})

    user_payload = {k: v for k, v in user.items() if k not in ("token", "sessionId")}
    user_payload["fullName"] = next_name
    user_payload["avatarUrl"] = next_avatar
    return jsonify({"user": user_payload})


@app.post("/api/auth/change-password")
@_require_auth
def api_change_password():
    user = g.current_user
    if user["role"] != "Admin":
        return jsonify({"error": "Only an Administrator can change account passcodes."}), 403
    data = _json_body()
    curr_pw = str(data.get("currentPassword") or "")
    new_pw = data.get("newPassword") or ""
    if not isinstance(new_pw, str) or len(new_pw) < 8:
        return jsonify({"error": "New passcode must be at least 8 characters long."}), 400
    if not (re.search(r"[A-Z]", new_pw) and re.search(r"[a-z]", new_pw) and re.search(r"[0-9]", new_pw)):
        return jsonify({"error": "New passcode must contain uppercase, lowercase, and numeric characters."}), 400

    with _db_lock:
        db = get_db()
        row = db.execute("SELECT password_hash FROM users WHERE id = ?", [user["id"]]).fetchone()
        if row and row[0] and not verify_password(curr_pw, row[0]):
            return jsonify({"error": "Current passcode is incorrect."}), 401
        db.execute(
            "UPDATE users SET password_hash = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
            [hash_password(new_pw), user["id"]],
        )
        append_audit_log(db, user["id"], None, "ADMIN_PASSCODE_CHANGED", {"outcome": "Success"})
    return jsonify({"message": "Administrator passcode updated successfully."})


@app.post("/api/auth/request-passcode-reset")
def api_request_passcode_reset():
    data = _json_body()
    raw_id = (data.get("identifier") or data.get("email") or "").strip().lower()
    if len(raw_id) < 3:
        return jsonify({"error": "Enter your registered email address or username."}), 400
    reason = str(data.get("reason") or "").strip()[:200]
    with _db_lock:
        db = get_db()
        u = db.execute(
            "SELECT id, email, is_active FROM users WHERE LOWER(email) = ? OR LOWER(username) = ?",
            [raw_id, raw_id],
        ).fetchone()
        if u and u[2]:
            db.execute(
                "INSERT INTO passcode_reset_requests (user_id, reason, status) VALUES (?, ?, 'Pending')",
                [u[0], reason or None],
            )
            append_audit_log(db, u[0], None, "PASSCODE_RESET_REQUESTED", {"outcome": "PendingAdminReview", "email": u[1]})
    return jsonify({
        "ok": True,
        "message": "Passcode reset request submitted. If an active account matches, an Administrator can update your passcode.",
    })


@app.post("/api/auth/admin-recover-passcode")
def api_recover_passcode():
    data = _json_body()
    raw_id = (data.get("identifier") or data.get("email") or "").strip().lower()
    passcode = data.get("passcode") or ""
    new_pw = data.get("newPassword") or ""

    if len(raw_id) < 3:
        return jsonify({"error": "Enter a valid account email address or username."}), 400
    if len(new_pw) < 8:
        return jsonify({"error": "New passcode must be at least 8 characters long."}), 400

    with _db_lock:
        db = get_db()
        target = db.execute(
            """
            SELECT u.id, r.name, u.is_active, u.branch_id, u.email
            FROM users u INNER JOIN roles r ON r.id = u.role_id
            WHERE LOWER(u.email) = ? OR LOWER(u.username) = ?
            """,
            [raw_id, raw_id],
        ).fetchone()
        if not target or not target[2]:
            return jsonify({"error": "No active account found for that email or username."}), 404

    configured, valid, err = verify_server_admin_passcode(passcode, int(target[3]))
    if not configured or not valid:
        return jsonify({"error": err or "Invalid Server Admin Passcode."}), 401

    new_hash = hash_password(new_pw)
    with _db_lock:
        db = get_db()
        db.execute("UPDATE users SET password_hash = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?", [new_hash, target[0]])
        db.execute(
            "UPDATE user_sessions SET revoked_at = CURRENT_TIMESTAMP WHERE user_id = ? AND revoked_at IS NULL",
            [target[0]],
        )
        db.execute(
            "UPDATE passcode_reset_requests SET status = 'Resolved', resolved_by = ?, resolved_at = CURRENT_TIMESTAMP WHERE user_id = ? AND status = 'Pending'",
            [target[0], target[0]],
        )
        append_audit_log(db, target[0], None, "PASSCODE_RECOVERED", {"outcome": "Success", "role": target[1], "email": target[4]})
    return jsonify({"ok": True, "role": target[1], "message": f"{target[1]} passcode updated. Sign in with your new passcode."})


@app.get("/api/dashboard/summary")
@_require_auth
def api_dashboard_summary():
    return jsonify(fastapi_app.dashboard_summary(g.current_user))


@app.get("/api/queries/schema-info")
@_require_auth
def api_query_schema_info():
    return jsonify(fastapi_app.query_schema_info(g.current_user))


@app.post("/api/queries/submit")
@_require_auth
def api_submit_query():
    started = time.time()
    uid = g.current_user["id"]
    data = _json_body()
    query_text = data.get("queryText") or ""
    if not query_text and isinstance(data.get("encodedQuery"), str):
        try:
            query_text = base64.b64decode(data["encodedQuery"]).decode("utf-8")
        except Exception:
            query_text = ""
    try:
        eps_cost = float(data.get("epsilonCost", 0.5))
    except (TypeError, ValueError):
        return jsonify({"error": "Invalid epsilonCost."}), 400
    if eps_cost < 0.1 or eps_cost > 2.0:
        return jsonify({"error": "Epsilon cost must be between 0.1 and 2.0."}), 400

    ok, parsed = parse_analytical_query(query_text)
    if not ok:
        with _db_lock:
            db = get_db()
            qrow = db.execute(
                """
                INSERT INTO queries
                (user_id, dataset_name, query_text, normalized_signature, operation_type, target_attribute,
                 filter_predicate, cohort_size, status, block_reason, similarity_score, risk_score, risk_level, epsilon_cost)
                VALUES (?, 'employees', ?, 'BLOCKED_INVALID_SYNTAX', 'INVALID', 'none', '{}', 0, 'Blocked', ?, 0, 95, 'Critical', 0)
                RETURNING id
                """,
                [uid, str(query_text)[:400], parsed],
            ).fetchone()
            qid = int(qrow[0])
            db.execute(
                """
                INSERT INTO leakage_alerts (user_id, query_id, alert_type, severity, description, recommended_action)
                VALUES (?, ?, 'SQL_FIREWALL_BLOCK', 'Critical', ?, 'Use approved single-aggregate SELECT syntax.')
                """,
                [uid, qid, parsed],
            )
            append_audit_log(db, uid, qid, "QUERY_BLOCKED_SQL_FIREWALL", {"outcome": "Blocked", "reason": parsed})
        return jsonify({"queryId": qid, "status": "Blocked", "blockReason": parsed, "riskScore": 95}), 400

    row_ids, values = evaluate_cohort(parsed)
    cohort_size = len(row_ids)
    sim = analyze_user_similarity(uid, parsed, row_ids)

    with _db_lock:
        db = get_db()
        brow = db.execute("SELECT total_epsilon, used_epsilon FROM privacy_budgets WHERE user_id = ?", [uid]).fetchone()
        remaining = round(max(0.0, float(brow[0]) - float(brow[1])), 4) if brow else 0.0

        block_reason = None
        risk_level = "Low"
        risk_score = 15.0
        alert_type = None

        if cohort_size < 5:
            block_reason = f"Small-cohort k-anonymity block: {cohort_size} record(s) < 5."
            risk_level, risk_score, alert_type = "Critical", 88.0, "SMALL_COHORT_PROBE"
        elif sim["differencingDetected"]:
            block_reason = sim["differencingReason"]
            risk_level, risk_score, alert_type = "Critical", 92.0, "CUMULATIVE_DIFFERENCING_ATTACK"
        elif sim["exactRepeatDetected"]:
            block_reason = "Repeated identical aggregate query blocked to prevent noise-averaging."
            risk_level, risk_score, alert_type = "High", 82.0, "REPEATED_AVERAGING_PROBE"
        elif remaining + 1e-9 < eps_cost:
            block_reason = f"Insufficient privacy budget ({remaining:.2f} left, {eps_cost:.2f} required)."
            risk_level, risk_score, alert_type = "High", 76.0, "PRIVACY_BUDGET_EXHAUSTED"
        else:
            risk_score = float(min(72, max(8, (22 if cohort_size < 12 else 5) + round(sim["maxSimilarityScore"] * 38) + round(eps_cost * 18))))
            risk_level = "High" if risk_score >= 60 else ("Medium" if risk_score >= 35 else "Low")

        status = "Blocked" if block_reason else "Allowed"
        dp_result = compute_dp_result(parsed["operation"], parsed["attribute"], values, eps_cost) if status == "Allowed" else None
        charged = eps_cost if status == "Allowed" else 0.0

        qrow = db.execute(
            """
            INSERT INTO queries
            (user_id, dataset_name, query_text, normalized_signature, operation_type, target_attribute,
             filter_predicate, cohort_size, status, block_reason, similarity_score, risk_score, risk_level,
             epsilon_cost, noisy_result_json, recommended_action)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            RETURNING id
            """,
            [
                uid,
                parsed["dataset"],
                parsed["rawText"],
                parsed["normalizedSignature"],
                parsed["operation"],
                parsed["attribute"],
                json.dumps(parsed["filters"]),
                cohort_size,
                status,
                block_reason,
                sim["maxSimilarityScore"],
                risk_score,
                risk_level,
                charged,
                json.dumps(dp_result) if dp_result else None,
                "Safe DP execution" if status == "Allowed" else "Broaden query filters",
            ],
        ).fetchone()
        qid = int(qrow[0])

        if status == "Allowed":
            db.execute(
                "UPDATE privacy_budgets SET used_epsilon = ROUND(used_epsilon + ?, 4), updated_at = CURRENT_TIMESTAMP WHERE user_id = ?",
                [charged, uid],
            )
            db.execute(
                """
                INSERT INTO privacy_budget_transactions (user_id, query_id, epsilon_delta, balance_before, balance_after, reason)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                [uid, qid, charged, remaining, round(max(0.0, remaining - charged), 4), parsed["normalizedSignature"]],
            )
        if alert_type:
            db.execute(
                """
                INSERT INTO leakage_alerts (user_id, query_id, alert_type, severity, description, recommended_action)
                VALUES (?, ?, ?, ?, ?, 'Review query filters.')
                """,
                [uid, qid, alert_type, risk_level, block_reason],
            )

        db.execute(
            "INSERT INTO query_history (query_id, user_id, event_type, execution_ms, details) VALUES (?, ?, ?, ?, ?)",
            [qid, uid, "DP_QUERY_EXECUTED" if status == "Allowed" else "QUERY_BLOCKED", max(1, int((time.time() - started) * 1000)), block_reason or "OK"],
        )
        append_audit_log(db, uid, qid, f"QUERY_{status.upper()}", {"outcome": status, "riskLevel": risk_level, "epsilonCost": charged})
        after_budget = db.execute("SELECT total_epsilon, used_epsilon FROM privacy_budgets WHERE user_id = ?", [uid]).fetchone()

    return jsonify({
        "queryId": qid,
        "status": status,
        "blockReason": block_reason,
        "similarityScore": sim["maxSimilarityScore"],
        "riskScore": risk_score,
        "riskLevel": risk_level,
        "epsilonCost": charged,
        "dpResult": dp_result,
        "budget": {
            "totalEpsilon": float(after_budget[0]),
            "usedEpsilon": float(after_budget[1]),
            "remainingEpsilon": round(max(0.0, float(after_budget[0]) - float(after_budget[1])), 4),
        },
    })


@app.get("/api/queries/history")
@_require_auth
def api_query_history():
    uid = g.current_user["id"]
    qp = request.args
    search = (qp.get("search") or "").strip()
    enc = (qp.get("encodedSearch") or "").strip()
    if enc and len(enc) <= 2048:
        try:
            search = base64.b64decode(enc).decode("utf-8").strip()
        except Exception:
            pass
    status = (qp.get("status") or "ALL").strip()
    risk = (qp.get("risk") or "ALL").strip()
    page = max(1, int(qp.get("page") or 1))
    page_size = min(50, max(5, int(qp.get("pageSize") or 10)))
    offset = (page - 1) * page_size

    where_parts = ["user_id = ?", "deleted_at IS NULL"]
    params: list = [uid]
    if search:
        where_parts.append("(query_text ILIKE ? OR target_attribute ILIKE ?)")
        like = f"%{search}%"
        params.extend([like, like])
    if status in ("Allowed", "Blocked"):
        where_parts.append("status = ?")
        params.append(status)
    if risk in ("Low", "Medium", "High", "Critical"):
        where_parts.append("risk_level = ?")
        params.append(risk)
    where_sql = " AND ".join(where_parts)

    with _db_lock:
        db = get_db()
        total = int(db.execute(f"SELECT COUNT(*) FROM queries WHERE {where_sql}", params).fetchone()[0])
        rows = db.execute(
            f"""
            SELECT id, dataset_name, query_text, operation_type, target_attribute, filter_predicate,
                   status, block_reason, similarity_score, risk_score, risk_level, epsilon_cost,
                   noisy_result_json, recommended_action, created_at
            FROM queries
            WHERE {where_sql}
            ORDER BY id DESC LIMIT ? OFFSET ?
            """,
            params + [page_size, offset],
        ).fetchall()
    return jsonify({
        "total": total,
        "page": page,
        "pageSize": page_size,
        "totalPages": max(1, (total + page_size - 1) // page_size),
        "items": [
            {
                "id": r[0],
                "datasetName": r[1],
                "queryText": r[2],
                "operationType": r[3],
                "targetAttribute": r[4],
                "filters": json.loads(r[5] or "{}"),
                "status": r[6],
                "blockReason": r[7],
                "similarityScore": r[8],
                "riskScore": r[9],
                "riskLevel": r[10],
                "epsilonCost": r[11],
                "dpResult": json.loads(r[12]) if r[12] else None,
                "recommendedAction": r[13],
                "createdAt": str(r[14]),
            }
            for r in rows
        ],
    })


@app.get("/api/queries/<int:query_id>")
@_require_auth
def api_query_detail(query_id: int):
    return jsonify(fastapi_app.get_query_detail(query_id, g.current_user))


@app.get("/api/privacy/budget")
@_require_auth
def api_privacy_budget():
    return jsonify(fastapi_app.privacy_budget(g.current_user))


@app.get("/api/alerts")
@_require_auth
def api_list_alerts():
    return jsonify(fastapi_app.list_alerts(g.current_user))


@app.post("/api/alerts/<int:alert_id>/read")
@_require_auth
def api_mark_alert_read(alert_id: int):
    return jsonify(fastapi_app.mark_alert_read(alert_id, g.current_user))


@app.post("/api/alerts/read-all")
@_require_auth
def api_mark_all_alerts_read():
    return jsonify(fastapi_app.mark_all_alerts_read(g.current_user))


admin_bp = Blueprint("flask_admin", __name__, url_prefix="/api/admin")


@admin_bp.get("/overview")
@_require_admin
def admin_overview():
    return jsonify(fastapi_admin.overview(g.current_user))


@admin_bp.patch("/users/<int:target_id>/status")
@_require_admin
def admin_user_status(target_id: int):
    current_user = g.current_user
    data = _json_body()
    is_active = data.get("isActive")
    if not isinstance(is_active, bool):
        return jsonify({"error": "Valid boolean isActive is required."}), 400
    if target_id == current_user["id"] and not is_active:
        return jsonify({"error": "Administrators cannot deactivate their own active session account."}), 400

    with _db_lock:
        db = get_db()
        existing = db.execute(
            "SELECT id FROM users WHERE id = ? AND branch_id = ?",
            [target_id, current_user["branchId"]],
        ).fetchone()
        if not existing:
            return jsonify({"error": "User not found in your branch."}), 404
        db.execute(
            "UPDATE users SET is_active = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND branch_id = ?",
            [is_active, target_id, current_user["branchId"]],
        )
        if not is_active:
            db.execute(
                "UPDATE user_sessions SET revoked_at = CURRENT_TIMESTAMP WHERE user_id = ? AND revoked_at IS NULL",
                [target_id],
            )
        append_audit_log(
            db,
            current_user["id"],
            None,
            "ADMIN_USER_ACTIVATED" if is_active else "ADMIN_USER_DEACTIVATED",
            {"outcome": "Updated", "targetUserId": target_id},
        )
    return jsonify({"ok": True})


@admin_bp.patch("/users/<int:target_id>/role")
@_require_admin
def admin_user_role(target_id: int):
    current_user = g.current_user
    data = _json_body()
    role = data.get("role")
    if role not in ("Admin", "User"):
        return jsonify({"error": "Role must be 'Admin' or 'User'."}), 400
    if target_id == current_user["id"] and role != "Admin":
        return jsonify({"error": "Administrators cannot demote themselves while signed in."}), 400

    with _db_lock:
        db = get_db()
        role_row = db.execute("SELECT id FROM roles WHERE name = ?", [role]).fetchone()
        target = db.execute(
            "SELECT id FROM users WHERE id = ? AND branch_id = ?",
            [target_id, current_user["branchId"]],
        ).fetchone()
        if not role_row or not target:
            return jsonify({"error": "User not found in your branch."}), 404
        db.execute(
            "UPDATE users SET role_id = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND branch_id = ?",
            [role_row[0], target_id, current_user["branchId"]],
        )
        append_audit_log(
            db,
            current_user["id"],
            None,
            "ADMIN_ROLE_ASSIGNED",
            {"outcome": "Updated", "targetUserId": target_id, "newRole": role},
        )
    return jsonify({"ok": True})


@admin_bp.patch("/users/<int:target_id>/budget")
@_require_admin
def admin_user_budget(target_id: int):
    current_user = g.current_user
    data = _json_body()
    try:
        val = float(data.get("totalEpsilon"))
    except (TypeError, ValueError):
        return jsonify({"error": "Total epsilon budget must be between 1.0 and 50.0."}), 400
    if val < 1.0 or val > 50.0:
        return jsonify({"error": "Total epsilon budget must be between 1.0 and 50.0."}), 400

    with _db_lock:
        db = get_db()
        row = db.execute(
            """
            SELECT pb.used_epsilon FROM privacy_budgets pb
            INNER JOIN users u ON u.id = pb.user_id
            WHERE pb.user_id = ? AND u.branch_id = ?
            """,
            [target_id, current_user["branchId"]],
        ).fetchone()
        if not row:
            return jsonify({"error": "Privacy budget record not found in your branch."}), 404
        if val < float(row[0]):
            return jsonify({"error": f"Total budget cannot be less than already consumed epsilon ({row[0]})."}), 400
        db.execute(
            "UPDATE privacy_budgets SET total_epsilon = ?, updated_at = CURRENT_TIMESTAMP WHERE user_id = ?",
            [val, target_id],
        )
        append_audit_log(
            db,
            current_user["id"],
            None,
            "ADMIN_PRIVACY_BUDGET_ADJUSTED",
            {"outcome": "Updated", "targetUserId": target_id, "newTotalEpsilon": val},
        )
    return jsonify({"ok": True})


@admin_bp.post("/users/<int:target_id>/passcode")
@_require_admin
def admin_user_passcode(target_id: int):
    current_user = g.current_user
    data = _json_body()
    new_pw = data.get("newPasscode") or ""
    if not isinstance(new_pw, str) or len(new_pw) < 8:
        return jsonify({"error": "Passcode must be at least 8 characters long."}), 400
    if not (re.search(r"[A-Z]", new_pw) and re.search(r"[a-z]", new_pw) and re.search(r"[0-9]", new_pw)):
        return jsonify({"error": "Passcode must contain uppercase, lowercase, and numeric characters."}), 400

    with _db_lock:
        db = get_db()
        target = db.execute(
            "SELECT id, email FROM users WHERE id = ? AND branch_id = ?",
            [target_id, current_user["branchId"]],
        ).fetchone()
        if not target:
            return jsonify({"error": "User not found in your branch."}), 404
        db.execute(
            "UPDATE users SET password_hash = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
            [hash_password(new_pw), target_id],
        )
        if target_id != current_user["id"]:
            db.execute(
                "UPDATE user_sessions SET revoked_at = CURRENT_TIMESTAMP WHERE user_id = ? AND revoked_at IS NULL",
                [target_id],
            )
        db.execute(
            "UPDATE passcode_reset_requests SET status = 'Resolved', resolved_by = ?, resolved_at = CURRENT_TIMESTAMP WHERE user_id = ? AND status = 'Pending'",
            [current_user["id"], target_id],
        )
        append_audit_log(
            db,
            current_user["id"],
            None,
            "ADMIN_USER_PASSCODE_CHANGED",
            {"outcome": "Updated", "targetUserId": target_id, "targetEmail": target[1]},
        )
    return jsonify({"ok": True, "message": f"Passcode updated for {target[1]}."})


@admin_bp.post("/passcode-requests/<int:req_id>/dismiss")
@_require_admin
def admin_dismiss_passcode_request(req_id: int):
    return jsonify(fastapi_admin.dismiss_passcode_request(req_id, g.current_user))


@admin_bp.get("/settings/admin-passcode")
@_require_admin
def admin_get_passcode_settings():
    return jsonify(fastapi_admin.get_admin_passcode_settings(g.current_user))


@admin_bp.post("/settings/admin-passcode")
@_require_admin
def admin_update_passcode_settings():
    current_user = g.current_user
    data = _json_body()
    new_pass = (data.get("newPasscode") or "").strip()
    if len(new_pass) < 8:
        return jsonify({"error": "Server Admin Passcode must be at least 8 characters long."}), 400

    with _db_lock:
        db = get_db()
        fp = compute_branch_passcode_fingerprint(db, new_pass)
        conflict = db.execute(
            "SELECT id, name FROM branches WHERE server_admin_passcode_fp = ? AND id != ?",
            [fp, current_user["branchId"]],
        ).fetchone()
        if conflict:
            return jsonify({"error": f'That Server Admin Passcode is already used by branch "{conflict[1]}".'}), 409
        db.execute(
            """
            UPDATE branches
            SET server_admin_passcode_hash = ?, server_admin_passcode_fp = ?, updated_at = CURRENT_TIMESTAMP
            WHERE id = ?
            """,
            [hash_password(new_pass), fp, current_user["branchId"]],
        )
        append_audit_log(
            db,
            current_user["id"],
            None,
            "BRANCH_ADMIN_PASSCODE_UPDATED",
            {"outcome": "Updated", "branchId": current_user["branchId"]},
        )
    return jsonify({
        "ok": True,
        "envPasscodeActive": bool((os.environ.get("LEAKLOCK_ADMIN_PASSCODE") or "").strip()),
        "dbPasscodeSet": True,
        "branchPasscodeSet": True,
        "message": f"Unique Server Admin Passcode updated for {current_user['branchName']}.",
    })


@admin_bp.post("/settings/admin-passcode/reset")
@_require_admin
def admin_reset_passcode():
    return jsonify(fastapi_admin.reset_admin_passcode(g.current_user))


@admin_bp.get("/branches")
@_require_admin
def admin_list_branches():
    return jsonify(fastapi_admin.list_branches(g.current_user))


@admin_bp.post("/branches")
@_require_admin
def admin_create_branch():
    current_user = g.current_user
    data = _json_body()
    name = (data.get("name") or "").strip()
    if len(name) < 2 or len(name) > 80:
        return jsonify({"error": "Branch name must be between 2 and 80 characters."}), 400
    raw_code = (data.get("code") or name).strip().lower()
    norm_code = re.sub(r"[^a-z0-9_-]+", "-", raw_code).strip("-_")[:30]
    if not fastapi_admin.BRANCH_CODE_RE.match(norm_code):
        return jsonify({"error": "Branch code must be 2 to 30 lowercase letters, numbers, dashes, or underscores."}), 400
    pass_raw = (data.get("serverAdminPasscode") or "").strip()
    if len(pass_raw) < 8:
        return jsonify({"error": "Every branch requires a unique Server Admin Passcode (minimum 8 characters)."}), 400

    conn_name = (data.get("dbConnectionName") or "leaklock.duckdb").strip()
    if not re.match(r"^[a-zA-Z0-9_-]{2,48}\.(duckdb|db)$", conn_name):
        conn_name = "leaklock.duckdb"

    with _db_lock:
        db = get_db()
        if db.execute("SELECT id FROM branches WHERE code = ?", [norm_code]).fetchone():
            return jsonify({"error": f'Branch code "{norm_code}" already exists.'}), 409
        fp = compute_branch_passcode_fingerprint(db, pass_raw)
        dup = db.execute("SELECT id, name FROM branches WHERE server_admin_passcode_fp = ?", [fp]).fetchone()
        if dup:
            return jsonify({"error": f'That Server Admin Passcode is already assigned to branch "{dup[1]}".'}), 409
        brow = db.execute(
            """
            INSERT INTO branches (name, code, server_admin_passcode_hash, server_admin_passcode_fp, db_connection_name)
            VALUES (?, ?, ?, ?, ?)
            RETURNING id
            """,
            [name, norm_code, hash_password(pass_raw), fp, conn_name],
        ).fetchone()
        append_audit_log(
            db,
            current_user["id"],
            None,
            "ADMIN_BRANCH_CREATED",
            {"outcome": "Created", "branchCode": norm_code},
        )
    return jsonify({
        "ok": True,
        "branch": {
            "id": int(brow[0]),
            "name": name,
            "code": norm_code,
            "dbConnectionName": conn_name,
            "hasUniquePasscode": 1,
        },
    }), 201


@admin_bp.delete("/branches/<int:branch_id>")
@admin_bp.post("/branches/<int:branch_id>/delete")
@_require_admin
def admin_delete_branch(branch_id: int):
    data = _json_body()
    passcode = data.get("adminPasscode") or data.get("passcode") or ""
    return jsonify(fastapi_admin._delete_branch_impl(branch_id, passcode, g.current_user))


@admin_bp.get("/database")
@_require_admin
def admin_get_database():
    return jsonify(fastapi_admin.get_database_status(g.current_user))


@admin_bp.post("/database/test")
@_require_admin
def admin_test_database():
    return jsonify(fastapi_admin.test_database(g.current_user))


@admin_bp.post("/database/connect")
@_require_admin
def admin_connect_database():
    current_user = g.current_user
    data = _json_body()
    file_name = (data.get("fileName") or "").strip()
    if not file_name:
        return jsonify({"error": "Database filename (e.g., branch_analytics.duckdb) is required."}), 400
    try:
        status = switch_active_database_file(file_name, current_user["id"])
        with _db_lock:
            db = get_db()
            db.execute(
                "UPDATE branches SET db_connection_name = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
                [status["fileName"], current_user["branchId"]],
            )
            append_audit_log(
                db,
                current_user["id"],
                None,
                "ADMIN_DB_CONNECTION_SWITCHED",
                {"outcome": "Connected", "fileName": status["fileName"]},
            )
        return jsonify({"ok": True, "status": status, "message": f"Connected to database {status['fileName']}."})
    except ValueError as err:
        return jsonify({"error": str(err)}), 400


@admin_bp.get("/audit-logs")
@_require_admin
def admin_audit_logs():
    return jsonify(fastapi_admin.audit_logs(g.current_user))


@admin_bp.post("/audit-logs/verify")
@_require_admin
def admin_verify_audit_logs():
    return jsonify(fastapi_admin.verify_audit_logs(g.current_user))


@admin_bp.get("/report")
@_require_admin
def admin_export_report():
    return jsonify(fastapi_admin.export_report(g.current_user))


@admin_bp.get("/queries/history")
@_require_admin
def admin_branch_query_history():
    args = request.args
    page = max(1, int(args.get("page") or 1))
    page_size = min(50, max(5, int(args.get("pageSize") or 10)))
    return jsonify(
        fastapi_admin.branch_query_history(
            search=(args.get("search") or ""),
            encodedSearch=(args.get("encodedSearch") or ""),
            status=(args.get("status") or "ALL"),
            risk=(args.get("risk") or "ALL"),
            page=page,
            pageSize=page_size,
            current_user=g.current_user,
        )
    )


@admin_bp.delete("/queries/<int:query_id>")
@admin_bp.post("/queries/<int:query_id>/delete")
@_require_admin
def admin_delete_single_query(query_id: int):
    return jsonify(fastapi_admin._delete_single_query_impl(g.current_user, query_id))


@admin_bp.post("/queries/delete-batch")
@_require_admin
def admin_delete_batch_queries():
    current_user = g.current_user
    data = _json_body()
    ids = data.get("ids") or []
    if not isinstance(ids, list) or len(ids) == 0 or len(ids) > 100:
        return jsonify({"error": "Provide between 1 and 100 query IDs to delete."}), 400
    norm_ids = sorted({int(x) for x in ids if isinstance(x, int) or str(x).isdigit()})
    if not norm_ids:
        return jsonify({"error": "All query IDs must be valid positive integers."}), 400

    placeholders = ", ".join(["?"] * len(norm_ids))
    with _db_lock:
        db = get_db()
        existing = db.execute(
            f"""
            SELECT q.id FROM queries q INNER JOIN users u ON u.id = q.user_id
            WHERE q.id IN ({placeholders}) AND u.branch_id = ? AND q.deleted_at IS NULL
            """,
            norm_ids + [current_user["branchId"]],
        ).fetchall()
        if not existing:
            return jsonify({"error": "No matching active query history records found in your branch."}), 404
        active_ids = [int(r[0]) for r in existing]
        ap = ", ".join(["?"] * len(active_ids))
        db.execute(
            f"UPDATE queries SET deleted_at = CURRENT_TIMESTAMP, deleted_by = ?, noisy_result_json = NULL WHERE id IN ({ap})",
            [current_user["id"]] + active_ids,
        )
        db.execute(f"DELETE FROM query_history WHERE query_id IN ({ap})", active_ids)
        append_audit_log(
            db,
            current_user["id"],
            None,
            "ADMIN_QUERY_HISTORY_BATCH_DELETED",
            {"outcome": "Deleted", "deletedCount": len(active_ids), "deletedQueryIds": active_ids},
        )
    return jsonify({"ok": True, "deletedCount": len(active_ids), "deletedIds": active_ids})


app.register_blueprint(admin_bp)


@app.get("/")
@app.get("/<path:full_path>")
def serve_spa(full_path: str = ""):
    if full_path.startswith("api/"):
        return jsonify({"error": "API endpoint not found."}), 404
    candidate = os.path.abspath(os.path.join(DIST_DIR, full_path)) if full_path else ""
    if full_path and candidate.startswith(DIST_DIR + os.sep) and os.path.isfile(candidate):
        return send_from_directory(DIST_DIR, full_path)
    index_path = os.path.join(DIST_DIR, "index.html")
    if os.path.isfile(index_path):
        return send_from_directory(DIST_DIR, "index.html")
    return jsonify({"status": "ok", "service": "LeakLock-Python-Flask-DuckDB"})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "5000")), debug=False)
