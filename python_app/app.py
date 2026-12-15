import base64
from contextlib import asynccontextmanager
import json
import os
import re
import time
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from admin import admin_router
from audit_logger import append_audit_log
from auth import (
    SESSION_COOKIE_NAME,
    admin_signup,
    get_current_user,
    json_with_session,
    login_user,
    register_user,
    revoke_session_token,
    verify_server_admin_passcode,
)
from crypto_utils import hash_password, verify_password
from db import _db_lock, get_active_db_status, get_db
from privacy import analyze_user_similarity, compute_dp_result, evaluate_cohort, parse_analytical_query

DIST_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "dist"))


@asynccontextmanager
async def lifespan(_app: FastAPI):
    get_db()
    yield


app = FastAPI(title="Leak Lock API", version="1.0.0", lifespan=lifespan)
app.include_router(admin_router)


@app.exception_handler(HTTPException)
async def http_exception_handler(_request: Request, exc: HTTPException):
    return JSONResponse(status_code=exc.status_code, content={"error": str(exc.detail)})


async def _get_json_body(request: Request) -> dict:
    try:
        data = await request.json()
    except Exception:
        return {}
    if isinstance(data, dict) and isinstance(data.get("encodedPayload"), str):
        try:
            decoded = base64.b64decode(data["encodedPayload"]).decode("utf-8")
            parsed = json.loads(decoded)
            if isinstance(parsed, dict):
                return parsed
        except Exception:
            return {}
    return data if isinstance(data, dict) else {}


@app.get("/api/health")
def health():
    return {"status": "ok", "service": "LeakLock-Python-FastAPI-DuckDB"}


@app.get("/api/auth/config")
def auth_config():
    with _db_lock:
        db = get_db()
        admin_cnt = int(
            db.execute(
                "SELECT COUNT(*) FROM users u INNER JOIN roles r ON r.id = u.role_id WHERE r.name = 'Admin'"
            ).fetchone()[0]
        )
        branches = db.execute(
            """
            SELECT b.id, b.name, b.code, b.server_admin_passcode_hash,
                   (SELECT COUNT(*) FROM users u INNER JOIN roles r ON r.id = u.role_id WHERE u.branch_id = b.id AND r.name = 'Admin')
            FROM branches b
            WHERE b.deleted_at IS NULL
            ORDER BY b.id ASC
            """
        ).fetchall()
        global_row = db.execute(
            "SELECT setting_value FROM system_settings WHERE setting_key = 'admin_setup_passcode_hash'"
        ).fetchone()
    env_configured = bool((global_row and global_row[0]) or (os.environ.get("LEAKLOCK_ADMIN_PASSCODE") or "").strip())
    db_status = get_active_db_status()
    return {
        "googleClientId": None,
        "googleClientIdInvalid": False,
        "hasAdminAccount": admin_cnt > 0,
        "adminPasscodeConfigured": env_configured or any(bool(b[3]) for b in branches),
        "branches": [
            {
                "id": b[0],
                "name": b[1],
                "code": b[2],
                "hasAdmin": int(b[4]) > 0,
                "passcodeConfigured": bool(b[3]) or env_configured,
            }
            for b in branches
        ],
        "database": {
            "engine": db_status["engine"],
            "fileName": db_status["fileName"],
            "connected": db_status["connected"],
            "branchCount": db_status["branchCount"],
        },
    }


@app.post("/api/auth/register")
async def api_register(request: Request):
    data = await _get_json_body(request)
    ip = request.client.host if request.client else "unknown"
    ua = request.headers.get("user-agent", "")
    payload, status = register_user(
        data.get("username", ""),
        data.get("fullName", ""),
        data.get("email", ""),
        data.get("password", ""),
        int(data.get("branchId") or 1),
        ip,
        ua,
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
    return json_with_session(payload, status, remember_me=False)


@app.post("/api/auth/admin-signup")
@app.post("/api/auth/bootstrap")
@app.post("/api/auth/claim-admin")
async def api_admin_signup(request: Request):
    data = await _get_json_body(request)
    ip = request.client.host if request.client else "unknown"
    ua = request.headers.get("user-agent", "")
    payload, status = admin_signup(data, ip, ua)
    if status == 201:
        with _db_lock:
            append_audit_log(
                get_db(),
                payload["user"]["id"],
                None,
                "ADMIN_BOOTSTRAP_CLAIMED",
                {"outcome": "Success", "branch": payload["user"]["branchCode"]},
            )
    return json_with_session(payload, status, remember_me=False)


@app.post("/api/auth/login")
async def api_login(request: Request):
    data = await _get_json_body(request)
    identifier = data.get("identifier") or data.get("email") or ""
    branch_id = data.get("branchId")
    branch_code = data.get("branchCode")
    remember_me = bool(data.get("rememberMe"))
    ip = request.client.host if request.client else "unknown"
    ua = request.headers.get("user-agent", "")
    payload, status = login_user(
        identifier,
        data.get("password", ""),
        int(branch_id) if branch_id else None,
        branch_code,
        remember_me,
        ip,
        ua,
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
    return json_with_session(payload, status, remember_me=remember_me)


@app.post("/api/auth/logout")
def api_logout(current_user: dict = Depends(get_current_user)):
    revoke_session_token(current_user["token"])
    with _db_lock:
        append_audit_log(
            get_db(),
            current_user["id"],
            None,
            "USER_LOGOUT",
            {"outcome": "Success", "email": current_user["email"]},
        )
    res = JSONResponse(content={"ok": True, "message": "Signed out cleanly."}, status_code=200)
    res.delete_cookie(SESSION_COOKIE_NAME, path="/")
    return res


@app.get("/api/auth/me")
def api_me(current_user: dict = Depends(get_current_user)):
    user_payload = {k: v for k, v in current_user.items() if k not in ("token", "sessionId")}
    return {"user": user_payload}


@app.patch("/api/auth/profile")
async def api_update_profile(request: Request, current_user: dict = Depends(get_current_user)):
    data = await _get_json_body(request)
    full_name = data.get("fullName")
    avatar_url = data.get("avatarUrl")

    with _db_lock:
        db = get_db()
        row = db.execute("SELECT full_name, COALESCE(avatar_url, '') FROM users WHERE id = ?", [current_user["id"]]).fetchone()
        next_name = row[0]
        next_avatar = row[1]

        if full_name is not None:
            if not isinstance(full_name, str) or len(full_name.strip()) < 2 or len(full_name.strip()) > 100:
                raise HTTPException(status_code=400, detail="Full name must be between 2 and 100 characters.")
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
                raise HTTPException(status_code=400, detail="Profile photo must be PNG, JPEG, or WebP under 450 KB.")

        db.execute(
            "UPDATE users SET full_name = ?, avatar_url = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
            [next_name, next_avatar, current_user["id"]],
        )
        append_audit_log(db, current_user["id"], None, "PROFILE_UPDATED", {"outcome": "Updated"})

    user_payload = {k: v for k, v in current_user.items() if k not in ("token", "sessionId")}
    user_payload["fullName"] = next_name
    user_payload["avatarUrl"] = next_avatar
    return {"user": user_payload}


@app.post("/api/auth/change-password")
async def api_change_password(request: Request, current_user: dict = Depends(get_current_user)):
    if current_user["role"] != "Admin":
        raise HTTPException(status_code=403, detail="Only an Administrator can change account passcodes.")
    data = await _get_json_body(request)
    curr_pw = str(data.get("currentPassword") or "")
    new_pw = data.get("newPassword") or ""
    if not isinstance(new_pw, str) or len(new_pw) < 8:
        raise HTTPException(status_code=400, detail="New passcode must be at least 8 characters long.")
    if not (re.search(r"[A-Z]", new_pw) and re.search(r"[a-z]", new_pw) and re.search(r"[0-9]", new_pw)):
        raise HTTPException(status_code=400, detail="New passcode must contain uppercase, lowercase, and numeric characters.")

    with _db_lock:
        db = get_db()
        row = db.execute("SELECT password_hash FROM users WHERE id = ?", [current_user["id"]]).fetchone()
        if row and row[0] and not verify_password(curr_pw, row[0]):
            raise HTTPException(status_code=401, detail="Current passcode is incorrect.")
        db.execute(
            "UPDATE users SET password_hash = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
            [hash_password(new_pw), current_user["id"]],
        )
        append_audit_log(db, current_user["id"], None, "ADMIN_PASSCODE_CHANGED", {"outcome": "Success"})
    return {"message": "Administrator passcode updated successfully."}


@app.post("/api/auth/request-passcode-reset")
async def api_request_passcode_reset(request: Request):
    data = await _get_json_body(request)
    raw_id = (data.get("identifier") or data.get("email") or "").strip().lower()
    if len(raw_id) < 3:
        raise HTTPException(status_code=400, detail="Enter your registered email address or username.")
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
    return {
        "ok": True,
        "message": "Passcode reset request submitted. If an active account matches, an Administrator can update your passcode.",
    }


@app.post("/api/auth/admin-recover-passcode")
async def api_recover_passcode(request: Request):
    data = await _get_json_body(request)
    raw_id = (data.get("identifier") or data.get("email") or "").strip().lower()
    passcode = data.get("passcode") or ""
    new_pw = data.get("newPassword") or ""

    if len(raw_id) < 3:
        raise HTTPException(status_code=400, detail="Enter a valid account email address or username.")
    if len(new_pw) < 8:
        raise HTTPException(status_code=400, detail="New passcode must be at least 8 characters long.")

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
            raise HTTPException(status_code=404, detail="No active account found for that email or username.")

    configured, valid, err = verify_server_admin_passcode(passcode, int(target[3]))
    if not configured or not valid:
        raise HTTPException(status_code=401, detail=err or "Invalid Server Admin Passcode.")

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
    return {"ok": True, "role": target[1], "message": f"{target[1]} passcode updated. Sign in with your new passcode."}


@app.get("/api/dashboard/summary")
def dashboard_summary(current_user: dict = Depends(get_current_user)):
    uid = current_user["id"]
    with _db_lock:
        db = get_db()
        stats = db.execute(
            """
            SELECT COUNT(*),
                   COALESCE(SUM(CASE WHEN status = 'Allowed' THEN 1 ELSE 0 END), 0),
                   COALESCE(SUM(CASE WHEN status = 'Blocked' THEN 1 ELSE 0 END), 0),
                   COALESCE(ROUND(AVG(risk_score), 1), 0),
                   COALESCE(MAX(risk_score), 0)
            FROM queries
            WHERE user_id = ? AND deleted_at IS NULL
            """,
            [uid],
        ).fetchone()
        budget = db.execute(
            "SELECT total_epsilon, used_epsilon FROM privacy_budgets WHERE user_id = ?",
            [uid],
        ).fetchone()
        unread = db.execute(
            "SELECT COUNT(*) FROM leakage_alerts WHERE user_id = ? AND is_read = FALSE",
            [uid],
        ).fetchone()[0]
        recent = db.execute(
            """
            SELECT id, query_text, status, risk_level, risk_score, similarity_score, epsilon_cost, created_at
            FROM queries WHERE user_id = ? AND deleted_at IS NULL
            ORDER BY id DESC LIMIT 8
            """,
            [uid],
        ).fetchall()
        daily_rows = db.execute(
            """
            SELECT CAST(created_at AS DATE) as day,
                   COUNT(*) as total,
                   COALESCE(SUM(CASE WHEN status = 'Allowed' THEN 1 ELSE 0 END), 0),
                   COALESCE(SUM(CASE WHEN status = 'Blocked' THEN 1 ELSE 0 END), 0),
                   COALESCE(ROUND(AVG(risk_score), 1), 0)
            FROM queries WHERE user_id = ? AND deleted_at IS NULL
            GROUP BY CAST(created_at AS DATE)
            ORDER BY day ASC LIMIT 14
            """,
            [uid],
        ).fetchall()
        trend_rows = db.execute(
            """
            SELECT id, risk_score, similarity_score, status, created_at
            FROM queries WHERE user_id = ? AND deleted_at IS NULL
            ORDER BY id DESC LIMIT 16
            """,
            [uid],
        ).fetchall()
        alert_rows = db.execute(
            """
            SELECT id, query_id, alert_type, severity, description, recommended_action, is_read, created_at
            FROM leakage_alerts WHERE user_id = ?
            ORDER BY id DESC LIMIT 5
            """,
            [uid],
        ).fetchall()

        eval_stats = db.execute(
            """
            SELECT COALESCE(SUM(CASE WHEN status = 'Allowed' AND noisy_result_json IS NOT NULL THEN 1 ELSE 0 END), 0),
                   COALESCE(SUM(CASE WHEN risk_score >= 60 OR status = 'Blocked' THEN 1 ELSE 0 END), 0),
                   COALESCE(SUM(CASE WHEN status = 'Blocked' THEN 1 ELSE 0 END), 0)
            FROM queries WHERE user_id = ? AND deleted_at IS NULL
            """,
            [uid],
        ).fetchone()
        lat_stats = db.execute(
            "SELECT COUNT(*), COALESCE(ROUND(AVG(execution_ms), 1), 0) FROM query_history WHERE user_id = ?",
            [uid],
        ).fetchone()

    total_eps = float(budget[0]) if budget else 5.0
    used_eps = float(budget[1]) if budget else 0.0
    remaining_eps = round(max(0.0, total_eps - used_eps), 4)
    consumption_pct = round((used_eps / total_eps) * 100.0, 1) if total_eps > 0 else 0.0
    return {
        "kpis": {
            "totalQueries": int(stats[0]),
            "allowedQueries": int(stats[1]),
            "blockedQueries": int(stats[2]),
            "avgRiskScore": float(stats[3]),
            "peakRiskScore": float(stats[4]),
            "totalEpsilon": total_eps,
            "usedEpsilon": used_eps,
            "remainingEpsilon": remaining_eps,
            "consumptionPct": consumption_pct,
            "unreadAlertCount": int(unread),
        },
        "evaluation": {
            "evaluatedQueries": int(stats[0]),
            "preventedDisclosures": int(stats[2]),
            "dpProtectedReleases": int(eval_stats[0]),
            "highRiskProbes": int(eval_stats[1]),
            "highRiskBlocked": int(eval_stats[2]),
            "avgMonitoringMs": float(lat_stats[1]),
            "monitoredEvents": int(lat_stats[0]),
        },
        "charts": {
            "dailyActivity": [
                {
                    "day": str(d[0]),
                    "total": int(d[1]),
                    "allowed": int(d[2]),
                    "blocked": int(d[3]),
                    "avgRisk": float(d[4]),
                }
                for d in daily_rows
            ],
            "riskTrends": [
                {
                    "id": t[0],
                    "riskScore": float(t[1]),
                    "similarityScore": float(t[2]),
                    "status": t[3],
                    "createdAt": str(t[4]),
                }
                for t in reversed(trend_rows)
            ],
        },
        "recentQueries": [
            {
                "id": r[0],
                "queryText": r[1],
                "status": r[2],
                "riskLevel": r[3],
                "riskScore": r[4],
                "similarityScore": r[5],
                "epsilonCost": r[6],
                "createdAt": str(r[7]),
            }
            for r in recent
        ],
        "recentAlerts": [
            {
                "id": a[0],
                "queryId": a[1],
                "alertType": a[2],
                "severity": a[3],
                "description": a[4],
                "recommendedAction": a[5],
                "isRead": bool(a[6]),
                "createdAt": str(a[7]),
            }
            for a in alert_rows
        ],
    }


@app.get("/api/queries/schema-info")
def query_schema_info(_current_user: dict = Depends(get_current_user)):
    return {
        "approvedTable": "employees",
        "operations": ["AVG", "COUNT", "SUM", "MIN", "MAX"],
        "attributes": [
            {"name": "salary", "label": "Annual Salary (INR)", "unit": "INR", "bounds": [30000, 350000]},
            {"name": "bonus", "label": "Annual Bonus (INR)", "unit": "INR", "bounds": [0, 120000]},
            {"name": "performance_score", "label": "Performance Rating", "unit": "points", "bounds": [1, 5]},
            {"name": "tenure_years", "label": "Tenure", "unit": "years", "bounds": [0, 40]},
        ],
        "filters": {
            "department": ["Department A", "Department B", "Department C", "Department D"],
            "gender": ["Female", "Male"],
            "role_level": ["Associate", "Senior", "Manager", "Director"],
            "age_bracket": ["25-34", "35-44", "45-54", "55+"],
        },
        "presets": [
            {
                "label": "Dept A Mean Salary",
                "query": "SELECT AVG(salary) FROM employees WHERE department = 'Department A'",
                "epsilonCost": 0.5,
            },
            {
                "label": "Dept A Female Mean Salary",
                "query": "SELECT AVG(salary) FROM employees WHERE department = 'Department A' AND gender = 'Female'",
                "epsilonCost": 0.5,
            },
            {
                "label": "Dept A Male Mean Salary (Differencing Test)",
                "query": "SELECT AVG(salary) FROM employees WHERE department = 'Department A' AND gender = 'Male'",
                "epsilonCost": 0.5,
            },
            {
                "label": "Small-Cohort Probe (Director Dept A)",
                "query": "SELECT AVG(salary) FROM employees WHERE department = 'Department A' AND role_level = 'Director'",
                "epsilonCost": 0.4,
            },
            {
                "label": "Company-Wide Count",
                "query": "SELECT COUNT(*) FROM employees",
                "epsilonCost": 0.3,
            },
        ],
    }


@app.post("/api/queries/submit")
async def submit_query(request: Request, current_user: dict = Depends(get_current_user)):
    started = time.time()
    uid = current_user["id"]
    data = await _get_json_body(request)
    query_text = data.get("queryText") or ""
    if not query_text and isinstance(data.get("encodedQuery"), str):
        try:
            query_text = base64.b64decode(data["encodedQuery"]).decode("utf-8")
        except Exception:
            query_text = ""
    try:
        eps_cost = float(data.get("epsilonCost", 0.5))
    except (TypeError, ValueError):
        raise HTTPException(status_code=400, detail="Invalid epsilonCost.")
    if eps_cost < 0.1 or eps_cost > 2.0:
        raise HTTPException(status_code=400, detail="Epsilon cost must be between 0.1 and 2.0.")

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
        return JSONResponse(
            content={"queryId": qid, "status": "Blocked", "blockReason": parsed, "riskScore": 95},
            status_code=400,
        )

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

    return {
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
    }


@app.get("/api/queries/history")
def query_history(
    request: Request,
    current_user: dict = Depends(get_current_user),
):
    uid = current_user["id"]
    qp = request.query_params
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
    return {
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
    }


@app.get("/api/queries/{query_id}")
def get_query_detail(query_id: int, current_user: dict = Depends(get_current_user)):
    uid = current_user["id"]
    with _db_lock:
        row = get_db().execute(
            """
            SELECT id, user_id, query_text, status, block_reason, similarity_score,
                   risk_score, risk_level, epsilon_cost, noisy_result_json, created_at
            FROM queries
            WHERE id = ? AND user_id = ? AND deleted_at IS NULL
            """,
            [query_id, uid],
        ).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Query not found.")
    return {
        "query": {
            "id": row[0],
            "queryText": row[2],
            "status": row[3],
            "blockReason": row[4],
            "similarityScore": row[5],
            "riskScore": row[6],
            "riskLevel": row[7],
            "epsilonCost": row[8],
            "dpResult": json.loads(row[9]) if row[9] else None,
            "createdAt": str(row[10]),
        }
    }


@app.get("/api/privacy/budget")
def privacy_budget(current_user: dict = Depends(get_current_user)):
    uid = current_user["id"]
    with _db_lock:
        db = get_db()
        b = db.execute(
            "SELECT total_epsilon, used_epsilon, max_query_epsilon, updated_at FROM privacy_budgets WHERE user_id = ?",
            [uid],
        ).fetchone()
        txs = db.execute(
            """
            SELECT id, query_id, epsilon_delta, balance_before, balance_after, reason, created_at
            FROM privacy_budget_transactions
            WHERE user_id = ?
            ORDER BY id DESC LIMIT 50
            """,
            [uid],
        ).fetchall()
    return {
        "budget": {
            "totalEpsilon": float(b[0]),
            "usedEpsilon": float(b[1]),
            "remainingEpsilon": round(max(0.0, float(b[0]) - float(b[1])), 4),
            "maxQueryEpsilon": float(b[2]),
            "updatedAt": str(b[3]),
        },
        "transactions": [
            {
                "id": t[0],
                "queryId": t[1],
                "epsilonDelta": t[2],
                "balanceBefore": t[3],
                "balanceAfter": t[4],
                "reason": t[5],
                "createdAt": str(t[6]),
            }
            for t in txs
        ],
    }


@app.get("/api/alerts")
def list_alerts(current_user: dict = Depends(get_current_user)):
    uid = current_user["id"]
    with _db_lock:
        rows = get_db().execute(
            """
            SELECT id, query_id, alert_type, severity, description, recommended_action, is_read, created_at
            FROM leakage_alerts
            WHERE user_id = ?
            ORDER BY id DESC LIMIT 60
            """,
            [uid],
        ).fetchall()
    return {
        "alerts": [
            {
                "id": r[0],
                "queryId": r[1],
                "alertType": r[2],
                "severity": r[3],
                "description": r[4],
                "recommendedAction": r[5],
                "isRead": bool(r[6]),
                "createdAt": str(r[7]),
            }
            for r in rows
        ]
    }


@app.post("/api/alerts/{alert_id}/read")
def mark_alert_read(alert_id: int, current_user: dict = Depends(get_current_user)):
    with _db_lock:
        db = get_db()
        row = db.execute("SELECT id FROM leakage_alerts WHERE id = ? AND user_id = ?", [alert_id, current_user["id"]]).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Alert not found.")
        db.execute("UPDATE leakage_alerts SET is_read = TRUE WHERE id = ? AND user_id = ?", [alert_id, current_user["id"]])
    return {"ok": True}


@app.post("/api/alerts/read-all")
def mark_all_alerts_read(current_user: dict = Depends(get_current_user)):
    with _db_lock:
        get_db().execute("UPDATE leakage_alerts SET is_read = TRUE WHERE user_id = ?", [current_user["id"]])
    return {"ok": True}


if os.path.isdir(os.path.join(DIST_DIR, "assets")):
    app.mount("/assets", StaticFiles(directory=os.path.join(DIST_DIR, "assets")), name="assets")


@app.get("/", include_in_schema=False)
@app.get("/{full_path:path}", include_in_schema=False)
def serve_spa(full_path: str = ""):
    if full_path.startswith("api/"):
        raise HTTPException(status_code=404, detail="API endpoint not found.")
    index_path = os.path.join(DIST_DIR, "index.html")
    if os.path.isfile(index_path):
        return FileResponse(index_path)
    return {"status": "ok", "service": "LeakLock-Python-FastAPI-DuckDB"}


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("app:app", host="0.0.0.0", port=int(os.environ.get("PORT", "8000")), reload=False)
