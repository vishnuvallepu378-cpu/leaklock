import base64
import json
import os
import re
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import JSONResponse

from audit_logger import append_audit_log, get_sanitized_audit_logs, verify_audit_hash_chain
from auth import compute_branch_passcode_fingerprint, require_admin, verify_server_admin_passcode
from crypto_utils import hash_password, verify_password
from db import _db_lock, get_active_db_status, get_db, switch_active_database_file

admin_router = APIRouter(prefix="/api/admin", tags=["admin"])

BRANCH_CODE_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,30}$")


async def _body(request: Request) -> dict:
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


@admin_router.get("/overview")
def overview(current_user: dict = Depends(require_admin)):
    branch_id = current_user["branchId"]
    with _db_lock:
        db = get_db()
        user_stats = db.execute(
            """
            SELECT COUNT(*),
                   COALESCE(SUM(CASE WHEN is_active THEN 1 ELSE 0 END), 0)
            FROM users WHERE branch_id = ?
            """,
            [branch_id],
        ).fetchone()
        query_stats = db.execute(
            """
            SELECT COUNT(*),
                   COALESCE(SUM(CASE WHEN q.status = 'Allowed' THEN 1 ELSE 0 END), 0),
                   COALESCE(SUM(CASE WHEN q.status = 'Blocked' THEN 1 ELSE 0 END), 0)
            FROM queries q INNER JOIN users u ON u.id = q.user_id
            WHERE u.branch_id = ? AND q.deleted_at IS NULL
            """,
            [branch_id],
        ).fetchone()
        alert_count = db.execute(
            """
            SELECT COUNT(*) FROM leakage_alerts a INNER JOIN users u ON u.id = a.user_id
            WHERE u.branch_id = ?
            """,
            [branch_id],
        ).fetchone()[0]
        budget_stats = db.execute(
            """
            SELECT COALESCE(SUM(pb.total_epsilon), 0), COALESCE(SUM(pb.used_epsilon), 0)
            FROM privacy_budgets pb INNER JOIN users u ON u.id = pb.user_id
            WHERE u.branch_id = ?
            """,
            [branch_id],
        ).fetchone()
        users = db.execute(
            """
            SELECT u.id, u.username, u.full_name, u.email, r.name, u.is_active,
                   COALESCE(u.email_verified, TRUE), u.created_at,
                   u.branch_id, b.name, b.code,
                   pb.total_epsilon, pb.used_epsilon,
                   (SELECT COUNT(*) FROM queries q WHERE q.user_id = u.id AND q.deleted_at IS NULL),
                   (SELECT COUNT(*) FROM queries q WHERE q.user_id = u.id AND q.status = 'Blocked' AND q.deleted_at IS NULL)
            FROM users u
            INNER JOIN roles r ON r.id = u.role_id
            INNER JOIN branches b ON b.id = u.branch_id
            LEFT JOIN privacy_budgets pb ON pb.user_id = u.id
            WHERE u.branch_id = ?
            ORDER BY u.id ASC
            """,
            [branch_id],
        ).fetchall()
        recent_activity = db.execute(
            """
            SELECT q.id, u.email, q.dataset_name, q.operation_type, q.target_attribute, q.status,
                   q.similarity_score, q.risk_score, q.risk_level, q.epsilon_cost, q.block_reason, q.created_at
            FROM queries q INNER JOIN users u ON u.id = q.user_id
            WHERE u.branch_id = ? AND q.deleted_at IS NULL
            ORDER BY q.id DESC LIMIT 40
            """,
            [branch_id],
        ).fetchall()
        recent_alerts = db.execute(
            """
            SELECT a.id, u.email, a.query_id, a.alert_type, a.severity, a.description, a.recommended_action, a.created_at
            FROM leakage_alerts a INNER JOIN users u ON u.id = a.user_id
            WHERE u.branch_id = ?
            ORDER BY a.id DESC LIMIT 30
            """,
            [branch_id],
        ).fetchall()
        reset_requests = db.execute(
            """
            SELECT pr.id, pr.user_id, u.email, u.full_name, r.name, pr.reason, pr.created_at
            FROM passcode_reset_requests pr
            INNER JOIN users u ON u.id = pr.user_id
            INNER JOIN roles r ON r.id = u.role_id
            WHERE u.branch_id = ? AND pr.status = 'Pending'
            ORDER BY pr.id DESC LIMIT 30
            """,
            [branch_id],
        ).fetchall()

        eval_stats = db.execute(
            """
            SELECT COALESCE(SUM(CASE WHEN q.risk_score >= 60 OR q.status = 'Blocked' THEN 1 ELSE 0 END), 0),
                   COALESCE(SUM(CASE WHEN q.status = 'Blocked' THEN 1 ELSE 0 END), 0),
                   COALESCE(SUM(CASE WHEN q.status = 'Allowed' AND q.noisy_result_json IS NOT NULL THEN 1 ELSE 0 END), 0)
            FROM queries q INNER JOIN users u ON u.id = q.user_id
            WHERE u.branch_id = ? AND q.deleted_at IS NULL
            """,
            [branch_id],
        ).fetchone()
        perf_stats = db.execute(
            """
            SELECT COUNT(*), COALESCE(ROUND(AVG(qh.execution_ms), 1), 0), COALESCE(MAX(qh.execution_ms), 0)
            FROM query_history qh INNER JOIN users u ON u.id = qh.user_id
            WHERE u.branch_id = ?
            """,
            [branch_id],
        ).fetchone()
        audit_verif = verify_audit_hash_chain(db)

    total_q = int(query_stats[0])
    allowed_q = int(query_stats[1])
    blocked_q = int(query_stats[2])
    hr_count = int(eval_stats[0])
    hr_blocked = int(eval_stats[1])
    dp_count = int(eval_stats[2])

    return {
        "branch": {
            "id": current_user["branchId"],
            "name": current_user["branchName"],
            "code": current_user["branchCode"],
        },
        "kpis": {
            "totalUsers": int(user_stats[0]),
            "activeUsers": int(user_stats[1]),
            "totalQueries": total_q,
            "allowedQueries": allowed_q,
            "blockedQueries": blocked_q,
            "detectedLeakageAttempts": blocked_q,
            "totalEpsilonAllocated": round(float(budget_stats[0]), 2),
            "totalEpsilonConsumed": round(float(budget_stats[1]), 4),
            "securityAlertCount": int(alert_count),
        },
        "evaluation": {
            "leakageDetection": {
                "totalEvaluated": total_q,
                "leakageProbesBlocked": blocked_q,
                "leakageAlertsLogged": int(alert_count),
                "blockCaptureRatePct": round((blocked_q / total_q) * 100.0, 1) if total_q > 0 else None,
            },
            "disclosureReduction": {
                "highRiskProbesDetected": hr_count,
                "highRiskProbesBlocked": hr_blocked,
                "unauthorizedDisclosureReductionPct": round((hr_blocked / hr_count) * 100.0, 1) if hr_count > 0 else None,
                "rawRecordsExposed": 0,
            },
            "queryMonitoringEfficiency": {
                "avgExecutionMs": float(perf_stats[1]),
                "maxExecutionMs": int(perf_stats[2]),
                "monitoredEvents": int(perf_stats[0]),
            },
            "dataProtectionEffectiveness": {
                "dpProtectedReleases": dp_count,
                "dpCoveragePct": round((dp_count / allowed_q) * 100.0, 1) if allowed_q > 0 else None,
                "auditChainValid": bool(audit_verif["valid"]),
                "verifiedAuditRecords": int(audit_verif["verifiedRecords"]),
                "encryptionStandard": "AES-256-GCM + SHA-256",
            },
        },
        "users": [
            {
                "id": u[0],
                "username": u[1],
                "fullName": u[2],
                "email": u[3],
                "role": u[4],
                "authProvider": "local",
                "isActive": bool(u[5]),
                "emailVerified": bool(u[6]),
                "createdAt": str(u[7]),
                "branchId": u[8],
                "branchName": u[9],
                "branchCode": u[10],
                "totalEpsilon": float(u[11] or 5.0),
                "usedEpsilon": float(u[12] or 0.0),
                "queryCount": int(u[13]),
                "blockedCount": int(u[14]),
            }
            for u in users
        ],
        "recentActivity": [
            {
                "id": a[0],
                "userEmail": a[1],
                "datasetName": a[2],
                "operationType": a[3],
                "targetAttribute": a[4],
                "status": a[5],
                "similarityScore": a[6],
                "riskScore": a[7],
                "riskLevel": a[8],
                "epsilonCost": a[9],
                "blockReason": a[10],
                "createdAt": str(a[11]),
            }
            for a in recent_activity
        ],
        "recentAlerts": [
            {
                "id": al[0],
                "userEmail": al[1],
                "queryId": al[2],
                "alertType": al[3],
                "severity": al[4],
                "description": al[5],
                "recommendedAction": al[6],
                "createdAt": str(al[7]),
            }
            for al in recent_alerts
        ],
        "passcodeRequests": [
            {
                "id": pr[0],
                "userId": pr[1],
                "userEmail": pr[2],
                "userName": pr[3],
                "role": pr[4],
                "reason": pr[5],
                "createdAt": str(pr[6]),
            }
            for pr in reset_requests
        ],
    }


@admin_router.patch("/users/{target_id}/status")
async def update_user_status(target_id: int, request: Request, current_user: dict = Depends(require_admin)):
    data = await _body(request)
    is_active = data.get("isActive")
    if not isinstance(is_active, bool):
        raise HTTPException(status_code=400, detail="Valid boolean isActive is required.")
    if target_id == current_user["id"] and not is_active:
        raise HTTPException(status_code=400, detail="Administrators cannot deactivate their own active session account.")

    with _db_lock:
        db = get_db()
        existing = db.execute(
            "SELECT id FROM users WHERE id = ? AND branch_id = ?",
            [target_id, current_user["branchId"]],
        ).fetchone()
        if not existing:
            raise HTTPException(status_code=404, detail="User not found in your branch.")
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
    return {"ok": True}


@admin_router.patch("/users/{target_id}/role")
async def update_user_role(target_id: int, request: Request, current_user: dict = Depends(require_admin)):
    data = await _body(request)
    role = data.get("role")
    if role not in ("Admin", "User"):
        raise HTTPException(status_code=400, detail="Role must be 'Admin' or 'User'.")
    if target_id == current_user["id"] and role != "Admin":
        raise HTTPException(status_code=400, detail="Administrators cannot demote themselves while signed in.")

    with _db_lock:
        db = get_db()
        role_row = db.execute("SELECT id FROM roles WHERE name = ?", [role]).fetchone()
        target = db.execute(
            "SELECT id FROM users WHERE id = ? AND branch_id = ?",
            [target_id, current_user["branchId"]],
        ).fetchone()
        if not role_row or not target:
            raise HTTPException(status_code=404, detail="User not found in your branch.")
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
    return {"ok": True}


@admin_router.patch("/users/{target_id}/budget")
async def update_user_budget(target_id: int, request: Request, current_user: dict = Depends(require_admin)):
    data = await _body(request)
    try:
        val = float(data.get("totalEpsilon"))
    except (TypeError, ValueError):
        raise HTTPException(status_code=400, detail="Total epsilon budget must be between 1.0 and 50.0.")
    if val < 1.0 or val > 50.0:
        raise HTTPException(status_code=400, detail="Total epsilon budget must be between 1.0 and 50.0.")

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
            raise HTTPException(status_code=404, detail="Privacy budget record not found in your branch.")
        if val < float(row[0]):
            raise HTTPException(status_code=400, detail=f"Total budget cannot be less than already consumed epsilon ({row[0]}).")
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
    return {"ok": True}


@admin_router.post("/users/{target_id}/passcode")
async def update_user_passcode(target_id: int, request: Request, current_user: dict = Depends(require_admin)):
    data = await _body(request)
    new_pw = data.get("newPasscode") or ""
    if not isinstance(new_pw, str) or len(new_pw) < 8:
        raise HTTPException(status_code=400, detail="Passcode must be at least 8 characters long.")
    if not (re.search(r"[A-Z]", new_pw) and re.search(r"[a-z]", new_pw) and re.search(r"[0-9]", new_pw)):
        raise HTTPException(status_code=400, detail="Passcode must contain uppercase, lowercase, and numeric characters.")

    with _db_lock:
        db = get_db()
        target = db.execute(
            "SELECT id, email FROM users WHERE id = ? AND branch_id = ?",
            [target_id, current_user["branchId"]],
        ).fetchone()
        if not target:
            raise HTTPException(status_code=404, detail="User not found in your branch.")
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
    return {"ok": True, "message": f"Passcode updated for {target[1]}."}


@admin_router.post("/passcode-requests/{req_id}/dismiss")
def dismiss_passcode_request(req_id: int, current_user: dict = Depends(require_admin)):
    with _db_lock:
        db = get_db()
        row = db.execute(
            """
            SELECT pr.id FROM passcode_reset_requests pr
            INNER JOIN users u ON u.id = pr.user_id
            WHERE pr.id = ? AND u.branch_id = ? AND pr.status = 'Pending'
            """,
            [req_id, current_user["branchId"]],
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Pending passcode reset request not found.")
        db.execute(
            "UPDATE passcode_reset_requests SET status = 'Dismissed', resolved_by = ?, resolved_at = CURRENT_TIMESTAMP WHERE id = ?",
            [current_user["id"], req_id],
        )
        append_audit_log(
            db,
            current_user["id"],
            None,
            "ADMIN_PASSCODE_REQUEST_DISMISSED",
            {"outcome": "Dismissed", "requestId": req_id},
        )
    return {"ok": True}


@admin_router.get("/settings/admin-passcode")
def get_admin_passcode_settings(current_user: dict = Depends(require_admin)):
    with _db_lock:
        db = get_db()
        brow = db.execute(
            "SELECT id, name, code, server_admin_passcode_hash, updated_at FROM branches WHERE id = ?",
            [current_user["branchId"]],
        ).fetchone()
        grow = db.execute(
            "SELECT updated_at FROM system_settings WHERE setting_key = 'admin_setup_passcode_hash'"
        ).fetchone()

    env_active = bool((os.environ.get("LEAKLOCK_ADMIN_PASSCODE") or "").strip())
    return {
        "branchId": current_user["branchId"],
        "branchName": brow[1] if brow else current_user["branchName"],
        "branchCode": brow[2] if brow else current_user["branchCode"],
        "envPasscodeActive": env_active,
        "dbPasscodeSet": bool((brow and brow[3]) or grow),
        "branchPasscodeSet": bool(brow and brow[3]),
        "updatedAt": str(brow[4]) if (brow and brow[3]) else (str(grow[0]) if grow else None),
    }


@admin_router.post("/settings/admin-passcode")
async def update_admin_passcode_settings(request: Request, current_user: dict = Depends(require_admin)):
    data = await _body(request)
    new_pass = (data.get("newPasscode") or "").strip()
    if len(new_pass) < 8:
        raise HTTPException(status_code=400, detail="Server Admin Passcode must be at least 8 characters long.")

    with _db_lock:
        db = get_db()
        fp = compute_branch_passcode_fingerprint(db, new_pass)
        conflict = db.execute(
            "SELECT id, name FROM branches WHERE server_admin_passcode_fp = ? AND id != ?",
            [fp, current_user["branchId"]],
        ).fetchone()
        if conflict:
            raise HTTPException(status_code=409, detail=f'That Server Admin Passcode is already used by branch "{conflict[1]}".')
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

    return {
        "ok": True,
        "envPasscodeActive": bool((os.environ.get("LEAKLOCK_ADMIN_PASSCODE") or "").strip()),
        "dbPasscodeSet": True,
        "branchPasscodeSet": True,
        "message": f"Unique Server Admin Passcode updated for {current_user['branchName']}.",
    }


@admin_router.post("/settings/admin-passcode/reset")
def reset_admin_passcode(current_user: dict = Depends(require_admin)):
    with _db_lock:
        db = get_db()
        db.execute(
            "UPDATE branches SET server_admin_passcode_hash = NULL, server_admin_passcode_fp = NULL, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
            [current_user["branchId"]],
        )
        db.execute("DELETE FROM system_settings WHERE setting_key = 'admin_setup_passcode_hash'")
        append_audit_log(
            db,
            current_user["id"],
            None,
            "ADMIN_SETUP_PASSCODE_RESET",
            {"outcome": "ResetToDefault", "branchId": current_user["branchId"]},
        )
    env_active = bool((os.environ.get("LEAKLOCK_ADMIN_PASSCODE") or "").strip())
    return {
        "ok": True,
        "envPasscodeActive": env_active,
        "dbPasscodeSet": False,
        "branchPasscodeSet": False,
        "message": "Branch Server Admin Passcode cleared.",
    }


@admin_router.get("/branches")
def list_branches(_current_user: dict = Depends(require_admin)):
    with _db_lock:
        rows = get_db().execute(
            """
            SELECT b.id, b.name, b.code, b.db_connection_name,
                   CASE WHEN b.server_admin_passcode_hash IS NOT NULL THEN 1 ELSE 0 END,
                   b.created_at, b.updated_at,
                   (SELECT COUNT(*) FROM users u WHERE u.branch_id = b.id AND u.is_active)
            FROM branches b
            WHERE b.deleted_at IS NULL
            ORDER BY b.id ASC
            """
        ).fetchall()
    return {
        "branches": [
            {
                "id": r[0],
                "name": r[1],
                "code": r[2],
                "dbConnectionName": r[3],
                "hasUniquePasscode": int(r[4]),
                "createdAt": str(r[5]),
                "updatedAt": str(r[6]),
                "userCount": int(r[7]),
            }
            for r in rows
        ]
    }


@admin_router.post("/branches")
async def create_branch(request: Request, current_user: dict = Depends(require_admin)):
    data = await _body(request)
    name = (data.get("name") or "").strip()
    if len(name) < 2 or len(name) > 80:
        raise HTTPException(status_code=400, detail="Branch name must be between 2 and 80 characters.")
    raw_code = (data.get("code") or name).strip().lower()
    norm_code = re.sub(r"[^a-z0-9_-]+", "-", raw_code).strip("-_")[:30]
    if not BRANCH_CODE_RE.match(norm_code):
        raise HTTPException(status_code=400, detail="Branch code must be 2 to 30 lowercase letters, numbers, dashes, or underscores.")
    pass_raw = (data.get("serverAdminPasscode") or "").strip()
    if len(pass_raw) < 8:
        raise HTTPException(status_code=400, detail="Every branch requires a unique Server Admin Passcode (minimum 8 characters).")

    conn_name = (data.get("dbConnectionName") or "leaklock.duckdb").strip()
    if not re.match(r"^[a-zA-Z0-9_-]{2,48}\.(duckdb|db)$", conn_name):
        conn_name = "leaklock.duckdb"

    with _db_lock:
        db = get_db()
        if db.execute("SELECT id FROM branches WHERE code = ?", [norm_code]).fetchone():
            raise HTTPException(status_code=409, detail=f'Branch code "{norm_code}" already exists.')
        fp = compute_branch_passcode_fingerprint(db, pass_raw)
        dup = db.execute("SELECT id, name FROM branches WHERE server_admin_passcode_fp = ?", [fp]).fetchone()
        if dup:
            raise HTTPException(status_code=409, detail=f'That Server Admin Passcode is already assigned to branch "{dup[1]}".')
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
    return JSONResponse(
        content={
            "ok": True,
            "branch": {
                "id": int(brow[0]),
                "name": name,
                "code": norm_code,
                "dbConnectionName": conn_name,
                "hasUniquePasscode": 1,
            },
        },
        status_code=201,
    )


def _delete_branch_impl(branch_id: int, raw_passcode: str, current_user: dict) -> dict:
    if branch_id <= 0:
        raise HTTPException(status_code=400, detail="Invalid branch ID.")
    passcode = (raw_passcode or "").strip()
    if not passcode:
        raise HTTPException(status_code=400, detail="Admin passcode verification is required to delete a branch.")

    with _db_lock:
        db = get_db()
        branch = db.execute(
            "SELECT id, name, code, server_admin_passcode_hash FROM branches WHERE id = ? AND deleted_at IS NULL",
            [branch_id],
        ).fetchone()
        if not branch:
            raise HTTPException(status_code=404, detail="Branch not found.")
        if int(branch[0]) == 1 or branch[2] == "main":
            raise HTTPException(status_code=400, detail="Main Branch cannot be deleted.")
        if int(branch[0]) == current_user["branchId"]:
            raise HTTPException(status_code=400, detail="You cannot delete the branch of your currently active session.")

        is_main_admin = current_user["branchId"] == 1 or current_user["branchCode"] == "main"
        admin_user = db.execute("SELECT password_hash FROM users WHERE id = ?", [current_user["id"]]).fetchone()
        matches_own_login = bool(admin_user and admin_user[0] and verify_password(passcode, admin_user[0]))
        matches_target_pass = bool(branch[3] and verify_password(passcode, branch[3]))

        if not branch[3]:
            configured, global_valid, _err = verify_server_admin_passcode(passcode, branch_id)
        else:
            configured, global_valid = True, matches_target_pass

        authorized = (matches_own_login or (configured and global_valid)) if is_main_admin else matches_target_pass
        if not authorized:
            append_audit_log(
                db,
                current_user["id"],
                None,
                "ADMIN_BRANCH_DELETE_DENIED",
                {"outcome": "Denied", "targetBranchId": int(branch[0]), "branchCode": branch[2]},
            )
            raise HTTPException(
                status_code=401 if is_main_admin else 403,
                detail=(
                    "Invalid Admin passcode. Enter your Admin login passcode or the branch Server Admin Passcode."
                    if is_main_admin
                    else "Invalid branch Server Admin Passcode. Only a Main Branch Admin or an Admin with the target branch passcode can delete this branch."
                ),
            )

        archived_code = f"{branch[2]}__deleted_{branch[0]}_{int(datetime.now(timezone.utc).timestamp())}"
        db.execute(
            """
            UPDATE user_sessions
            SET revoked_at = CURRENT_TIMESTAMP
            WHERE revoked_at IS NULL AND user_id IN (SELECT id FROM users WHERE branch_id = ?)
            """,
            [branch_id],
        )
        deactivated = int(
            db.execute("SELECT COUNT(*) FROM users WHERE branch_id = ? AND is_active", [branch_id]).fetchone()[0]
        )
        db.execute(
            "UPDATE users SET is_active = FALSE, updated_at = CURRENT_TIMESTAMP WHERE branch_id = ? AND is_active",
            [branch_id],
        )
        db.execute(
            """
            UPDATE branches
            SET deleted_at = CURRENT_TIMESTAMP,
                deleted_by = ?,
                code = ?,
                server_admin_passcode_hash = NULL,
                server_admin_passcode_fp = NULL,
                updated_at = CURRENT_TIMESTAMP
            WHERE id = ? AND deleted_at IS NULL
            """,
            [current_user["id"], archived_code, branch_id],
        )
        append_audit_log(
            db,
            current_user["id"],
            None,
            "ADMIN_BRANCH_DELETED",
            {
                "outcome": "Deleted",
                "deletedBranchId": int(branch[0]),
                "branchName": branch[1],
                "branchCode": branch[2],
                "deactivatedUsers": deactivated,
            },
        )
    return {"ok": True, "deletedBranchId": int(branch[0]), "message": f'Branch "{branch[1]}" ({branch[2]}) deleted.'}


@admin_router.delete("/branches/{branch_id}")
async def delete_branch(branch_id: int, request: Request, current_user: dict = Depends(require_admin)):
    data = await _body(request)
    return _delete_branch_impl(branch_id, data.get("adminPasscode") or data.get("passcode") or "", current_user)


@admin_router.post("/branches/{branch_id}/delete")
async def delete_branch_post(branch_id: int, request: Request, current_user: dict = Depends(require_admin)):
    data = await _body(request)
    return _delete_branch_impl(branch_id, data.get("adminPasscode") or data.get("passcode") or "", current_user)


@admin_router.get("/database")
def get_database_status(_current_user: dict = Depends(require_admin)):
    return {"status": get_active_db_status()}


@admin_router.post("/database/test")
def test_database(current_user: dict = Depends(require_admin)):
    status = get_active_db_status()
    with _db_lock:
        append_audit_log(
            get_db(),
            current_user["id"],
            None,
            "ADMIN_DB_CONNECTION_TESTED",
            {"outcome": "Connected", "fileName": status["fileName"], "latencyMs": status["latencyMs"]},
        )
    return {"ok": True, "status": status, "message": f"Database connection verified ({status['latencyMs']} ms)."}


@admin_router.post("/database/connect")
async def connect_database(request: Request, current_user: dict = Depends(require_admin)):
    data = await _body(request)
    file_name = (data.get("fileName") or "").strip()
    if not file_name:
        raise HTTPException(status_code=400, detail="Database filename (e.g., branch_analytics.duckdb) is required.")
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
        return {"ok": True, "status": status, "message": f"Connected to database {status['fileName']}."}
    except ValueError as err:
        raise HTTPException(status_code=400, detail=str(err))


@admin_router.get("/audit-logs")
def audit_logs(_current_user: dict = Depends(require_admin)):
    with _db_lock:
        db = get_db()
        logs = get_sanitized_audit_logs(db, 100)
        verification = verify_audit_hash_chain(db)
    return {"logs": logs, "verification": verification}


@admin_router.post("/audit-logs/verify")
def verify_audit_logs(current_user: dict = Depends(require_admin)):
    with _db_lock:
        db = get_db()
        verification = verify_audit_hash_chain(db)
        append_audit_log(
            db,
            current_user["id"],
            None,
            "AUDIT_INTEGRITY_VERIFICATION",
            {"outcome": "Verified" if verification["valid"] else "TamperDetected", "verifiedRecords": verification["verifiedRecords"]},
        )
    return {"verification": verification}


@admin_router.get("/report")
def export_report(current_user: dict = Depends(require_admin)):
    with _db_lock:
        db = get_db()
        verification = verify_audit_hash_chain(db)
        ov = db.execute(
            """
            SELECT COUNT(*),
                   COALESCE(SUM(CASE WHEN status = 'Allowed' THEN 1 ELSE 0 END), 0),
                   COALESCE(SUM(CASE WHEN status = 'Blocked' THEN 1 ELSE 0 END), 0),
                   COALESCE(ROUND(AVG(risk_score), 2), 0)
            FROM queries WHERE deleted_at IS NULL
            """
        ).fetchone()
        perf_ov = db.execute(
            "SELECT COUNT(*), COALESCE(ROUND(AVG(execution_ms), 1), 0), COALESCE(MAX(execution_ms), 0) FROM query_history"
        ).fetchone()
        risk_ov = db.execute(
            """
            SELECT COALESCE(SUM(CASE WHEN risk_score >= 60 OR status = 'Blocked' THEN 1 ELSE 0 END), 0),
                   COALESCE(SUM(CASE WHEN status = 'Blocked' THEN 1 ELSE 0 END), 0),
                   COALESCE(SUM(CASE WHEN status = 'Allowed' AND noisy_result_json IS NOT NULL THEN 1 ELSE 0 END), 0)
            FROM queries WHERE deleted_at IS NULL
            """
        ).fetchone()
        append_audit_log(db, current_user["id"], None, "ADMIN_REPORT_EXPORTED", {"outcome": "Exported"})

    hr_c = int(risk_ov[0])
    hr_b = int(risk_ov[1])
    return {
        "generatedAt": datetime.now(timezone.utc).isoformat(),
        "system": "Leak Lock: A Privacy-Preserving Framework for Cumulative Information Leakage Detection and Control in Repeated Query Systems",
        "sdgAlignment": [
            {
                "goal": "SDG 16 (Target 16.10)",
                "title": "Peace, Justice, and Strong Institutions",
                "contribution": "Protects sensitive information and fundamental freedoms by reducing unauthorized data disclosure.",
            },
            {
                "goal": "SDG 9",
                "title": "Industry, Innovation, and Infrastructure",
                "contribution": "Applies cryptographic techniques (AES-256-GCM, SHA-256) and differential privacy to develop secure digital infrastructure.",
            },
        ],
        "auditIntegrity": verification,
        "metrics": {
            "totalQueries": int(ov[0]),
            "allowedQueries": int(ov[1]),
            "blockedQueries": int(ov[2]),
            "meanRiskScore": float(ov[3]),
        },
        "evaluationIndicators": {
            "leakageDetectionAccuracy": {"evaluatedQueries": int(ov[0]), "blockedQueries": int(ov[2])},
            "unauthorizedDisclosureReduction": {
                "highRiskProbesDetected": hr_c,
                "highRiskProbesBlocked": hr_b,
                "reductionRatePct": round((hr_b / hr_c) * 100.0, 1) if hr_c > 0 else None,
            },
            "queryMonitoringEfficiency": {
                "monitoredEvents": int(perf_ov[0]),
                "avgExecutionMs": float(perf_ov[1]),
                "maxExecutionMs": int(perf_ov[2]),
            },
            "dataProtectionEffectiveness": {
                "dpProtectedReleases": int(risk_ov[2]),
                "auditChainValid": bool(verification["valid"]),
                "verifiedAuditRecords": int(verification["verifiedRecords"]),
            },
        },
    }


@admin_router.get("/queries/history")
def branch_query_history(
    search: str = Query(default=""),
    encodedSearch: str = Query(default=""),
    status: str = Query(default="ALL"),
    risk: str = Query(default="ALL"),
    page: int = Query(default=1, ge=1),
    pageSize: int = Query(default=10, ge=5, le=50),
    current_user: dict = Depends(require_admin),
):
    resolved_search = search.strip()
    if encodedSearch.strip() and len(encodedSearch) <= 2048:
        try:
            resolved_search = base64.b64decode(encodedSearch.strip()).decode("utf-8").strip()
        except Exception:
            pass
    offset = (page - 1) * pageSize

    where_parts = ["u.branch_id = ?", "q.deleted_at IS NULL"]
    params: list = [current_user["branchId"]]
    if resolved_search:
        where_parts.append("(q.query_text ILIKE ? OR q.target_attribute ILIKE ? OR u.email ILIKE ? OR u.full_name ILIKE ?)")
        like = f"%{resolved_search}%"
        params.extend([like, like, like, like])
    if status in ("Allowed", "Blocked"):
        where_parts.append("q.status = ?")
        params.append(status)
    if risk in ("Low", "Medium", "High", "Critical"):
        where_parts.append("q.risk_level = ?")
        params.append(risk)

    where_sql = " AND ".join(where_parts)
    with _db_lock:
        db = get_db()
        total = int(
            db.execute(
                f"SELECT COUNT(*) FROM queries q INNER JOIN users u ON u.id = q.user_id WHERE {where_sql}",
                params,
            ).fetchone()[0]
        )
        rows = db.execute(
            f"""
            SELECT q.id, q.user_id, u.email, u.full_name, q.dataset_name, q.query_text, q.operation_type,
                   q.target_attribute, q.filter_predicate, q.status, q.block_reason, q.similarity_score,
                   q.risk_score, q.risk_level, q.epsilon_cost, q.noisy_result_json, q.recommended_action, q.created_at
            FROM queries q INNER JOIN users u ON u.id = q.user_id
            WHERE {where_sql}
            ORDER BY q.id DESC LIMIT ? OFFSET ?
            """,
            params + [pageSize, offset],
        ).fetchall()

    items = []
    for r in rows:
        is_own = int(r[1]) == current_user["id"]
        items.append(
            {
                "id": r[0],
                "userId": r[1],
                "userEmail": r[2],
                "userName": r[3],
                "datasetName": r[4],
                "queryText": r[5],
                "operationType": r[6],
                "targetAttribute": r[7],
                "filters": json.loads(r[8] or "{}"),
                "status": r[9],
                "blockReason": r[10],
                "similarityScore": r[11],
                "riskScore": r[12],
                "riskLevel": r[13],
                "epsilonCost": r[14],
                "dpResult": json.loads(r[15]) if (is_own and r[15]) else None,
                "sensitiveResultRedacted": (not is_own) and bool(r[15]),
                "recommendedAction": r[16],
                "createdAt": str(r[17]),
            }
        )

    return {
        "total": total,
        "page": page,
        "pageSize": pageSize,
        "totalPages": max(1, (total + pageSize - 1) // pageSize),
        "items": items,
    }


def _delete_single_query_impl(current_user: dict, query_id: int) -> dict:
    with _db_lock:
        db = get_db()
        row = db.execute(
            """
            SELECT q.id, q.user_id, q.status
            FROM queries q INNER JOIN users u ON u.id = q.user_id
            WHERE q.id = ? AND u.branch_id = ? AND q.deleted_at IS NULL
            """,
            [query_id, current_user["branchId"]],
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Query history record not found in your branch.")
        db.execute(
            "UPDATE queries SET deleted_at = CURRENT_TIMESTAMP, deleted_by = ?, noisy_result_json = NULL WHERE id = ?",
            [current_user["id"], query_id],
        )
        db.execute("DELETE FROM query_history WHERE query_id = ?", [query_id])
        append_audit_log(
            db,
            current_user["id"],
            query_id,
            "ADMIN_QUERY_HISTORY_DELETED",
            {"outcome": "Deleted", "targetUserId": row[1], "previousStatus": row[2]},
        )
    return {"ok": True, "deletedId": query_id}


@admin_router.delete("/queries/{query_id}")
def delete_single_query(query_id: int, current_user: dict = Depends(require_admin)):
    return _delete_single_query_impl(current_user, query_id)


@admin_router.post("/queries/{query_id}/delete")
def delete_single_query_post(query_id: int, current_user: dict = Depends(require_admin)):
    return _delete_single_query_impl(current_user, query_id)


@admin_router.post("/queries/delete-batch")
async def delete_batch_queries(request: Request, current_user: dict = Depends(require_admin)):
    data = await _body(request)
    ids = data.get("ids") or []
    if not isinstance(ids, list) or len(ids) == 0 or len(ids) > 100:
        raise HTTPException(status_code=400, detail="Provide between 1 and 100 query IDs to delete.")
    norm_ids = sorted({int(x) for x in ids if isinstance(x, int) or str(x).isdigit()})
    if not norm_ids:
        raise HTTPException(status_code=400, detail="All query IDs must be valid positive integers.")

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
            raise HTTPException(status_code=404, detail="No matching active query history records found in your branch.")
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
    return {"ok": True, "deletedCount": len(active_ids), "deletedIds": active_ids}
