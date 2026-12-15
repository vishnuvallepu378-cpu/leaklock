from datetime import datetime, timedelta, timezone
import json
import re
from typing import Optional
from fastapi import APIRouter, Body, Depends, HTTPException, Request
from sqlalchemy import func
from sqlalchemy.orm import Session
from app.authentication import require_super_admin, to_utc
from app.database import get_db
from app.models import (
    AuditLog,
    Branch,
    BranchBackup,
    LeakageAlert,
    PrivacyBudget,
    QueryLog,
    Role,
    User,
    UserSession,
)
from app.schemas import (
    AdminCreateRequest,
    AdminResetPasswordRequest,
    AdminUpdateRequest,
    BranchCreateRequest,
    BranchDbAccessRequest,
    BranchUpdateRequest,
    DeleteAdminRequest,
    DeleteBranchRequest,
    StatusReasonRequest,
    SuspendRequest,
)
from app.security import decrypt_secret, hash_password, verify_password
from app.services.audit_service import append_audit_log
from app.services.branch_database import (
    backup_and_delete_branch_mysql_database,
    dispose_branch_engine,
    provision_branch_mysql_database,
    revoke_branch_mysql_credentials,
)

router = APIRouter(prefix="/admin", tags=["Super Admin"])

BRANCH_CODE_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,30}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
ADMIN_ROLE_NAMES = ("Super Admin", "Branch Admin", "Admin")


def _clean_reason(raw: Optional[str], fallback: str) -> str:
    txt = str(raw or "").strip()
    return txt[:250] if txt else fallback


def _validate_password_strength(pw: str) -> None:
    if (
        not isinstance(pw, str)
        or len(pw) < 8
        or not re.search(r"[A-Z]", pw)
        or not re.search(r"[a-z]", pw)
        or not re.search(r"[0-9]", pw)
    ):
        raise HTTPException(
            status_code=400,
            detail="Password must be at least 8 characters with uppercase, lowercase, and numeric characters.",
        )


def _parse_suspend_until(duration_hours: Optional[int], suspended_until: Optional[str]) -> datetime:
    now = datetime.now(timezone.utc)
    if suspended_until:
        try:
            parsed = datetime.fromisoformat(suspended_until.replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            if parsed <= now:
                raise HTTPException(status_code=400, detail="Suspension end timestamp must be in the future.")
            return parsed
        except HTTPException:
            raise
        except Exception:
            raise HTTPException(status_code=400, detail="Invalid suspended_until ISO timestamp.")

    hours = duration_hours if duration_hours is not None else 24
    if hours < 1 or hours > 8760:
        raise HTTPException(status_code=400, detail="Suspension duration_hours must be between 1 and 8760.")
    return now + timedelta(hours=hours)


def _revoke_user_sessions(db: Session, user_id: int) -> int:
    now = datetime.now(timezone.utc)
    return (
        db.query(UserSession)
        .filter(UserSession.user_id == user_id, UserSession.revoked_at.is_(None))
        .update({"revoked_at": now})
    )


def _revoke_branch_sessions(db: Session, branch_id: int) -> int:
    now = datetime.now(timezone.utc)
    user_ids = [uid for (uid,) in db.query(User.id).filter(User.branch_id == branch_id).all()]
    if not user_ids:
        return 0
    return (
        db.query(UserSession)
        .filter(UserSession.user_id.in_(user_ids), UserSession.revoked_at.is_(None))
        .update({"revoked_at": now}, synchronize_session=False)
    )


@router.get("/overview")
def super_admin_overview(ctx: dict = Depends(require_super_admin), db: Session = Depends(get_db)):
    total_branches = db.query(func.count(Branch.id)).filter(Branch.deleted_at.is_(None)).scalar() or 0
    active_branches = (
        db.query(func.count(Branch.id)).filter(Branch.deleted_at.is_(None), Branch.is_active.is_(True)).scalar() or 0
    )
    total_users = db.query(func.count(User.id)).filter(User.deleted_at.is_(None)).scalar() or 0
    total_queries = db.query(func.count(QueryLog.id)).scalar() or 0
    blocked_queries = db.query(func.count(QueryLog.id)).filter(QueryLog.status == "Blocked").scalar() or 0
    leakage_incidents = db.query(func.count(LeakageAlert.id)).scalar() or 0
    return {
        "total_branches": total_branches,
        "active_branches": active_branches,
        "inactive_branches": total_branches - active_branches,
        "total_databases": total_branches,
        "total_users": total_users,
        "total_queries": total_queries,
        "blocked_queries": blocked_queries,
        "detected_leakage_incidents": leakage_incidents,
    }


@router.get("/admins")
def list_admins(ctx: dict = Depends(require_super_admin), db: Session = Depends(get_db)):
    rows = (
        db.query(User, Role, Branch)
        .join(Role, User.role_id == Role.id)
        .join(Branch, User.branch_id == Branch.id)
        .filter(User.deleted_at.is_(None), User.account_status != "Deleted", Role.name.in_(ADMIN_ROLE_NAMES))
        .order_by(User.id.asc())
        .all()
    )
    now = datetime.now(timezone.utc)
    items = []
    for u, r, b in rows:
        active_sessions = (
            db.query(func.count(UserSession.id))
            .filter(UserSession.user_id == u.id, UserSession.revoked_at.is_(None), UserSession.expires_at > now)
            .scalar()
            or 0
        )
        last_login = (
            db.query(func.max(UserSession.created_at)).filter(UserSession.user_id == u.id).scalar()
        )
        items.append(
            {
                "id": u.id,
                "full_name": u.full_name,
                "email": u.email,
                "role": r.name,
                "branch_id": b.id,
                "branch_name": b.name,
                "branch_code": b.branch_code,
                "db_name": b.db_name,
                "auth_provider": u.auth_provider,
                "is_active": u.is_active,
                "account_status": u.account_status or ("Active" if u.is_active else "Blocked"),
                "blocked_by_super_admin": bool(u.blocked_by_super_admin),
                "suspended_until": to_utc(u.suspended_until).isoformat() if u.suspended_until else None,
                "status_reason": u.status_reason,
                "active_sessions": int(active_sessions),
                "last_login_at": to_utc(last_login).isoformat() if last_login else None,
                "created_at": to_utc(u.created_at).isoformat() if u.created_at else None,
            }
        )
    return {"admins": items}


@router.get("/users")
def list_users(ctx: dict = Depends(require_super_admin), db: Session = Depends(get_db)):
    rows = (
        db.query(User, Role, Branch)
        .join(Role, User.role_id == Role.id)
        .join(Branch, User.branch_id == Branch.id)
        .filter(User.deleted_at.is_(None), User.account_status != "Deleted")
        .order_by(User.id.asc())
        .all()
    )
    now = datetime.now(timezone.utc)
    items = []
    for u, r, b in rows:
        active_sessions = (
            db.query(func.count(UserSession.id))
            .filter(UserSession.user_id == u.id, UserSession.revoked_at.is_(None), UserSession.expires_at > now)
            .scalar()
            or 0
        )
        items.append(
            {
                "id": u.id,
                "full_name": u.full_name,
                "email": u.email,
                "role": r.name,
                "branch_id": b.id,
                "branch_name": b.name,
                "branch_code": b.branch_code,
                "is_active": u.is_active,
                "account_status": u.account_status or ("Active" if u.is_active else "Blocked"),
                "blocked_by_super_admin": bool(u.blocked_by_super_admin),
                "suspended_until": to_utc(u.suspended_until).isoformat() if u.suspended_until else None,
                "status_reason": u.status_reason,
                "active_sessions": int(active_sessions),
                "created_at": to_utc(u.created_at).isoformat() if u.created_at else None,
            }
        )
    return {"users": items}


@router.post("/admins", status_code=201)
def create_admin(
    payload: AdminCreateRequest,
    request: Request,
    ctx: dict = Depends(require_super_admin),
    db: Session = Depends(get_db),
):
    email = payload.email.strip().lower()
    if not EMAIL_RE.match(email):
        raise HTTPException(status_code=400, detail="Valid administrator email is required.")
    _validate_password_strength(payload.password)

    if payload.role not in ADMIN_ROLE_NAMES:
        raise HTTPException(status_code=400, detail="Role must be Super Admin, Branch Admin, or Admin.")

    branch = db.query(Branch).filter(Branch.id == payload.branch_id, Branch.deleted_at.is_(None)).first()
    if not branch:
        raise HTTPException(status_code=404, detail="Target branch not found or deleted.")
    if db.query(User).filter(func.lower(User.email) == email).first():
        raise HTTPException(status_code=409, detail="An account with this email already exists.")

    role_obj = db.query(Role).filter(Role.name == payload.role).first()
    if not role_obj:
        raise HTTPException(status_code=400, detail="Requested administrator role does not exist.")

    new_admin = User(
        full_name=payload.full_name.strip(),
        email=email,
        password_hash=hash_password(payload.password),
        role_id=role_obj.id,
        branch_id=branch.id,
        auth_provider="local",
        is_active=True,
        account_status="Active",
    )
    db.add(new_admin)
    db.commit()
    db.refresh(new_admin)

    append_audit_log(
        db,
        "SUPER_ADMIN_CREATED_BRANCH_ADMIN",
        {
            "actor_email": ctx["user"].email,
            "target_admin_id": new_admin.id,
            "target_email": email,
            "role": payload.role,
            "branch_id": branch.id,
            "ip": request.client.host if request.client else "unknown",
        },
        branch_id=branch.id,
        user_id=ctx["user"].id,
    )
    return {
        "ok": True,
        "admin": {
            "id": new_admin.id,
            "full_name": new_admin.full_name,
            "email": new_admin.email,
            "role": payload.role,
            "branch_id": branch.id,
            "branch_name": branch.name,
            "account_status": "Active",
        },
        "message": f"Administrator '{new_admin.full_name}' created for {branch.name}.",
    }


@router.get("/admins/{admin_id}")
def get_admin_detail(admin_id: int, ctx: dict = Depends(require_super_admin), db: Session = Depends(get_db)):
    row = (
        db.query(User, Role, Branch)
        .join(Role, User.role_id == Role.id)
        .join(Branch, User.branch_id == Branch.id)
        .filter(User.id == admin_id, User.deleted_at.is_(None), Role.name.in_(ADMIN_ROLE_NAMES))
        .first()
    )
    if not row:
        raise HTTPException(status_code=404, detail="Branch administrator not found.")
    u, r, b = row

    sessions = (
        db.query(UserSession).filter(UserSession.user_id == admin_id).order_by(UserSession.id.desc()).limit(20).all()
    )
    now = datetime.now(timezone.utc)

    raw_logs = db.query(AuditLog).order_by(AuditLog.id.desc()).limit(100).all()
    activity = []
    for entry in raw_logs:
        details: dict = {}
        try:
            details = json.loads(decrypt_secret(entry.metadata_enc))
        except Exception:
            details = {}
        if entry.user_id == admin_id or details.get("target_admin_id") == admin_id:
            activity.append(
                {
                    "id": entry.id,
                    "action": entry.action,
                    "details": details,
                    "timestamp": to_utc(entry.created_at).isoformat() if entry.created_at else None,
                }
            )
            if len(activity) >= 30:
                break

    return {
        "admin": {
            "id": u.id,
            "full_name": u.full_name,
            "email": u.email,
            "role": r.name,
            "branch_id": b.id,
            "branch_name": b.name,
            "branch_code": b.branch_code,
            "db_name": b.db_name,
            "auth_provider": u.auth_provider,
            "is_active": u.is_active,
            "account_status": u.account_status or ("Active" if u.is_active else "Blocked"),
            "blocked_by_super_admin": bool(u.blocked_by_super_admin),
            "suspended_until": to_utc(u.suspended_until).isoformat() if u.suspended_until else None,
            "status_reason": u.status_reason,
            "created_at": to_utc(u.created_at).isoformat() if u.created_at else None,
        },
        "sessions": [
            {
                "id": s.id,
                "ip_address": s.ip_address,
                "user_agent": s.user_agent,
                "active": s.revoked_at is None and to_utc(s.expires_at) > now,
                "created_at": to_utc(s.created_at).isoformat(),
                "expires_at": to_utc(s.expires_at).isoformat(),
                "revoked_at": to_utc(s.revoked_at).isoformat() if s.revoked_at else None,
            }
            for s in sessions
        ],
        "activity_history": activity,
    }


@router.put("/admins/{admin_id}")
def update_admin(
    admin_id: int,
    payload: AdminUpdateRequest,
    ctx: dict = Depends(require_super_admin),
    db: Session = Depends(get_db),
):
    target = (
        db.query(User)
        .join(Role, User.role_id == Role.id)
        .filter(User.id == admin_id, User.deleted_at.is_(None), Role.name.in_(ADMIN_ROLE_NAMES))
        .first()
    )
    if not target:
        raise HTTPException(status_code=404, detail="Administrator not found.")

    if payload.full_name is not None:
        target.full_name = payload.full_name.strip()
    if payload.email is not None:
        email = payload.email.strip().lower()
        if not EMAIL_RE.match(email):
            raise HTTPException(status_code=400, detail="Invalid email format.")
        if db.query(User).filter(func.lower(User.email) == email, User.id != admin_id).first():
            raise HTTPException(status_code=409, detail="Email is already used by another account.")
        target.email = email
    if payload.branch_id is not None:
        b = db.query(Branch).filter(Branch.id == payload.branch_id, Branch.deleted_at.is_(None)).first()
        if not b:
            raise HTTPException(status_code=404, detail="Target branch not found.")
        target.branch_id = b.id
    if payload.role is not None:
        if payload.role not in ADMIN_ROLE_NAMES:
            raise HTTPException(status_code=400, detail="Invalid administrator role.")
        if admin_id == ctx["user"].id and ctx["role"] == "Super Admin" and payload.role != "Super Admin":
            raise HTTPException(status_code=400, detail="Cannot demote your own Super Admin role while signed in.")
        role_obj = db.query(Role).filter(Role.name == payload.role).first()
        if not role_obj:
            raise HTTPException(status_code=404, detail="Role not found.")
        target.role_id = role_obj.id

    db.commit()
    append_audit_log(
        db,
        "SUPER_ADMIN_UPDATED_BRANCH_ADMIN",
        {
            "actor_email": ctx["user"].email,
            "target_admin_id": target.id,
            "target_email": target.email,
            "branch_id": target.branch_id,
        },
        branch_id=target.branch_id,
        user_id=ctx["user"].id,
    )
    return {"ok": True, "message": f"Administrator '{target.full_name}' updated."}


def _block_target_account(
    db: Session,
    ctx: dict,
    request: Request,
    target_id: int,
    reason_raw: Optional[str],
    require_admin_role: bool,
):
    if target_id == ctx["user"].id:
        raise HTTPException(status_code=400, detail="You cannot block your own active administrator account.")

    q = db.query(User).join(Role, User.role_id == Role.id).filter(User.id == target_id, User.deleted_at.is_(None))
    if require_admin_role:
        q = q.filter(Role.name.in_(ADMIN_ROLE_NAMES))
    target = q.first()
    if not target:
        raise HTTPException(
            status_code=404,
            detail="Administrator not found." if require_admin_role else "User account not found.",
        )

    if target.role.name == "Super Admin" or target.branch_id == 1:
        remaining = (
            db.query(func.count(User.id))
            .join(Role, User.role_id == Role.id)
            .filter(
                User.id != target_id,
                User.deleted_at.is_(None),
                User.is_active.is_(True),
                User.account_status == "Active",
                (Role.name == "Super Admin") | (User.branch_id == 1),
            )
            .scalar()
            or 0
        )
        if remaining == 0:
            raise HTTPException(status_code=400, detail="Cannot block the last remaining active Super Administrator.")

    reason = _clean_reason(reason_raw, "Blocked by Super Administrator")
    target.is_active = False
    target.account_status = "Blocked"
    target.blocked_by_super_admin = True
    target.suspended_until = None
    target.status_reason = reason
    revoked = _revoke_user_sessions(db, target_id)
    db.commit()

    append_audit_log(
        db,
        "SUPER_ADMIN_BLOCKED_ADMIN" if require_admin_role else "SUPER_ADMIN_BLOCKED_USER",
        {
            "actor_email": ctx["user"].email,
            "target_admin_id" if require_admin_role else "target_user_id": target_id,
            "target_email": target.email,
            "revoked_sessions": revoked,
            "reason": reason,
            "ip": request.client.host if request.client else "unknown",
        },
        branch_id=target.branch_id,
        user_id=ctx["user"].id,
    )
    label = "Administrator" if require_admin_role else "Account"
    return {
        "ok": True,
        "admin_id" if require_admin_role else "user_id": target_id,
        "account_status": "Blocked",
        "blocked_by_super_admin": True,
        "revoked_sessions": revoked,
        "message": f"{label} '{target.full_name}' blocked and {revoked} session(s) revoked. Branch database intact.",
    }


def _unblock_target_account(
    db: Session,
    ctx: dict,
    request: Request,
    target_id: int,
    reason_raw: Optional[str],
    require_admin_role: bool,
):
    q = db.query(User).join(Role, User.role_id == Role.id).filter(User.id == target_id, User.deleted_at.is_(None))
    if require_admin_role:
        q = q.filter(Role.name.in_(ADMIN_ROLE_NAMES))
    target = q.first()
    if not target:
        raise HTTPException(
            status_code=404,
            detail="Administrator not found." if require_admin_role else "User account not found.",
        )

    reason = _clean_reason(reason_raw, "Unblocked by Super Administrator")
    target.is_active = True
    target.account_status = "Active"
    target.blocked_by_super_admin = False
    target.suspended_until = None
    target.status_reason = None
    db.commit()

    append_audit_log(
        db,
        "SUPER_ADMIN_UNBLOCKED_ADMIN" if require_admin_role else "SUPER_ADMIN_UNBLOCKED_USER",
        {
            "actor_email": ctx["user"].email,
            "target_admin_id" if require_admin_role else "target_user_id": target_id,
            "target_email": target.email,
            "reason": reason,
            "ip": request.client.host if request.client else "unknown",
        },
        branch_id=target.branch_id,
        user_id=ctx["user"].id,
    )
    label = "Administrator" if require_admin_role else "Account"
    return {
        "ok": True,
        "admin_id" if require_admin_role else "user_id": target_id,
        "account_status": "Active",
        "blocked_by_super_admin": False,
        "message": f"{label} '{target.full_name}' unblocked.",
    }


def _suspend_target_account(
    db: Session,
    ctx: dict,
    request: Request,
    target_id: int,
    payload: SuspendRequest,
    require_admin_role: bool,
):
    if target_id == ctx["user"].id:
        raise HTTPException(status_code=400, detail="You cannot suspend your own active administrator account.")

    q = db.query(User).join(Role, User.role_id == Role.id).filter(User.id == target_id, User.deleted_at.is_(None))
    if require_admin_role:
        q = q.filter(Role.name.in_(ADMIN_ROLE_NAMES))
    target = q.first()
    if not target:
        raise HTTPException(
            status_code=404,
            detail="Administrator not found." if require_admin_role else "User account not found.",
        )

    until = _parse_suspend_until(payload.duration_hours, payload.suspended_until)
    reason = _clean_reason(payload.reason, "Temporarily suspended by Super Administrator")

    target.is_active = False
    target.account_status = "Suspended"
    target.blocked_by_super_admin = True
    target.suspended_until = until
    target.status_reason = reason
    revoked = _revoke_user_sessions(db, target_id)
    db.commit()

    append_audit_log(
        db,
        "SUPER_ADMIN_SUSPENDED_ADMIN" if require_admin_role else "SUPER_ADMIN_SUSPENDED_USER",
        {
            "actor_email": ctx["user"].email,
            "target_admin_id" if require_admin_role else "target_user_id": target_id,
            "target_email": target.email,
            "suspended_until": until.isoformat(),
            "revoked_sessions": revoked,
            "reason": reason,
            "ip": request.client.host if request.client else "unknown",
        },
        branch_id=target.branch_id,
        user_id=ctx["user"].id,
    )
    label = "Administrator" if require_admin_role else "Account"
    return {
        "ok": True,
        "admin_id" if require_admin_role else "user_id": target_id,
        "account_status": "Suspended",
        "blocked_by_super_admin": True,
        "suspended_until": until.isoformat(),
        "revoked_sessions": revoked,
        "message": f"{label} '{target.full_name}' suspended until {until.isoformat()}.",
    }


@router.patch("/admins/{admin_id}/block")
@router.post("/admins/{admin_id}/block")
def block_admin(
    admin_id: int,
    request: Request,
    payload: StatusReasonRequest = Body(default_factory=StatusReasonRequest),
    ctx: dict = Depends(require_super_admin),
    db: Session = Depends(get_db),
):
    return _block_target_account(db, ctx, request, admin_id, payload.reason, True)


@router.patch("/admins/{admin_id}/unblock")
@router.post("/admins/{admin_id}/unblock")
def unblock_admin(
    admin_id: int,
    request: Request,
    payload: StatusReasonRequest = Body(default_factory=StatusReasonRequest),
    ctx: dict = Depends(require_super_admin),
    db: Session = Depends(get_db),
):
    return _unblock_target_account(db, ctx, request, admin_id, payload.reason, True)


@router.patch("/admins/{admin_id}/suspend")
@router.post("/admins/{admin_id}/suspend")
def suspend_admin(
    admin_id: int,
    request: Request,
    payload: SuspendRequest = Body(default_factory=SuspendRequest),
    ctx: dict = Depends(require_super_admin),
    db: Session = Depends(get_db),
):
    return _suspend_target_account(db, ctx, request, admin_id, payload, True)


@router.patch("/users/{user_id}/block")
@router.post("/users/{user_id}/block")
def block_user_account(
    user_id: int,
    request: Request,
    payload: StatusReasonRequest = Body(default_factory=StatusReasonRequest),
    ctx: dict = Depends(require_super_admin),
    db: Session = Depends(get_db),
):
    return _block_target_account(db, ctx, request, user_id, payload.reason, False)


@router.patch("/users/{user_id}/unblock")
@router.post("/users/{user_id}/unblock")
def unblock_user_account(
    user_id: int,
    request: Request,
    payload: StatusReasonRequest = Body(default_factory=StatusReasonRequest),
    ctx: dict = Depends(require_super_admin),
    db: Session = Depends(get_db),
):
    return _unblock_target_account(db, ctx, request, user_id, payload.reason, False)


@router.patch("/users/{user_id}/suspend")
@router.post("/users/{user_id}/suspend")
def suspend_user_account(
    user_id: int,
    request: Request,
    payload: SuspendRequest = Body(default_factory=SuspendRequest),
    ctx: dict = Depends(require_super_admin),
    db: Session = Depends(get_db),
):
    return _suspend_target_account(db, ctx, request, user_id, payload, False)


@router.post("/admins/{admin_id}/reset-password")
def reset_admin_password(
    admin_id: int,
    payload: AdminResetPasswordRequest,
    request: Request,
    ctx: dict = Depends(require_super_admin),
    db: Session = Depends(get_db),
):
    _validate_password_strength(payload.new_password)
    target = (
        db.query(User)
        .join(Role, User.role_id == Role.id)
        .filter(User.id == admin_id, User.deleted_at.is_(None), Role.name.in_(ADMIN_ROLE_NAMES))
        .first()
    )
    if not target:
        raise HTTPException(status_code=404, detail="Administrator not found.")

    reason = _clean_reason(payload.reason, "Password reset by Super Administrator")
    target.password_hash = hash_password(payload.new_password)
    if admin_id != ctx["user"].id:
        _revoke_user_sessions(db, admin_id)
    db.commit()

    append_audit_log(
        db,
        "SUPER_ADMIN_RESET_ADMIN_PASSWORD",
        {
            "actor_email": ctx["user"].email,
            "target_admin_id": admin_id,
            "target_email": target.email,
            "reason": reason,
            "ip": request.client.host if request.client else "unknown",
        },
        branch_id=target.branch_id,
        user_id=ctx["user"].id,
    )
    return {"ok": True, "message": f"Password reset for administrator '{target.full_name}'."}


@router.post("/admins/{admin_id}/revoke-sessions")
def revoke_admin_sessions(
    admin_id: int,
    request: Request,
    payload: StatusReasonRequest = Body(default_factory=StatusReasonRequest),
    ctx: dict = Depends(require_super_admin),
    db: Session = Depends(get_db),
):
    target = db.query(User).filter(User.id == admin_id, User.deleted_at.is_(None)).first()
    if not target:
        raise HTTPException(status_code=404, detail="Administrator not found.")

    revoked = _revoke_user_sessions(db, admin_id)
    db.commit()

    append_audit_log(
        db,
        "SUPER_ADMIN_REVOKED_ADMIN_SESSIONS",
        {
            "actor_email": ctx["user"].email,
            "target_admin_id": admin_id,
            "target_email": target.email,
            "revoked_sessions": revoked,
            "reason": _clean_reason(payload.reason, "Manual session and refresh token revocation"),
            "ip": request.client.host if request.client else "unknown",
        },
        branch_id=target.branch_id,
        user_id=ctx["user"].id,
    )
    return {"ok": True, "revoked_sessions": revoked, "message": f"Revoked {revoked} session(s) for '{target.email}'."}


@router.delete("/admins/{admin_id}")
def delete_admin(
    admin_id: int,
    request: Request,
    payload: DeleteAdminRequest = Body(default_factory=DeleteAdminRequest),
    ctx: dict = Depends(require_super_admin),
    db: Session = Depends(get_db),
):
    if admin_id == ctx["user"].id:
        raise HTTPException(status_code=400, detail="You cannot delete your own active Super Administrator account.")

    target = (
        db.query(User)
        .join(Role, User.role_id == Role.id)
        .filter(User.id == admin_id, User.deleted_at.is_(None), Role.name.in_(ADMIN_ROLE_NAMES))
        .first()
    )
    if not target:
        raise HTTPException(status_code=404, detail="Administrator not found or already deleted.")

    if target.role.name == "Super Admin" or target.branch_id == 1:
        other_supers = (
            db.query(func.count(User.id))
            .join(Role, User.role_id == Role.id)
            .filter(
                User.id != admin_id,
                User.deleted_at.is_(None),
                User.is_active.is_(True),
                User.account_status == "Active",
                (Role.name == "Super Admin") | (User.branch_id == 1),
            )
            .scalar()
            or 0
        )
        if other_supers == 0:
            raise HTTPException(status_code=400, detail="Cannot delete the last remaining active Super Administrator.")

    confirm_text = str(payload.confirm_text or "").strip().lower()
    if payload.confirm_delete is not True and confirm_text != target.email.lower():
        raise HTTPException(
            status_code=400,
            detail=f"Explicit confirmation required. Provide confirm_delete=true or confirm_text='{target.email}'.",
        )

    branch = db.query(Branch).filter(Branch.id == target.branch_id).first()
    other_branch_admins = (
        db.query(func.count(User.id))
        .join(Role, User.role_id == Role.id)
        .filter(
            User.branch_id == target.branch_id,
            User.id != admin_id,
            User.deleted_at.is_(None),
            User.is_active.is_(True),
            User.account_status == "Active",
            Role.name.in_(ADMIN_ROLE_NAMES),
        )
        .scalar()
        or 0
    )

    reassigned_email = None
    if branch and branch.deleted_at is None and branch.id != 1 and other_branch_admins == 0:
        if not payload.reassign_to_admin_id or payload.reassign_to_admin_id == admin_id:
            raise HTTPException(
                status_code=409,
                detail=f"Administrator '{target.full_name}' is the sole active admin of branch '{branch.name}'. Specify reassign_to_admin_id before deletion.",
            )
        replacement = (
            db.query(User)
            .filter(
                User.id == payload.reassign_to_admin_id,
                User.deleted_at.is_(None),
                User.is_active.is_(True),
                User.account_status == "Active",
                User.blocked_by_super_admin.is_(False),
            )
            .first()
        )
        if not replacement:
            raise HTTPException(
                status_code=409,
                detail="Selected replacement administrator was not found or is currently blocked/inactive.",
            )
        ba_role = db.query(Role).filter(Role.name == "Branch Admin").first()
        replacement.branch_id = branch.id
        if ba_role:
            replacement.role_id = ba_role.id
        reassigned_email = replacement.email

    reason = _clean_reason(payload.reason, "Permanently deleted by Super Administrator")
    original_email = target.email
    now = datetime.now(timezone.utc)
    revoked = _revoke_user_sessions(db, admin_id)
    target.is_active = False
    target.account_status = "Deleted"
    target.password_hash = None
    target.google_sub = None
    target.status_reason = reason
    target.deleted_at = now
    target.deleted_by = ctx["user"].id
    target.email = f"{original_email}__del_{admin_id}_{int(now.timestamp())}"[:160]
    db.commit()

    append_audit_log(
        db,
        "SUPER_ADMIN_DELETED_ADMIN",
        {
            "actor_email": ctx["user"].email,
            "target_admin_id": admin_id,
            "target_email": original_email,
            "branch_id": target.branch_id,
            "reassigned_to": reassigned_email,
            "revoked_sessions": revoked,
            "reason": reason,
            "ip": request.client.host if request.client else "unknown",
        },
        branch_id=target.branch_id,
        user_id=ctx["user"].id,
    )
    return {
        "ok": True,
        "deleted_admin_id": admin_id,
        "reassigned_to": reassigned_email,
        "message": f"Administrator '{target.full_name}' permanently deleted and audit history preserved.",
    }


@router.get("/branches")
def list_branches(ctx: dict = Depends(require_super_admin), db: Session = Depends(get_db)):
    branches = db.query(Branch).filter(Branch.deleted_at.is_(None)).order_by(Branch.id.asc()).all()
    items = []
    for b in branches:
        q_count = db.query(func.count(QueryLog.id)).filter(QueryLog.branch_id == b.id).scalar() or 0
        b_count = (
            db.query(func.count(QueryLog.id))
            .filter(QueryLog.branch_id == b.id, QueryLog.status == "Blocked")
            .scalar()
            or 0
        )
        u_count = db.query(func.count(User.id)).filter(User.branch_id == b.id, User.deleted_at.is_(None)).scalar() or 0
        branch_admins = [
            u.email
            for u in db.query(User)
            .join(Role, User.role_id == Role.id)
            .filter(User.branch_id == b.id, User.deleted_at.is_(None), Role.name.in_(ADMIN_ROLE_NAMES))
            .all()
        ]
        items.append(
            {
                "id": b.id,
                "name": b.name,
                "branch_code": b.branch_code,
                "db_name": b.db_name,
                "db_user": b.db_user,
                "is_active": b.is_active,
                "status": b.status or ("Active" if b.is_active else "Blocked"),
                "suspended_until": to_utc(b.suspended_until).isoformat() if b.suspended_until else None,
                "status_reason": b.status_reason,
                "db_access_enabled": b.db_access_enabled,
                "api_credentials_revoked": b.api_credentials_revoked,
                "api_key_version": b.api_key_version,
                "leakage_threshold": b.leakage_threshold,
                "user_count": u_count,
                "branch_admins": branch_admins,
                "total_queries": q_count,
                "blocked_queries": b_count,
                "created_at": to_utc(b.created_at).isoformat(),
            }
        )
    return {"branches": items}


@router.get("/branches/{branch_id}")
def get_branch_detail(branch_id: int, ctx: dict = Depends(require_super_admin), db: Session = Depends(get_db)):
    branch = db.query(Branch).filter(Branch.id == branch_id, Branch.deleted_at.is_(None)).first()
    if not branch:
        raise HTTPException(status_code=404, detail="Branch not found.")

    admins = (
        db.query(User, Role)
        .join(Role, User.role_id == Role.id)
        .filter(User.branch_id == branch_id, User.deleted_at.is_(None), Role.name.in_(ADMIN_ROLE_NAMES))
        .all()
    )
    recent_queries = (
        db.query(QueryLog).filter(QueryLog.branch_id == branch_id).order_by(QueryLog.id.desc()).limit(12).all()
    )
    backups = (
        db.query(BranchBackup).filter(BranchBackup.branch_id == branch_id).order_by(BranchBackup.id.desc()).limit(10).all()
    )
    return {
        "branch": {
            "id": branch.id,
            "name": branch.name,
            "branch_code": branch.branch_code,
            "db_name": branch.db_name,
            "db_user": branch.db_user,
            "is_active": branch.is_active,
            "status": branch.status or ("Active" if branch.is_active else "Blocked"),
            "suspended_until": to_utc(branch.suspended_until).isoformat() if branch.suspended_until else None,
            "status_reason": branch.status_reason,
            "db_access_enabled": branch.db_access_enabled,
            "api_credentials_revoked": branch.api_credentials_revoked,
            "api_key_version": branch.api_key_version,
            "leakage_threshold": branch.leakage_threshold,
        },
        "admins": [
            {
                "id": u.id,
                "full_name": u.full_name,
                "email": u.email,
                "role": r.name,
                "account_status": u.account_status,
            }
            for u, r in admins
        ],
        "recent_queries": [
            {
                "id": q.id,
                "operation_type": q.operation_type,
                "target_attribute": q.target_attribute,
                "status": q.status,
                "risk_score": q.risk_score,
                "created_at": to_utc(q.created_at).isoformat(),
            }
            for q in recent_queries
        ],
        "backups": [
            {
                "id": bk.id,
                "backup_path": bk.backup_path,
                "checksum_sha256": bk.checksum_sha256,
                "table_count": bk.table_count,
                "row_count": bk.row_count,
                "verified": bk.verified,
                "created_at": to_utc(bk.created_at).isoformat(),
            }
            for bk in backups
        ],
    }


@router.post("/branches", status_code=201)
def create_branch(
    payload: BranchCreateRequest,
    ctx: dict = Depends(require_super_admin),
    db: Session = Depends(get_db),
):
    code = payload.branch_code.strip().lower()
    if not BRANCH_CODE_RE.match(code):
        raise HTTPException(status_code=400, detail="Branch code must be 2-30 lowercase alphanumeric/dash chars.")

    if db.query(Branch).filter(Branch.branch_code == code).first():
        raise HTTPException(status_code=409, detail=f"Branch code '{code}' already exists.")

    branch = Branch(
        name=payload.name.strip(),
        branch_code=code,
        db_name=f"leaklock_branch_pending_{code}",
        db_user="pending",
        is_active=True,
        status="Active",
        db_access_enabled=True,
        api_credentials_revoked=False,
        api_key_version=1,
        leakage_threshold=payload.leakage_threshold,
    )
    db.add(branch)
    db.commit()
    db.refresh(branch)

    db_name, db_user, enc_creds = provision_branch_mysql_database(branch.id, branch.branch_code)
    branch.db_name = db_name
    branch.db_user = db_user
    branch.db_credentials_enc = enc_creds
    db.commit()

    db.add(PrivacyBudget(branch_id=branch.id, total_epsilon=payload.epsilon_budget, used_epsilon=0.0))
    db.commit()

    if payload.admin_email and payload.admin_password:
        ba_role = db.query(Role).filter(Role.name == "Branch Admin").first()
        if ba_role and not db.query(User).filter(User.email == payload.admin_email.lower()).first():
            db.add(
                User(
                    full_name=payload.admin_full_name or f"{branch.name} Admin",
                    email=payload.admin_email.lower(),
                    password_hash=hash_password(payload.admin_password),
                    role_id=ba_role.id,
                    branch_id=branch.id,
                    is_active=True,
                    account_status="Active",
                )
            )
            db.commit()

    append_audit_log(
        db,
        "ADMIN_BRANCH_CREATED",
        {"branch_id": branch.id, "branch_code": code, "db_name": db_name},
        branch_id=branch.id,
        user_id=ctx["user"].id,
    )
    return {
        "id": branch.id,
        "name": branch.name,
        "branch_code": branch.branch_code,
        "db_name": branch.db_name,
        "db_user": branch.db_user,
        "is_active": branch.is_active,
        "status": branch.status,
        "leakage_threshold": branch.leakage_threshold,
    }


@router.put("/branches/{branch_id}")
def update_branch(
    branch_id: int,
    payload: BranchUpdateRequest,
    ctx: dict = Depends(require_super_admin),
    db: Session = Depends(get_db),
):
    branch = db.query(Branch).filter(Branch.id == branch_id, Branch.deleted_at.is_(None)).first()
    if not branch:
        raise HTTPException(status_code=404, detail="Branch not found.")

    if payload.name is not None:
        branch.name = payload.name.strip()
    if payload.is_active is not None:
        if branch.id == 1 and not payload.is_active:
            raise HTTPException(status_code=400, detail="Main branch cannot be deactivated.")
        branch.is_active = payload.is_active
        branch.status = "Active" if payload.is_active else "Blocked"
        branch.db_access_enabled = bool(payload.is_active)
        if payload.is_active:
            branch.suspended_until = None
        else:
            _revoke_branch_sessions(db, branch.id)
    if payload.leakage_threshold is not None:
        branch.leakage_threshold = payload.leakage_threshold

    if payload.assign_admin_user_id is not None:
        target = db.query(User).filter(User.id == payload.assign_admin_user_id, User.deleted_at.is_(None)).first()
        ba_role = db.query(Role).filter(Role.name == "Branch Admin").first()
        if not target or not ba_role:
            raise HTTPException(status_code=404, detail="Target user or Branch Admin role not found.")
        if not target.is_active or target.account_status != "Active" or target.blocked_by_super_admin:
            raise HTTPException(status_code=409, detail="Cannot assign a blocked or suspended account as Branch Admin.")
        target.branch_id = branch.id
        target.role_id = ba_role.id

    db.commit()
    append_audit_log(
        db,
        "ADMIN_BRANCH_UPDATED",
        {"branch_id": branch.id, "is_active": branch.is_active, "status": branch.status, "leakage_threshold": branch.leakage_threshold},
        branch_id=branch.id,
        user_id=ctx["user"].id,
    )
    return {
        "ok": True,
        "id": branch.id,
        "name": branch.name,
        "is_active": branch.is_active,
        "status": branch.status,
        "leakage_threshold": branch.leakage_threshold,
    }


@router.patch("/branches/{branch_id}/block")
@router.post("/branches/{branch_id}/block")
def block_branch(
    branch_id: int,
    request: Request,
    payload: StatusReasonRequest = Body(default_factory=StatusReasonRequest),
    ctx: dict = Depends(require_super_admin),
    db: Session = Depends(get_db),
):
    branch = db.query(Branch).filter(Branch.id == branch_id, Branch.deleted_at.is_(None)).first()
    if not branch:
        raise HTTPException(status_code=404, detail="Branch not found.")
    if branch.id == 1 or branch.branch_code == "main":
        raise HTTPException(status_code=400, detail="Main branch cannot be blocked.")
    if branch.id == (ctx.get("home_branch") or ctx["branch"]).id:
        raise HTTPException(status_code=400, detail="Cannot block the branch of your active session.")

    reason = _clean_reason(payload.reason, "Blocked by Super Administrator")
    branch.is_active = False
    branch.status = "Blocked"
    branch.db_access_enabled = False
    branch.suspended_until = None
    branch.status_reason = reason
    revoked = _revoke_branch_sessions(db, branch.id)
    db.commit()
    dispose_branch_engine(branch.id)

    append_audit_log(
        db,
        "ADMIN_BRANCH_BLOCKED",
        {
            "actor_email": ctx["user"].email,
            "branch_id": branch.id,
            "branch_code": branch.branch_code,
            "revoked_sessions": revoked,
            "reason": reason,
            "ip": request.client.host if request.client else "unknown",
        },
        branch_id=branch.id,
        user_id=ctx["user"].id,
    )
    return {
        "ok": True,
        "branch_id": branch.id,
        "is_active": False,
        "status": "Blocked",
        "db_access_enabled": False,
        "revoked_sessions": revoked,
        "message": f"Branch '{branch.name}' blocked and {revoked} session(s) revoked. Branch database safely preserved.",
    }


@router.patch("/branches/{branch_id}/unblock")
@router.post("/branches/{branch_id}/unblock")
def unblock_branch(
    branch_id: int,
    request: Request,
    payload: StatusReasonRequest = Body(default_factory=StatusReasonRequest),
    ctx: dict = Depends(require_super_admin),
    db: Session = Depends(get_db),
):
    branch = db.query(Branch).filter(Branch.id == branch_id, Branch.deleted_at.is_(None)).first()
    if not branch:
        raise HTTPException(status_code=404, detail="Branch not found.")

    reason = _clean_reason(payload.reason, "Restored by Super Administrator")
    branch.is_active = True
    branch.status = "Active"
    branch.db_access_enabled = True
    branch.suspended_until = None
    branch.status_reason = None
    db.commit()

    append_audit_log(
        db,
        "ADMIN_BRANCH_UNBLOCKED",
        {
            "actor_email": ctx["user"].email,
            "branch_id": branch.id,
            "branch_code": branch.branch_code,
            "reason": reason,
            "ip": request.client.host if request.client else "unknown",
        },
        branch_id=branch.id,
        user_id=ctx["user"].id,
    )
    return {
        "ok": True,
        "branch_id": branch.id,
        "is_active": True,
        "status": "Active",
        "db_access_enabled": True,
        "message": f"Branch '{branch.name}' unblocked and restored.",
    }


@router.patch("/branches/{branch_id}/suspend")
@router.post("/branches/{branch_id}/suspend")
def suspend_branch(
    branch_id: int,
    request: Request,
    payload: SuspendRequest = Body(default_factory=SuspendRequest),
    ctx: dict = Depends(require_super_admin),
    db: Session = Depends(get_db),
):
    branch = db.query(Branch).filter(Branch.id == branch_id, Branch.deleted_at.is_(None)).first()
    if not branch:
        raise HTTPException(status_code=404, detail="Branch not found.")
    if branch.id == 1 or branch.branch_code == "main":
        raise HTTPException(status_code=400, detail="Main branch cannot be suspended.")
    if branch.id == (ctx.get("home_branch") or ctx["branch"]).id:
        raise HTTPException(status_code=400, detail="Cannot suspend the branch of your active session.")

    until = _parse_suspend_until(payload.duration_hours, payload.suspended_until)
    reason = _clean_reason(payload.reason, "Temporarily suspended by Super Administrator")

    branch.is_active = False
    branch.status = "Suspended"
    branch.db_access_enabled = False
    branch.suspended_until = until
    branch.status_reason = reason
    revoked = _revoke_branch_sessions(db, branch.id)
    db.commit()
    dispose_branch_engine(branch.id)

    append_audit_log(
        db,
        "ADMIN_BRANCH_SUSPENDED",
        {
            "actor_email": ctx["user"].email,
            "branch_id": branch.id,
            "branch_code": branch.branch_code,
            "suspended_until": until.isoformat(),
            "revoked_sessions": revoked,
            "reason": reason,
            "ip": request.client.host if request.client else "unknown",
        },
        branch_id=branch.id,
        user_id=ctx["user"].id,
    )
    return {
        "ok": True,
        "branch_id": branch.id,
        "is_active": False,
        "status": "Suspended",
        "suspended_until": until.isoformat(),
        "db_access_enabled": False,
        "revoked_sessions": revoked,
        "message": f"Branch '{branch.name}' suspended until {until.isoformat()}.",
    }


@router.patch("/branches/{branch_id}/db-access")
@router.post("/branches/{branch_id}/db-access")
def toggle_branch_db_access(
    branch_id: int,
    payload: BranchDbAccessRequest,
    request: Request,
    ctx: dict = Depends(require_super_admin),
    db: Session = Depends(get_db),
):
    branch = db.query(Branch).filter(Branch.id == branch_id, Branch.deleted_at.is_(None)).first()
    if not branch:
        raise HTTPException(status_code=404, detail="Branch not found.")

    reason = _clean_reason(payload.reason, "Database access enabled" if payload.enabled else "Database access disabled")
    branch.db_access_enabled = bool(payload.enabled)
    db.commit()
    if not payload.enabled:
        dispose_branch_engine(branch.id)

    append_audit_log(
        db,
        "SUPER_ADMIN_BRANCH_DB_ENABLED" if payload.enabled else "SUPER_ADMIN_BRANCH_DB_DISABLED",
        {
            "actor_email": ctx["user"].email,
            "branch_id": branch.id,
            "branch_code": branch.branch_code,
            "reason": reason,
            "ip": request.client.host if request.client else "unknown",
        },
        branch_id=branch.id,
        user_id=ctx["user"].id,
    )
    return {
        "ok": True,
        "branch_id": branch.id,
        "db_access_enabled": branch.db_access_enabled,
        "message": f"Database access {'enabled' if payload.enabled else 'disabled'} for '{branch.name}'.",
    }


@router.post("/branches/{branch_id}/revoke-credentials")
def revoke_branch_credentials(
    branch_id: int,
    request: Request,
    payload: StatusReasonRequest = Body(default_factory=StatusReasonRequest),
    ctx: dict = Depends(require_super_admin),
    db: Session = Depends(get_db),
):
    branch = db.query(Branch).filter(Branch.id == branch_id, Branch.deleted_at.is_(None)).first()
    if not branch:
        raise HTTPException(status_code=404, detail="Branch not found.")
    if branch.id == 1 or branch.branch_code == "main":
        raise HTTPException(status_code=400, detail="Main branch master credentials cannot be revoked directly.")

    reason = _clean_reason(payload.reason, "Branch API and database credentials revoked by Super Administrator")
    revoke_branch_mysql_credentials(branch)
    branch.api_credentials_revoked = True
    branch.db_credentials_enc = None
    branch.api_key_version = (branch.api_key_version or 1) + 1
    revoked = _revoke_branch_sessions(db, branch.id)
    db.commit()

    append_audit_log(
        db,
        "SUPER_ADMIN_BRANCH_CREDENTIALS_REVOKED",
        {
            "actor_email": ctx["user"].email,
            "branch_id": branch.id,
            "branch_code": branch.branch_code,
            "revoked_sessions": revoked,
            "reason": reason,
            "ip": request.client.host if request.client else "unknown",
        },
        branch_id=branch.id,
        user_id=ctx["user"].id,
    )
    return {
        "ok": True,
        "branch_id": branch.id,
        "api_credentials_revoked": True,
        "revoked_sessions": revoked,
        "message": f"API and database credentials revoked for '{branch.name}'.",
    }


@router.post("/branches/{branch_id}/rotate-credentials")
def rotate_branch_credentials(
    branch_id: int,
    request: Request,
    ctx: dict = Depends(require_super_admin),
    db: Session = Depends(get_db),
):
    branch = db.query(Branch).filter(Branch.id == branch_id, Branch.deleted_at.is_(None)).first()
    if not branch:
        raise HTTPException(status_code=404, detail="Branch not found.")

    db_name, db_user, enc = provision_branch_mysql_database(branch.id, branch.branch_code)
    branch.db_name = db_name
    branch.db_user = db_user
    branch.db_credentials_enc = enc
    branch.api_credentials_revoked = False
    branch.api_key_version = (branch.api_key_version or 1) + 1
    db.commit()
    dispose_branch_engine(branch.id)

    append_audit_log(
        db,
        "SUPER_ADMIN_BRANCH_CREDENTIALS_ROTATED",
        {
            "actor_email": ctx["user"].email,
            "branch_id": branch.id,
            "branch_code": branch.branch_code,
            "ip": request.client.host if request.client else "unknown",
        },
        branch_id=branch.id,
        user_id=ctx["user"].id,
    )
    return {"ok": True, "branch_id": branch.id, "api_credentials_revoked": False, "message": "Fresh branch database credentials provisioned."}


@router.delete("/branches/{branch_id}")
def delete_branch(
    branch_id: int,
    request: Request,
    payload: DeleteBranchRequest = Body(default_factory=DeleteBranchRequest),
    ctx: dict = Depends(require_super_admin),
    db: Session = Depends(get_db),
):
    branch = db.query(Branch).filter(Branch.id == branch_id, Branch.deleted_at.is_(None)).first()
    if not branch:
        raise HTTPException(status_code=404, detail="Branch not found.")
    if branch.id == 1 or branch.branch_code == "main":
        raise HTTPException(status_code=400, detail="Main branch cannot be deleted.")
    if branch.id == (ctx.get("home_branch") or ctx["branch"]).id:
        raise HTTPException(status_code=400, detail="Cannot delete the branch of your active session.")

    confirm_code = str(payload.confirm_branch_code or "").strip().lower()
    if payload.confirm_delete is not True and confirm_code != branch.branch_code.lower():
        raise HTTPException(
            status_code=400,
            detail=f"Explicit confirmation required. Provide confirm_delete=true or confirm_branch_code='{branch.branch_code}'.",
        )

    if payload.admin_password is not None and ctx["user"].password_hash:
        if not verify_password(payload.admin_password, ctx["user"].password_hash):
            raise HTTPException(status_code=403, detail="Super Admin password confirmation failed.")

    original_code = branch.branch_code
    reason = _clean_reason(payload.reason, "Permanently deleted after verified backup by Super Administrator")

    backup_info = backup_and_delete_branch_mysql_database(db, branch, ctx["user"].id)

    now = datetime.now(timezone.utc)
    revoked = _revoke_branch_sessions(db, branch.id)
    branch.is_active = False
    branch.status = "Deleted"
    branch.db_access_enabled = False
    branch.api_credentials_revoked = True
    branch.db_credentials_enc = None
    branch.status_reason = reason
    branch.deleted_at = now
    branch.branch_code = f"{original_code}__del_{branch.id}_{int(now.timestamp())}"[:40]
    deactivated = (
        db.query(User)
        .filter(User.branch_id == branch.id, User.is_active.is_(True))
        .update({"is_active": False, "account_status": "Blocked", "status_reason": f"Branch deleted: {reason}"})
    )
    db.commit()

    append_audit_log(
        db,
        "ADMIN_BRANCH_DELETED",
        {
            "actor_email": ctx["user"].email,
            "deleted_branch_id": branch.id,
            "branch_name": branch.name,
            "branch_code": original_code,
            "backup_path": backup_info["backup_path"],
            "backup_checksum_sha256": backup_info["checksum_sha256"],
            "deactivated_users": deactivated,
            "revoked_sessions": revoked,
            "reason": reason,
            "ip": request.client.host if request.client else "unknown",
        },
        branch_id=branch.id,
        user_id=ctx["user"].id,
    )
    return {
        "ok": True,
        "deleted_branch_id": branch.id,
        "branch_name": branch.name,
        "deactivated_users": deactivated,
        "backup": backup_info,
        "message": f"Branch '{branch.name}' backed up, credentials revoked, and database deleted.",
    }
