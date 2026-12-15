from datetime import datetime, timezone
import re
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import func
from sqlalchemy.orm import Session
from app.authentication import require_super_admin
from app.database import get_db
from app.models import Branch, LeakageAlert, PrivacyBudget, QueryLog, Role, User
from app.schemas import BranchCreateRequest, BranchUpdateRequest
from app.security import hash_password
from app.services.audit_service import append_audit_log
from app.services.branch_database import dispose_branch_engine, provision_branch_mysql_database

router = APIRouter(prefix="/admin", tags=["Super Admin"])

BRANCH_CODE_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,30}$")


@router.get("/overview")
def super_admin_overview(ctx: dict = Depends(require_super_admin), db: Session = Depends(get_db)):
    total_branches = db.query(func.count(Branch.id)).filter(Branch.deleted_at.is_(None)).scalar() or 0
    active_branches = (
        db.query(func.count(Branch.id)).filter(Branch.deleted_at.is_(None), Branch.is_active.is_(True)).scalar() or 0
    )
    total_users = db.query(func.count(User.id)).scalar() or 0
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
        u_count = db.query(func.count(User.id)).filter(User.branch_id == b.id).scalar() or 0
        branch_admins = [
            u.email
            for u in db.query(User)
            .join(Role, User.role_id == Role.id)
            .filter(User.branch_id == b.id, Role.name.in_(["Super Admin", "Branch Admin", "Admin"]))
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
                "leakage_threshold": b.leakage_threshold,
                "user_count": u_count,
                "branch_admins": branch_admins,
                "total_queries": q_count,
                "blocked_queries": b_count,
                "created_at": b.created_at.isoformat(),
            }
        )
    return {"branches": items}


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
    if payload.leakage_threshold is not None:
        branch.leakage_threshold = payload.leakage_threshold

    if payload.assign_admin_user_id is not None:
        target = db.query(User).filter(User.id == payload.assign_admin_user_id).first()
        ba_role = db.query(Role).filter(Role.name == "Branch Admin").first()
        if not target or not ba_role:
            raise HTTPException(status_code=404, detail="Target user or Branch Admin role not found.")
        target.branch_id = branch.id
        target.role_id = ba_role.id

    db.commit()
    append_audit_log(
        db,
        "ADMIN_BRANCH_UPDATED",
        {"branch_id": branch.id, "is_active": branch.is_active, "leakage_threshold": branch.leakage_threshold},
        branch_id=branch.id,
        user_id=ctx["user"].id,
    )
    return {"ok": True, "id": branch.id, "name": branch.name, "is_active": branch.is_active, "leakage_threshold": branch.leakage_threshold}


@router.post("/branches/{branch_id}/block")
def block_branch(
    branch_id: int,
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

    branch.is_active = False
    db.commit()
    append_audit_log(
        db,
        "ADMIN_BRANCH_BLOCKED",
        {"branch_id": branch.id, "branch_code": branch.branch_code},
        branch_id=branch.id,
        user_id=ctx["user"].id,
    )
    return {"ok": True, "branch_id": branch.id, "is_active": False}


@router.post("/branches/{branch_id}/unblock")
def unblock_branch(
    branch_id: int,
    ctx: dict = Depends(require_super_admin),
    db: Session = Depends(get_db),
):
    branch = db.query(Branch).filter(Branch.id == branch_id, Branch.deleted_at.is_(None)).first()
    if not branch:
        raise HTTPException(status_code=404, detail="Branch not found.")

    branch.is_active = True
    db.commit()
    append_audit_log(
        db,
        "ADMIN_BRANCH_UNBLOCKED",
        {"branch_id": branch.id, "branch_code": branch.branch_code},
        branch_id=branch.id,
        user_id=ctx["user"].id,
    )
    return {"ok": True, "branch_id": branch.id, "is_active": True}


@router.delete("/branches/{branch_id}")
def delete_branch(
    branch_id: int,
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

    original_code = branch.branch_code
    branch.is_active = False
    branch.deleted_at = datetime.now(timezone.utc)
    branch.branch_code = f"{original_code}__del_{branch.id}_{int(datetime.now(timezone.utc).timestamp())}"[:40]
    deactivated = db.query(User).filter(User.branch_id == branch.id, User.is_active.is_(True)).update({"is_active": False})
    db.commit()
    dispose_branch_engine(branch.id)

    append_audit_log(
        db,
        "ADMIN_BRANCH_DELETED",
        {
            "deleted_branch_id": branch.id,
            "branch_name": branch.name,
            "branch_code": original_code,
            "deactivated_users": deactivated,
        },
        branch_id=branch.id,
        user_id=ctx["user"].id,
    )
    return {
        "ok": True,
        "deleted_branch_id": branch.id,
        "branch_name": branch.name,
        "deactivated_users": deactivated,
    }
