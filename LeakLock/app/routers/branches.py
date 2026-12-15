from fastapi import APIRouter, Depends
from sqlalchemy import func
from sqlalchemy.orm import Session
from app.authentication import get_current_user
from app.database import get_db
from app.models import QueryLog
from app.services.branch_database import list_branch_tables
from app.services.privacy_budget import get_or_init_branch_budget, remaining_epsilon

router = APIRouter(prefix="/branch", tags=["Branch Dashboard"])


@router.get("/dashboard")
def branch_dashboard(ctx: dict = Depends(get_current_user), db: Session = Depends(get_db)):
    branch = ctx["branch"]
    db_connected = bool(branch.db_access_enabled and not branch.api_credentials_revoked and branch.is_active)
    tables = list_branch_tables(branch) if db_connected else []
    budget = get_or_init_branch_budget(db, branch.id)

    total_queries = db.query(func.count(QueryLog.id)).filter(QueryLog.branch_id == branch.id).scalar() or 0
    blocked_queries = (
        db.query(func.count(QueryLog.id))
        .filter(QueryLog.branch_id == branch.id, QueryLog.status == "Blocked")
        .scalar()
        or 0
    )
    avg_risk = (
        db.query(func.avg(QueryLog.risk_score)).filter(QueryLog.branch_id == branch.id).scalar() or 0.0
    )
    recent = (
        db.query(QueryLog)
        .filter(QueryLog.branch_id == branch.id)
        .order_by(QueryLog.id.desc())
        .limit(12)
        .all()
    )

    return {
        "branch": {
            "id": branch.id,
            "name": branch.name,
            "branch_code": branch.branch_code,
            "db_name": branch.db_name,
            "connected": db_connected,
            "status": branch.status,
            "db_access_enabled": branch.db_access_enabled,
            "api_credentials_revoked": branch.api_credentials_revoked,
            "is_active": branch.is_active,
            "leakage_threshold": branch.leakage_threshold,
        },
        "metrics": {
            "total_datasets": len(tables),
            "total_tables": len(tables),
            "total_queries": total_queries,
            "blocked_queries": blocked_queries,
            "total_epsilon": budget.total_epsilon,
            "used_epsilon": budget.used_epsilon,
            "remaining_epsilon": remaining_epsilon(budget),
            "cumulative_leakage_score": round(float(avg_risk), 2),
        },
        "recent_activities": [
            {
                "id": q.id,
                "dataset_name": q.dataset_name,
                "operation_type": q.operation_type,
                "target_attribute": q.target_attribute,
                "status": q.status,
                "risk_score": q.risk_score,
                "created_at": q.created_at.isoformat(),
            }
            for q in recent
        ],
    }


@router.get("/database-info")
def branch_database_info(ctx: dict = Depends(get_current_user)):
    branch = ctx["branch"]
    db_connected = bool(branch.db_access_enabled and not branch.api_credentials_revoked and branch.is_active)
    tables = list_branch_tables(branch) if db_connected else []
    return {
        "branch_id": branch.id,
        "branch_name": branch.name,
        "branch_code": branch.branch_code,
        "db_name": branch.db_name,
        "db_user": branch.db_user,
        "isolated": True,
        "connected": db_connected,
        "db_access_enabled": branch.db_access_enabled,
        "api_credentials_revoked": branch.api_credentials_revoked,
        "table_count": len(tables),
        "tables": tables,
    }
