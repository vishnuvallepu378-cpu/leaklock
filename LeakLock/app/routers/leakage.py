from fastapi import APIRouter, Depends
from sqlalchemy import func
from sqlalchemy.orm import Session
from app.authentication import get_current_user
from app.database import get_db
from app.models import LeakageAlert, QueryLog
from app.services.privacy_budget import get_or_init_branch_budget, remaining_epsilon

router = APIRouter(prefix="/leakage", tags=["Leakage Monitoring"])


@router.get("/summary")
def leakage_summary(ctx: dict = Depends(get_current_user), db: Session = Depends(get_db)):
    branch = ctx["branch"]
    budget = get_or_init_branch_budget(db, branch.id)

    total_queries = db.query(func.count(QueryLog.id)).filter(QueryLog.branch_id == branch.id).scalar() or 0
    blocked_queries = (
        db.query(func.count(QueryLog.id))
        .filter(QueryLog.branch_id == branch.id, QueryLog.status == "Blocked")
        .scalar()
        or 0
    )
    repeated_or_high_sim = (
        db.query(func.count(QueryLog.id))
        .filter(QueryLog.branch_id == branch.id, QueryLog.similarity_score >= 0.75)
        .scalar()
        or 0
    )
    avg_exposure = db.query(func.avg(QueryLog.risk_score)).filter(QueryLog.branch_id == branch.id).scalar() or 0.0
    max_exposure = db.query(func.max(QueryLog.risk_score)).filter(QueryLog.branch_id == branch.id).scalar() or 0.0

    timeline = (
        db.query(QueryLog)
        .filter(QueryLog.branch_id == branch.id)
        .order_by(QueryLog.id.desc())
        .limit(25)
        .all()
    )

    return {
        "branch_id": branch.id,
        "branch_name": branch.name,
        "leakage_threshold": branch.leakage_threshold,
        "total_queries": total_queries,
        "blocked_queries": blocked_queries,
        "repeated_query_count": repeated_or_high_sim,
        "mean_exposure_score": round(float(avg_exposure), 2),
        "peak_exposure_score": round(float(max_exposure), 2),
        "privacy_budget": {
            "total_epsilon": budget.total_epsilon,
            "used_epsilon": budget.used_epsilon,
            "remaining_epsilon": remaining_epsilon(budget),
        },
        "timeline": [
            {
                "query_id": r.id,
                "risk_score": r.risk_score,
                "similarity_score": r.similarity_score,
                "status": r.status,
                "created_at": r.created_at.isoformat(),
            }
            for r in reversed(timeline)
        ],
    }


@router.get("/alerts")
def leakage_alerts(ctx: dict = Depends(get_current_user), db: Session = Depends(get_db)):
    alerts = (
        db.query(LeakageAlert)
        .filter(LeakageAlert.branch_id == ctx["branch"].id)
        .order_by(LeakageAlert.id.desc())
        .limit(50)
        .all()
    )
    return {
        "alerts": [
            {
                "id": a.id,
                "query_id": a.query_id,
                "alert_type": a.alert_type,
                "severity": a.severity,
                "description": a.description,
                "created_at": a.created_at.isoformat(),
            }
            for a in alerts
        ]
    }
