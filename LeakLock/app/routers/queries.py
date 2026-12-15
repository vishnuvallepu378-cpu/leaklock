import json
import time
from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session
from app.authentication import ensure_branch_db_access, get_current_user
from app.database import get_db
from app.models import QueryLog
from app.schemas import QueryExecuteRequest
from app.services.audit_service import append_audit_log
from app.services.leakage_engine import evaluate_cumulative_leakage, record_leakage_alert
from app.services.privacy_budget import (
    apply_laplace_dp,
    consume_epsilon,
    get_or_init_branch_budget,
    remaining_epsilon,
)
from app.services.query_analyzer import evaluate_branch_cohort, parse_safe_aggregate_query

router = APIRouter(prefix="/queries", tags=["Query Execution"])


@router.post("/execute")
def execute_query(
    payload: QueryExecuteRequest,
    ctx: dict = Depends(ensure_branch_db_access),
    db: Session = Depends(get_db),
):
    started = time.perf_counter()
    branch = ctx["branch"]
    user = ctx["user"]
    budget = get_or_init_branch_budget(db, branch.id)
    avail = remaining_epsilon(budget)

    try:
        parsed = parse_safe_aggregate_query(branch, payload.query_text)
    except (ValueError, PermissionError) as exc:
        ms = max(1, int((time.perf_counter() - started) * 1000))
        qlog = QueryLog(
            branch_id=branch.id,
            user_id=user.id,
            dataset_name="unknown",
            query_text=payload.query_text[:512],
            normalized_signature="BLOCKED_SQL_FIREWALL",
            operation_type="INVALID",
            target_attribute="none",
            filter_json="{}",
            cohort_size=0,
            status="Blocked",
            block_reason=str(exc),
            similarity_score=0.0,
            risk_score=95.0,
            epsilon_cost=0.0,
            execution_ms=ms,
        )
        db.add(qlog)
        db.commit()
        db.refresh(qlog)
        record_leakage_alert(db, branch.id, user.id, qlog.id, "SQL_FIREWALL_BLOCK", "Critical", str(exc))
        append_audit_log(db, "QUERY_BLOCKED_SQL_FIREWALL", {"query_id": qlog.id, "reason": str(exc)}, branch.id, user.id)
        return {
            "query_id": qlog.id,
            "status": "Blocked",
            "block_reason": str(exc),
            "risk_score": 95.0,
            "similarity_score": 0.0,
            "dp_result": None,
            "remaining_epsilon": avail,
        }

    row_ids, values = evaluate_branch_cohort(branch, parsed)

    def _resolve_prior(prior_sql: str) -> list[int]:
        try:
            p = parse_safe_aggregate_query(branch, prior_sql)
            r_ids, _ = evaluate_branch_cohort(branch, p)
            return r_ids
        except Exception:
            return []

    verdict = evaluate_cumulative_leakage(
        db,
        branch.id,
        user.id,
        parsed,
        row_ids,
        payload.epsilon_cost,
        branch.leakage_threshold,
        _resolve_prior,
    )

    if verdict["allowed"] and avail + 1e-9 < payload.epsilon_cost:
        verdict["allowed"] = False
        verdict["block_reason"] = f"Insufficient branch epsilon budget ({avail:.2f} available, {payload.epsilon_cost:.2f} requested)."
        verdict["alert_type"] = "PRIVACY_BUDGET_EXHAUSTED"
        verdict["severity"] = "High"
        verdict["risk_score"] = 76.0

    dp_result = None
    charged = 0.0
    if verdict["allowed"]:
        avail = consume_epsilon(db, budget, payload.epsilon_cost)
        charged = payload.epsilon_cost
        dp_result = apply_laplace_dp(parsed["operation"], parsed["attribute"], values, charged)

    ms = max(1, int((time.perf_counter() - started) * 1000))
    qlog = QueryLog(
        branch_id=branch.id,
        user_id=user.id,
        dataset_name=parsed["dataset"],
        query_text=parsed["raw_text"],
        normalized_signature=parsed["signature"],
        operation_type=parsed["operation"],
        target_attribute=parsed["attribute"],
        filter_json=json.dumps(parsed["filters"]),
        cohort_size=len(row_ids),
        status="Allowed" if verdict["allowed"] else "Blocked",
        block_reason=verdict["block_reason"],
        similarity_score=verdict["similarity_score"],
        risk_score=verdict["risk_score"],
        epsilon_cost=charged,
        dp_result_json=json.dumps(dp_result) if dp_result else None,
        execution_ms=ms,
    )
    db.add(qlog)
    db.commit()
    db.refresh(qlog)

    if verdict["alert_type"]:
        record_leakage_alert(
            db,
            branch.id,
            user.id,
            qlog.id,
            verdict["alert_type"],
            verdict["severity"],
            verdict["block_reason"] or "Policy violation detected.",
        )

    append_audit_log(
        db,
        "QUERY_ALLOWED_DP_EXECUTED" if verdict["allowed"] else "QUERY_BLOCKED_LEAKAGE_POLICY",
        {"query_id": qlog.id, "risk_score": verdict["risk_score"], "epsilon_cost": charged},
        branch_id=branch.id,
        user_id=user.id,
    )

    return {
        "query_id": qlog.id,
        "status": qlog.status,
        "block_reason": qlog.block_reason,
        "risk_score": qlog.risk_score,
        "similarity_score": qlog.similarity_score,
        "epsilon_cost": charged,
        "dp_result": dp_result,
        "remaining_epsilon": avail,
        "execution_ms": ms,
    }


@router.get("/history")
def query_history(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=15, ge=5, le=50),
    ctx: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    q = db.query(QueryLog).filter(QueryLog.branch_id == ctx["branch"].id)
    total = q.count()
    items = (
        q.order_by(QueryLog.id.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )
    return {
        "total": total,
        "page": page,
        "page_size": page_size,
        "items": [
            {
                "id": row.id,
                "dataset_name": row.dataset_name,
                "query_text": row.query_text,
                "operation_type": row.operation_type,
                "target_attribute": row.target_attribute,
                "status": row.status,
                "block_reason": row.block_reason,
                "similarity_score": row.similarity_score,
                "risk_score": row.risk_score,
                "epsilon_cost": row.epsilon_cost,
                "dp_result": json.loads(row.dp_result_json) if row.dp_result_json else None,
                "created_at": row.created_at.isoformat(),
            }
            for row in items
        ],
    }
