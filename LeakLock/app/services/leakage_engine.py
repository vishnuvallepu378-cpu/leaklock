import json
import re
from typing import Any
from sqlalchemy.orm import Session
from app.models import LeakageAlert, QueryLog

TOKEN_RE = re.compile(r"[a-z0-9_]+")


def _tokenize(text: str) -> set[str]:
    return set(TOKEN_RE.findall(text.lower()))


def _jaccard(a: set, b: set) -> float:
    if not a and not b:
        return 1.0
    union = len(a | b)
    return len(a & b) / union if union > 0 else 0.0


def _overlap(a: set[int], b: set[int]) -> float:
    if not a or not b:
        return 0.0
    return len(a & b) / min(len(a), len(b))


def evaluate_cumulative_leakage(
    db: Session,
    branch_id: int,
    user_id: int,
    parsed: dict[str, Any],
    row_ids: list[int],
    epsilon_cost: float,
    leakage_threshold: float,
    resolve_prior_row_ids_fn,
) -> dict[str, Any]:
    """
    Heuristic Cumulative Information Exposure & Differencing Monitor (0-100 scale).
    Note: This heuristic exposure index monitors query overlap, repeatability, and cohort size;
    formal privacy guarantees are enforced separately via Laplace perturbation and epsilon composition.
    """
    priors = (
        db.query(QueryLog)
        .filter(QueryLog.branch_id == branch_id)
        .order_by(QueryLog.id.desc())
        .limit(40)
        .all()
    )

    current_tokens = _tokenize(parsed["raw_text"])
    current_keys = set(parsed["filters"].keys())
    current_set = set(row_ids)

    max_similarity = 0.0
    exact_repeat = False
    differencing_reason = None

    for prior in priors:
        same_dataset = prior.dataset_name == parsed["dataset"]
        prior_filters = json.loads(prior.filter_json or "{}")
        lexical = _jaccard(current_tokens, _tokenize(prior.query_text))
        structural = (
            (0.35 if prior.operation_type == parsed["operation"] else 0.0)
            + (0.35 if prior.target_attribute == parsed["attribute"] else 0.0)
            + 0.30 * _jaccard(current_keys, set(prior_filters.keys()))
        )

        prior_set = set(resolve_prior_row_ids_fn(prior.query_text)) if same_dataset else set()
        subset_overlap = _overlap(current_set, prior_set) if same_dataset else 0.0
        composite = round(0.25 * lexical + 0.35 * structural + 0.40 * subset_overlap, 4)
        if composite > max_similarity:
            max_similarity = composite

        if prior.status == "Allowed" and prior.normalized_signature == parsed["signature"]:
            exact_repeat = True

        if same_dataset and prior.status == "Allowed" and prior.target_attribute == parsed["attribute"]:
            inter = len(current_set & prior_set)
            is_strict_subset = (
                (inter == len(current_set) and len(current_set) < len(prior_set))
                or (inter == len(prior_set) and len(prior_set) < len(current_set))
            )
            delta = abs(len(prior_set) - len(current_set))
            if is_strict_subset and 0 < delta <= 4:
                differencing_reason = (
                    f"Subset differencing risk against Query #{prior.id}: cohort delta is {delta} record(s)."
                )

    cohort_size = len(row_ids)
    cohort_penalty = 22.0 if cohort_size < 12 else (10.0 if cohort_size < 25 else 3.0)
    sim_penalty = round(max_similarity * 38.0, 2)
    eps_penalty = round(epsilon_cost * 18.0, 2)
    cumulative_score = min(95.0, max(8.0, cohort_penalty + sim_penalty + eps_penalty))

    allowed = True
    block_reason = None
    alert_type = None
    severity = "Low"

    if cohort_size == 0:
        allowed = False
        block_reason = "Empty cohort matches filter predicates."
        cumulative_score = 45.0
        severity = "Medium"
    elif cohort_size < 5:
        allowed = False
        block_reason = f"Small-cohort k-anonymity block (cohort={cohort_size} < 5)."
        cumulative_score = 88.0
        alert_type = "SMALL_COHORT_PROBE"
        severity = "Critical"
    elif differencing_reason:
        allowed = False
        block_reason = differencing_reason
        cumulative_score = 92.0
        alert_type = "CUMULATIVE_DIFFERENCING_ATTACK"
        severity = "Critical"
    elif exact_repeat:
        allowed = False
        block_reason = "Repeated identical aggregate query blocked to prevent variance reduction."
        cumulative_score = 82.0
        alert_type = "REPEATED_AVERAGING_PROBE"
        severity = "High"
    elif cumulative_score >= leakage_threshold:
        allowed = False
        block_reason = (
            f"Cumulative exposure score ({cumulative_score:.1f}) exceeded branch threshold ({leakage_threshold:.1f})."
        )
        alert_type = "CUMULATIVE_LEAKAGE_THRESHOLD_EXCEEDED"
        severity = "Critical" if cumulative_score >= 80.0 else "High"

    return {
        "allowed": allowed,
        "block_reason": block_reason,
        "similarity_score": max_similarity,
        "risk_score": cumulative_score,
        "alert_type": alert_type,
        "severity": severity,
    }


def record_leakage_alert(
    db: Session, branch_id: int, user_id: int, query_id: int | None, alert_type: str, severity: str, description: str
) -> LeakageAlert:
    alert = LeakageAlert(
        branch_id=branch_id,
        user_id=user_id,
        query_id=query_id,
        alert_type=alert_type,
        severity=severity,
        description=description,
    )
    db.add(alert)
    db.commit()
    db.refresh(alert)
    return alert
