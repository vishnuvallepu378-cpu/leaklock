import math
import secrets
from typing import Optional
from sqlalchemy.orm import Session
from app.models import PrivacyBudget


def get_or_init_branch_budget(db: Session, branch_id: int, default_epsilon: float = 5.0) -> PrivacyBudget:
    budget = db.query(PrivacyBudget).filter(PrivacyBudget.branch_id == branch_id).first()
    if not budget:
        budget = PrivacyBudget(branch_id=branch_id, total_epsilon=default_epsilon, used_epsilon=0.0)
        db.add(budget)
        db.commit()
        db.refresh(budget)
    return budget


def remaining_epsilon(budget: PrivacyBudget) -> float:
    return round(max(0.0, float(budget.total_epsilon) - float(budget.used_epsilon)), 4)


def consume_epsilon(db: Session, budget: PrivacyBudget, epsilon_cost: float) -> float:
    if remaining_epsilon(budget) + 1e-9 < epsilon_cost:
        raise ValueError("Insufficient branch privacy budget.")
    budget.used_epsilon = round(float(budget.used_epsilon) + float(epsilon_cost), 4)
    db.commit()
    db.refresh(budget)
    return remaining_epsilon(budget)


def sample_laplace(scale: float) -> float:
    rand_u = secrets.randbelow(10_000_000) / 10_000_000.0
    u = max(-0.4999999, min(0.4999999, rand_u - 0.5))
    sign = -1.0 if u < 0 else (1.0 if u > 0 else 0.0)
    return -scale * sign * math.log(1.0 - 2.0 * abs(u))


def apply_laplace_dp(
    operation: str,
    attribute: str,
    values: list[float],
    epsilon: float,
    bounds: Optional[tuple[float, float]] = None,
) -> dict:
    """Apply formal Laplace Differential Privacy perturbation using global sensitivity Δf / ε."""
    n = max(1, len(values))
    if bounds is None and attribute != "*" and values:
        max_abs = max(10.0, max(abs(v) for v in values))
        upper = 10.0 ** math.ceil(math.log10(max_abs + 1.0))
        lower = -upper if min(values) < 0 else 0.0
        bounds = (lower, upper)

    clamped = [max(bounds[0], min(bounds[1], v)) for v in values] if bounds else values

    if operation == "COUNT":
        raw = float(len(values))
        sensitivity = 1.0
    elif operation == "SUM":
        raw = sum(clamped)
        sensitivity = float(bounds[1]) if bounds else 1.0
    elif operation == "AVG":
        raw = sum(clamped) / n
        sensitivity = (bounds[1] - bounds[0]) / n if bounds else 1.0 / n
    else:
        raw = min(clamped) if operation == "MIN" else max(clamped)
        sensitivity = (bounds[1] - bounds[0]) / max(2.0, math.sqrt(n)) if bounds else 1.0

    scale = sensitivity / float(epsilon)
    noisy = raw + sample_laplace(scale)
    if operation == "COUNT":
        noisy = float(max(0, round(noisy)))
    elif bounds:
        noisy = max(0.0, noisy) if operation == "SUM" else max(bounds[0], min(bounds[1], noisy))
        noisy = round(noisy, 2)

    return {
        "noisy_value": noisy,
        "sensitivity": round(sensitivity, 4),
        "scale_b": round(scale, 4),
        "epsilon_used": epsilon,
        "mechanism": "Laplace Differential Privacy (Sequential Composition)",
    }
