import json
import math
import re
import secrets

from db import _db_lock, get_db

ALLOWED_OPS = {"COUNT", "SUM", "AVG", "MIN", "MAX"}
NUMERIC_ATTRS = {"salary", "bonus", "performance_score", "tenure_years"}
BOUNDS = {
    "salary": (30000.0, 350000.0),
    "bonus": (0.0, 120000.0),
    "performance_score": (1.0, 5.0),
    "tenure_years": (0.0, 40.0),
}
UNITS = {
    "salary": "INR",
    "bonus": "INR",
    "performance_score": "points",
    "tenure_years": "years",
    "*": "records",
}
FILTER_COLUMNS = {
    "department": ["Department A", "Department B", "Department C", "Department D"],
    "gender": ["Female", "Male"],
    "role_level": ["Associate", "Senior", "Manager", "Director"],
    "age_bracket": ["25-34", "35-44", "45-54", "55+"],
}
BANNED_RE = re.compile(
    r";|--|/\*|\*/|\b(DROP|DELETE|UPDATE|INSERT|ALTER|CREATE|ATTACH|PRAGMA|UNION|EXEC|INTO|REPLACE|TRUNCATE|HAVING|GROUP\s+BY|ORDER\s+BY|LIMIT)\b",
    re.IGNORECASE,
)
SELECT_RE = re.compile(
    r"^SELECT\s+(COUNT|SUM|AVG|MIN|MAX)\s*\(\s*(\*|[a-z_]+)\s*\)\s+FROM\s+([a-z_]+)(?:\s+WHERE\s+(.+))?$",
    re.IGNORECASE,
)
CLAUSE_RE = re.compile(r"^([a-z_]+)\s*=\s*'([^']+)'$", re.IGNORECASE)


def parse_analytical_query(raw_input: str) -> tuple[bool, dict | str]:
    if not isinstance(raw_input, str):
        return False, "Query text must be a string."
    trimmed = re.sub(r"\s+", " ", raw_input.strip())
    if len(trimmed) < 10 or len(trimmed) > 400:
        return False, "Query must be between 10 and 400 characters."
    if BANNED_RE.search(trimmed):
        return False, "Disallowed SQL syntax detected. Only single read-only SELECT aggregates are permitted."

    match = SELECT_RE.match(trimmed)
    if not match:
        return False, "Only parameterized single-aggregate queries on 'employees' are allowed."

    operation = match.group(1).upper()
    attribute = match.group(2).lower()
    table_name = match.group(3).lower()
    where_part = (match.group(4) or "").strip()

    if operation not in ALLOWED_OPS:
        return False, f"Unsupported operation: {operation}."
    if table_name != "employees":
        return False, "Only the 'employees' dataset is approved."
    if attribute == "*" and operation != "COUNT":
        return False, "Wildcard '*' is only permitted in COUNT(*)."
    if attribute != "*" and attribute not in NUMERIC_ATTRS:
        return False, f"Attribute '{attribute}' is not approved."

    filters: dict[str, str] = {}
    if where_part:
        for clause in re.split(r"\s+AND\s+", where_part, flags=re.IGNORECASE):
            m = CLAUSE_RE.match(clause.strip())
            if not m:
                return False, "WHERE clause must use equality predicates joined by AND."
            col = m.group(1).lower()
            val = m.group(2).strip()
            allowed_vals = FILTER_COLUMNS.get(col)
            if not allowed_vals:
                return False, f"Filter column '{col}' is not approved."
            matched = next((v for v in allowed_vals if v.lower() == val.lower()), None)
            if not matched:
                return False, f"Invalid value '{val}' for '{col}'."
            if col in filters and filters[col] != matched:
                return False, f"Conflicting predicates on '{col}'."
            filters[col] = matched

    sig_filters = "&".join(f"{k}={filters[k]}" for k in sorted(filters))
    return True, {
        "rawText": trimmed,
        "dataset": "employees",
        "operation": operation,
        "attribute": attribute,
        "filters": filters,
        "normalizedSignature": f"{operation}({attribute})@{table_name}[{sig_filters}]",
    }


def evaluate_cohort(parsed: dict) -> tuple[list[int], list[float]]:
    where_clauses = []
    params = []
    for col in sorted(parsed["filters"]):
        where_clauses.append(f"{col} = ?")
        params.append(parsed["filters"][col])
    where_sql = f"WHERE {' AND '.join(where_clauses)}" if where_clauses else ""
    attr_col = "1" if parsed["attribute"] == "*" else parsed["attribute"]

    with _db_lock:
        rows = get_db().execute(
            f"SELECT id, {attr_col} FROM protected_employees {where_sql} ORDER BY id ASC",
            params,
        ).fetchall()
    return [int(r[0]) for r in rows], [float(r[1]) for r in rows]


def _tokenize(text: str) -> set[str]:
    return set(filter(None, re.sub(r"[^a-z0-9_]+", " ", text.lower()).split()))


def _jaccard(a: set, b: set) -> float:
    if not a and not b:
        return 1.0
    union = len(a | b)
    return len(a & b) / union if union else 0.0


def analyze_user_similarity(user_id: int, parsed: dict, current_ids: list[int]) -> dict:
    with _db_lock:
        prior_rows = get_db().execute(
            """
            SELECT id, query_text, normalized_signature, operation_type, target_attribute,
                   filter_predicate, status, created_at
            FROM queries
            WHERE user_id = ? AND deleted_at IS NULL
            ORDER BY id DESC
            LIMIT 40
            """,
            [user_id],
        ).fetchall()

    curr_tokens = _tokenize(parsed["rawText"])
    curr_set = set(current_ids)
    curr_keys = set(parsed["filters"].keys())
    comparisons = []
    allowed_sets = []
    exact_repeat = False
    diff_detected = False
    diff_reason = None

    for row in prior_rows:
        pid, qtext, sig, op, attr, fjson, status, created_at = row
        pfilters = json.loads(fjson or "{}")
        ok, pparsed = parse_analytical_query(qtext)
        p_ids, _ = evaluate_cohort(pparsed) if ok else ([], [])
        p_set = set(p_ids)

        lexical = _jaccard(curr_tokens, _tokenize(qtext))
        structural = (0.35 if op == parsed["operation"] else 0.0) + (
            0.35 if attr == parsed["attribute"] else 0.0
        ) + 0.30 * _jaccard(curr_keys, set(pfilters.keys()))
        overlap = len(curr_set & p_set) / min(len(curr_set), len(p_set)) if curr_set and p_set else 0.0
        composite = round(0.25 * lexical + 0.35 * structural + 0.40 * overlap, 4)

        is_exact = status == "Allowed" and sig == parsed["normalizedSignature"]
        if is_exact:
            exact_repeat = True

        diff_flag = False
        if status == "Allowed" and attr == parsed["attribute"]:
            inter = len(curr_set & p_set)
            is_subset = (inter == len(curr_set) and len(curr_set) < len(p_set)) or (
                inter == len(p_set) and len(p_set) < len(curr_set)
            )
            delta = abs(len(p_set) - len(curr_set))
            if is_subset and 0 < delta <= 4:
                diff_flag = True
                diff_detected = True
                diff_reason = f"Subset differencing detected against Query #{pid} (delta={delta})."
            allowed_sets.append({"id": pid, "attr": attr, "set": p_set})

        comparisons.append(
            {
                "comparedQueryId": pid,
                "comparedQueryText": qtext,
                "comparedStatus": status,
                "comparedCreatedAt": str(created_at),
                "lexicalSimilarity": round(lexical, 4),
                "structuralSimilarity": round(structural, 4),
                "subsetOverlapScore": round(overlap, 4),
                "compositeSimilarity": composite,
                "differencingFlag": diff_flag,
                "isExactRepeat": is_exact,
            }
        )

    if not diff_detected and len(allowed_sets) >= 2:
        for i in range(len(allowed_sets)):
            for j in range(i + 1, len(allowed_sets)):
                qa, qb = allowed_sets[i], allowed_sets[j]
                if qa["attr"] != parsed["attribute"] or qb["attr"] != parsed["attribute"]:
                    continue
                sup = qa if len(qa["set"]) >= len(qb["set"]) else qb
                part = qb if sup is qa else qa
                if (
                    part["set"].issubset(sup["set"])
                    and curr_set.issubset(sup["set"])
                    and len(part["set"]) < len(sup["set"])
                    and len(curr_set) < len(sup["set"])
                    and len(part["set"] & curr_set) == 0
                ):
                    uncovered = len(sup["set"]) - (len(part["set"]) + len(curr_set))
                    if uncovered <= 3:
                        diff_detected = True
                        diff_reason = (
                            f"Complementary partition leakage detected against Query #{sup['id']} and #{part['id']}."
                        )
                        break
            if diff_detected:
                break

    comparisons.sort(key=lambda c: c["compositeSimilarity"], reverse=True)
    top_related = comparisons[:5]
    max_sim = top_related[0]["compositeSimilarity"] if top_related else 0.0
    return {
        "maxSimilarityScore": max_sim,
        "differencingDetected": diff_detected,
        "differencingReason": diff_reason,
        "exactRepeatDetected": exact_repeat,
        "relatedQueries": top_related,
    }


def sample_laplace(scale: float) -> float:
    u = (secrets.randbelow(1 << 48) / float(1 << 48)) - 0.5
    u = max(-0.4999999, min(0.4999999, u))
    sign = 1.0 if u > 0 else (-1.0 if u < 0 else 0.0)
    return -scale * sign * math.log(1.0 - 2.0 * abs(u))


def compute_dp_result(operation: str, attribute: str, values: list[float], epsilon: float) -> dict:
    n = max(1, len(values))
    bounds = None if attribute == "*" else BOUNDS[attribute]
    clamped = [max(bounds[0], min(bounds[1], v)) for v in values] if bounds else values

    if operation == "COUNT":
        raw_agg, sensitivity = float(len(values)), 1.0
    elif operation == "SUM":
        raw_agg = sum(clamped)
        sensitivity = bounds[1] if bounds else 1.0
    elif operation == "AVG":
        raw_agg = sum(clamped) / n
        sensitivity = (bounds[1] - bounds[0]) / n if bounds else 1.0 / n
    elif operation == "MIN":
        raw_agg = min(clamped)
        sensitivity = (bounds[1] - bounds[0]) / max(2.0, math.sqrt(n)) if bounds else 1.0
    else:
        raw_agg = max(clamped)
        sensitivity = (bounds[1] - bounds[0]) / max(2.0, math.sqrt(n)) if bounds else 1.0

    scale_b = sensitivity / epsilon
    noisy_val = raw_agg + sample_laplace(scale_b)

    if operation == "COUNT":
        noisy_val = max(0, round(noisy_val))
    elif bounds:
        noisy_val = max(0.0, noisy_val) if operation == "SUM" else max(bounds[0], min(bounds[1], noisy_val))
        if attribute == "performance_score":
            noisy_val = round(noisy_val, 2)
        elif attribute == "tenure_years":
            noisy_val = round(noisy_val, 1)
        else:
            noisy_val = round(noisy_val)

    return {
        "noisyValue": noisy_val,
        "unit": UNITS[attribute],
        "sensitivity": round(sensitivity, 4),
        "scaleB": round(scale_b, 4),
        "epsilonUsed": epsilon,
        "cohortSizeNoisy": max(5, round(len(values) + sample_laplace(1.0 / max(0.2, epsilon)))),
        "mechanism": "Laplace Differential Privacy Mechanism",
    }
