import re
from typing import Any
from sqlalchemy import inspect, text
from app.models import Branch
from app.services.branch_database import get_branch_engine, validate_identifier

BANNED_SQL_RE = re.compile(
    r";|--|/\*|\*/|\b(DROP|DELETE|UPDATE|INSERT|ALTER|CREATE|ATTACH|PRAGMA|UNION|EXEC|INTO|REPLACE|TRUNCATE|HAVING|GROUP\s+BY|ORDER\s+BY|LIMIT)\b",
    re.IGNORECASE,
)
SELECT_AGG_RE = re.compile(
    r"^SELECT\s+(COUNT|SUM|AVG|MIN|MAX)\s*\(\s*(\*|[a-zA-Z0-9_]+)\s*\)\s+FROM\s+([a-zA-Z0-9_]+)(?:\s+WHERE\s+(.+))?$",
    re.IGNORECASE,
)
WHERE_CLAUSE_RE = re.compile(r"^([a-zA-Z0-9_]+)\s*=\s*'([^']+)'$")


def parse_safe_aggregate_query(branch: Branch, raw_query: str) -> dict[str, Any]:
    cleaned = re.sub(r"\s+", " ", (raw_query or "").strip())
    if len(cleaned) < 10 or len(cleaned) > 400:
        raise ValueError("Query must be between 10 and 400 characters.")
    if BANNED_SQL_RE.search(cleaned):
        raise ValueError("Disallowed SQL syntax detected. Only read-only single aggregates are allowed.")

    m = SELECT_AGG_RE.match(cleaned)
    if not m:
        raise ValueError("Query must follow SELECT AVG|COUNT|SUM|MIN|MAX(col) FROM <table> [WHERE ...].")

    op = m.group(1).upper()
    attr = m.group(2).lower()
    table = validate_identifier(m.group(3))
    where_raw = m.group(4)

    eng = get_branch_engine(branch)
    insp = inspect(eng)
    if table not in insp.get_table_names():
        raise PermissionError(f"Table '{table}' does not exist in branch '{branch.branch_code}' database.")

    cols_info = insp.get_columns(table)
    col_names = {c["name"].lower(): str(c["type"]).upper() for c in cols_info}

    if attr == "*":
        if op != "COUNT":
            raise ValueError("Wildcard '*' is permitted only with COUNT(*).")
    elif attr not in col_names:
        raise ValueError(f"Column '{attr}' not found on table '{table}'.")

    filters: dict[str, str] = {}
    if where_raw:
        for part in re.split(r"\s+AND\s+", where_raw, flags=re.IGNORECASE):
            cm = WHERE_CLAUSE_RE.match(part.strip())
            if not cm:
                raise ValueError("WHERE predicates must use equality (col = 'value') joined by AND.")
            col = validate_identifier(cm.group(1))
            if col not in col_names:
                raise ValueError(f"Filter column '{col}' does not exist on table '{table}'.")
            filters[col] = cm.group(2).strip()

    sorted_keys = sorted(filters.keys())
    sig_filters = "&".join(f"{k}={filters[k]}" for k in sorted_keys)
    return {
        "raw_text": cleaned,
        "dataset": table,
        "operation": op,
        "attribute": attr,
        "filters": filters,
        "signature": f"{op}({attr})@{table}[{sig_filters}]",
    }


def evaluate_branch_cohort(branch: Branch, parsed: dict[str, Any]) -> tuple[list[int], list[float]]:
    eng = get_branch_engine(branch)
    clauses = []
    params: dict[str, Any] = {}
    for idx, col in enumerate(sorted(parsed["filters"].keys())):
        clauses.append(f"`{col}` = :p{idx}")
        params[f"p{idx}"] = parsed["filters"][col]

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    attr_expr = "1" if parsed["attribute"] == "*" else f"`{parsed['attribute']}`"
    sql = text(f"SELECT id, {attr_expr} AS val FROM `{parsed['dataset']}` {where_sql} ORDER BY id ASC")

    with eng.connect() as conn:
        rows = conn.execute(sql, params).fetchall()

    return [int(r[0]) for r in rows], [float(r[1] or 0.0) for r in rows]
