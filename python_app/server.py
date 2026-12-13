import base64
from datetime import datetime, timedelta, timezone
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import math
import mimetypes
import os
import random
import re
import secrets
import sqlite3
import sys
import threading
import time
from urllib.parse import parse_qs, urlparse

from audit_logger import append_audit_log, get_sanitized_audit_logs, verify_audit_hash_chain
from crypto_utils import (
    generate_random_token,
    hash_password,
    hmac_sha256_hex,
    sha256_hex,
    verify_password,
)

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
DIST_DIR = os.path.join(ROOT_DIR, "dist")
SESSION_COOKIE_NAME = "leaklock_session"
EMAIL_RE = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")
USERNAME_RE = re.compile(r"^[a-zA-Z0-9_.-]{3,32}$")
BRANCH_CODE_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,30}$")
SAFE_IMAGE_RE = re.compile(r"^data:image/(png|jpeg|jpg|webp);base64,[A-Za-z0-9+/=]+$")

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

def _default_db_path() -> str:
    env_p = os.environ.get("LEAKLOCK_DB_PATH")
    if env_p:
        return env_p
    db_6302 = os.path.join(ROOT_DIR, "6302")
    if os.path.isfile(db_6302):
        return db_6302
    return os.path.join(ROOT_DIR, "data", "leaklock.db")


_db_lock = threading.RLock()
_conn: sqlite3.Connection | None = None
_active_db_path: str = _default_db_path()


def _init_sqlite_schema(conn: sqlite3.Connection) -> None:
    conn.executescript(
        """
        PRAGMA journal_mode = WAL;
        PRAGMA foreign_keys = ON;

        CREATE TABLE IF NOT EXISTS branches (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            code TEXT NOT NULL UNIQUE,
            server_admin_passcode_hash TEXT,
            server_admin_passcode_fp TEXT UNIQUE,
            db_connection_name TEXT NOT NULL DEFAULT 'leaklock.db',
            created_at TEXT NOT NULL DEFAULT (datetime('now')),
            updated_at TEXT NOT NULL DEFAULT (datetime('now'))
        );

        CREATE TABLE IF NOT EXISTS roles (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE,
            description TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT (datetime('now'))
        );

        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE,
            full_name TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE,
            password_hash TEXT,
            role_id INTEGER NOT NULL,
            branch_id INTEGER NOT NULL DEFAULT 1,
            auth_provider TEXT NOT NULL DEFAULT 'local',
            google_sub TEXT UNIQUE,
            is_active INTEGER NOT NULL DEFAULT 1,
            email_verified INTEGER NOT NULL DEFAULT 0,
            verification_token TEXT,
            avatar_url TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL DEFAULT (datetime('now')),
            updated_at TEXT NOT NULL DEFAULT (datetime('now')),
            FOREIGN KEY (role_id) REFERENCES roles(id),
            FOREIGN KEY (branch_id) REFERENCES branches(id)
        );

        CREATE TABLE IF NOT EXISTS user_sessions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            token_hash TEXT NOT NULL UNIQUE,
            remember_me INTEGER NOT NULL DEFAULT 0,
            ip_address TEXT,
            user_agent TEXT,
            expires_at TEXT NOT NULL,
            revoked_at TEXT,
            created_at TEXT NOT NULL DEFAULT (datetime('now')),
            FOREIGN KEY (user_id) REFERENCES users(id)
        );

        CREATE TABLE IF NOT EXISTS privacy_budgets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL UNIQUE,
            total_epsilon REAL NOT NULL DEFAULT 5.0,
            used_epsilon REAL NOT NULL DEFAULT 0.0,
            max_query_epsilon REAL NOT NULL DEFAULT 1.0,
            updated_at TEXT NOT NULL DEFAULT (datetime('now')),
            FOREIGN KEY (user_id) REFERENCES users(id)
        );

        CREATE TABLE IF NOT EXISTS queries (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            dataset_name TEXT NOT NULL,
            query_text TEXT NOT NULL,
            normalized_signature TEXT NOT NULL,
            operation_type TEXT NOT NULL,
            target_attribute TEXT NOT NULL,
            filter_predicate TEXT NOT NULL,
            cohort_size INTEGER NOT NULL DEFAULT 0,
            status TEXT NOT NULL,
            block_reason TEXT,
            similarity_score REAL NOT NULL DEFAULT 0.0,
            risk_score REAL NOT NULL DEFAULT 0.0,
            risk_level TEXT NOT NULL DEFAULT 'Low',
            epsilon_cost REAL NOT NULL DEFAULT 0.0,
            noisy_result_json TEXT,
            recommended_action TEXT,
            deleted_at TEXT,
            deleted_by INTEGER,
            created_at TEXT NOT NULL DEFAULT (datetime('now')),
            FOREIGN KEY (user_id) REFERENCES users(id)
        );

        CREATE TABLE IF NOT EXISTS privacy_budget_transactions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            query_id INTEGER,
            epsilon_delta REAL NOT NULL,
            balance_before REAL NOT NULL,
            balance_after REAL NOT NULL,
            reason TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT (datetime('now')),
            FOREIGN KEY (user_id) REFERENCES users(id)
        );

        CREATE TABLE IF NOT EXISTS query_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            query_id INTEGER NOT NULL,
            user_id INTEGER NOT NULL,
            event_type TEXT NOT NULL,
            execution_ms INTEGER NOT NULL DEFAULT 0,
            details TEXT,
            created_at TEXT NOT NULL DEFAULT (datetime('now')),
            FOREIGN KEY (user_id) REFERENCES users(id)
        );

        CREATE TABLE IF NOT EXISTS query_similarity (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            query_id INTEGER NOT NULL,
            compared_query_id INTEGER NOT NULL,
            lexical_similarity REAL NOT NULL,
            structural_similarity REAL NOT NULL,
            subset_overlap_score REAL NOT NULL,
            composite_similarity REAL NOT NULL,
            differencing_attack_flag INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL DEFAULT (datetime('now'))
        );

        CREATE TABLE IF NOT EXISTS leakage_alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            query_id INTEGER,
            alert_type TEXT NOT NULL,
            severity TEXT NOT NULL,
            description TEXT NOT NULL,
            recommended_action TEXT NOT NULL,
            is_read INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL DEFAULT (datetime('now')),
            FOREIGN KEY (user_id) REFERENCES users(id)
        );

        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            query_id INTEGER,
            action TEXT NOT NULL,
            payload_json TEXT NOT NULL,
            timestamp TEXT NOT NULL,
            previous_hash TEXT NOT NULL,
            current_hash TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS protected_employees (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            department TEXT NOT NULL,
            gender TEXT NOT NULL,
            role_level TEXT NOT NULL,
            age_bracket TEXT NOT NULL,
            tenure_years INTEGER NOT NULL,
            salary REAL NOT NULL,
            bonus REAL NOT NULL,
            performance_score REAL NOT NULL
        );

        CREATE TABLE IF NOT EXISTS system_settings (
            setting_key TEXT PRIMARY KEY,
            setting_value TEXT NOT NULL,
            updated_at TEXT NOT NULL DEFAULT (datetime('now'))
        );

        CREATE TABLE IF NOT EXISTS passcode_reset_requests (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            reason TEXT,
            status TEXT NOT NULL DEFAULT 'Pending',
            resolved_by INTEGER,
            created_at TEXT NOT NULL DEFAULT (datetime('now')),
            resolved_at TEXT,
            FOREIGN KEY (user_id) REFERENCES users(id)
        );
        """
    )

    cols = {r[1] for r in conn.execute("PRAGMA table_info(users)").fetchall()}
    if "username" not in cols:
        conn.execute("ALTER TABLE users ADD COLUMN username TEXT")
        conn.execute(
            "UPDATE users SET username = LOWER(SUBSTR(email, 1, INSTR(email, '@') - 1)) || '_' || id WHERE username IS NULL"
        )
        conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_users_username ON users(username)")
    if "branch_id" not in cols:
        conn.execute("ALTER TABLE users ADD COLUMN branch_id INTEGER NOT NULL DEFAULT 1")
    if "avatar_url" not in cols:
        conn.execute("ALTER TABLE users ADD COLUMN avatar_url TEXT NOT NULL DEFAULT ''")

    conn.execute("INSERT OR IGNORE INTO branches (id, name, code) VALUES (1, 'Main Branch', 'main')")
    conn.execute("INSERT OR IGNORE INTO roles (name, description) VALUES ('Admin', 'System administrator')")
    conn.execute("INSERT OR IGNORE INTO roles (name, description) VALUES ('User', 'Privacy analyst')")

    emp_cnt = conn.execute("SELECT COUNT(*) FROM protected_employees").fetchone()[0]
    if emp_cnt == 0:
        depts = ["Department A", "Department B", "Department C", "Department D"]
        ages = ["25-34", "35-44", "45-54", "55+"]
        rows = []
        for d_idx, dept in enumerate(depts):
            base_sal = 82000 + d_idx * 9500
            for i in range(30):
                gender = "Female" if i % 2 == 0 else "Male"
                role_level = "Associate" if i < 12 else ("Senior" if i < 24 else ("Manager" if i < 29 else "Director"))
                if dept == "Department A" and i == 29:
                    gender = "Female"
                    role_level = "Director"
                age = ages[(i + d_idx) % len(ages)]
                tenure = 1 + ((i * 3 + d_idx) % 14)
                mult = 0.85 if role_level == "Associate" else (1.12 if role_level == "Senior" else (1.38 if role_level == "Manager" else 1.95))
                sal = round(base_sal * mult + ((i * 1373) % 9000))
                bonus = round(sal * (0.06 + ((i + d_idx) % 5) * 0.02))
                perf = round(3.2 + (((i * 7 + d_idx * 3) % 18) / 10.0), 2)
                rows.append((dept, gender, role_level, age, tenure, sal, bonus, perf))
        conn.executemany(
            """
            INSERT INTO protected_employees
            (department, gender, role_level, age_bracket, tenure_years, salary, bonus, performance_score)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            rows,
        )
    conn.commit()


def get_sqlite_db() -> sqlite3.Connection:
    global _conn, _active_db_path
    with _db_lock:
        if _conn is None:
            env_path = os.environ.get("LEAKLOCK_DB_PATH")
            if env_path:
                _active_db_path = env_path
            parent = os.path.dirname(_active_db_path)
            if parent:
                os.makedirs(parent, exist_ok=True)
            _conn = sqlite3.connect(_active_db_path, check_same_thread=False)
            _init_sqlite_schema(_conn)
        return _conn


def set_sqlite_db_path(new_path: str) -> None:
    global _conn, _active_db_path
    with _db_lock:
        if _conn is not None:
            _conn.close()
            _conn = None
        _active_db_path = new_path
        os.environ["LEAKLOCK_DB_PATH"] = new_path
        get_sqlite_db()


def get_active_db_status() -> dict:
    with _db_lock:
        conn = get_sqlite_db()
        started = time.perf_counter()
        conn.execute("SELECT 1").fetchone()
        latency_ms = max(1, int((time.perf_counter() - started) * 1000))
        bcount = int(conn.execute("SELECT COUNT(*) FROM branches").fetchone()[0])
        ucount = int(conn.execute("SELECT COUNT(*) FROM users").fetchone()[0])
        qcount = int(conn.execute("SELECT COUNT(*) FROM queries WHERE deleted_at IS NULL").fetchone()[0])
        size_bytes = os.path.getsize(_active_db_path) if os.path.exists(_active_db_path) else 0
        return {
            "engine": "Python SQLite WAL",
            "fileName": os.path.basename(_active_db_path),
            "connected": True,
            "latencyMs": latency_ms,
            "sizeBytes": size_bytes,
            "branchCount": bcount,
            "userCount": ucount,
            "queryCount": qcount,
        }


def switch_sqlite_db_file(raw_name: str, current_user_id: int | None = None) -> dict:
    global _conn, _active_db_path
    cleaned = os.path.basename((raw_name or "").strip())
    if not re.match(r"^[a-zA-Z0-9_-]{2,48}(\.(db|duckdb))?$", cleaned):
        raise ValueError("Database filename must be 2-48 alphanumeric/dash/underscore characters (optional .db/.duckdb).")
    with _db_lock:
        prev = get_sqlite_db()
        base_dir = os.path.dirname(_active_db_path)
        if not base_dir or base_dir == ".":
            base_dir = os.path.join(ROOT_DIR, "data")
        os.makedirs(base_dir, exist_ok=True)
        next_path = os.path.join(base_dir, cleaned)

        carry_u = carry_b = carry_pb = None
        carry_sess = []
        if current_user_id:
            carry_u = prev.execute(
                "SELECT id, username, full_name, email, password_hash, role_id, branch_id, auth_provider, is_active, email_verified, avatar_url FROM users WHERE id = ?",
                [current_user_id],
            ).fetchone()
            if carry_u:
                carry_b = prev.execute(
                    "SELECT id, name, code, server_admin_passcode_hash, server_admin_passcode_fp FROM branches WHERE id = ?",
                    [carry_u[6]],
                ).fetchone()
                carry_pb = prev.execute(
                    "SELECT total_epsilon, used_epsilon, max_query_epsilon FROM privacy_budgets WHERE user_id = ?",
                    [current_user_id],
                ).fetchone()
                carry_sess = prev.execute(
                    "SELECT user_id, token_hash, remember_me, ip_address, user_agent, expires_at FROM user_sessions WHERE user_id = ? AND revoked_at IS NULL",
                    [current_user_id],
                ).fetchall()

        if _conn is not None:
            _conn.close()
        _active_db_path = next_path
        _conn = sqlite3.connect(_active_db_path, check_same_thread=False)
        _init_sqlite_schema(_conn)

        if _conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0 and carry_u and carry_b:
            _conn.execute(
                "INSERT OR IGNORE INTO branches (id, name, code, server_admin_passcode_hash, server_admin_passcode_fp, db_connection_name) VALUES (?, ?, ?, ?, ?, ?)",
                [carry_b[0], carry_b[1], carry_b[2], carry_b[3], carry_b[4], cleaned],
            )
            _conn.execute(
                "INSERT OR IGNORE INTO users (id, username, full_name, email, password_hash, role_id, branch_id, auth_provider, is_active, email_verified, avatar_url) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                list(carry_u),
            )
            if carry_pb:
                _conn.execute(
                    "INSERT OR IGNORE INTO privacy_budgets (user_id, total_epsilon, used_epsilon, max_query_epsilon) VALUES (?, ?, ?, ?)",
                    [carry_u[0], carry_pb[0], carry_pb[1], carry_pb[2]],
                )
            for s in carry_sess:
                _conn.execute(
                    "INSERT OR IGNORE INTO user_sessions (user_id, token_hash, remember_me, ip_address, user_agent, expires_at) VALUES (?, ?, ?, ?, ?, ?)",
                    list(s),
                )
            _conn.commit()
        return get_active_db_status()


def _branch_fp(db: sqlite3.Connection, passcode: str) -> str:
    row = db.execute("SELECT setting_value FROM system_settings WHERE setting_key = 'branch_passcode_salt'").fetchone()
    if row and row[0]:
        salt = row[0]
    else:
        salt = generate_random_token(32)
        db.execute("INSERT OR IGNORE INTO system_settings (setting_key, setting_value) VALUES ('branch_passcode_salt', ?)", [salt])
        db.commit()
        salt = db.execute("SELECT setting_value FROM system_settings WHERE setting_key = 'branch_passcode_salt'").fetchone()[0]
    return hmac_sha256_hex(salt, passcode.strip())


def _parse_query(raw: str):
    if not isinstance(raw, str):
        return False, "Query text must be a string."
    trimmed = re.sub(r"\s+", " ", raw.strip())
    if len(trimmed) < 10 or len(trimmed) > 400:
        return False, "Query must be between 10 and 400 characters."
    if BANNED_RE.search(trimmed):
        return False, "Disallowed SQL syntax detected. Only single read-only SELECT aggregates are permitted."
    m = SELECT_RE.match(trimmed)
    if not m:
        return False, "Only parameterized single-aggregate queries on 'employees' are allowed."
    op, attr, tbl, where_part = m.group(1).upper(), m.group(2).lower(), m.group(3).lower(), (m.group(4) or "").strip()
    if op not in ALLOWED_OPS or tbl != "employees":
        return False, "Only approved aggregates on 'employees' are permitted."
    if attr == "*" and op != "COUNT":
        return False, "Wildcard '*' is only permitted in COUNT(*)."
    if attr != "*" and attr not in NUMERIC_ATTRS:
        return False, f"Attribute '{attr}' is not approved."
    filters = {}
    if where_part:
        for clause in re.split(r"\s+AND\s+", where_part, flags=re.IGNORECASE):
            cm = CLAUSE_RE.match(clause.strip())
            if not cm:
                return False, "WHERE clause must use equality predicates joined by AND."
            col, val = cm.group(1).lower(), cm.group(2).strip()
            allowed = FILTER_COLUMNS.get(col)
            if not allowed:
                return False, f"Filter column '{col}' is not approved."
            matched = next((v for v in allowed if v.lower() == val.lower()), None)
            if not matched:
                return False, f"Invalid value '{val}' for '{col}'."
            if col in filters and filters[col] != matched:
                return False, f"Conflicting predicates on '{col}'."
            filters[col] = matched
    sig = "&".join(f"{k}={filters[k]}" for k in sorted(filters))
    return True, {
        "rawText": trimmed,
        "dataset": "employees",
        "operation": op,
        "attribute": attr,
        "filters": filters,
        "normalizedSignature": f"{op}({attr})@{tbl}[{sig}]",
    }


def _eval_cohort(db: sqlite3.Connection, parsed: dict):
    clauses = [f"{col} = ?" for col in sorted(parsed["filters"])]
    params = [parsed["filters"][col] for col in sorted(parsed["filters"])]
    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    attr_col = "1" if parsed["attribute"] == "*" else parsed["attribute"]
    rows = db.execute(f"SELECT id, {attr_col} FROM protected_employees {where_sql} ORDER BY id ASC", params).fetchall()
    return [int(r[0]) for r in rows], [float(r[1]) for r in rows]


def _tokenize(text: str) -> set[str]:
    return set(filter(None, re.sub(r"[^a-z0-9_]+", " ", text.lower()).split()))


def _jaccard(a: set, b: set) -> float:
    if not a and not b:
        return 1.0
    u = len(a | b)
    return len(a & b) / u if u else 0.0


def _analyze_similarity(db: sqlite3.Connection, uid: int, parsed: dict, curr_ids: list[int]) -> dict:
    priors = db.execute(
        """
        SELECT id, query_text, normalized_signature, operation_type, target_attribute, filter_predicate, status, created_at
        FROM queries WHERE user_id = ? AND deleted_at IS NULL
        ORDER BY id DESC LIMIT 40
        """,
        [uid],
    ).fetchall()
    curr_tokens = _tokenize(parsed["rawText"])
    curr_set = set(curr_ids)
    curr_keys = set(parsed["filters"].keys())
    comparisons = []
    allowed_sets = []
    exact_repeat = False
    diff_detected = False
    diff_reason = None

    for row in priors:
        pid, qtext, sig, op, attr, fjson, status, created_at = row
        pfilters = json.loads(fjson or "{}")
        ok, pparsed = _parse_query(qtext)
        p_ids, _ = _eval_cohort(db, pparsed) if ok else ([], [])
        p_set = set(p_ids)
        lexical = _jaccard(curr_tokens, _tokenize(qtext))
        structural = (0.35 if op == parsed["operation"] else 0.0) + (0.35 if attr == parsed["attribute"] else 0.0) + 0.30 * _jaccard(curr_keys, set(pfilters.keys()))
        overlap = len(curr_set & p_set) / min(len(curr_set), len(p_set)) if curr_set and p_set else 0.0
        composite = round(0.25 * lexical + 0.35 * structural + 0.40 * overlap, 4)

        is_exact = status == "Allowed" and sig == parsed["normalizedSignature"]
        if is_exact:
            exact_repeat = True
        diff_flag = False
        if status == "Allowed" and attr == parsed["attribute"]:
            inter = len(curr_set & p_set)
            is_subset = (inter == len(curr_set) and len(curr_set) < len(p_set)) or (inter == len(p_set) and len(p_set) < len(curr_set))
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
                    if len(sup["set"]) - (len(part["set"]) + len(curr_set)) <= 3:
                        diff_detected = True
                        diff_reason = f"Complementary partition leakage detected against Query #{sup['id']} and #{part['id']}."
                        break
            if diff_detected:
                break

    comparisons.sort(key=lambda c: c["compositeSimilarity"], reverse=True)
    top = comparisons[:5]
    return {
        "maxSimilarityScore": top[0]["compositeSimilarity"] if top else 0.0,
        "differencingDetected": diff_detected,
        "differencingReason": diff_reason,
        "exactRepeatDetected": exact_repeat,
        "relatedQueries": top,
    }


def _sample_laplace(scale: float) -> float:
    u = (secrets.randbelow(1 << 48) / float(1 << 48)) - 0.5
    u = max(-0.4999999, min(0.4999999, u))
    sign = 1.0 if u > 0 else (-1.0 if u < 0 else 0.0)
    return -scale * sign * math.log(1.0 - 2.0 * abs(u))


def _compute_dp(op: str, attr: str, values: list[float], eps: float) -> dict:
    n = max(1, len(values))
    bounds = None if attr == "*" else BOUNDS[attr]
    clamped = [max(bounds[0], min(bounds[1], v)) for v in values] if bounds else values
    if op == "COUNT":
        raw_agg, sens = float(len(values)), 1.0
    elif op == "SUM":
        raw_agg, sens = sum(clamped), (bounds[1] if bounds else 1.0)
    elif op == "AVG":
        raw_agg = sum(clamped) / n
        sens = (bounds[1] - bounds[0]) / n if bounds else 1.0 / n
    elif op == "MIN":
        raw_agg = min(clamped)
        sens = (bounds[1] - bounds[0]) / max(2.0, math.sqrt(n)) if bounds else 1.0
    else:
        raw_agg = max(clamped)
        sens = (bounds[1] - bounds[0]) / max(2.0, math.sqrt(n)) if bounds else 1.0
    scale_b = sens / eps
    noisy = raw_agg + _sample_laplace(scale_b)
    if op == "COUNT":
        noisy = max(0, round(noisy))
    elif bounds:
        noisy = max(0.0, noisy) if op == "SUM" else max(bounds[0], min(bounds[1], noisy))
        if attr == "performance_score":
            noisy = round(noisy, 2)
        elif attr == "tenure_years":
            noisy = round(noisy, 1)
        else:
            noisy = round(noisy)
    return {
        "noisyValue": noisy,
        "unit": UNITS[attr],
        "sensitivity": round(sens, 4),
        "scaleB": round(scale_b, 4),
        "epsilonUsed": eps,
        "cohortSizeNoisy": max(5, round(len(values) + _sample_laplace(1.0 / max(0.2, eps)))),
        "clampingBounds": [bounds[0], bounds[1]] if bounds else None,
        "mechanism": "Laplace Differential Privacy Mechanism",
    }


def _verify_admin_passcode(db: sqlite3.Connection, passcode: str, branch_id: int | None = None):
    if branch_id is not None:
        brow = db.execute("SELECT server_admin_passcode_hash FROM branches WHERE id = ?", [branch_id]).fetchone()
        if brow and brow[0]:
            if not isinstance(passcode, str) or not verify_password(passcode.strip(), brow[0]):
                return True, False, "Invalid Branch Server Admin Passcode."
            return True, True, None
    grow = db.execute("SELECT setting_value FROM system_settings WHERE setting_key = 'admin_setup_passcode_hash'").fetchone()
    if grow and grow[0]:
        if not isinstance(passcode, str) or not verify_password(passcode.strip(), grow[0]):
            return True, False, "Invalid Server Admin Passcode."
        return True, True, None
    env_p = (os.environ.get("LEAKLOCK_ADMIN_PASSCODE") or "").strip()
    if env_p:
        if not isinstance(passcode, str) or not secrets.compare_digest(passcode.strip(), env_p):
            return True, False, "Invalid Server Admin Passcode."
        return True, True, None
    return False, False, "Server Admin Passcode is not configured."


class LeakLockPythonHandler(BaseHTTPRequestHandler):
    server_version = "LeakLock-Python/1.0"

    def log_message(self, format, *args):
        pass

    def _send_json(self, status: int, payload: dict, cookie_header: str | None = None):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        if cookie_header:
            self.send_header("Set-Cookie", cookie_header)
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self) -> dict:
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0:
            return {}
        raw = self.rfile.read(min(length, 2_000_000))
        try:
            data = json.loads(raw.decode("utf-8"))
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

    def _auth_user(self):
        tok = None
        auth_h = self.headers.get("Authorization") or ""
        if auth_h.lower().startswith("bearer "):
            tok = auth_h[7:].strip()
        if not tok and self.headers.get("Cookie"):
            c = cookies.SimpleCookie()
            c.load(self.headers.get("Cookie"))
            if SESSION_COOKIE_NAME in c:
                tok = c[SESSION_COOKIE_NAME].value.strip()
        if not tok:
            return None
        thash = sha256_hex(tok)
        with _db_lock:
            db = get_sqlite_db()
            row = db.execute(
                """
                SELECT s.id, s.expires_at, u.id, u.username, u.full_name, u.email, r.name, u.is_active,
                       u.branch_id, b.name, b.code, u.avatar_url, u.email_verified, u.auth_provider
                FROM user_sessions s
                INNER JOIN users u ON u.id = s.user_id
                INNER JOIN roles r ON r.id = u.role_id
                INNER JOIN branches b ON b.id = u.branch_id
                WHERE s.token_hash = ? AND s.revoked_at IS NULL
                """,
                [thash],
            ).fetchone()
        if not row:
            return None
        try:
            exp = datetime.fromisoformat(str(row[1]).replace("Z", "+00:00"))
            if exp.tzinfo is None:
                exp = exp.replace(tzinfo=timezone.utc)
            if exp <= datetime.now(timezone.utc):
                return None
        except Exception:
            return None
        if not row[7]:
            return "DEACTIVATED"
        return {
            "sessionId": int(row[0]),
            "token": tok,
            "id": int(row[2]),
            "username": row[3] or str(row[5]).split("@")[0],
            "fullName": row[4],
            "email": row[5],
            "role": row[6],
            "branchId": int(row[8]),
            "branchName": row[9],
            "branchCode": row[10],
            "avatarUrl": row[11] or "",
            "emailVerified": bool(row[12]),
            "authProvider": row[13] or "local",
        }

    def _require_user(self, admin_only: bool = False):
        u = self._auth_user()
        if u == "DEACTIVATED":
            self._send_json(403, {"error": "Account deactivated by administrator."})
            return None
        if not u:
            self._send_json(401, {"error": "Authentication required."})
            return None
        if admin_only and u["role"] != "Admin":
            self._send_json(403, {"error": "Administrator access required."})
            return None
        return u

    def _create_session(self, db: sqlite3.Connection, uid: int, remember: bool = False):
        tok = generate_random_token(32)
        exp = (datetime.now(timezone.utc) + (timedelta(days=30) if remember else timedelta(hours=12))).isoformat()
        db.execute(
            "INSERT INTO user_sessions (user_id, token_hash, remember_me, ip_address, user_agent, expires_at) VALUES (?, ?, ?, ?, ?, ?)",
            [uid, sha256_hex(tok), 1 if remember else 0, self.client_address[0], (self.headers.get("User-Agent") or "")[:200], exp],
        )
        max_age = 30 * 86400 if remember else 12 * 3600
        cookie = f"{SESSION_COOKIE_NAME}={tok}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}"
        return tok, exp, cookie

    def _format_user(self, db: sqlite3.Connection, uid: int) -> dict | None:
        r = db.execute(
            """
            SELECT u.id, u.username, u.full_name, u.email, r.name, u.branch_id, b.name, b.code,
                   u.auth_provider, u.is_active, u.email_verified, u.avatar_url, u.created_at
            FROM users u
            INNER JOIN roles r ON r.id = u.role_id
            INNER JOIN branches b ON b.id = u.branch_id
            WHERE u.id = ?
            """,
            [uid],
        ).fetchone()
        if not r:
            return None
        return {
            "id": r[0],
            "username": r[1] or str(r[3]).split("@")[0],
            "fullName": r[2],
            "email": r[3],
            "role": r[4],
            "branchId": r[5],
            "branchName": r[6],
            "branchCode": r[7],
            "authProvider": r[8],
            "isActive": bool(r[9]),
            "emailVerified": bool(r[10]),
            "avatarUrl": r[11] or "",
            "createdAt": r[12],
        }

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        qp = parse_qs(parsed.query)

        if path == "/api/health":
            return self._send_json(200, {"status": "ok", "service": "Leak Lock (Python)"})

        if path == "/api/auth/config":
            with _db_lock:
                db = get_sqlite_db()
                admin_cnt = db.execute("SELECT COUNT(*) FROM users u INNER JOIN roles r ON r.id = u.role_id WHERE r.name = 'Admin'").fetchone()[0]
                grow = db.execute("SELECT setting_value FROM system_settings WHERE setting_key = 'admin_setup_passcode_hash'").fetchone()
                env_ok = bool((grow and grow[0]) or (os.environ.get("LEAKLOCK_ADMIN_PASSCODE") or "").strip())
                branches = db.execute(
                    """
                    SELECT b.id, b.name, b.code, b.server_admin_passcode_hash,
                           (SELECT COUNT(*) FROM users u INNER JOIN roles r ON r.id = u.role_id WHERE u.branch_id = b.id AND r.name = 'Admin')
                    FROM branches b ORDER BY b.id ASC
                    """
                ).fetchall()
                st = get_active_db_status()
            return self._send_json(
                200,
                {
                    "googleClientId": None,
                    "googleClientIdInvalid": False,
                    "hasAdminAccount": admin_cnt > 0,
                    "adminPasscodeConfigured": env_ok or any(bool(b[3]) for b in branches),
                    "branches": [
                        {"id": b[0], "name": b[1], "code": b[2], "hasAdmin": b[4] > 0, "passcodeConfigured": bool(b[3]) or env_ok}
                        for b in branches
                    ],
                    "database": {"engine": st["engine"], "fileName": st["fileName"], "connected": True, "branchCount": st["branchCount"]},
                },
            )

        if path == "/api/auth/me":
            u = self._require_user()
            if not u:
                return
            with _db_lock:
                db = get_sqlite_db()
                user_obj = self._format_user(db, u["id"])
                sess = db.execute(
                    "SELECT id, remember_me, ip_address, user_agent, expires_at, created_at FROM user_sessions WHERE user_id = ? AND revoked_at IS NULL ORDER BY id DESC LIMIT 10",
                    [u["id"]],
                ).fetchall()
            return self._send_json(
                200,
                {
                    "user": user_obj,
                    "activeSessions": [
                        {"id": s[0], "remember_me": s[1], "ip_address": s[2], "user_agent": s[3], "expires_at": s[4], "created_at": s[5]}
                        for s in sess
                    ],
                },
            )

        if path == "/api/queries/schema-info":
            if not self._require_user():
                return
            return self._send_json(
                200,
                {
                    "approvedTable": "employees",
                    "operations": ["AVG", "COUNT", "SUM", "MIN", "MAX"],
                    "attributes": [
                        {"name": "salary", "label": "Annual Salary (INR)", "unit": "INR", "bounds": [30000, 350000]},
                        {"name": "bonus", "label": "Annual Bonus (INR)", "unit": "INR", "bounds": [0, 120000]},
                        {"name": "performance_score", "label": "Performance Rating", "unit": "points", "bounds": [1, 5]},
                        {"name": "tenure_years", "label": "Tenure", "unit": "years", "bounds": [0, 40]},
                    ],
                    "filters": FILTER_COLUMNS,
                    "presets": [
                        {"label": "Dept A Mean Salary", "query": "SELECT AVG(salary) FROM employees WHERE department = 'Department A'", "epsilonCost": 0.5},
                        {"label": "Dept A Female Mean Salary", "query": "SELECT AVG(salary) FROM employees WHERE department = 'Department A' AND gender = 'Female'", "epsilonCost": 0.5},
                        {"label": "Dept A Male Mean Salary (Differencing Test)", "query": "SELECT AVG(salary) FROM employees WHERE department = 'Department A' AND gender = 'Male'", "epsilonCost": 0.5},
                        {"label": "Small-Cohort Probe (Director Dept A)", "query": "SELECT AVG(salary) FROM employees WHERE department = 'Department A' AND role_level = 'Director'", "epsilonCost": 0.4},
                        {"label": "Company-Wide Count", "query": "SELECT COUNT(*) FROM employees", "epsilonCost": 0.3},
                    ],
                },
            )

        if path == "/api/dashboard/summary":
            u = self._require_user()
            if not u:
                return
            uid = u["id"]
            with _db_lock:
                db = get_sqlite_db()
                st = db.execute(
                    "SELECT COUNT(*), COALESCE(SUM(CASE WHEN status='Allowed' THEN 1 ELSE 0 END),0), COALESCE(SUM(CASE WHEN status='Blocked' THEN 1 ELSE 0 END),0), COALESCE(ROUND(AVG(risk_score),1),0), COALESCE(MAX(risk_score),0) FROM queries WHERE user_id=? AND deleted_at IS NULL",
                    [uid],
                ).fetchone()
                b = db.execute("SELECT total_epsilon, used_epsilon FROM privacy_budgets WHERE user_id=?", [uid]).fetchone()
                unread = db.execute("SELECT COUNT(*) FROM leakage_alerts WHERE user_id=? AND is_read=0", [uid]).fetchone()[0]
                daily = db.execute(
                    "SELECT date(created_at), COUNT(*), COALESCE(SUM(CASE WHEN status='Allowed' THEN 1 ELSE 0 END),0), COALESCE(SUM(CASE WHEN status='Blocked' THEN 1 ELSE 0 END),0), COALESCE(ROUND(AVG(risk_score),1),0) FROM queries WHERE user_id=? AND deleted_at IS NULL GROUP BY date(created_at) ORDER BY date(created_at) ASC LIMIT 14",
                    [uid],
                ).fetchall()
                trends = db.execute(
                    "SELECT id, risk_score, similarity_score, status, created_at FROM queries WHERE user_id=? AND deleted_at IS NULL ORDER BY id DESC LIMIT 16",
                    [uid],
                ).fetchall()
                recent = db.execute(
                    "SELECT id, query_text, status, risk_level, risk_score, similarity_score, epsilon_cost, created_at FROM queries WHERE user_id=? AND deleted_at IS NULL ORDER BY id DESC LIMIT 8",
                    [uid],
                ).fetchall()
                alerts = db.execute(
                    "SELECT id, query_id, alert_type, severity, description, recommended_action, is_read, created_at FROM leakage_alerts WHERE user_id=? ORDER BY id DESC LIMIT 5",
                    [uid],
                ).fetchall()
            tot_e, used_e = (float(b[0]), float(b[1])) if b else (5.0, 0.0)
            return self._send_json(
                200,
                {
                    "kpis": {
                        "totalQueries": st[0],
                        "allowedQueries": st[1],
                        "blockedQueries": st[2],
                        "avgRiskScore": st[3],
                        "peakRiskScore": st[4],
                        "totalEpsilon": tot_e,
                        "usedEpsilon": used_e,
                        "remainingEpsilon": round(max(0.0, tot_e - used_e), 4),
                        "consumptionPct": round((used_e / tot_e) * 100.0, 1) if tot_e > 0 else 0.0,
                        "unreadAlertCount": unread,
                    },
                    "charts": {
                        "dailyActivity": [{"day": d[0], "total": d[1], "allowed": d[2], "blocked": d[3], "avgRisk": d[4]} for d in daily],
                        "riskTrends": [{"id": t[0], "riskScore": t[1], "similarityScore": t[2], "status": t[3], "createdAt": t[4]} for t in reversed(trends)],
                    },
                    "recentQueries": [{"id": r[0], "queryText": r[1], "status": r[2], "riskLevel": r[3], "riskScore": r[4], "similarityScore": r[5], "epsilonCost": r[6], "createdAt": r[7]} for r in recent],
                    "recentAlerts": [{"id": a[0], "queryId": a[1], "alertType": a[2], "severity": a[3], "description": a[4], "recommendedAction": a[5], "isRead": bool(a[6]), "createdAt": a[7]} for a in alerts],
                },
            )

        if path == "/api/queries/history":
            u = self._require_user()
            if not u:
                return
            search = (qp.get("search", [""])[0]).strip()
            enc = (qp.get("encodedSearch", [""])[0]).strip()
            if enc:
                try:
                    search = base64.b64decode(enc).decode("utf-8").strip()
                except Exception:
                    pass
            status = (qp.get("status", ["ALL"])[0]).strip()
            risk = (qp.get("risk", ["ALL"])[0]).strip()
            page = max(1, int(qp.get("page", ["1"])[0]))
            page_size = min(50, max(5, int(qp.get("pageSize", ["10"])[0])))
            offset = (page - 1) * page_size
            parts = ["user_id = ?", "deleted_at IS NULL"]
            params: list = [u["id"]]
            if search:
                parts.append("(query_text LIKE ? OR target_attribute LIKE ?)")
                params.extend([f"%{search}%", f"%{search}%"])
            if status in ("Allowed", "Blocked"):
                parts.append("status = ?")
                params.append(status)
            if risk in ("Low", "Medium", "High", "Critical"):
                parts.append("risk_level = ?")
                params.append(risk)
            where_sql = " AND ".join(parts)
            with _db_lock:
                db = get_sqlite_db()
                total = db.execute(f"SELECT COUNT(*) FROM queries WHERE {where_sql}", params).fetchone()[0]
                rows = db.execute(
                    f"SELECT id, dataset_name, query_text, operation_type, target_attribute, filter_predicate, status, block_reason, similarity_score, risk_score, risk_level, epsilon_cost, noisy_result_json, recommended_action, created_at FROM queries WHERE {where_sql} ORDER BY id DESC LIMIT ? OFFSET ?",
                    params + [page_size, offset],
                ).fetchall()
            return self._send_json(
                200,
                {
                    "total": total,
                    "page": page,
                    "pageSize": page_size,
                    "totalPages": max(1, math.ceil(total / page_size)),
                    "items": [
                        {
                            "id": r[0], "datasetName": r[1], "queryText": r[2], "operationType": r[3], "targetAttribute": r[4],
                            "filters": json.loads(r[5] or "{}"), "status": r[6], "blockReason": r[7], "similarityScore": r[8],
                            "riskScore": r[9], "riskLevel": r[10], "epsilonCost": r[11], "dpResult": json.loads(r[12]) if r[12] else None,
                            "recommendedAction": r[13], "createdAt": r[14],
                        }
                        for r in rows
                    ],
                },
            )

        if path.startswith("/api/queries/") and path[13:].isdigit():
            u = self._require_user()
            if not u:
                return
            qid = int(path[13:])
            with _db_lock:
                db = get_sqlite_db()
                r = db.execute(
                    "SELECT id, dataset_name, query_text, operation_type, target_attribute, filter_predicate, status, block_reason, similarity_score, risk_score, risk_level, epsilon_cost, noisy_result_json, recommended_action, created_at FROM queries WHERE id=? AND user_id=? AND deleted_at IS NULL",
                    [qid, u["id"]],
                ).fetchone()
                if not r:
                    return self._send_json(404, {"error": "Query not found."})
                sims = db.execute(
                    "SELECT qs.compared_query_id, CASE WHEN q.deleted_at IS NULL THEN q.query_text ELSE '[Deleted from history by administrator]' END, q.status, qs.lexical_similarity, qs.structural_similarity, qs.subset_overlap_score, qs.composite_similarity, qs.differencing_attack_flag FROM query_similarity qs INNER JOIN queries q ON q.id=qs.compared_query_id AND q.user_id=? WHERE qs.query_id=? ORDER BY qs.composite_similarity DESC",
                    [u["id"], qid],
                ).fetchall()
            return self._send_json(
                200,
                {
                    "query": {
                        "id": r[0], "datasetName": r[1], "queryText": r[2], "operationType": r[3], "targetAttribute": r[4],
                        "filters": json.loads(r[5] or "{}"), "status": r[6], "blockReason": r[7], "similarityScore": r[8],
                        "riskScore": r[9], "riskLevel": r[10], "epsilonCost": r[11], "dpResult": json.loads(r[12]) if r[12] else None,
                        "recommendedAction": r[13], "createdAt": r[14],
                    },
                    "similarities": [
                        {"compared_query_id": s[0], "query_text": s[1], "status": s[2], "lexical_similarity": s[3], "structural_similarity": s[4], "subset_overlap_score": s[5], "composite_similarity": s[6], "differencing_attack_flag": s[7]}
                        for s in sims
                    ],
                },
            )

        if path == "/api/privacy/budget":
            u = self._require_user()
            if not u:
                return
            with _db_lock:
                db = get_sqlite_db()
                b = db.execute("SELECT total_epsilon, used_epsilon, max_query_epsilon, updated_at FROM privacy_budgets WHERE user_id=?", [u["id"]]).fetchone()
                txs = db.execute(
                    "SELECT t.id, t.query_id, t.epsilon_delta, t.balance_before, t.balance_after, t.reason, t.created_at, q.query_text FROM privacy_budget_transactions t LEFT JOIN queries q ON q.id=t.query_id AND q.deleted_at IS NULL WHERE t.user_id=? ORDER BY t.id DESC LIMIT 50",
                    [u["id"]],
                ).fetchall()
            tot_e, used_e = (float(b[0]), float(b[1])) if b else (5.0, 0.0)
            return self._send_json(
                200,
                {
                    "budget": {
                        "totalEpsilon": tot_e,
                        "usedEpsilon": used_e,
                        "remainingEpsilon": round(max(0.0, tot_e - used_e), 4),
                        "consumptionPct": round((used_e / tot_e) * 100.0, 1) if tot_e > 0 else 0.0,
                        "maxQueryEpsilon": float(b[2]) if b else 1.0,
                        "updatedAt": b[3] if b else "",
                    },
                    "transactions": [{"id": t[0], "queryId": t[1], "epsilonDelta": t[2], "balanceBefore": t[3], "balanceAfter": t[4], "reason": t[5], "createdAt": t[6], "queryText": t[7]} for t in txs],
                },
            )

        if path == "/api/alerts":
            u = self._require_user()
            if not u:
                return
            with _db_lock:
                rows = get_sqlite_db().execute("SELECT id, query_id, alert_type, severity, description, recommended_action, is_read, created_at FROM leakage_alerts WHERE user_id=? ORDER BY id DESC LIMIT 60", [u["id"]]).fetchall()
            return self._send_json(200, {"alerts": [{"id": r[0], "queryId": r[1], "alertType": r[2], "severity": r[3], "description": r[4], "recommendedAction": r[5], "isRead": bool(r[6]), "createdAt": r[7]} for r in rows]})

        if path.startswith("/api/admin/"):
            u = self._require_user(admin_only=True)
            if not u:
                return
            return self._handle_admin_get(u, path, qp)

        if path.startswith("/api/"):
            return self._send_json(404, {"error": "API endpoint not found."})

        # Serve static React build (dist/)
        rel = path.lstrip("/")
        target = os.path.abspath(os.path.join(DIST_DIR, rel)) if rel else os.path.join(DIST_DIR, "index.html")
        if not target.startswith(DIST_DIR) or not os.path.isfile(target):
            target = os.path.join(DIST_DIR, "index.html")
        if os.path.isfile(target):
            ctype, _ = mimetypes.guess_type(target)
            with open(target, "rb") as f:
                data = f.read()
            self.send_response(200)
            self.send_header("Content-Type", ctype or "application/octet-stream")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        self._send_json(200, {"status": "ok", "service": "Leak Lock (Python)"})

    def _handle_admin_get(self, u: dict, path: str, qp: dict):
        bid = u["branchId"]
        with _db_lock:
            db = get_sqlite_db()
            if path == "/api/admin/overview":
                us = db.execute("SELECT COUNT(*), COALESCE(SUM(CASE WHEN is_active=1 THEN 1 ELSE 0 END),0) FROM users WHERE branch_id=?", [bid]).fetchone()
                qs = db.execute("SELECT COUNT(*), COALESCE(SUM(CASE WHEN q.status='Allowed' THEN 1 ELSE 0 END),0), COALESCE(SUM(CASE WHEN q.status='Blocked' THEN 1 ELSE 0 END),0) FROM queries q INNER JOIN users u ON u.id=q.user_id WHERE u.branch_id=? AND q.deleted_at IS NULL", [bid]).fetchone()
                ac = db.execute("SELECT COUNT(*) FROM leakage_alerts a INNER JOIN users u ON u.id=a.user_id WHERE u.branch_id=?", [bid]).fetchone()[0]
                bs = db.execute("SELECT COALESCE(SUM(pb.total_epsilon),0), COALESCE(SUM(pb.used_epsilon),0) FROM privacy_budgets pb INNER JOIN users u ON u.id=pb.user_id WHERE u.branch_id=?", [bid]).fetchone()
                users = db.execute(
                    "SELECT u.id, u.username, u.full_name, u.email, r.name, u.auth_provider, u.is_active, u.email_verified, u.created_at, u.branch_id, b.name, b.code, pb.total_epsilon, pb.used_epsilon, (SELECT COUNT(*) FROM queries q WHERE q.user_id=u.id AND q.deleted_at IS NULL), (SELECT COUNT(*) FROM queries q WHERE q.user_id=u.id AND q.status='Blocked' AND q.deleted_at IS NULL) FROM users u INNER JOIN roles r ON r.id=u.role_id INNER JOIN branches b ON b.id=u.branch_id LEFT JOIN privacy_budgets pb ON pb.user_id=u.id WHERE u.branch_id=? ORDER BY u.id ASC",
                    [bid],
                ).fetchall()
                act = db.execute(
                    "SELECT q.id, u.email, q.dataset_name, q.operation_type, q.target_attribute, q.status, q.similarity_score, q.risk_score, q.risk_level, q.epsilon_cost, q.block_reason, q.created_at FROM queries q INNER JOIN users u ON u.id=q.user_id WHERE u.branch_id=? AND q.deleted_at IS NULL ORDER BY q.id DESC LIMIT 40",
                    [bid],
                ).fetchall()
                al = db.execute(
                    "SELECT a.id, u.email, a.query_id, a.alert_type, a.severity, a.description, a.recommended_action, a.created_at FROM leakage_alerts a INNER JOIN users u ON u.id=a.user_id WHERE u.branch_id=? ORDER BY a.id DESC LIMIT 30",
                    [bid],
                ).fetchall()
                pr = db.execute(
                    "SELECT pr.id, pr.user_id, u.email, u.full_name, r.name, pr.reason, pr.created_at FROM passcode_reset_requests pr INNER JOIN users u ON u.id=pr.user_id INNER JOIN roles r ON r.id=u.role_id WHERE u.branch_id=? AND pr.status='Pending' ORDER BY pr.id DESC LIMIT 30",
                    [bid],
                ).fetchall()
                return self._send_json(
                    200,
                    {
                        "branch": {"id": bid, "name": u["branchName"], "code": u["branchCode"]},
                        "kpis": {
                            "totalUsers": us[0], "activeUsers": us[1], "totalQueries": qs[0], "allowedQueries": qs[1],
                            "blockedQueries": qs[2], "detectedLeakageAttempts": qs[2], "totalEpsilonAllocated": round(float(bs[0]), 2),
                            "totalEpsilonConsumed": round(float(bs[1]), 4), "securityAlertCount": ac,
                        },
                        "users": [
                            {"id": x[0], "username": x[1], "fullName": x[2], "email": x[3], "role": x[4], "authProvider": x[5], "isActive": x[6], "emailVerified": x[7], "createdAt": x[8], "branchId": x[9], "branchName": x[10], "branchCode": x[11], "totalEpsilon": x[12], "usedEpsilon": x[13], "queryCount": x[14], "blockedCount": x[15]}
                            for x in users
                        ],
                        "recentActivity": [
                            {"id": x[0], "userEmail": x[1], "datasetName": x[2], "operationType": x[3], "targetAttribute": x[4], "status": x[5], "similarityScore": x[6], "riskScore": x[7], "riskLevel": x[8], "epsilonCost": x[9], "blockReason": x[10], "createdAt": x[11]}
                            for x in act
                        ],
                        "recentAlerts": [
                            {"id": x[0], "userEmail": x[1], "queryId": x[2], "alertType": x[3], "severity": x[4], "description": x[5], "recommendedAction": x[6], "createdAt": x[7]}
                            for x in al
                        ],
                        "passcodeRequests": [
                            {"id": x[0], "userId": x[1], "userEmail": x[2], "userName": x[3], "role": x[4], "reason": x[5], "createdAt": x[6]}
                            for x in pr
                        ],
                    },
                )

            if path == "/api/admin/settings/admin-passcode":
                brow = db.execute("SELECT id, name, code, server_admin_passcode_hash, updated_at FROM branches WHERE id=?", [bid]).fetchone()
                grow = db.execute("SELECT updated_at FROM system_settings WHERE setting_key='admin_setup_passcode_hash'").fetchone()
                return self._send_json(
                    200,
                    {
                        "branchId": bid, "branchName": brow[1] if brow else u["branchName"], "branchCode": brow[2] if brow else u["branchCode"],
                        "envPasscodeActive": bool((os.environ.get("LEAKLOCK_ADMIN_PASSCODE") or "").strip()),
                        "dbPasscodeSet": bool((brow and brow[3]) or grow),
                        "branchPasscodeSet": bool(brow and brow[3]),
                        "updatedAt": brow[4] if (brow and brow[3]) else (grow[0] if grow else None),
                    },
                )

            if path == "/api/admin/branches":
                rows = db.execute(
                    "SELECT b.id, b.name, b.code, b.db_connection_name, CASE WHEN b.server_admin_passcode_hash IS NOT NULL THEN 1 ELSE 0 END, b.created_at, b.updated_at, (SELECT COUNT(*) FROM users u WHERE u.branch_id=b.id) FROM branches b ORDER BY b.id ASC"
                ).fetchall()
                return self._send_json(200, {"branches": [{"id": r[0], "name": r[1], "code": r[2], "dbConnectionName": r[3], "hasUniquePasscode": r[4], "createdAt": r[5], "updatedAt": r[6], "userCount": r[7]} for r in rows]})

            if path == "/api/admin/database":
                return self._send_json(200, {"status": get_active_db_status()})

            if path == "/api/admin/audit-logs":
                return self._send_json(200, {"logs": get_sanitized_audit_logs(db, 100), "verification": verify_audit_hash_chain(db)})

            if path == "/api/admin/report":
                ver = verify_audit_hash_chain(db)
                ov = db.execute("SELECT COUNT(*), COALESCE(SUM(CASE WHEN status='Allowed' THEN 1 ELSE 0 END),0), COALESCE(SUM(CASE WHEN status='Blocked' THEN 1 ELSE 0 END),0), COALESCE(ROUND(AVG(risk_score),2),0) FROM queries WHERE deleted_at IS NULL").fetchone()
                append_audit_log(db, u["id"], None, "ADMIN_REPORT_EXPORTED", {"outcome": "Exported"})
                db.commit()
                return self._send_json(200, {"generatedAt": datetime.now(timezone.utc).isoformat(), "system": "Leak Lock — Differential Privacy & Leakage Detection", "auditIntegrity": ver, "metrics": {"totalQueries": ov[0], "allowedQueries": ov[1], "blockedQueries": ov[2], "meanRiskScore": ov[3]}})

            if path == "/api/admin/queries/history":
                search = (qp.get("search", [""])[0]).strip()
                enc = (qp.get("encodedSearch", [""])[0]).strip()
                if enc:
                    try:
                        search = base64.b64decode(enc).decode("utf-8").strip()
                    except Exception:
                        pass
                status = (qp.get("status", ["ALL"])[0]).strip()
                risk = (qp.get("risk", ["ALL"])[0]).strip()
                page = max(1, int(qp.get("page", ["1"])[0]))
                page_size = min(50, max(5, int(qp.get("pageSize", ["10"])[0])))
                offset = (page - 1) * page_size
                parts = ["u.branch_id = ?", "q.deleted_at IS NULL"]
                params: list = [bid]
                if search:
                    parts.append("(q.query_text LIKE ? OR q.target_attribute LIKE ? OR u.email LIKE ? OR u.full_name LIKE ?)")
                    params.extend([f"%{search}%"] * 4)
                if status in ("Allowed", "Blocked"):
                    parts.append("q.status = ?")
                    params.append(status)
                if risk in ("Low", "Medium", "High", "Critical"):
                    parts.append("q.risk_level = ?")
                    params.append(risk)
                wsql = " AND ".join(parts)
                total = db.execute(f"SELECT COUNT(*) FROM queries q INNER JOIN users u ON u.id=q.user_id WHERE {wsql}", params).fetchone()[0]
                rows = db.execute(
                    f"SELECT q.id, q.user_id, u.email, u.full_name, q.dataset_name, q.query_text, q.operation_type, q.target_attribute, q.filter_predicate, q.status, q.block_reason, q.similarity_score, q.risk_score, q.risk_level, q.epsilon_cost, q.noisy_result_json, q.recommended_action, q.created_at FROM queries q INNER JOIN users u ON u.id=q.user_id WHERE {wsql} ORDER BY q.id DESC LIMIT ? OFFSET ?",
                    params + [page_size, offset],
                ).fetchall()
                return self._send_json(
                    200,
                    {
                        "total": total, "page": page, "pageSize": page_size, "totalPages": max(1, math.ceil(total / page_size)),
                        "items": [
                            {
                                "id": r[0], "userId": r[1], "userEmail": r[2], "userName": r[3], "datasetName": r[4], "queryText": r[5],
                                "operationType": r[6], "targetAttribute": r[7], "filters": json.loads(r[8] or "{}"), "status": r[9],
                                "blockReason": r[10], "similarityScore": r[11], "riskScore": r[12], "riskLevel": r[13], "epsilonCost": r[14],
                                "dpResult": json.loads(r[15]) if (r[1] == u["id"] and r[15]) else None,
                                "sensitiveResultRedacted": (r[1] != u["id"]) and bool(r[15]),
                                "recommendedAction": r[16], "createdAt": r[17],
                            }
                            for r in rows
                        ],
                    },
                )

            if path.startswith("/api/admin/queries/") and path[19:].isdigit():
                qid = int(path[19:])
                r = db.execute(
                    "SELECT q.id, q.user_id, u.email, u.full_name, q.dataset_name, q.query_text, q.operation_type, q.target_attribute, q.filter_predicate, q.status, q.block_reason, q.similarity_score, q.risk_score, q.risk_level, q.epsilon_cost, q.noisy_result_json, q.recommended_action, q.created_at FROM queries q INNER JOIN users u ON u.id=q.user_id WHERE q.id=? AND u.branch_id=? AND q.deleted_at IS NULL",
                    [qid, bid],
                ).fetchone()
                if not r:
                    return self._send_json(404, {"error": "Query not found."})
                sims = db.execute(
                    "SELECT qs.compared_query_id, CASE WHEN q.deleted_at IS NULL THEN q.query_text ELSE '[Deleted from history by administrator]' END, q.status, qs.lexical_similarity, qs.structural_similarity, qs.subset_overlap_score, qs.composite_similarity, qs.differencing_attack_flag FROM query_similarity qs INNER JOIN queries q ON q.id=qs.compared_query_id WHERE qs.query_id=? ORDER BY qs.composite_similarity DESC",
                    [qid],
                ).fetchall()
                return self._send_json(
                    200,
                    {
                        "query": {
                            "id": r[0], "userId": r[1], "userEmail": r[2], "userName": r[3], "datasetName": r[4], "queryText": r[5],
                            "operationType": r[6], "targetAttribute": r[7], "filters": json.loads(r[8] or "{}"), "status": r[9],
                            "blockReason": r[10], "similarityScore": r[11], "riskScore": r[12], "riskLevel": r[13], "epsilonCost": r[14],
                            "dpResult": json.loads(r[15]) if (r[1] == u["id"] and r[15]) else None,
                            "sensitiveResultRedacted": (r[1] != u["id"]) and bool(r[15]),
                            "recommendedAction": r[16], "createdAt": r[17],
                        },
                        "similarities": [{"compared_query_id": s[0], "query_text": s[1], "status": s[2], "lexical_similarity": s[3], "structural_similarity": s[4], "subset_overlap_score": s[5], "composite_similarity": s[6], "differencing_attack_flag": s[7]} for s in sims],
                    },
                )

        return self._send_json(404, {"error": "API endpoint not found."})

    def do_POST(self):
        path = urlparse(self.path).path
        data = self._read_json()

        if path == "/api/auth/register":
            uname = (data.get("username") or "").strip().lower()
            fname = (data.get("fullName") or "").strip()
            email = (data.get("email") or "").strip().lower()
            pw = data.get("password") or ""
            accept = data.get("acceptTerms", True)
            bid = int(data.get("branchId") or 1)
            if len(fname) < 2 or len(fname) > 100 or not EMAIL_RE.match(email):
                return self._send_json(400, {"error": "Valid full name and email are required."})
            if uname and not USERNAME_RE.match(uname):
                return self._send_json(400, {"error": "Username must be 3-32 characters."})
            if not isinstance(pw, str) or len(pw) < 8 or not (re.search(r"[A-Z]", pw) and re.search(r"[a-z]", pw) and re.search(r"[0-9]", pw)):
                return self._send_json(400, {"error": "Password must be >=8 chars with upper, lower, and numeric characters."})
            if not accept:
                return self._send_json(400, {"error": "You must accept the Privacy Policy and Terms of Use."})
            if not uname:
                uname = re.sub(r"[^a-z0-9_.-]+", "_", email.split("@")[0])[:24] or "analyst"
            with _db_lock:
                db = get_sqlite_db()
                brow = db.execute("SELECT id, code FROM branches WHERE id=?", [bid]).fetchone()
                if not brow:
                    return self._send_json(400, {"error": "Selected branch was not found."})
                if db.execute("SELECT id FROM users WHERE LOWER(email)=?", [email]).fetchone():
                    return self._send_json(409, {"error": "An account with this email already exists."})
                if db.execute("SELECT id FROM users WHERE LOWER(username)=?", [uname]).fetchone():
                    return self._send_json(409, {"error": "An account with this username already exists."})
                rid = db.execute("SELECT id FROM roles WHERE name='User'").fetchone()[0]
                vtok = generate_random_token(16)
                cur = db.execute(
                    "INSERT INTO users (username, full_name, email, password_hash, role_id, branch_id, auth_provider, is_active, email_verified, verification_token) VALUES (?, ?, ?, ?, ?, ?, 'local', 1, 0, ?)",
                    [uname, fname, email, hash_password(pw), rid, brow[0], vtok],
                )
                uid = cur.lastrowid
                db.execute("INSERT INTO privacy_budgets (user_id, total_epsilon, used_epsilon, max_query_epsilon) VALUES (?, 5.0, 0.0, 1.0)", [uid])
                append_audit_log(db, uid, None, "USER_REGISTERED", {"outcome": "Created", "email": email, "branchCode": brow[1]})
                tok, exp, ck = self._create_session(db, uid, False)
                db.commit()
                uobj = self._format_user(db, uid)
            return self._send_json(201, {"token": tok, "expiresAt": exp, "verificationToken": vtok, "user": uobj}, cookie_header=ck)

        if path in ("/api/auth/admin-signup", "/api/auth/bootstrap", "/api/auth/claim-admin"):
            fname = (data.get("fullName") or "").strip()
            email = (data.get("email") or "").strip().lower()
            uname = (data.get("username") or email.split("@")[0]).strip().lower()
            pw = data.get("password") or ""
            create_branch = bool(data.get("createBranch"))
            if len(fname) < 2 or not EMAIL_RE.match(email) or len(pw) < 8:
                return self._send_json(400, {"error": "Valid full name, email, and >=8 char password are required."})
            if not USERNAME_RE.match(uname):
                return self._send_json(400, {"error": "Invalid username format."})
            with _db_lock:
                db = get_sqlite_db()
                dup = db.execute("SELECT id, email FROM users WHERE LOWER(username)=?", [uname]).fetchone()
                if dup and dup[1].lower() != email:
                    return self._send_json(409, {"error": "An account with this username already exists."})
                if create_branch:
                    bname = (data.get("branchName") or "").strip()
                    bcode = re.sub(r"[^a-z0-9_-]+", "-", (data.get("branchCode") or bname).strip().lower()).strip("-_")[:30]
                    bpass = (data.get("branchAdminPasscode") or data.get("passcode") or "").strip()
                    if len(bname) < 2 or not BRANCH_CODE_RE.match(bcode) or len(bpass) < 8:
                        return self._send_json(400, {"error": "Branch name, valid code, and unique >=8 char Server Admin Passcode required."})
                    if db.execute("SELECT id FROM branches WHERE code=?", [bcode]).fetchone():
                        return self._send_json(409, {"error": f'Branch code "{bcode}" already exists.'})
                    fp = _branch_fp(db, bpass)
                    if db.execute("SELECT id FROM branches WHERE server_admin_passcode_fp=?", [fp]).fetchone():
                        return self._send_json(409, {"error": "That Server Admin Passcode is already assigned to another branch."})
                    bc = db.execute("INSERT INTO branches (name, code, server_admin_passcode_hash, server_admin_passcode_fp) VALUES (?, ?, ?, ?)", [bname, bcode, hash_password(bpass), fp])
                    bid = bc.lastrowid
                else:
                    bid = int(data.get("branchId") or 1)
                    brow = db.execute("SELECT id FROM branches WHERE id=?", [bid]).fetchone()
                    if not brow:
                        return self._send_json(400, {"error": "Selected branch was not found."})
                    cnt = db.execute("SELECT COUNT(*) FROM users u INNER JOIN roles r ON r.id=u.role_id WHERE r.name='Admin' AND u.branch_id=?", [bid]).fetchone()[0]
                    cfg, ok, err = _verify_admin_passcode(db, data.get("passcode") or "", bid)
                    if cfg and not ok:
                        return self._send_json(401, {"error": err})
                    if not cfg and cnt > 0:
                        return self._send_json(409, {"error": "Administrator already claimed for this branch."})

                rid = db.execute("SELECT id FROM roles WHERE name='Admin'").fetchone()[0]
                ex = db.execute("SELECT id FROM users WHERE LOWER(email)=?", [email]).fetchone()
                if ex:
                    uid = ex[0]
                    db.execute("UPDATE users SET full_name=?, password_hash=?, role_id=?, branch_id=?, email_verified=1, is_active=1, updated_at=datetime('now') WHERE id=?", [fname, hash_password(pw), rid, bid, uid])
                else:
                    cur = db.execute("INSERT INTO users (username, full_name, email, password_hash, role_id, branch_id, auth_provider, is_active, email_verified) VALUES (?, ?, ?, ?, ?, ?, 'local', 1, 1)", [uname, fname, email, hash_password(pw), rid, bid])
                    uid = cur.lastrowid
                    db.execute("INSERT OR IGNORE INTO privacy_budgets (user_id, total_epsilon, used_epsilon, max_query_epsilon) VALUES (?, 5.0, 0.0, 1.0)", [uid])
                append_audit_log(db, uid, None, "ADMIN_BOOTSTRAP_CLAIMED", {"outcome": "Success", "email": email, "branchId": bid})
                tok, exp, ck = self._create_session(db, uid, False)
                db.commit()
                uobj = self._format_user(db, uid)
            return self._send_json(201, {"token": tok, "expiresAt": exp, "user": uobj}, cookie_header=ck)

        if path == "/api/auth/login":
            login_id = (data.get("identifier") or data.get("email") or "").strip().lower()
            pw = data.get("password") or ""
            remember = bool(data.get("rememberMe"))
            bid = data.get("branchId")
            bcode = data.get("branchCode")
            if not login_id or not isinstance(pw, str):
                return self._send_json(400, {"error": "Email or username and password are required."})
            with _db_lock:
                db = get_sqlite_db()
                row = db.execute("SELECT id, password_hash, is_active, auth_provider, branch_id FROM users WHERE LOWER(email)=? OR LOWER(username)=?", [login_id, login_id]).fetchone()
                if row and not row[1] and row[3] == "google":
                    return self._send_json(401, {"error": "This account uses Google Sign-In."})
                if not row or not verify_password(pw, row[1]):
                    return self._send_json(401, {"error": "Invalid credentials. Check your Email/Username and Account Passcode (or use Forgot password?)."})
                if bid not in (None, "") and int(bid) != int(row[4]):
                    return self._send_json(401, {"error": "Credentials do not match the selected branch."})
                if isinstance(bcode, str) and bcode.strip():
                    br = db.execute("SELECT id FROM branches WHERE code=?", [bcode.strip().lower()]).fetchone()
                    if not br or br[0] != row[4]:
                        return self._send_json(401, {"error": "Credentials do not match the selected branch."})
                if not row[2]:
                    return self._send_json(403, {"error": "Your account has been deactivated."})
                tok, exp, ck = self._create_session(db, row[0], remember)
                append_audit_log(db, row[0], None, "USER_LOGIN", {"outcome": "Success", "branchId": row[4]})
                db.commit()
                uobj = self._format_user(db, row[0])
            return self._send_json(200, {"token": tok, "expiresAt": exp, "user": uobj}, cookie_header=ck)

        if path == "/api/auth/logout":
            u = self._require_user()
            if not u:
                return
            with _db_lock:
                db = get_sqlite_db()
                db.execute("UPDATE user_sessions SET revoked_at=datetime('now') WHERE id=?", [u["sessionId"]])
                append_audit_log(db, u["id"], None, "USER_LOGOUT", {"outcome": "Success"})
                db.commit()
            return self._send_json(200, {"message": "Signed out cleanly."}, cookie_header=f"{SESSION_COOKIE_NAME}=; Path=/; HttpOnly; Max-Age=0")

        if path == "/api/auth/request-passcode-reset":
            raw_id = (data.get("identifier") or data.get("email") or "").strip().lower()
            if len(raw_id) < 3:
                return self._send_json(400, {"error": "Enter your registered email address or username."})
            reason = str(data.get("reason") or "").strip()[:200]
            with _db_lock:
                db = get_sqlite_db()
                u = db.execute("SELECT id, email, is_active FROM users WHERE LOWER(email)=? OR LOWER(username)=?", [raw_id, raw_id]).fetchone()
                if u and u[2]:
                    db.execute("INSERT INTO passcode_reset_requests (user_id, reason, status) VALUES (?, ?, 'Pending')", [u[0], reason or None])
                    append_audit_log(db, u[0], None, "PASSCODE_RESET_REQUESTED", {"outcome": "PendingAdminReview", "email": u[1]})
                    db.commit()
            return self._send_json(200, {"ok": True, "message": "Passcode reset request submitted."})

        if path == "/api/auth/admin-recover-passcode":
            raw_id = (data.get("identifier") or data.get("email") or "").strip().lower()
            passcode = data.get("passcode") or ""
            new_pw = data.get("newPassword") or ""
            if len(raw_id) < 3 or len(new_pw) < 8 or not (re.search(r"[A-Z]", new_pw) and re.search(r"[a-z]", new_pw) and re.search(r"[0-9]", new_pw)):
                return self._send_json(400, {"error": "Valid email/username and >=8 char passcode (upper, lower, number) required."})
            with _db_lock:
                db = get_sqlite_db()
                t = db.execute("SELECT u.id, u.email, u.is_active, u.branch_id, r.name FROM users u INNER JOIN roles r ON r.id=u.role_id WHERE LOWER(u.email)=? OR LOWER(u.username)=?", [raw_id, raw_id]).fetchone()
                if not t or not t[2]:
                    return self._send_json(404, {"error": "No active account found for that email or username."})
                cfg, ok, err = _verify_admin_passcode(db, passcode, t[3])
                if not cfg or not ok:
                    return self._send_json(401, {"error": err or "Invalid Server Admin Passcode."})
                db.execute("UPDATE users SET password_hash=?, updated_at=datetime('now') WHERE id=?", [hash_password(new_pw), t[0]])
                db.execute("UPDATE user_sessions SET revoked_at=datetime('now') WHERE user_id=? AND revoked_at IS NULL", [t[0]])
                db.execute("UPDATE passcode_reset_requests SET status='Resolved', resolved_by=?, resolved_at=datetime('now') WHERE user_id=? AND status='Pending'", [t[0], t[0]])
                append_audit_log(db, t[0], None, "PASSCODE_RECOVERED", {"outcome": "Success", "email": t[1]})
                db.commit()
            return self._send_json(200, {"ok": True, "role": t[4], "message": f"{t[4]} passcode updated. Sign in with your new passcode."})

        if path == "/api/auth/change-password":
            u = self._require_user(admin_only=True)
            if not u:
                return
            curr_pw, new_pw = str(data.get("currentPassword") or ""), data.get("newPassword") or ""
            if len(new_pw) < 8 or not (re.search(r"[A-Z]", new_pw) and re.search(r"[a-z]", new_pw) and re.search(r"[0-9]", new_pw)):
                return self._send_json(400, {"error": "New passcode must be >=8 chars with upper, lower, and number."})
            with _db_lock:
                db = get_sqlite_db()
                row = db.execute("SELECT password_hash FROM users WHERE id=?", [u["id"]]).fetchone()
                if row and row[0] and not verify_password(curr_pw, row[0]):
                    return self._send_json(401, {"error": "Current passcode is incorrect."})
                db.execute("UPDATE users SET password_hash=?, updated_at=datetime('now') WHERE id=?", [hash_password(new_pw), u["id"]])
                append_audit_log(db, u["id"], None, "ADMIN_PASSCODE_CHANGED", {"outcome": "Success"})
                db.commit()
            return self._send_json(200, {"message": "Administrator passcode updated successfully."})

        if path == "/api/queries/submit":
            u = self._require_user()
            if not u:
                return
            started = time.time()
            qtxt = data.get("queryText") or ""
            if not qtxt and isinstance(data.get("encodedQuery"), str):
                try:
                    qtxt = base64.b64decode(data["encodedQuery"]).decode("utf-8")
                except Exception:
                    return self._send_json(400, {"error": "Invalid encoded query payload."})
            try:
                eps = float(data.get("epsilonCost", 0.5))
            except (TypeError, ValueError):
                return self._send_json(400, {"error": "Invalid epsilonCost."})
            if eps < 0.1 or eps > 2.0:
                return self._send_json(400, {"error": "Epsilon cost per query must be between 0.1 and 2.0."})
            ok, parsed = _parse_query(qtxt)
            with _db_lock:
                db = get_sqlite_db()
                if not ok:
                    cur = db.execute(
                        "INSERT INTO queries (user_id, dataset_name, query_text, normalized_signature, operation_type, target_attribute, filter_predicate, cohort_size, status, block_reason, similarity_score, risk_score, risk_level, epsilon_cost) VALUES (?, 'employees', ?, 'BLOCKED_INVALID_SYNTAX', 'INVALID', 'none', '{}', 0, 'Blocked', ?, 0, 95, 'Critical', 0)",
                        [u["id"], str(qtxt)[:400], parsed],
                    )
                    qid = cur.lastrowid
                    db.execute("INSERT INTO leakage_alerts (user_id, query_id, alert_type, severity, description, recommended_action) VALUES (?, ?, 'SQL_FIREWALL_BLOCK', 'Critical', ?, 'Use approved single-aggregate SELECT syntax.')", [u["id"], qid, parsed])
                    append_audit_log(db, u["id"], qid, "QUERY_BLOCKED_SQL_FIREWALL", {"outcome": "Blocked", "reason": parsed})
                    db.commit()
                    return self._send_json(
                        400,
                        {
                            "queryId": qid,
                            "status": "Blocked",
                            "operation": "INVALID",
                            "attribute": "none",
                            "filters": {},
                            "similarityScore": 0,
                            "riskScore": 95,
                            "riskLevel": "Critical",
                            "epsilonCost": 0,
                            "blockReason": parsed,
                            "recommendedAction": "Use approved single-aggregate SELECT syntax.",
                            "relatedQueries": [],
                            "dpResult": None,
                            "executionMs": max(1, int((time.time() - started) * 1000)),
                        },
                    )

                ids, vals = _eval_cohort(db, parsed)
                sim = _analyze_similarity(db, u["id"], parsed, ids)
                brow = db.execute("SELECT total_epsilon, used_epsilon FROM privacy_budgets WHERE user_id=?", [u["id"]]).fetchone()
                rem = round(max(0.0, float(brow[0]) - float(brow[1])), 4) if brow else 0.0

                block_reason = alert_type = None
                risk_level, risk_score = "Low", 15.0
                if len(ids) < 5:
                    block_reason = f"Small-cohort k-anonymity block: {len(ids)} record(s) < 5."
                    risk_level, risk_score, alert_type = "Critical", 88.0, "SMALL_COHORT_PROBE"
                elif sim["differencingDetected"]:
                    block_reason = sim["differencingReason"]
                    risk_level, risk_score, alert_type = "Critical", 92.0, "CUMULATIVE_DIFFERENCING_ATTACK"
                elif sim["exactRepeatDetected"]:
                    block_reason = "Repeated identical aggregate query blocked to prevent noise-averaging."
                    risk_level, risk_score, alert_type = "High", 82.0, "REPEATED_AVERAGING_PROBE"
                elif rem + 1e-9 < eps:
                    block_reason = f"Insufficient privacy budget ({rem:.2f} left, {eps:.2f} required)."
                    risk_level, risk_score, alert_type = "High", 76.0, "PRIVACY_BUDGET_EXHAUSTED"
                else:
                    risk_score = float(min(72, max(8, (22 if len(ids) < 12 else 5) + round(sim["maxSimilarityScore"] * 38) + round(eps * 18))))
                    risk_level = "High" if risk_score >= 60 else ("Medium" if risk_score >= 35 else "Low")

                status = "Blocked" if block_reason else "Allowed"
                dp = _compute_dp(parsed["operation"], parsed["attribute"], vals, eps) if status == "Allowed" else None
                charged = eps if status == "Allowed" else 0.0
                rec_act = "Safe DP execution completed." if status == "Allowed" else "Broaden query filters or reduce query overlap."
                cur = db.execute(
                    "INSERT INTO queries (user_id, dataset_name, query_text, normalized_signature, operation_type, target_attribute, filter_predicate, cohort_size, status, block_reason, similarity_score, risk_score, risk_level, epsilon_cost, noisy_result_json, recommended_action) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    [u["id"], parsed["dataset"], parsed["rawText"], parsed["normalizedSignature"], parsed["operation"], parsed["attribute"], json.dumps(parsed["filters"]), len(ids), status, block_reason, sim["maxSimilarityScore"], risk_score, risk_level, charged, json.dumps(dp) if dp else None, rec_act],
                )
                qid = cur.lastrowid
                qs_cols = {str(c[1]) for c in db.execute("PRAGMA table_info(query_similarity)").fetchall()}
                for rel in sim["relatedQueries"]:
                    if "user_id" in qs_cols:
                        db.execute(
                            "INSERT INTO query_similarity (user_id, query_id, compared_query_id, lexical_similarity, structural_similarity, subset_overlap_score, composite_similarity, differencing_attack_flag) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                            [u["id"], qid, rel["comparedQueryId"], rel["lexicalSimilarity"], rel["structuralSimilarity"], rel["subsetOverlapScore"], rel["compositeSimilarity"], 1 if rel["differencingFlag"] else 0],
                        )
                    else:
                        db.execute(
                            "INSERT INTO query_similarity (query_id, compared_query_id, lexical_similarity, structural_similarity, subset_overlap_score, composite_similarity, differencing_attack_flag) VALUES (?, ?, ?, ?, ?, ?, ?)",
                            [qid, rel["comparedQueryId"], rel["lexicalSimilarity"], rel["structuralSimilarity"], rel["subsetOverlapScore"], rel["compositeSimilarity"], 1 if rel["differencingFlag"] else 0],
                        )
                if status == "Allowed":
                    db.execute("UPDATE privacy_budgets SET used_epsilon=ROUND(used_epsilon+?,4), updated_at=datetime('now') WHERE user_id=?", [charged, u["id"]])
                    db.execute("INSERT INTO privacy_budget_transactions (user_id, query_id, epsilon_delta, balance_before, balance_after, reason) VALUES (?, ?, ?, ?, ?, ?)", [u["id"], qid, charged, rem, round(max(0.0, rem - charged), 4), parsed["normalizedSignature"]])
                if alert_type:
                    db.execute("INSERT INTO leakage_alerts (user_id, query_id, alert_type, severity, description, recommended_action) VALUES (?, ?, ?, ?, ?, 'Review query filters.')", [u["id"], qid, alert_type, risk_level, block_reason])
                exec_ms = max(1, int((time.time() - started) * 1000))
                db.execute("INSERT INTO query_history (query_id, user_id, event_type, execution_ms, details) VALUES (?, ?, ?, ?, ?)", [qid, u["id"], "DP_QUERY_EXECUTED" if status == "Allowed" else "QUERY_BLOCKED", exec_ms, block_reason or "OK"])
                append_audit_log(db, u["id"], qid, f"QUERY_{status.upper()}", {"outcome": status, "riskLevel": risk_level, "epsilonCost": charged})
                ab = db.execute("SELECT total_epsilon, used_epsilon FROM privacy_budgets WHERE user_id=?", [u["id"]]).fetchone()
                db.commit()
            tot_e, used_e = float(ab[0]), float(ab[1])
            return self._send_json(
                200,
                {
                    "queryId": qid,
                    "status": status,
                    "operation": parsed["operation"],
                    "attribute": parsed["attribute"],
                    "filters": parsed["filters"],
                    "similarityScore": sim["maxSimilarityScore"],
                    "riskScore": risk_score,
                    "riskLevel": risk_level,
                    "epsilonCost": charged,
                    "blockReason": block_reason,
                    "recommendedAction": rec_act,
                    "relatedQueries": sim["relatedQueries"],
                    "dpResult": dp,
                    "budget": {
                        "totalEpsilon": tot_e,
                        "usedEpsilon": used_e,
                        "remainingEpsilon": round(max(0.0, tot_e - used_e), 4),
                        "consumptionPct": round((used_e / tot_e) * 100.0, 1) if tot_e > 0 else 0.0,
                    },
                    "executionMs": exec_ms,
                },
            )

        if path == "/api/alerts/read-all":
            u = self._require_user()
            if not u:
                return
            with _db_lock:
                db = get_sqlite_db()
                db.execute("UPDATE leakage_alerts SET is_read=1 WHERE user_id=?", [u["id"]])
                db.commit()
            return self._send_json(200, {"ok": True})

        if path.startswith("/api/alerts/") and path.endswith("/read"):
            u = self._require_user()
            if not u:
                return
            aid = path.split("/")[3]
            if not aid.isdigit():
                return self._send_json(400, {"error": "Invalid alert ID."})
            with _db_lock:
                db = get_sqlite_db()
                db.execute("UPDATE leakage_alerts SET is_read=1 WHERE id=? AND user_id=?", [int(aid), u["id"]])
                db.commit()
            return self._send_json(200, {"ok": True})

        if path.startswith("/api/admin/"):
            u = self._require_user(admin_only=True)
            if not u:
                return
            return self._handle_admin_post(u, path, data)

        return self._send_json(404, {"error": "API endpoint not found."})

    def _handle_admin_post(self, u: dict, path: str, data: dict):
        bid = u["branchId"]
        with _db_lock:
            db = get_sqlite_db()
            if path == "/api/admin/settings/admin-passcode":
                np = (data.get("newPasscode") or "").strip()
                if len(np) < 8:
                    return self._send_json(400, {"error": "Server Admin Passcode must be at least 8 characters long."})
                fp = _branch_fp(db, np)
                conf = db.execute("SELECT id, name FROM branches WHERE server_admin_passcode_fp=? AND id!=?", [fp, bid]).fetchone()
                if conf:
                    return self._send_json(409, {"error": f'That Server Admin Passcode is already used by branch "{conf[1]}".'})
                db.execute("UPDATE branches SET server_admin_passcode_hash=?, server_admin_passcode_fp=?, updated_at=datetime('now') WHERE id=?", [hash_password(np), fp, bid])
                append_audit_log(db, u["id"], None, "BRANCH_ADMIN_PASSCODE_UPDATED", {"outcome": "Updated", "branchId": bid})
                db.commit()
                return self._send_json(200, {"ok": True, "envPasscodeActive": bool((os.environ.get("LEAKLOCK_ADMIN_PASSCODE") or "").strip()), "dbPasscodeSet": True, "branchPasscodeSet": True, "message": f"Unique Server Admin Passcode updated for {u['branchName']}."})

            if path == "/api/admin/settings/admin-passcode/reset":
                db.execute("UPDATE branches SET server_admin_passcode_hash=NULL, server_admin_passcode_fp=NULL, updated_at=datetime('now') WHERE id=?", [bid])
                db.execute("DELETE FROM system_settings WHERE setting_key='admin_setup_passcode_hash'")
                append_audit_log(db, u["id"], None, "ADMIN_SETUP_PASSCODE_RESET", {"outcome": "ResetToDefault", "branchId": bid})
                db.commit()
                return self._send_json(200, {"ok": True, "envPasscodeActive": bool((os.environ.get("LEAKLOCK_ADMIN_PASSCODE") or "").strip()), "dbPasscodeSet": False, "branchPasscodeSet": False, "message": "Branch Server Admin Passcode cleared."})

            if path == "/api/admin/branches":
                name = (data.get("name") or "").strip()
                if len(name) < 2 or len(name) > 80:
                    return self._send_json(400, {"error": "Branch name must be 2-80 characters."})
                ncode = re.sub(r"[^a-z0-9_-]+", "-", (data.get("code") or name).strip().lower()).strip("-_")[:30]
                if not BRANCH_CODE_RE.match(ncode):
                    return self._send_json(400, {"error": "Invalid branch code."})
                sp = (data.get("serverAdminPasscode") or "").strip()
                if len(sp) < 8:
                    return self._send_json(400, {"error": "Unique Server Admin Passcode >=8 chars required."})
                if db.execute("SELECT id FROM branches WHERE code=?", [ncode]).fetchone():
                    return self._send_json(409, {"error": f'Branch code "{ncode}" already exists.'})
                fp = _branch_fp(db, sp)
                dup = db.execute("SELECT id, name FROM branches WHERE server_admin_passcode_fp=?", [fp]).fetchone()
                if dup:
                    return self._send_json(409, {"error": f'That Server Admin Passcode is already assigned to branch "{dup[1]}".'})
                cname = (data.get("dbConnectionName") or "leaklock.db").strip()
                if not re.match(r"^[a-zA-Z0-9_-]{2,48}\.(db|duckdb)$", cname):
                    cname = "leaklock.db"
                cur = db.execute("INSERT INTO branches (name, code, server_admin_passcode_hash, server_admin_passcode_fp, db_connection_name) VALUES (?, ?, ?, ?, ?)", [name, ncode, hash_password(sp), fp, cname])
                append_audit_log(db, u["id"], None, "ADMIN_BRANCH_CREATED", {"outcome": "Created", "branchCode": ncode})
                db.commit()
                return self._send_json(201, {"ok": True, "branch": {"id": cur.lastrowid, "name": name, "code": ncode, "dbConnectionName": cname, "hasUniquePasscode": 1}})

            if path == "/api/admin/database/test":
                st = get_active_db_status()
                append_audit_log(db, u["id"], None, "ADMIN_DB_CONNECTION_TESTED", {"outcome": "Connected", "fileName": st["fileName"]})
                db.commit()
                return self._send_json(200, {"ok": True, "status": st, "message": f"Database connection verified ({st['latencyMs']} ms)."})

            if path == "/api/admin/database/connect":
                fn = (data.get("fileName") or "").strip()
                try:
                    st = switch_sqlite_db_file(fn, u["id"])
                    db = get_sqlite_db()
                    db.execute("UPDATE branches SET db_connection_name=?, updated_at=datetime('now') WHERE id=?", [st["fileName"], bid])
                    append_audit_log(db, u["id"], None, "ADMIN_DB_CONNECTION_SWITCHED", {"outcome": "Connected", "fileName": st["fileName"]})
                    db.commit()
                    return self._send_json(200, {"ok": True, "status": st, "message": f"Connected to database {st['fileName']}."})
                except ValueError as e:
                    return self._send_json(400, {"error": str(e)})

            if path == "/api/admin/audit-logs/verify":
                ver = verify_audit_hash_chain(db)
                append_audit_log(db, u["id"], None, "AUDIT_INTEGRITY_VERIFICATION", {"outcome": "Verified" if ver["valid"] else "TamperDetected"})
                db.commit()
                return self._send_json(200, {"verification": ver})

            m_pass = re.match(r"^/api/admin/users/(\d+)/passcode$", path)
            if m_pass:
                tid = int(m_pass.group(1))
                np = data.get("newPasscode") or ""
                if len(np) < 8 or not (re.search(r"[A-Z]", np) and re.search(r"[a-z]", np) and re.search(r"[0-9]", np)):
                    return self._send_json(400, {"error": "Passcode must be >=8 chars with upper, lower, number."})
                t = db.execute("SELECT id, email FROM users WHERE id=? AND branch_id=?", [tid, bid]).fetchone()
                if not t:
                    return self._send_json(404, {"error": "User not found in your branch."})
                db.execute("UPDATE users SET password_hash=?, updated_at=datetime('now') WHERE id=?", [hash_password(np), tid])
                db.execute("UPDATE passcode_reset_requests SET status='Resolved', resolved_by=?, resolved_at=datetime('now') WHERE user_id=? AND status='Pending'", [u["id"], tid])
                append_audit_log(db, u["id"], None, "ADMIN_USER_PASSCODE_CHANGED", {"outcome": "Updated", "targetUserId": tid, "targetEmail": t[1]})
                db.commit()
                return self._send_json(200, {"ok": True, "message": f"Passcode updated for {t[1]}."})

            m_dis = re.match(r"^/api/admin/passcode-requests/(\d+)/dismiss$", path)
            if m_dis:
                rid = int(m_dis.group(1))
                db.execute("UPDATE passcode_reset_requests SET status='Dismissed', resolved_by=?, resolved_at=datetime('now') WHERE id=? AND status='Pending'", [u["id"], rid])
                append_audit_log(db, u["id"], None, "ADMIN_PASSCODE_REQUEST_DISMISSED", {"outcome": "Dismissed", "requestId": rid})
                db.commit()
                return self._send_json(200, {"ok": True})

            m_del = re.match(r"^/api/admin/queries/(\d+)/delete$", path)
            if m_del:
                qid = int(m_del.group(1))
                r = db.execute("SELECT q.id, q.user_id, q.status FROM queries q INNER JOIN users u ON u.id=q.user_id WHERE q.id=? AND u.branch_id=? AND q.deleted_at IS NULL", [qid, bid]).fetchone()
                if not r:
                    return self._send_json(404, {"error": "Query history record not found in your branch."})
                db.execute("UPDATE queries SET deleted_at=datetime('now'), deleted_by=?, noisy_result_json=NULL WHERE id=?", [u["id"], qid])
                db.execute("DELETE FROM query_history WHERE query_id=?", [qid])
                append_audit_log(db, u["id"], qid, "ADMIN_QUERY_HISTORY_DELETED", {"outcome": "Deleted", "targetUserId": r[1]})
                db.commit()
                return self._send_json(200, {"ok": True, "deletedId": qid})

            if path == "/api/admin/queries/delete-batch":
                ids = [int(x) for x in (data.get("ids") or []) if str(x).isdigit()]
                if not ids:
                    return self._send_json(400, {"error": "Provide valid query IDs."})
                ph = ", ".join(["?"] * len(ids))
                ex = db.execute(f"SELECT q.id FROM queries q INNER JOIN users u ON u.id=q.user_id WHERE q.id IN ({ph}) AND u.branch_id=? AND q.deleted_at IS NULL", ids + [bid]).fetchall()
                aids = [r[0] for r in ex]
                if not aids:
                    return self._send_json(404, {"error": "No matching records found."})
                aph = ", ".join(["?"] * len(aids))
                db.execute(f"UPDATE queries SET deleted_at=datetime('now'), deleted_by=?, noisy_result_json=NULL WHERE id IN ({aph})", [u["id"]] + aids)
                db.execute(f"DELETE FROM query_history WHERE query_id IN ({aph})", aids)
                append_audit_log(db, u["id"], None, "ADMIN_QUERY_HISTORY_BATCH_DELETED", {"outcome": "Deleted", "deletedCount": len(aids)})
                db.commit()
                return self._send_json(200, {"ok": True, "deletedCount": len(aids), "deletedIds": aids})

        return self._send_json(404, {"error": "API endpoint not found."})

    def do_PATCH(self):
        path = urlparse(self.path).path
        data = self._read_json()

        if path == "/api/auth/profile":
            u = self._require_user()
            if not u:
                return
            with _db_lock:
                db = get_sqlite_db()
                cur = db.execute("SELECT full_name, avatar_url FROM users WHERE id=?", [u["id"]]).fetchone()
                nname, navatar = cur[0], cur[1]
                if "fullName" in data:
                    fn = str(data.get("fullName") or "").strip()
                    if len(fn) < 2 or len(fn) > 100:
                        return self._send_json(400, {"error": "Full name must be 2-100 chars."})
                    nname = fn
                if "avatarUrl" in data:
                    av = data.get("avatarUrl")
                    if av in (None, ""):
                        navatar = ""
                    elif isinstance(av, str) and SAFE_IMAGE_RE.match(av.strip()) and len(av.strip()) <= 600_000:
                        navatar = av.strip()
                    else:
                        return self._send_json(400, {"error": "Profile photo must be PNG, JPEG, or WebP under 450 KB."})
                db.execute("UPDATE users SET full_name=?, avatar_url=?, updated_at=datetime('now') WHERE id=?", [nname, navatar, u["id"]])
                append_audit_log(db, u["id"], None, "PROFILE_UPDATED", {"outcome": "Updated"})
                db.commit()
                uobj = self._format_user(db, u["id"])
            return self._send_json(200, {"user": uobj})

        if path.startswith("/api/admin/"):
            u = self._require_user(admin_only=True)
            if not u:
                return
            bid = u["branchId"]
            with _db_lock:
                db = get_sqlite_db()
                ms = re.match(r"^/api/admin/users/(\d+)/status$", path)
                if ms:
                    tid, act = int(ms.group(1)), data.get("isActive")
                    if not isinstance(act, bool) or (tid == u["id"] and not act):
                        return self._send_json(400, {"error": "Invalid status update."})
                    cur = db.execute("UPDATE users SET is_active=?, updated_at=datetime('now') WHERE id=? AND branch_id=?", [1 if act else 0, tid, bid])
                    if cur.rowcount == 0:
                        return self._send_json(404, {"error": "User not found in your branch."})
                    if not act:
                        db.execute("UPDATE user_sessions SET revoked_at=datetime('now') WHERE user_id=? AND revoked_at IS NULL", [tid])
                    append_audit_log(db, u["id"], None, "ADMIN_USER_ACTIVATED" if act else "ADMIN_USER_DEACTIVATED", {"outcome": "Updated", "targetUserId": tid})
                    db.commit()
                    return self._send_json(200, {"ok": True})

                mr = re.match(r"^/api/admin/users/(\d+)/role$", path)
                if mr:
                    tid, role = int(mr.group(1)), data.get("role")
                    if role not in ("Admin", "User") or (tid == u["id"] and role != "Admin"):
                        return self._send_json(400, {"error": "Invalid role update."})
                    rid = db.execute("SELECT id FROM roles WHERE name=?", [role]).fetchone()[0]
                    cur = db.execute("UPDATE users SET role_id=?, updated_at=datetime('now') WHERE id=? AND branch_id=?", [rid, tid, bid])
                    if cur.rowcount == 0:
                        return self._send_json(404, {"error": "User not found in your branch."})
                    append_audit_log(db, u["id"], None, "ADMIN_ROLE_ASSIGNED", {"outcome": "Updated", "targetUserId": tid, "newRole": role})
                    db.commit()
                    return self._send_json(200, {"ok": True})

                mb = re.match(r"^/api/admin/users/(\d+)/budget$", path)
                if mb:
                    tid = int(mb.group(1))
                    try:
                        val = float(data.get("totalEpsilon"))
                    except (TypeError, ValueError):
                        return self._send_json(400, {"error": "Invalid totalEpsilon."})
                    if val < 1.0 or val > 50.0:
                        return self._send_json(400, {"error": "Total epsilon budget must be 1.0 - 50.0."})
                    row = db.execute("SELECT pb.used_epsilon FROM privacy_budgets pb INNER JOIN users u ON u.id=pb.user_id WHERE pb.user_id=? AND u.branch_id=?", [tid, bid]).fetchone()
                    if not row:
                        return self._send_json(404, {"error": "Privacy budget not found in your branch."})
                    if val < float(row[0]):
                        return self._send_json(400, {"error": "Total budget cannot be less than consumed epsilon."})
                    db.execute("UPDATE privacy_budgets SET total_epsilon=?, updated_at=datetime('now') WHERE user_id=?", [val, tid])
                    append_audit_log(db, u["id"], None, "ADMIN_PRIVACY_BUDGET_ADJUSTED", {"outcome": "Updated", "targetUserId": tid})
                    db.commit()
                    return self._send_json(200, {"ok": True})

        return self._send_json(404, {"error": "API endpoint not found."})

    def do_DELETE(self):
        path = urlparse(self.path).path
        m = re.match(r"^/api/admin/queries/(\d+)$", path)
        if m:
            u = self._require_user(admin_only=True)
            if not u:
                return
            qid = int(m.group(1))
            with _db_lock:
                db = get_sqlite_db()
                r = db.execute("SELECT q.id, q.user_id FROM queries q INNER JOIN users u ON u.id=q.user_id WHERE q.id=? AND u.branch_id=? AND q.deleted_at IS NULL", [qid, u["branchId"]]).fetchone()
                if not r:
                    return self._send_json(404, {"error": "Query not found in your branch."})
                db.execute("UPDATE queries SET deleted_at=datetime('now'), deleted_by=?, noisy_result_json=NULL WHERE id=?", [u["id"], qid])
                db.execute("DELETE FROM query_history WHERE query_id=?", [qid])
                append_audit_log(db, u["id"], qid, "ADMIN_QUERY_HISTORY_DELETED", {"outcome": "Deleted", "targetUserId": r[1]})
                db.commit()
            return self._send_json(200, {"ok": True, "deletedId": qid})
        return self._send_json(404, {"error": "API endpoint not found."})


def _resolve_port() -> int:
    if "--port" in sys.argv:
        idx = sys.argv.index("--port")
        if idx + 1 < len(sys.argv) and sys.argv[idx + 1].isdigit():
            return int(sys.argv[idx + 1])
    return int(os.environ.get("PORT") or os.environ.get("DEFAULT_APP_PORT") or "3000")


def main():
    port = _resolve_port()
    try:
        import fastapi  # noqa: F401
        import uvicorn
        import duckdb  # noqa: F401

        sys.path.insert(0, os.path.dirname(__file__))
        uvicorn.run("app:app", host="0.0.0.0", port=port, reload=False)
        return
    except ImportError:
        pass

    get_sqlite_db()
    httpd = ThreadingHTTPServer(("0.0.0.0", port), LeakLockPythonHandler)
    print(f"Leak Lock Python server listening on http://0.0.0.0:{port}", flush=True)
    httpd.serve_forever()


if __name__ == "__main__":
    main()
