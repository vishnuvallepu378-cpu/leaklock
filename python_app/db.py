import math
import os
import random
import threading
import duckdb

import re
import time

DB_PATH = os.environ.get("LEAKLOCK_DUCKDB_PATH", os.path.join("data", "leaklock.duckdb"))
_db_lock = threading.RLock()
_conn = None
_active_db_path = DB_PATH


def get_db() -> duckdb.DuckDBPyConnection:
    global _conn, _active_db_path
    with _db_lock:
        if _conn is None:
            _active_db_path = DB_PATH
            os.makedirs(os.path.dirname(_active_db_path) or ".", exist_ok=True)
            _conn = duckdb.connect(_active_db_path)
            init_schema(_conn)
        return _conn


def reset_db_connection() -> None:
    global _conn, _active_db_path
    with _db_lock:
        if _conn is not None:
            _conn.close()
            _conn = None
        _active_db_path = os.environ.get("LEAKLOCK_DUCKDB_PATH", DB_PATH)


def get_active_db_status() -> dict:
    with _db_lock:
        conn = get_db()
        started = time.perf_counter()
        conn.execute("SELECT 1").fetchone()
        latency_ms = max(1, int((time.perf_counter() - started) * 1000))
        branch_count = int(conn.execute("SELECT COUNT(*) FROM branches WHERE deleted_at IS NULL").fetchone()[0])
        user_count = int(conn.execute("SELECT COUNT(*) FROM users").fetchone()[0])
        query_count = int(conn.execute("SELECT COUNT(*) FROM queries WHERE deleted_at IS NULL").fetchone()[0])
        size_bytes = os.path.getsize(_active_db_path) if os.path.exists(_active_db_path) else 0
        return {
            "engine": "DuckDB",
            "fileName": os.path.basename(_active_db_path),
            "connected": True,
            "latencyMs": latency_ms,
            "sizeBytes": size_bytes,
            "branchCount": branch_count,
            "userCount": user_count,
            "queryCount": query_count,
        }


def switch_active_database_file(raw_file_name: str, current_user_id: int | None = None) -> dict:
    global _conn, _active_db_path
    cleaned = os.path.basename((raw_file_name or "").strip())
    if not re.match(r"^[a-zA-Z0-9_-]{2,48}\.(duckdb|db)$", cleaned):
        raise ValueError("Database filename must be 2-48 alphanumeric/dash/underscore characters ending in .duckdb or .db.")

    with _db_lock:
        prev_conn = get_db()
        base_dir = os.path.dirname(_active_db_path) or "data"
        if base_dir == ".":
            base_dir = "data"
        os.makedirs(base_dir, exist_ok=True)
        next_path = os.path.join(base_dir, cleaned)

        carry_user = None
        carry_branch = None
        carry_budget = None
        if current_user_id:
            carry_user = prev_conn.execute(
                "SELECT id, username, full_name, email, password_hash, role_id, branch_id, is_active, COALESCE(email_verified, TRUE), COALESCE(avatar_url, '') FROM users WHERE id = ?",
                [current_user_id],
            ).fetchone()
            if carry_user:
                carry_branch = prev_conn.execute(
                    "SELECT id, name, code, server_admin_passcode_hash, server_admin_passcode_fp FROM branches WHERE id = ?",
                    [carry_user[6]],
                ).fetchone()
                carry_budget = prev_conn.execute(
                    "SELECT total_epsilon, used_epsilon, max_query_epsilon FROM privacy_budgets WHERE user_id = ?",
                    [current_user_id],
                ).fetchone()

        if _conn is not None:
            _conn.close()
        _active_db_path = next_path
        _conn = duckdb.connect(_active_db_path)
        init_schema(_conn)

        existing_users = int(_conn.execute("SELECT COUNT(*) FROM users").fetchone()[0])
        if existing_users == 0 and carry_user and carry_branch:
            _conn.execute(
                """
                INSERT INTO branches (id, name, code, server_admin_passcode_hash, server_admin_passcode_fp, db_connection_name)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT (code) DO NOTHING
                """,
                [carry_branch[0], carry_branch[1], carry_branch[2], carry_branch[3], carry_branch[4], cleaned],
            )
            _conn.execute(
                """
                INSERT INTO users (id, username, full_name, email, password_hash, role_id, branch_id, is_active, email_verified, avatar_url)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT (email) DO NOTHING
                """,
                list(carry_user),
            )
            if carry_budget:
                _conn.execute(
                    """
                    INSERT INTO privacy_budgets (user_id, total_epsilon, used_epsilon, max_query_epsilon)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT (user_id) DO NOTHING
                    """,
                    [carry_user[0], carry_budget[0], carry_budget[1], carry_budget[2]],
                )
            sessions = prev_conn.execute(
                "SELECT user_id, token_hash, remember_me, ip_address, user_agent, expires_at FROM user_sessions WHERE user_id = ? AND revoked_at IS NULL",
                [current_user_id],
            ).fetchall()
            for sess in sessions:
                _conn.execute(
                    """
                    INSERT INTO user_sessions (user_id, token_hash, remember_me, ip_address, user_agent, expires_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT (token_hash) DO NOTHING
                    """,
                    list(sess),
                )
        return get_active_db_status()


def _column_exists(conn: duckdb.DuckDBPyConnection, table: str, column: str) -> bool:
    rows = conn.execute(
        """
        SELECT COUNT(*) FROM information_schema.columns
        WHERE table_name = ? AND column_name = ?
        """,
        [table, column],
    ).fetchone()
    return bool(rows and rows[0] > 0)


def init_schema(conn: duckdb.DuckDBPyConnection) -> None:
    conn.execute("CREATE SEQUENCE IF NOT EXISTS seq_branches_id START 1")
    conn.execute("CREATE SEQUENCE IF NOT EXISTS seq_roles_id START 1")
    conn.execute("CREATE SEQUENCE IF NOT EXISTS seq_users_id START 1")
    conn.execute("CREATE SEQUENCE IF NOT EXISTS seq_budgets_id START 1")
    conn.execute("CREATE SEQUENCE IF NOT EXISTS seq_queries_id START 1")
    conn.execute("CREATE SEQUENCE IF NOT EXISTS seq_tx_id START 1")
    conn.execute("CREATE SEQUENCE IF NOT EXISTS seq_history_id START 1")
    conn.execute("CREATE SEQUENCE IF NOT EXISTS seq_sim_id START 1")
    conn.execute("CREATE SEQUENCE IF NOT EXISTS seq_alerts_id START 1")
    conn.execute("CREATE SEQUENCE IF NOT EXISTS seq_audit_id START 1")
    conn.execute("CREATE SEQUENCE IF NOT EXISTS seq_emp_id START 1")
    conn.execute("CREATE SEQUENCE IF NOT EXISTS seq_reset_id START 1")
    conn.execute("CREATE SEQUENCE IF NOT EXISTS seq_sessions_id START 1")

    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS branches (
            id INTEGER PRIMARY KEY DEFAULT nextval('seq_branches_id'),
            name VARCHAR NOT NULL,
            code VARCHAR NOT NULL UNIQUE,
            server_admin_passcode_hash VARCHAR,
            server_admin_passcode_fp VARCHAR UNIQUE,
            db_connection_name VARCHAR NOT NULL DEFAULT 'leaklock.duckdb',
            deleted_at TIMESTAMP,
            deleted_by INTEGER,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
        """
    )

    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS roles (
            id INTEGER PRIMARY KEY DEFAULT nextval('seq_roles_id'),
            name VARCHAR NOT NULL UNIQUE,
            description VARCHAR NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
        """
    )

    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY DEFAULT nextval('seq_users_id'),
            username VARCHAR NOT NULL UNIQUE,
            full_name VARCHAR NOT NULL,
            email VARCHAR NOT NULL UNIQUE,
            password_hash VARCHAR NOT NULL,
            role_id INTEGER NOT NULL,
            branch_id INTEGER NOT NULL DEFAULT 1,
            is_active BOOLEAN NOT NULL DEFAULT TRUE,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (role_id) REFERENCES roles(id),
            FOREIGN KEY (branch_id) REFERENCES branches(id)
        )
        """
    )

    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS privacy_budgets (
            id INTEGER PRIMARY KEY DEFAULT nextval('seq_budgets_id'),
            user_id INTEGER NOT NULL UNIQUE,
            total_epsilon DOUBLE NOT NULL DEFAULT 5.0,
            used_epsilon DOUBLE NOT NULL DEFAULT 0.0,
            max_query_epsilon DOUBLE NOT NULL DEFAULT 1.0,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
        """
    )

    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS queries (
            id INTEGER PRIMARY KEY DEFAULT nextval('seq_queries_id'),
            user_id INTEGER NOT NULL,
            dataset_name VARCHAR NOT NULL,
            query_text VARCHAR NOT NULL,
            normalized_signature VARCHAR NOT NULL,
            operation_type VARCHAR NOT NULL,
            target_attribute VARCHAR NOT NULL,
            filter_predicate VARCHAR NOT NULL,
            cohort_size INTEGER NOT NULL DEFAULT 0,
            status VARCHAR NOT NULL,
            block_reason VARCHAR,
            similarity_score DOUBLE NOT NULL DEFAULT 0.0,
            risk_score DOUBLE NOT NULL DEFAULT 0.0,
            risk_level VARCHAR NOT NULL DEFAULT 'Low',
            epsilon_cost DOUBLE NOT NULL DEFAULT 0.0,
            noisy_result_json VARCHAR,
            recommended_action VARCHAR,
            deleted_at TIMESTAMP,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
        """
    )

    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS privacy_budget_transactions (
            id INTEGER PRIMARY KEY DEFAULT nextval('seq_tx_id'),
            user_id INTEGER NOT NULL,
            query_id INTEGER,
            epsilon_delta DOUBLE NOT NULL,
            balance_before DOUBLE NOT NULL,
            balance_after DOUBLE NOT NULL,
            reason VARCHAR NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
        """
    )

    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS query_history (
            id INTEGER PRIMARY KEY DEFAULT nextval('seq_history_id'),
            query_id INTEGER NOT NULL,
            user_id INTEGER NOT NULL,
            event_type VARCHAR NOT NULL,
            execution_ms INTEGER NOT NULL DEFAULT 0,
            details VARCHAR,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
        """
    )

    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS query_similarity (
            id INTEGER PRIMARY KEY DEFAULT nextval('seq_sim_id'),
            user_id INTEGER NOT NULL,
            query_id INTEGER NOT NULL,
            compared_query_id INTEGER NOT NULL,
            lexical_similarity DOUBLE NOT NULL,
            structural_similarity DOUBLE NOT NULL,
            subset_overlap_score DOUBLE NOT NULL,
            composite_similarity DOUBLE NOT NULL,
            differencing_attack_flag BOOLEAN NOT NULL DEFAULT FALSE,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
        """
    )

    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS leakage_alerts (
            id INTEGER PRIMARY KEY DEFAULT nextval('seq_alerts_id'),
            user_id INTEGER NOT NULL,
            query_id INTEGER,
            alert_type VARCHAR NOT NULL,
            severity VARCHAR NOT NULL,
            description VARCHAR NOT NULL,
            recommended_action VARCHAR NOT NULL,
            is_read BOOLEAN NOT NULL DEFAULT FALSE,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
        """
    )

    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY DEFAULT nextval('seq_audit_id'),
            user_id INTEGER,
            query_id INTEGER,
            action VARCHAR NOT NULL,
            payload_json VARCHAR NOT NULL,
            timestamp VARCHAR NOT NULL,
            previous_hash VARCHAR NOT NULL,
            current_hash VARCHAR NOT NULL
        )
        """
    )

    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS protected_employees (
            id INTEGER PRIMARY KEY DEFAULT nextval('seq_emp_id'),
            department VARCHAR NOT NULL,
            gender VARCHAR NOT NULL,
            role_level VARCHAR NOT NULL,
            age_bracket VARCHAR NOT NULL,
            tenure_years INTEGER NOT NULL,
            salary DOUBLE NOT NULL,
            bonus DOUBLE NOT NULL,
            performance_score DOUBLE NOT NULL
        )
        """
    )

    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS system_settings (
            setting_key VARCHAR PRIMARY KEY,
            setting_value VARCHAR NOT NULL,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
        """
    )

    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS passcode_reset_requests (
            id INTEGER PRIMARY KEY DEFAULT nextval('seq_reset_id'),
            user_id INTEGER NOT NULL,
            reason VARCHAR,
            status VARCHAR NOT NULL DEFAULT 'Pending',
            resolved_by INTEGER,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            resolved_at TIMESTAMP
        )
        """
    )

    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS user_sessions (
            id INTEGER PRIMARY KEY DEFAULT nextval('seq_sessions_id'),
            user_id INTEGER NOT NULL,
            token_hash VARCHAR NOT NULL UNIQUE,
            remember_me BOOLEAN NOT NULL DEFAULT FALSE,
            ip_address VARCHAR,
            user_agent VARCHAR,
            expires_at VARCHAR NOT NULL,
            revoked_at TIMESTAMP,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
        """
    )

    # Safe schema migrations for pre-existing DuckDB tables
    for tbl in (
        "queries",
        "privacy_budgets",
        "privacy_budget_transactions",
        "query_history",
        "query_similarity",
        "leakage_alerts",
    ):
        if not _column_exists(conn, tbl, "user_id"):
            conn.execute(f"ALTER TABLE {tbl} ADD COLUMN user_id INTEGER")

    if not _column_exists(conn, "users", "branch_id"):
        conn.execute("ALTER TABLE users ADD COLUMN branch_id INTEGER DEFAULT 1")
        conn.execute("UPDATE users SET branch_id = 1 WHERE branch_id IS NULL")

    if not _column_exists(conn, "users", "username"):
        conn.execute("ALTER TABLE users ADD COLUMN username VARCHAR")
        conn.execute(
            "UPDATE users SET username = LOWER(SPLIT_PART(email, '@', 1)) || '_' || CAST(id AS VARCHAR) WHERE username IS NULL"
        )
        conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_users_username ON users(username)")

    if not _column_exists(conn, "users", "avatar_url"):
        conn.execute("ALTER TABLE users ADD COLUMN avatar_url VARCHAR DEFAULT ''")
    if not _column_exists(conn, "users", "email_verified"):
        conn.execute("ALTER TABLE users ADD COLUMN email_verified BOOLEAN DEFAULT TRUE")
    if not _column_exists(conn, "users", "verification_token"):
        conn.execute("ALTER TABLE users ADD COLUMN verification_token VARCHAR")
    if not _column_exists(conn, "queries", "deleted_by"):
        conn.execute("ALTER TABLE queries ADD COLUMN deleted_by INTEGER")
    if not _column_exists(conn, "branches", "deleted_at"):
        conn.execute("ALTER TABLE branches ADD COLUMN deleted_at TIMESTAMP")
    if not _column_exists(conn, "branches", "deleted_by"):
        conn.execute("ALTER TABLE branches ADD COLUMN deleted_by INTEGER")

    conn.execute(
        "INSERT INTO branches (id, name, code) VALUES (1, 'Main Branch', 'main') ON CONFLICT (code) DO NOTHING"
    )
    conn.execute(
        "INSERT INTO roles (name, description) VALUES ('Admin', 'System administrator') ON CONFLICT (name) DO NOTHING"
    )
    conn.execute(
        "INSERT INTO roles (name, description) VALUES ('User', 'Privacy analyst') ON CONFLICT (name) DO NOTHING"
    )

    emp_count = conn.execute("SELECT COUNT(*) FROM protected_employees").fetchone()[0]
    if emp_count == 0:
        _seed_employees(conn)


def _seed_employees(conn: duckdb.DuckDBPyConnection) -> None:
    rng = random.Random(42)
    departments = ["Department A", "Department B", "Department C", "Department D"]
    genders = ["Female", "Male"]
    roles = [("Associate", 48000), ("Senior", 88000), ("Manager", 142000), ("Director", 235000)]
    ages = ["25-34", "35-44", "45-54", "55+"]

    rows = []
    for i in range(180):
        dept = departments[i % 4]
        gender = genders[i % 2]
        role_name, base_sal = roles[min(3, int(math.floor((i % 20) / 5)))]
        age = ages[i % 4]
        tenure = max(1, min(28, (i % 14) + 1))
        salary = round(base_sal + rng.uniform(-6000, 14000) + tenure * 1200, 2)
        bonus = round(salary * rng.uniform(0.08, 0.22), 2)
        perf = round(min(5.0, max(2.2, 3.2 + rng.uniform(-0.8, 1.5))), 2)
        rows.append((dept, gender, role_name, age, tenure, salary, bonus, perf))

    conn.executemany(
        """
        INSERT INTO protected_employees
        (department, gender, role_level, age_bracket, tenure_years, salary, bonus, performance_score)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        rows,
    )
