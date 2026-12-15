import csv
import io
import json
import os
import re
from typing import Any
from urllib.parse import quote_plus
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.engine import Engine
from app.models import Branch
from app.security import decrypt_secret, encrypt_secret, generate_db_password

SAFE_IDENT_RE = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_]{0,47}$")
ALLOWED_TYPES = {"TEXT": "VARCHAR(255)", "INTEGER": "INT", "REAL": "DOUBLE"}

_BRANCH_ENGINES: dict[int, Engine] = {}


def _is_sqlite_mode() -> bool:
    return os.getenv("SQLALCHEMY_DATABASE_URL", "").startswith("sqlite")


def validate_identifier(name: str) -> str:
    cleaned = name.strip().lower()
    if not SAFE_IDENT_RE.match(cleaned) or cleaned.startswith("sqlite_"):
        raise ValueError(f"Invalid SQL identifier: {name}")
    return cleaned


def provision_branch_mysql_database(branch_id: int, branch_code: str) -> tuple[str, str, str]:
    """
    Create physical MySQL database leaklock_branch_<id> and least-privilege branch user
    using backend-only administrative credentials. Never returns raw passwords to clients.
    """
    db_name = f"leaklock_branch_{branch_id}"
    db_user = f"ll_branch_{branch_id}"
    db_password = generate_db_password(24)

    mysql_host = os.getenv("MYSQL_HOST", "127.0.0.1")
    mysql_port = os.getenv("MYSQL_PORT", "3306")
    root_user = os.getenv("MYSQL_ROOT_USER", "").strip()
    root_pass = os.getenv("MYSQL_ROOT_PASSWORD", "").strip()

    if not _is_sqlite_mode() and root_user:
        admin_url = f"mysql+pymysql://{quote_plus(root_user)}:{quote_plus(root_pass)}@{mysql_host}:{mysql_port}/?charset=utf8mb4"
        admin_engine = create_engine(admin_url, isolation_level="AUTOCOMMIT")
        try:
            with admin_engine.connect() as conn:
                conn.execute(text(f"CREATE DATABASE IF NOT EXISTS `{db_name}` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci"))
                conn.execute(text("CREATE USER IF NOT EXISTS :u@'%' IDENTIFIED BY :p"), {"u": db_user, "p": db_password})
                conn.execute(
                    text(f"GRANT SELECT, INSERT, CREATE ON `{db_name}`.* TO :u@'%'"),
                    {"u": db_user},
                )
                conn.execute(text("FLUSH PRIVILEGES"))
        finally:
            admin_engine.dispose()

    encrypted_creds = encrypt_secret(
        json.dumps({"host": mysql_host, "port": mysql_port, "db_name": db_name, "db_user": db_user, "db_password": db_password})
    )
    return db_name, db_user, encrypted_creds


def get_branch_engine(branch: Branch) -> Engine:
    if branch.id in _BRANCH_ENGINES:
        return _BRANCH_ENGINES[branch.id]

    if _is_sqlite_mode():
        os.makedirs("data/branches", exist_ok=True)
        url = f"sqlite:///data/branches/{branch.db_name}.db"
        eng = create_engine(url, connect_args={"check_same_thread": False})
    else:
        creds = json.loads(decrypt_secret(branch.db_credentials_enc))
        url = (
            f"mysql+pymysql://{quote_plus(creds['db_user'])}:{quote_plus(creds['db_password'])}"
            f"@{creds['host']}:{creds['port']}/{creds['db_name']}?charset=utf8mb4"
        )
        eng = create_engine(url, pool_pre_ping=True, pool_size=5, max_overflow=10)

    _BRANCH_ENGINES[branch.id] = eng
    return eng


def dispose_branch_engine(branch_id: int) -> None:
    eng = _BRANCH_ENGINES.pop(branch_id, None)
    if eng:
        eng.dispose()


def list_branch_tables(branch: Branch) -> list[dict[str, Any]]:
    eng = get_branch_engine(branch)
    insp = inspect(eng)
    tables = []
    with eng.connect() as conn:
        for table_name in sorted(insp.get_table_names()):
            if table_name.startswith("sqlite_"):
                continue
            cols = [{"name": c["name"], "type": str(c["type"])} for c in insp.get_columns(table_name)]
            cnt = conn.execute(text(f"SELECT COUNT(*) FROM `{table_name}`")).scalar() or 0
            tables.append({"table_name": table_name, "row_count": int(cnt), "columns": cols})
    return tables


def create_branch_table(branch: Branch, table_name: str, columns: list[dict[str, str]]) -> None:
    safe_table = validate_identifier(table_name)
    eng = get_branch_engine(branch)
    insp = inspect(eng)
    if safe_table in insp.get_table_names():
        raise ValueError(f"Table '{safe_table}' already exists in branch database.")

    col_defs = []
    for col in columns:
        cname = validate_identifier(col["name"])
        ctype = ALLOWED_TYPES.get(col.get("type", "TEXT").upper())
        if not ctype:
            raise ValueError(f"Unsupported column type: {col.get('type')}")
        col_defs.append(f"`{cname}` {ctype}")

    pk_sql = "id INTEGER PRIMARY KEY AUTOINCREMENT" if _is_sqlite_mode() else "id INT AUTO_INCREMENT PRIMARY KEY"
    ddl = f"CREATE TABLE `{safe_table}` ({pk_sql}, {', '.join(col_defs)})"
    with eng.begin() as conn:
        conn.execute(text(ddl))


def import_csv_into_branch(branch: Branch, table_name: str, csv_content: str) -> dict[str, Any]:
    safe_table = validate_identifier(table_name)
    reader = csv.reader(io.StringIO(csv_content.strip()))
    rows = [r for r in reader if r]
    if len(rows) < 2:
        raise ValueError("CSV must contain headers and at least one data row.")
    headers = [validate_identifier(re.sub(r"[^a-zA-Z0-9_]+", "_", h.strip()) or f"col_{i}") for i, h in enumerate(rows[0])]
    data_rows = rows[1:]

    col_defs = []
    for idx, h in enumerate(headers):
        vals = [r[idx].strip() for r in data_rows if idx < len(r) and r[idx].strip() != ""]
        is_int = all(re.match(r"^-?\d+$", v) for v in vals) if vals else False
        is_real = all(re.match(r"^-?\d+(\.\d+)?$", v) for v in vals) if vals else False
        col_defs.append({"name": h, "type": "INTEGER" if is_int else ("REAL" if is_real else "TEXT")})

    create_branch_table(branch, safe_table, col_defs)
    eng = get_branch_engine(branch)
    placeholders = ", ".join(f":c{i}" for i in range(len(headers)))
    col_list = ", ".join(f"`{h}`" for h in headers)
    insert_sql = text(f"INSERT INTO `{safe_table}` ({col_list}) VALUES ({placeholders})")

    with eng.begin() as conn:
        for r in data_rows:
            params = {}
            for i, cdef in enumerate(col_defs):
                raw = r[i].strip() if i < len(r) else ""
                if raw == "":
                    params[f"c{i}"] = None
                elif cdef["type"] == "INTEGER":
                    params[f"c{i}"] = int(raw)
                elif cdef["type"] == "REAL":
                    params[f"c{i}"] = float(raw)
                else:
                    params[f"c{i}"] = raw
            conn.execute(insert_sql, params)

    return {"table_name": safe_table, "row_count": len(data_rows), "columns": col_defs}


def fetch_table_records(branch: Branch, table_name: str, search: str = "", page: int = 1, page_size: int = 15) -> dict[str, Any]:
    safe_table = validate_identifier(table_name)
    eng = get_branch_engine(branch)
    insp = inspect(eng)
    if safe_table not in insp.get_table_names():
        raise KeyError(f"Table '{safe_table}' not found in branch database.")

    cols = [c["name"] for c in insp.get_columns(safe_table)]
    offset = (max(1, page) - 1) * min(50, max(5, page_size))
    limit = min(50, max(5, page_size))

    where_sql = ""
    params: dict[str, Any] = {"limit": limit, "offset": offset}
    if search.strip():
        clauses = [f"CAST(`{c}` AS CHAR) LIKE :q" if not _is_sqlite_mode() else f"CAST(`{c}` AS TEXT) LIKE :q" for c in cols]
        where_sql = "WHERE (" + " OR ".join(clauses) + ")"
        params["q"] = f"%{search.strip()}%"

    with eng.connect() as conn:
        total = conn.execute(text(f"SELECT COUNT(*) FROM `{safe_table}` {where_sql}"), params).scalar() or 0
        res = conn.execute(
            text(f"SELECT * FROM `{safe_table}` {where_sql} ORDER BY id DESC LIMIT :limit OFFSET :offset"),
            params,
        )
        rows = [dict(r._mapping) for r in res]

    return {"table_name": safe_table, "total": int(total), "page": page, "page_size": limit, "columns": cols, "rows": rows}
