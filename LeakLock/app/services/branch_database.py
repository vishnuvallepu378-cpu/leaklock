import csv
from datetime import datetime, timezone
import hashlib
import io
import json
import os
from pathlib import Path
import re
from typing import Any
from urllib.parse import quote_plus
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session
from app.models import Branch, BranchBackup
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


def revoke_branch_mysql_credentials(branch: Branch) -> None:
    dispose_branch_engine(branch.id)
    mysql_host = os.getenv("MYSQL_HOST", "127.0.0.1")
    mysql_port = os.getenv("MYSQL_PORT", "3306")
    root_user = os.getenv("MYSQL_ROOT_USER", "").strip()
    root_pass = os.getenv("MYSQL_ROOT_PASSWORD", "").strip()

    if not _is_sqlite_mode() and root_user and branch.db_user:
        admin_url = f"mysql+pymysql://{quote_plus(root_user)}:{quote_plus(root_pass)}@{mysql_host}:{mysql_port}/?charset=utf8mb4"
        admin_engine = create_engine(admin_url, isolation_level="AUTOCOMMIT")
        try:
            with admin_engine.connect() as conn:
                conn.execute(text("REVOKE ALL PRIVILEGES, GRANT OPTION FROM :u@'%'"), {"u": branch.db_user})
                conn.execute(text("DROP USER IF EXISTS :u@'%'"), {"u": branch.db_user})
                conn.execute(text("FLUSH PRIVILEGES"))
        except Exception:
            pass
        finally:
            admin_engine.dispose()


def get_branch_engine(branch: Branch) -> Engine:
    if branch.id in _BRANCH_ENGINES:
        return _BRANCH_ENGINES[branch.id]

    if _is_sqlite_mode():
        os.makedirs("data/branches", exist_ok=True)
        url = f"sqlite:///data/branches/{branch.db_name}.db"
        eng = create_engine(url, connect_args={"check_same_thread": False})
    else:
        if not branch.db_credentials_enc:
            raise PermissionError("Branch database credentials are revoked or unprovisioned.")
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


def backup_and_delete_branch_mysql_database(db: Session, branch: Branch, actor_user_id: int) -> dict[str, Any]:
    """
    Create and SHA-256 verify a full JSON export of all branch tables before dropping
    the isolated branch database and database user.
    """
    safe_db_name = validate_identifier(branch.db_name)
    backups_dir = Path("data/backups").resolve()
    backups_dir.mkdir(parents=True, exist_ok=True)

    code_slug = re.sub(r"[^a-z0-9_-]+", "-", branch.branch_code.lower()).strip("-") or f"branch-{branch.id}"
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    file_name = f"branch_{branch.id}_{code_slug}_{ts}.json"
    backup_file = (backups_dir / file_name).resolve()
    if backup_file.parent != backups_dir:
        raise ValueError("Resolved backup path escapes backup directory.")

    tables_payload: list[dict[str, Any]] = []
    total_rows = 0

    eng: Engine | None = None
    owns_temp_eng = False
    try:
        if _is_sqlite_mode():
            sqlite_path = Path("data/branches") / f"{safe_db_name}.db"
            if sqlite_path.exists():
                eng = get_branch_engine(branch)
        else:
            if branch.db_credentials_enc:
                eng = get_branch_engine(branch)
            else:
                mysql_host = os.getenv("MYSQL_HOST", "127.0.0.1")
                mysql_port = os.getenv("MYSQL_PORT", "3306")
                root_user = os.getenv("MYSQL_ROOT_USER", "").strip()
                root_pass = os.getenv("MYSQL_ROOT_PASSWORD", "").strip()
                if root_user:
                    url = f"mysql+pymysql://{quote_plus(root_user)}:{quote_plus(root_pass)}@{mysql_host}:{mysql_port}/{safe_db_name}?charset=utf8mb4"
                    eng = create_engine(url, pool_pre_ping=True)
                    owns_temp_eng = True

        if eng is not None:
            insp = inspect(eng)
            with eng.connect() as conn:
                for tname in sorted(insp.get_table_names()):
                    if tname.startswith("sqlite_"):
                        continue
                    cols = [{"name": c["name"], "type": str(c["type"])} for c in insp.get_columns(tname)]
                    rows = [dict(r._mapping) for r in conn.execute(text(f"SELECT * FROM `{tname}`"))]
                    total_rows += len(rows)
                    tables_payload.append({"table_name": tname, "columns": cols, "rows": rows})
    finally:
        if owns_temp_eng and eng is not None:
            eng.dispose()

    snapshot = {
        "branch": {
            "id": branch.id,
            "name": branch.name,
            "branch_code": branch.branch_code,
            "db_name": safe_db_name,
            "db_user": branch.db_user,
        },
        "exported_at": datetime.now(timezone.utc).isoformat(),
        "table_count": len(tables_payload),
        "row_count": total_rows,
        "tables": tables_payload,
    }
    raw_bytes = json.dumps(snapshot, indent=2, default=str).encode("utf-8")
    digest = hashlib.sha256(raw_bytes).hexdigest()
    backup_file.write_bytes(raw_bytes)

    verify_digest = hashlib.sha256(backup_file.read_bytes()).hexdigest()
    if verify_digest != digest:
        raise RuntimeError("Backup integrity verification failed; branch deletion aborted.")

    rel_path = f"data/backups/{file_name}"
    db.add(
        BranchBackup(
            branch_id=branch.id,
            branch_code=branch.branch_code,
            db_name=safe_db_name,
            backup_path=rel_path,
            checksum_sha256=digest,
            table_count=len(tables_payload),
            row_count=total_rows,
            verified=True,
            created_by=actor_user_id,
        )
    )
    db.commit()

    dispose_branch_engine(branch.id)

    if _is_sqlite_mode():
        branches_dir = Path("data/branches").resolve()
        for suffix in (".db", ".db-wal", ".db-shm"):
            target = (branches_dir / f"{safe_db_name}{suffix}").resolve()
            if target.parent == branches_dir and target.exists():
                target.unlink()
    else:
        mysql_host = os.getenv("MYSQL_HOST", "127.0.0.1")
        mysql_port = os.getenv("MYSQL_PORT", "3306")
        root_user = os.getenv("MYSQL_ROOT_USER", "").strip()
        root_pass = os.getenv("MYSQL_ROOT_PASSWORD", "").strip()
        if root_user:
            admin_url = f"mysql+pymysql://{quote_plus(root_user)}:{quote_plus(root_pass)}@{mysql_host}:{mysql_port}/?charset=utf8mb4"
            admin_engine = create_engine(admin_url, isolation_level="AUTOCOMMIT")
            try:
                with admin_engine.connect() as conn:
                    if branch.db_user:
                        conn.execute(text("REVOKE ALL PRIVILEGES, GRANT OPTION FROM :u@'%'"), {"u": branch.db_user})
                        conn.execute(text("DROP USER IF EXISTS :u@'%'"), {"u": branch.db_user})
                    conn.execute(text(f"DROP DATABASE IF EXISTS `{safe_db_name}`"))
                    conn.execute(text("FLUSH PRIVILEGES"))
            finally:
                admin_engine.dispose()

    return {
        "backup_path": rel_path,
        "checksum_sha256": digest,
        "table_count": len(tables_payload),
        "row_count": total_rows,
        "verified": True,
    }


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
