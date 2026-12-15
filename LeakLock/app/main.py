from contextlib import asynccontextmanager
import os
from pathlib import Path
from dotenv import load_dotenv
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

load_dotenv()

from sqlalchemy import inspect, text  # noqa: E402
from app.database import Base, SessionLocal, engine  # noqa: E402
from app.models import Branch, PrivacyBudget, Role, User  # noqa: E402
from app.routers import admin, authentication, branches, database_manager, leakage, queries, reports  # noqa: E402
from app.security import hash_password  # noqa: E402
from app.services.branch_database import provision_branch_mysql_database  # noqa: E402

STATIC_DIR = Path(__file__).resolve().parent.parent / "static"


def _ensure_governance_columns():
    insp = inspect(engine)
    is_sqlite = str(engine.url).startswith("sqlite")
    dt_type = "DATETIME"
    bool_true = "1"
    bool_false = "0"
    migrations = {
        "branches": [
            ("status", f"VARCHAR(20) NOT NULL DEFAULT 'Active'"),
            ("suspended_until", f"{dt_type} NULL"),
            ("status_reason", "TEXT NULL"),
            ("db_access_enabled", f"{'INTEGER' if is_sqlite else 'TINYINT(1)'} NOT NULL DEFAULT {bool_true}"),
            ("api_credentials_revoked", f"{'INTEGER' if is_sqlite else 'TINYINT(1)'} NOT NULL DEFAULT {bool_false}"),
            ("api_key_version", "INT NOT NULL DEFAULT 1" if not is_sqlite else "INTEGER NOT NULL DEFAULT 1"),
        ],
        "users": [
            ("account_status", "VARCHAR(20) NOT NULL DEFAULT 'Active'"),
            ("blocked_by_super_admin", f"{'INTEGER' if is_sqlite else 'TINYINT(1)'} NOT NULL DEFAULT {bool_false}"),
            ("suspended_until", f"{dt_type} NULL"),
            ("status_reason", "TEXT NULL"),
            ("deleted_at", f"{dt_type} NULL"),
            ("deleted_by", "INT NULL" if not is_sqlite else "INTEGER NULL"),
        ],
    }
    with engine.begin() as conn:
        for table, cols in migrations.items():
            if not insp.has_table(table):
                continue
            existing = {c["name"] for c in insp.get_columns(table)}
            for col_name, col_def in cols:
                if col_name not in existing:
                    conn.execute(text(f"ALTER TABLE `{table}` ADD COLUMN `{col_name}` {col_def}"))


def _bootstrap_master_defaults():
    Base.metadata.create_all(bind=engine)
    _ensure_governance_columns()
    db = SessionLocal()
    try:
        for name, desc in [
            ("Super Admin", "Central administrator managing all branches and isolated databases."),
            ("Branch Admin", "Branch administrator managing datasets, users, and leakage policies."),
            ("Branch User", "Authorized analyst executing differentially private queries."),
        ]:
            if not db.query(Role).filter(Role.name == name).first():
                db.add(Role(name=name, description=desc))
        db.commit()

        main_branch = db.query(Branch).filter(Branch.branch_code == "main").first()
        if not main_branch:
            main_branch = Branch(
                name="Main Branch",
                branch_code="main",
                db_name="leaklock_branch_1",
                db_user="ll_branch_1",
                is_active=True,
                leakage_threshold=float(os.getenv("DEFAULT_LEAKAGE_THRESHOLD", "75.0")),
            )
            db.add(main_branch)
            db.commit()
            db.refresh(main_branch)
            db_name, db_user, enc = provision_branch_mysql_database(main_branch.id, main_branch.branch_code)
            main_branch.db_name = db_name
            main_branch.db_user = db_user
            main_branch.db_credentials_enc = enc
            db.commit()
            db.add(
                PrivacyBudget(
                    branch_id=main_branch.id,
                    total_epsilon=float(os.getenv("DEFAULT_BRANCH_EPSILON", "5.0")),
                    used_epsilon=0.0,
                )
            )
            db.commit()

        super_email = os.getenv("SUPER_ADMIN_EMAIL", "").strip().lower()
        super_pass = os.getenv("SUPER_ADMIN_PASSWORD", "").strip()
        if super_email and super_pass and not db.query(User).filter(User.email == super_email).first():
            sa_role = db.query(Role).filter(Role.name == "Super Admin").first()
            if sa_role:
                db.add(
                    User(
                        full_name="Super Administrator",
                        email=super_email,
                        password_hash=hash_password(super_pass),
                        role_id=sa_role.id,
                        branch_id=main_branch.id,
                        is_active=True,
                    )
                )
                db.commit()
    finally:
        db.close()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    _bootstrap_master_defaults()
    yield


app = FastAPI(
    title="LeakLock — Multi-Branch Cumulative Information Leakage Detection & Control",
    version="1.0.0",
    lifespan=lifespan,
)

cors_origins = [o.strip() for o in os.getenv("CORS_ORIGINS", "http://localhost:8000").split(",") if o.strip()]
app.add_middleware(
    CORSMiddleware,
    allow_origins=cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(authentication.router)
app.include_router(admin.router)
app.include_router(branches.router)
app.include_router(database_manager.router)
app.include_router(queries.router)
app.include_router(leakage.router)
app.include_router(reports.router)

if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


@app.get("/health")
def health():
    return {"status": "ok", "service": "LeakLock FastAPI"}


@app.get("/")
def root():
    return FileResponse(STATIC_DIR / "login.html")
