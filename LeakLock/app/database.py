import os
from urllib.parse import quote_plus
from sqlalchemy import create_engine
from sqlalchemy.orm import declarative_base, sessionmaker

MYSQL_HOST = os.getenv("MYSQL_HOST", "127.0.0.1")
MYSQL_PORT = os.getenv("MYSQL_PORT", "3306")
MYSQL_MASTER_DB = os.getenv("MYSQL_MASTER_DB", "leaklock_master")
MYSQL_MASTER_USER = os.getenv("MYSQL_MASTER_USER", "leaklock_app")
MYSQL_MASTER_PASSWORD = os.getenv("MYSQL_MASTER_PASSWORD", "")

DATABASE_URL = os.getenv("SQLALCHEMY_DATABASE_URL")
if not DATABASE_URL:
    user_q = quote_plus(MYSQL_MASTER_USER)
    pass_q = quote_plus(MYSQL_MASTER_PASSWORD)
    DATABASE_URL = (
        f"mysql+pymysql://{user_q}:{pass_q}@{MYSQL_HOST}:{MYSQL_PORT}/{MYSQL_MASTER_DB}"
        "?charset=utf8mb4"
    )

connect_args = {"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}

engine = create_engine(
    DATABASE_URL,
    pool_pre_ping=True,
    pool_size=10 if not DATABASE_URL.startswith("sqlite") else 5,
    max_overflow=20 if not DATABASE_URL.startswith("sqlite") else 0,
    connect_args=connect_args,
)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
