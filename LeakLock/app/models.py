from datetime import datetime, timezone
from sqlalchemy import Boolean, Column, DateTime, Float, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import relationship
from app.database import Base


def utcnow():
    return datetime.now(timezone.utc)


class Role(Base):
    __tablename__ = "roles"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(40), unique=True, nullable=False)
    description = Column(String(255), nullable=False)


class Branch(Base):
    __tablename__ = "branches"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(100), nullable=False)
    branch_code = Column(String(40), unique=True, nullable=False, index=True)
    db_name = Column(String(80), unique=True, nullable=False)
    db_user = Column(String(80), nullable=False)
    db_credentials_enc = Column(Text, nullable=True)
    is_active = Column(Boolean, nullable=False, default=True)
    status = Column(String(20), nullable=False, default="Active")
    suspended_until = Column(DateTime, nullable=True)
    status_reason = Column(Text, nullable=True)
    db_access_enabled = Column(Boolean, nullable=False, default=True)
    api_credentials_revoked = Column(Boolean, nullable=False, default=False)
    api_key_version = Column(Integer, nullable=False, default=1)
    leakage_threshold = Column(Float, nullable=False, default=75.0)
    deleted_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, nullable=False, default=utcnow)
    updated_at = Column(DateTime, nullable=False, default=utcnow, onupdate=utcnow)

    users = relationship("User", back_populates="branch")


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    full_name = Column(String(120), nullable=False)
    email = Column(String(160), unique=True, nullable=False, index=True)
    password_hash = Column(String(255), nullable=True)
    role_id = Column(Integer, ForeignKey("roles.id"), nullable=False)
    branch_id = Column(Integer, ForeignKey("branches.id"), nullable=False)
    auth_provider = Column(String(30), nullable=False, default="local")
    google_sub = Column(String(120), unique=True, nullable=True)
    is_active = Column(Boolean, nullable=False, default=True)
    account_status = Column(String(20), nullable=False, default="Active")
    blocked_by_super_admin = Column(Boolean, nullable=False, default=False)
    suspended_until = Column(DateTime, nullable=True)
    status_reason = Column(Text, nullable=True)
    deleted_at = Column(DateTime, nullable=True)
    deleted_by = Column(Integer, nullable=True)
    created_at = Column(DateTime, nullable=False, default=utcnow)

    role = relationship("Role")
    branch = relationship("Branch", back_populates="users")


class UserSession(Base):
    __tablename__ = "user_sessions"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    jti = Column(String(64), unique=True, nullable=False, index=True)
    refresh_token_hash = Column(String(128), unique=True, nullable=False, index=True)
    ip_address = Column(String(64), nullable=False, default="unknown")
    user_agent = Column(String(255), nullable=False, default="unknown")
    expires_at = Column(DateTime, nullable=False)
    refresh_expires_at = Column(DateTime, nullable=False)
    revoked_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, nullable=False, default=utcnow)


class BranchBackup(Base):
    __tablename__ = "branch_backups"

    id = Column(Integer, primary_key=True, index=True)
    branch_id = Column(Integer, nullable=False, index=True)
    branch_code = Column(String(40), nullable=False)
    db_name = Column(String(80), nullable=False)
    backup_path = Column(String(255), nullable=False)
    checksum_sha256 = Column(String(64), nullable=False)
    table_count = Column(Integer, nullable=False, default=0)
    row_count = Column(Integer, nullable=False, default=0)
    verified = Column(Boolean, nullable=False, default=True)
    created_by = Column(Integer, nullable=True)
    created_at = Column(DateTime, nullable=False, default=utcnow)


class PrivacyBudget(Base):
    __tablename__ = "privacy_budgets"

    id = Column(Integer, primary_key=True, index=True)
    branch_id = Column(Integer, ForeignKey("branches.id"), unique=True, nullable=False)
    total_epsilon = Column(Float, nullable=False, default=5.0)
    used_epsilon = Column(Float, nullable=False, default=0.0)
    updated_at = Column(DateTime, nullable=False, default=utcnow, onupdate=utcnow)


class BranchDataset(Base):
    __tablename__ = "branch_datasets"
    __table_args__ = (UniqueConstraint("branch_id", "table_name", name="uq_branch_table"),)

    id = Column(Integer, primary_key=True, index=True)
    branch_id = Column(Integer, ForeignKey("branches.id"), nullable=False)
    table_name = Column(String(64), nullable=False)
    display_name = Column(String(120), nullable=False)
    row_count = Column(Integer, nullable=False, default=0)
    columns_json = Column(Text, nullable=False)
    uploaded_by = Column(Integer, nullable=True)
    created_at = Column(DateTime, nullable=False, default=utcnow)


class QueryLog(Base):
    __tablename__ = "query_logs"

    id = Column(Integer, primary_key=True, index=True)
    branch_id = Column(Integer, ForeignKey("branches.id"), nullable=False, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    dataset_name = Column(String(64), nullable=False)
    query_text = Column(String(512), nullable=False)
    normalized_signature = Column(String(255), nullable=False)
    operation_type = Column(String(20), nullable=False)
    target_attribute = Column(String(64), nullable=False)
    filter_json = Column(Text, nullable=False, default="{}")
    cohort_size = Column(Integer, nullable=False, default=0)
    status = Column(String(20), nullable=False)
    block_reason = Column(Text, nullable=True)
    similarity_score = Column(Float, nullable=False, default=0.0)
    risk_score = Column(Float, nullable=False, default=0.0)
    epsilon_cost = Column(Float, nullable=False, default=0.0)
    dp_result_json = Column(Text, nullable=True)
    execution_ms = Column(Integer, nullable=False, default=1)
    created_at = Column(DateTime, nullable=False, default=utcnow)


class LeakageAlert(Base):
    __tablename__ = "leakage_alerts"

    id = Column(Integer, primary_key=True, index=True)
    branch_id = Column(Integer, ForeignKey("branches.id"), nullable=False, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    query_id = Column(Integer, nullable=True)
    alert_type = Column(String(60), nullable=False)
    severity = Column(String(20), nullable=False)
    description = Column(Text, nullable=False)
    created_at = Column(DateTime, nullable=False, default=utcnow)


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    branch_id = Column(Integer, nullable=True)
    user_id = Column(Integer, nullable=True)
    action = Column(String(80), nullable=False)
    metadata_enc = Column(Text, nullable=False)
    prev_hash = Column(String(64), nullable=False)
    current_hash = Column(String(64), nullable=False)
    created_at = Column(DateTime, nullable=False, default=utcnow)
