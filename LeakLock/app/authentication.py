from datetime import datetime, timedelta, timezone
import hashlib
import os
import secrets
import jwt
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session
from app.database import get_db
from app.models import Branch, User, UserSession

JWT_SECRET_KEY = os.getenv("JWT_SECRET_KEY", "").strip() or secrets.token_urlsafe(48)
JWT_ALGORITHM = "HS256"
JWT_EXPIRE_MINUTES = int(os.getenv("JWT_EXPIRE_MINUTES", "720"))
REFRESH_EXPIRE_DAYS = int(os.getenv("REFRESH_EXPIRE_DAYS", "14"))

bearer_scheme = HTTPBearer(auto_error=False)
REVOKED_TOKENS: set[str] = set()


def to_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def hash_refresh_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def create_access_token(user: User, role_name: str, branch: Branch, jti: str | None = None) -> tuple[str, str]:
    token_jti = jti or secrets.token_hex(16)
    now = datetime.now(timezone.utc)
    exp = now + timedelta(minutes=JWT_EXPIRE_MINUTES)
    payload = {
        "sub": str(user.id),
        "email": user.email,
        "role": role_name,
        "branch_id": branch.id,
        "branch_code": branch.branch_code,
        "jti": token_jti,
        "iat": int(now.timestamp()),
        "exp": int(exp.timestamp()),
    }
    token = jwt.encode(payload, JWT_SECRET_KEY, algorithm=JWT_ALGORITHM)
    return token, exp.isoformat()


def create_session_tokens(
    db: Session,
    user: User,
    role_name: str,
    branch: Branch,
    ip_address: str = "unknown",
    user_agent: str = "unknown",
) -> dict[str, str]:
    jti = secrets.token_hex(16)
    now = datetime.now(timezone.utc)
    exp = now + timedelta(minutes=JWT_EXPIRE_MINUTES)
    refresh_exp = now + timedelta(days=REFRESH_EXPIRE_DAYS)
    raw_refresh = secrets.token_urlsafe(48)

    token, expires_at = create_access_token(user, role_name, branch, jti=jti)
    sess = UserSession(
        user_id=user.id,
        jti=jti,
        refresh_token_hash=hash_refresh_token(raw_refresh),
        ip_address=(ip_address or "unknown")[:64],
        user_agent=(user_agent or "unknown")[:255],
        expires_at=exp,
        refresh_expires_at=refresh_exp,
    )
    db.add(sess)
    db.commit()

    return {
        "access_token": token,
        "refresh_token": raw_refresh,
        "expires_at": expires_at,
        "refresh_expires_at": refresh_exp.isoformat(),
        "jti": jti,
    }


def revoke_token(token: str, db: Session | None = None) -> None:
    try:
        decoded = jwt.decode(token, JWT_SECRET_KEY, algorithms=[JWT_ALGORITHM])
        jti = decoded.get("jti")
        if jti:
            REVOKED_TOKENS.add(str(jti))
            if db is not None:
                sess = db.query(UserSession).filter(UserSession.jti == str(jti), UserSession.revoked_at.is_(None)).first()
                if sess:
                    sess.revoked_at = datetime.now(timezone.utc)
                    db.commit()
    except Exception:
        pass


def _is_main_or_super(role_name: str, branch: Branch) -> bool:
    if role_name == "Super Admin":
        return True
    return role_name in ("Admin", "Branch Admin", "Super Admin") and (
        branch.id == 1 or branch.branch_code == "main"
    )


def enforce_user_account_active(db: Session, user: User) -> None:
    if not user or user.deleted_at is not None or user.account_status == "Deleted":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Administrator or user account was removed.")

    now = datetime.now(timezone.utc)
    if user.account_status == "Suspended":
        until = to_utc(user.suspended_until)
        if until and now >= until:
            user.account_status = "Active"
            user.is_active = True
            user.blocked_by_super_admin = False
            user.suspended_until = None
            user.status_reason = None
            db.commit()
        else:
            until_txt = until.isoformat() if until else "further notice"
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Account temporarily suspended until {until_txt}.",
            )

    if not user.is_active or user.account_status == "Blocked" or user.blocked_by_super_admin:
        reason_suffix = f" ({user.status_reason})" if user.status_reason else ""
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Account is blocked by Main/Super Administrator{reason_suffix}.",
        )


def enforce_branch_active(db: Session, branch: Branch | None) -> None:
    if not branch or branch.deleted_at is not None:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Branch is archived or deleted.")

    now = datetime.now(timezone.utc)
    if branch.status == "Suspended":
        until = to_utc(branch.suspended_until)
        if until and now >= until:
            branch.status = "Active"
            branch.is_active = True
            branch.db_access_enabled = True
            branch.suspended_until = None
            branch.status_reason = None
            db.commit()
        else:
            until_txt = until.isoformat() if until else "further notice"
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Branch '{branch.name}' is temporarily suspended until {until_txt}.",
            )

    if not branch.is_active or branch.status == "Blocked":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Branch '{branch.name}' is blocked or inactive.",
        )


def get_current_user(
    request: Request,
    creds: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> dict:
    if not creds or not creds.credentials:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required.")

    try:
        payload = jwt.decode(creds.credentials, JWT_SECRET_KEY, algorithms=[JWT_ALGORITHM])
    except jwt.PyJWTError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired JWT token.")

    jti = str(payload.get("jti", ""))
    if not jti or jti in REVOKED_TOKENS:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session revoked.")

    now = datetime.now(timezone.utc)
    sess = db.query(UserSession).filter(UserSession.jti == jti).first()
    if not sess or sess.revoked_at is not None or to_utc(sess.expires_at) <= now:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session revoked or expired.")

    user = db.query(User).filter(User.id == int(payload["sub"])).first()
    enforce_user_account_active(db, user)

    home_branch = db.query(Branch).filter(Branch.id == user.branch_id, Branch.deleted_at.is_(None)).first()
    enforce_branch_active(db, home_branch)

    active_branch = home_branch
    raw_target = request.query_params.get("branch_id") or request.headers.get("x-leaklock-branch-id")
    if raw_target is not None and str(raw_target).strip() != "":
        try:
            target_id = int(str(raw_target).strip())
        except ValueError:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid target branch_id.")
        if target_id != home_branch.id:
            if not _is_main_or_super(user.role.name, home_branch):
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Cross-branch access restricted to Main Admin or Super Admin.",
                )
            target_branch = db.query(Branch).filter(Branch.id == target_id, Branch.deleted_at.is_(None)).first()
            if not target_branch:
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target branch not found.")
            active_branch = target_branch

    return {
        "user": user,
        "role": user.role.name,
        "branch": active_branch,
        "home_branch": home_branch,
        "token": creds.credentials,
        "jti": jti,
    }


def ensure_branch_db_access(ctx: dict = Depends(get_current_user), db: Session = Depends(get_db)) -> dict:
    branch = ctx["branch"]
    enforce_branch_active(db, branch)
    if not branch.db_access_enabled:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Database access is currently disabled for branch '{branch.name}'.",
        )
    if branch.api_credentials_revoked:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"API and database credentials for branch '{branch.name}' have been revoked.",
        )
    return ctx


def is_main_or_super_admin(ctx: dict) -> bool:
    return _is_main_or_super(ctx["role"], ctx.get("home_branch") or ctx["branch"])


def require_super_admin(ctx: dict = Depends(get_current_user)) -> dict:
    if not is_main_or_super_admin(ctx):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Main Admin or Super Admin privileges required.",
        )
    return ctx


def require_branch_admin(ctx: dict = Depends(get_current_user)) -> dict:
    if ctx["role"] not in ("Super Admin", "Branch Admin", "Admin"):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Branch Admin privileges required.")
    return ctx


def require_branch_admin_with_db(ctx: dict = Depends(ensure_branch_db_access)) -> dict:
    if ctx["role"] not in ("Super Admin", "Branch Admin", "Admin"):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Branch Admin privileges required.")
    return ctx
