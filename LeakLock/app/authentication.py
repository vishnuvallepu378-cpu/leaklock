from datetime import datetime, timedelta, timezone
import os
import secrets
import jwt
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session
from app.database import get_db
from app.models import Branch, User

JWT_SECRET_KEY = os.getenv("JWT_SECRET_KEY", "").strip() or secrets.token_urlsafe(48)
JWT_ALGORITHM = "HS256"
JWT_EXPIRE_MINUTES = int(os.getenv("JWT_EXPIRE_MINUTES", "720"))

bearer_scheme = HTTPBearer(auto_error=False)
REVOKED_TOKENS: set[str] = set()


def create_access_token(user: User, role_name: str, branch: Branch) -> tuple[str, str]:
    jti = secrets.token_hex(16)
    now = datetime.now(timezone.utc)
    exp = now + timedelta(minutes=JWT_EXPIRE_MINUTES)
    payload = {
        "sub": str(user.id),
        "email": user.email,
        "role": role_name,
        "branch_id": branch.id,
        "branch_code": branch.branch_code,
        "jti": jti,
        "iat": int(now.timestamp()),
        "exp": int(exp.timestamp()),
    }
    token = jwt.encode(payload, JWT_SECRET_KEY, algorithm=JWT_ALGORITHM)
    return token, exp.isoformat()


def revoke_token(token: str) -> None:
    try:
        decoded = jwt.decode(token, JWT_SECRET_KEY, algorithms=[JWT_ALGORITHM])
        jti = decoded.get("jti")
        if jti:
            REVOKED_TOKENS.add(str(jti))
    except Exception:
        pass


def _is_main_or_super(role_name: str, branch: Branch) -> bool:
    if role_name == "Super Admin":
        return True
    return role_name in ("Admin", "Branch Admin", "Super Admin") and (
        branch.id == 1 or branch.branch_code == "main"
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

    if str(payload.get("jti", "")) in REVOKED_TOKENS:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session revoked.")

    user = db.query(User).filter(User.id == int(payload["sub"])).first()
    if not user or not user.is_active:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="User account inactive.")

    home_branch = db.query(Branch).filter(Branch.id == user.branch_id, Branch.deleted_at.is_(None)).first()
    if not home_branch or not home_branch.is_active:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Branch is blocked, inactive, or archived.")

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
    }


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
