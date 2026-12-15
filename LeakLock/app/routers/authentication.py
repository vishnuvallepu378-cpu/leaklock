from datetime import datetime, timezone
import os
import httpx
from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session
from app.authentication import (
    create_session_tokens,
    enforce_branch_active,
    enforce_user_account_active,
    get_current_user,
    hash_refresh_token,
    revoke_token,
    to_utc,
)
from app.database import get_db
from app.models import Branch, Role, User, UserSession
from app.schemas import GoogleAuthRequest, LoginRequest, RefreshTokenRequest
from app.security import verify_password
from app.services.audit_service import append_audit_log

router = APIRouter(prefix="/auth", tags=["Authentication"])


@router.post("/login")
def login(payload: LoginRequest, request: Request, db: Session = Depends(get_db)):
    email = payload.email.strip().lower()
    user = db.query(User).filter(User.email == email).first()
    if not user or not verify_password(payload.password, user.password_hash):
        append_audit_log(db, "AUTH_LOGIN_FAILED", {"email": email})
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid email or password.")

    enforce_user_account_active(db, user)
    branch = db.query(Branch).filter(Branch.id == user.branch_id, Branch.deleted_at.is_(None)).first()
    enforce_branch_active(db, branch)

    if payload.branch_code and payload.branch_code.strip().lower() != branch.branch_code.lower():
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Credentials do not match branch.")

    tokens = create_session_tokens(
        db,
        user,
        user.role.name,
        branch,
        ip_address=request.client.host if request.client else "unknown",
        user_agent=request.headers.get("user-agent", "unknown"),
    )
    append_audit_log(db, "USER_LOGIN", {"email": email}, branch_id=branch.id, user_id=user.id)
    return {
        "access_token": tokens["access_token"],
        "refresh_token": tokens["refresh_token"],
        "token_type": "bearer",
        "expires_at": tokens["expires_at"],
        "refresh_expires_at": tokens["refresh_expires_at"],
        "user": {
            "id": user.id,
            "full_name": user.full_name,
            "email": user.email,
            "role": user.role.name,
            "branch_id": branch.id,
            "branch_name": branch.name,
            "branch_code": branch.branch_code,
        },
    }


@router.post("/google")
async def google_login(payload: GoogleAuthRequest, request: Request, db: Session = Depends(get_db)):
    client_id = os.getenv("GOOGLE_CLIENT_ID", "").strip()
    if not client_id:
        raise HTTPException(status_code=503, detail="GOOGLE_CLIENT_ID is not configured on server.")

    async with httpx.AsyncClient(timeout=8.0) as client:
        resp = await client.get("https://oauth2.googleapis.com/tokeninfo", params={"id_token": payload.id_token})
    if resp.status_code != 200:
        raise HTTPException(status_code=401, detail="Google ID token verification failed.")

    info = resp.json()
    if info.get("aud") != client_id or str(info.get("email_verified")).lower() != "true":
        raise HTTPException(status_code=401, detail="Google token audience or verified email check failed.")

    email = str(info["email"]).lower()
    user = db.query(User).filter((User.google_sub == info["sub"]) | (User.email == email)).first()
    if not user:
        default_role = db.query(Role).filter(Role.name == "Branch User").first()
        main_branch = db.query(Branch).filter(Branch.deleted_at.is_(None)).order_by(Branch.id.asc()).first()
        if not default_role or not main_branch:
            raise HTTPException(status_code=500, detail="Default branch or role missing.")
        user = User(
            full_name=info.get("name") or email.split("@")[0],
            email=email,
            password_hash=None,
            role_id=default_role.id,
            branch_id=main_branch.id,
            auth_provider="google",
            google_sub=info["sub"],
            is_active=True,
            account_status="Active",
        )
        db.add(user)
        db.commit()
        db.refresh(user)

    enforce_user_account_active(db, user)
    branch = db.query(Branch).filter(Branch.id == user.branch_id, Branch.deleted_at.is_(None)).first()
    enforce_branch_active(db, branch)

    tokens = create_session_tokens(
        db,
        user,
        user.role.name,
        branch,
        ip_address=request.client.host if request.client else "unknown",
        user_agent=request.headers.get("user-agent", "unknown"),
    )
    append_audit_log(db, "GOOGLE_OAUTH_LOGIN", {"email": email}, branch_id=branch.id, user_id=user.id)
    return {
        "access_token": tokens["access_token"],
        "refresh_token": tokens["refresh_token"],
        "token_type": "bearer",
        "expires_at": tokens["expires_at"],
        "refresh_expires_at": tokens["refresh_expires_at"],
        "user": {
            "id": user.id,
            "full_name": user.full_name,
            "email": user.email,
            "role": user.role.name,
            "branch_id": branch.id,
            "branch_name": branch.name,
            "branch_code": branch.branch_code,
        },
    }


@router.post("/refresh")
def refresh_session(payload: RefreshTokenRequest, request: Request, db: Session = Depends(get_db)):
    token_hash = hash_refresh_token(payload.refresh_token.strip())
    sess = db.query(UserSession).filter(UserSession.refresh_token_hash == token_hash).first()
    now = datetime.now(timezone.utc)
    if not sess or sess.revoked_at is not None or to_utc(sess.refresh_expires_at) <= now:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Refresh token is invalid, expired, or revoked.")

    user = db.query(User).filter(User.id == sess.user_id).first()
    enforce_user_account_active(db, user)
    branch = db.query(Branch).filter(Branch.id == user.branch_id, Branch.deleted_at.is_(None)).first()
    enforce_branch_active(db, branch)

    sess.revoked_at = now
    db.commit()

    tokens = create_session_tokens(
        db,
        user,
        user.role.name,
        branch,
        ip_address=request.client.host if request.client else "unknown",
        user_agent=request.headers.get("user-agent", "unknown"),
    )
    return {
        "access_token": tokens["access_token"],
        "refresh_token": tokens["refresh_token"],
        "token_type": "bearer",
        "expires_at": tokens["expires_at"],
        "refresh_expires_at": tokens["refresh_expires_at"],
    }


@router.post("/logout")
def logout(ctx: dict = Depends(get_current_user), db: Session = Depends(get_db)):
    revoke_token(ctx["token"], db=db)
    append_audit_log(db, "USER_LOGOUT", {"email": ctx["user"].email}, branch_id=ctx["branch"].id, user_id=ctx["user"].id)
    return {"ok": True, "message": "Signed out cleanly."}


@router.get("/me")
def me(ctx: dict = Depends(get_current_user)):
    u = ctx["user"]
    b = ctx["branch"]
    return {
        "id": u.id,
        "full_name": u.full_name,
        "email": u.email,
        "role": ctx["role"],
        "account_status": u.account_status,
        "branch_id": b.id,
        "branch_name": b.name,
        "branch_code": b.branch_code,
        "is_active": u.is_active,
    }
