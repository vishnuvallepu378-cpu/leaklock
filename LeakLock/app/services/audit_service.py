import hashlib
import json
from typing import Any, Optional
from sqlalchemy.orm import Session
from app.models import AuditLog
from app.security import encrypt_secret


def append_audit_log(
    db: Session,
    action: str,
    details: dict[str, Any],
    branch_id: Optional[int] = None,
    user_id: Optional[int] = None,
) -> AuditLog:
    last = db.query(AuditLog).order_by(AuditLog.id.desc()).first()
    prev_hash = last.current_hash if last else ("0" * 64)

    payload_json = json.dumps(details, sort_keys=True, default=str)
    encrypted_env = encrypt_secret(payload_json)
    digest_input = f"{prev_hash}|{branch_id}|{user_id}|{action}|{payload_json}"
    current_hash = hashlib.sha256(digest_input.encode("utf-8")).hexdigest()

    entry = AuditLog(
        branch_id=branch_id,
        user_id=user_id,
        action=action,
        metadata_enc=encrypted_env,
        prev_hash=prev_hash,
        current_hash=current_hash,
    )
    db.add(entry)
    db.commit()
    db.refresh(entry)
    return entry


def verify_audit_chain(db: Session) -> dict[str, Any]:
    rows = db.query(AuditLog).order_by(AuditLog.id.asc()).all()
    prev = "0" * 64
    for row in rows:
        if row.prev_hash != prev:
            return {"valid": False, "verified_records": 0, "total_records": len(rows), "broken_id": row.id}
        prev = row.current_hash
    return {"valid": True, "verified_records": len(rows), "total_records": len(rows)}
