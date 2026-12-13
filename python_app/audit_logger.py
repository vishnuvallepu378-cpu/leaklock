from datetime import datetime, timezone
import hashlib
import json
import re

from crypto_utils import decrypt_audit_payload, encrypt_audit_payload


def _payload_col(db) -> str:
    try:
        cols = {str(r[1]) for r in db.execute("PRAGMA table_info(audit_logs)").fetchall()}
        if "encrypted_payload" in cols:
            return "encrypted_payload"
        if "payload_json" in cols:
            return "payload_json"
    except Exception:
        pass
    try:
        cols = {
            str(r[0])
            for r in db.execute(
                "SELECT column_name FROM information_schema.columns WHERE table_name = 'audit_logs'"
            ).fetchall()
        }
        if "encrypted_payload" in cols:
            return "encrypted_payload"
    except Exception:
        pass
    return "payload_json"


def _canonical_hash(
    prev_hash: str,
    user_id: int | None,
    query_id: int | None,
    action: str,
    payload_str: str,
    timestamp: str,
    compact: bool = True,
) -> str:
    if compact:
        canonical = json.dumps(
            [prev_hash, user_id, query_id, action, payload_str, timestamp],
            separators=(",", ":"),
        )
    else:
        canonical = json.dumps([prev_hash, user_id, query_id, action, payload_str, timestamp])
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def append_audit_log(db, user_id: int | None, query_id: int | None, action: str, details: dict) -> dict:
    col = _payload_col(db)
    latest = db.execute("SELECT current_hash FROM audit_logs ORDER BY id DESC LIMIT 1").fetchone()
    prev_hash = latest[0] if latest else ("0" * 64)
    ts = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    safe_details = dict(details or {})
    envelope = encrypt_audit_payload(safe_details)
    curr_hash = _canonical_hash(prev_hash, user_id, query_id, action, envelope, ts, compact=True)
    db.execute(
        f"""
        INSERT INTO audit_logs (user_id, query_id, action, {col}, timestamp, previous_hash, current_hash)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        [user_id, query_id, action, envelope, ts, prev_hash, curr_hash],
    )
    return {"previousHash": prev_hash, "currentHash": curr_hash, "timestamp": ts}


def verify_audit_hash_chain(db) -> dict:
    col = _payload_col(db)
    rows = db.execute(
        f"""
        SELECT id, user_id, query_id, action, {col}, timestamp, previous_hash, current_hash
        FROM audit_logs
        ORDER BY id ASC
        """
    ).fetchall()

    now_iso = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    expected_prev = "0" * 64
    verified = 0
    for row in rows:
        rid, uid, qid, action, payload_str, ts, prev_hash, curr_hash = row
        if prev_hash != expected_prev:
            msg = f"Previous hash mismatch at audit entry #{rid}."
            return {
                "valid": False,
                "totalRecords": len(rows),
                "verifiedRecords": verified,
                "brokenAtId": rid,
                "brokenLogId": rid,
                "reason": msg,
                "failureReason": msg,
                "checkedAt": now_iso,
            }
        expected_compact = _canonical_hash(prev_hash, uid, qid, action, payload_str, ts, compact=True)
        expected_spaced = _canonical_hash(prev_hash, uid, qid, action, payload_str, ts, compact=False)
        if curr_hash not in (expected_compact, expected_spaced):
            msg = f"SHA-256 payload integrity check failed at audit entry #{rid}."
            return {
                "valid": False,
                "totalRecords": len(rows),
                "verifiedRecords": verified,
                "brokenAtId": rid,
                "brokenLogId": rid,
                "reason": msg,
                "failureReason": msg,
                "checkedAt": now_iso,
            }
        expected_prev = curr_hash
        verified += 1

    return {
        "valid": True,
        "totalRecords": len(rows),
        "verifiedRecords": verified,
        "brokenAtId": None,
        "brokenLogId": None,
        "reason": "All SHA-256 audit links verified.",
        "failureReason": None,
        "checkedAt": now_iso,
    }


def get_sanitized_audit_logs(db, limit: int = 100) -> list[dict]:
    col = _payload_col(db)
    rows = db.execute(
        f"""
        SELECT a.id, a.user_id, u.email, u.full_name, a.query_id, a.action,
               a.{col}, a.timestamp, a.previous_hash, a.current_hash
        FROM audit_logs a
        LEFT JOIN users u ON u.id = a.user_id
        ORDER BY a.id DESC
        LIMIT ?
        """,
        [limit],
    ).fetchall()

    items = []
    for r in rows:
        raw_env = str(r[6] or "")
        decrypted = decrypt_audit_payload(raw_env)
        parts = raw_env.split("$")
        if len(parts) == 4:
            preview = f"{parts[0]}:{parts[1][:10]}...:{parts[3][:12]}..."
        else:
            preview = "encrypted-envelope"

        safe_summary = {}
        if isinstance(decrypted, dict):
            for k, v in decrypted.items():
                if not re.search(r"pass|secret|token|result|noisy", str(k), re.IGNORECASE):
                    safe_summary[k] = v

        items.append(
            {
                "id": r[0],
                "userId": r[1],
                "userEmail": r[2],
                "userName": r[3],
                "queryId": r[4],
                "action": r[5],
                "outcome": safe_summary.get("outcome", "Logged"),
                "timestamp": str(r[7]),
                "previousHash": r[8],
                "currentHash": r[9],
                "encryptedEnvelopePreview": preview,
                "summary": safe_summary,
            }
        )
    return items
