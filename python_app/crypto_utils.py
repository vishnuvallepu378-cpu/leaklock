import hashlib
import hmac
import json
import os
import secrets


def _get_audit_key() -> bytes:
    configured = (os.environ.get("AUDIT_ENCRYPTION_KEY") or "").strip()
    if configured:
        return hashlib.sha256(configured.encode("utf-8")).digest()
    if not hasattr(_get_audit_key, "_ephemeral"):
        _get_audit_key._ephemeral = secrets.token_bytes(32)
    return _get_audit_key._ephemeral


def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    derived = hashlib.scrypt(password.encode("utf-8"), salt=salt.encode("utf-8"), n=16384, r=8, p=1, dklen=64)
    return f"scrypt${salt}${derived.hex()}"


def verify_password(password: str, stored_hash: str | None) -> bool:
    if not stored_hash or not isinstance(password, str):
        return False
    if stored_hash.startswith("scrypt$"):
        parts = stored_hash.split("$")
        if len(parts) != 3:
            return False
        _, salt, hex_digest = parts
        try:
            derived = hashlib.scrypt(password.encode("utf-8"), salt=salt.encode("utf-8"), n=16384, r=8, p=1, dklen=64)
            stored_buf = bytes.fromhex(hex_digest)
            return len(derived) == len(stored_buf) and hmac.compare_digest(derived, stored_buf)
        except Exception:
            return False
    try:
        from werkzeug.security import check_password_hash

        return check_password_hash(stored_hash, password)
    except Exception:
        return False


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def hmac_sha256_hex(secret_salt: str, text: str) -> str:
    return hmac.new(secret_salt.encode("utf-8"), text.encode("utf-8"), hashlib.sha256).hexdigest()


def generate_random_token(byte_length: int = 32) -> str:
    return secrets.token_hex(byte_length)


def encrypt_audit_payload(payload: dict) -> str:
    plaintext = json.dumps(payload, sort_keys=True).encode("utf-8")
    key = _get_audit_key()
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        iv = secrets.token_bytes(12)
        ct_and_tag = AESGCM(key).encrypt(iv, plaintext, None)
        ct, tag = ct_and_tag[:-16], ct_and_tag[-16:]
        return f"aes256gcm${iv.hex()}${tag.hex()}${ct.hex()}"
    except ImportError:
        mac = hmac.new(key, plaintext, hashlib.sha256).hexdigest()
        return f"hmacsha256${mac}${plaintext.hex()}"


def decrypt_audit_payload(envelope: str) -> dict | None:
    key = _get_audit_key()
    if envelope.startswith("aes256gcm$"):
        parts = envelope.split("$")
        if len(parts) != 4:
            return None
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM

            _, iv_hex, tag_hex, data_hex = parts
            raw = AESGCM(key).decrypt(
                bytes.fromhex(iv_hex),
                bytes.fromhex(data_hex) + bytes.fromhex(tag_hex),
                None,
            )
            return json.loads(raw.decode("utf-8"))
        except Exception:
            return None
    if envelope.startswith("hmacsha256$"):
        parts = envelope.split("$")
        if len(parts) != 3:
            return None
        try:
            _, mac_hex, data_hex = parts
            raw = bytes.fromhex(data_hex)
            expected = hmac.new(key, raw, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(mac_hex, expected):
                return None
            return json.loads(raw.decode("utf-8"))
        except Exception:
            return None
    return None
