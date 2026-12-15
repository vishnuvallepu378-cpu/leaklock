import base64
import hashlib
import os
import secrets
from cryptography.fernet import Fernet
from passlib.context import CryptContext

pwd_context = CryptContext(schemes=["argon2", "bcrypt"], deprecated="auto")

_EPHEMERAL_FERNET_KEY = Fernet.generate_key()


def _resolve_fernet() -> Fernet:
    raw = os.getenv("FERNET_KEY", "").strip()
    if raw:
        try:
            return Fernet(raw.encode("utf-8"))
        except Exception:
            derived = base64.urlsafe_b64encode(hashlib.sha256(raw.encode("utf-8")).digest())
            return Fernet(derived)
    return Fernet(_EPHEMERAL_FERNET_KEY)


def hash_password(password: str) -> str:
    return pwd_context.hash(password)


def verify_password(plain_password: str, password_hash: str | None) -> bool:
    if not password_hash:
        return False
    return pwd_context.verify(plain_password, password_hash)


def encrypt_secret(plaintext: str) -> str:
    return _resolve_fernet().encrypt(plaintext.encode("utf-8")).decode("utf-8")


def decrypt_secret(ciphertext: str) -> str:
    return _resolve_fernet().decrypt(ciphertext.encode("utf-8")).decode("utf-8")


def generate_db_password(length: int = 24) -> str:
    alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    return "".join(secrets.choice(alphabet) for _ in range(length))
