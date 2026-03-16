import os
import hashlib
import secrets
import mimetypes
from datetime import datetime, timezone
from functools import wraps

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
from flask import request, current_app, jsonify
from flask_jwt_extended import get_jwt_identity, verify_jwt_in_request

from models import db, User, ActivityLog


# ──────────────────────────────────────────────────────────────
# ENCRYPTION
# ──────────────────────────────────────────────────────────────
class FileEncryption:
    """AES-256-CBC file encryption/decryption."""

    @staticmethod
    def generate_key():
        return os.urandom(32)

    @staticmethod
    def generate_iv():
        return os.urandom(16)

    @staticmethod
    def encrypt_file(input_path: str, output_path: str, key: bytes = None, iv: bytes = None):
        """Encrypt file with AES-256-CBC. Returns (key_hex, iv_hex)."""
        if key is None:
            key = FileEncryption.generate_key()
        if iv is None:
            iv = FileEncryption.generate_iv()

        cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
        encryptor = cipher.encryptor()

        with open(input_path, 'rb') as f_in:
            plaintext = f_in.read()

        # PKCS7 padding
        pad_len = 16 - (len(plaintext) % 16)
        plaintext += bytes([pad_len] * pad_len)

        ciphertext = encryptor.update(plaintext) + encryptor.finalize()

        with open(output_path, 'wb') as f_out:
            f_out.write(ciphertext)

        return key.hex(), iv.hex()

    @staticmethod
    def decrypt_file(input_path: str, output_path: str, key_hex: str, iv_hex: str):
        """Decrypt AES-256-CBC encrypted file."""
        key = bytes.fromhex(key_hex)
        iv = bytes.fromhex(iv_hex)

        cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
        decryptor = cipher.decryptor()

        with open(input_path, 'rb') as f_in:
            ciphertext = f_in.read()

        plaintext = decryptor.update(ciphertext) + decryptor.finalize()

        # Remove PKCS7 padding
        pad_len = plaintext[-1]
        plaintext = plaintext[:-pad_len]

        with open(output_path, 'wb') as f_out:
            f_out.write(plaintext)

    @staticmethod
    def decrypt_to_bytes(input_path: str, key_hex: str, iv_hex: str) -> bytes:
        """Decrypt file and return bytes."""
        key = bytes.fromhex(key_hex)
        iv = bytes.fromhex(iv_hex)

        cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
        decryptor = cipher.decryptor()

        with open(input_path, 'rb') as f_in:
            ciphertext = f_in.read()

        plaintext = decryptor.update(ciphertext) + decryptor.finalize()
        pad_len = plaintext[-1]
        return plaintext[:-pad_len]


# ──────────────────────────────────────────────────────────────
# FILE HELPERS
# ──────────────────────────────────────────────────────────────
def compute_checksum(filepath: str) -> str:
    """SHA-256 checksum of a file."""
    sha256 = hashlib.sha256()
    with open(filepath, 'rb') as f:
        for chunk in iter(lambda: f.read(8192), b''):
            sha256.update(chunk)
    return sha256.hexdigest()


def get_mime_type(filepath: str) -> str:
    mime, _ = mimetypes.guess_type(filepath)
    return mime or 'application/octet-stream'


def secure_filename_custom(filename: str) -> str:
    """Generate a secure unique filename."""
    ext = os.path.splitext(filename)[1].lower()
    return f"{secrets.token_hex(16)}{ext}"


def allowed_file(filename: str) -> bool:
    """Check if file extension is allowed."""
    if '.' not in filename:
        return False
    ext = filename.rsplit('.', 1)[1].lower()
    all_ext = set()
    for exts in current_app.config['ALLOWED_EXTENSIONS'].values():
        all_ext.update(exts)
    return ext in all_ext


def format_bytes(size: int) -> str:
    for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
        if size < 1024:
            return f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} TB"


# ──────────────────────────────────────────────────────────────
# ACTIVITY LOGGING
# ──────────────────────────────────────────────────────────────
def log_activity(action: str, resource_type: str = None, resource_id: str = None,
                 resource_name: str = None, details: dict = None,
                 status: str = 'success', user_id: str = None):
    try:
        if user_id is None:
            try:
                user_id = get_jwt_identity()
            except Exception:
                pass

        log = ActivityLog(
            user_id=user_id,
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            resource_name=resource_name,
            details=details,
            ip_address=request.remote_addr if request else None,
            user_agent=request.headers.get('User-Agent', '') if request else None,
            status=status,
        )
        db.session.add(log)
        db.session.commit()
    except Exception as e:
        print(f"[ActivityLog Error] {e}")


# ──────────────────────────────────────────────────────────────
# AUTH DECORATORS
# ──────────────────────────────────────────────────────────────
def jwt_required_custom(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        try:
            verify_jwt_in_request()
        except Exception as e:
            return jsonify({'error': 'Unauthorized', 'message': str(e)}), 401
        return fn(*args, **kwargs)
    return wrapper


def admin_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        try:
            verify_jwt_in_request()
            user_id = get_jwt_identity()
            user = User.query.get(user_id)
            if not user or not user.is_admin:
                return jsonify({'error': 'Admin access required'}), 403
        except Exception as e:
            return jsonify({'error': 'Unauthorized', 'message': str(e)}), 401
        return fn(*args, **kwargs)
    return wrapper


# ──────────────────────────────────────────────────────────────
# INPUT VALIDATION
# ──────────────────────────────────────────────────────────────
def validate_email(email: str) -> bool:
    import re
    pattern = r'^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$'
    return bool(re.match(pattern, email))


def validate_password(password: str) -> tuple[bool, str]:
    """Returns (is_valid, message)."""
    if len(password) < 8:
        return False, 'Password must be at least 8 characters'
    if not any(c.isupper() for c in password):
        return False, 'Password must contain at least one uppercase letter'
    if not any(c.islower() for c in password):
        return False, 'Password must contain at least one lowercase letter'
    if not any(c.isdigit() for c in password):
        return False, 'Password must contain at least one number'
    return True, 'OK'


def sanitize_input(text: str) -> str:
    """Basic XSS prevention."""
    import bleach
    return bleach.clean(text, tags=[], strip=True)