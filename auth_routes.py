import secrets
import pyotp
import qrcode
import io
import base64
from datetime import datetime, timezone, timedelta

from flask import Blueprint, request, jsonify, current_app
from flask_jwt_extended import (
    create_access_token, create_refresh_token,
    jwt_required, get_jwt_identity, get_jwt
)
from flask_mail import Message

from models import db, User, EmailToken, ActivityLog
from utils import (
    log_activity, validate_email, validate_password,
    sanitize_input, jwt_required_custom
)

auth_bp = Blueprint('auth', __name__, url_prefix='/api/auth')


def send_email(to: str, subject: str, body: str, html: str = None):
    """Send email via Flask-Mail."""
    try:
        from app import mail
        msg = Message(subject=subject, recipients=[to], body=body, html=html)
        mail.send(msg)
        return True
    except Exception as e:
        print(f"[Mail Error] {e}")
        return False


# ──────────────────────────────────────────────────────────────
# REGISTER
# ──────────────────────────────────────────────────────────────
@auth_bp.route('/register', methods=['POST'])
def register():
    data = request.get_json()
    if not data:
        return jsonify({'error': 'No data provided'}), 400

    username  = sanitize_input(data.get('username', '').strip())
    email     = sanitize_input(data.get('email', '').strip().lower())
    password  = data.get('password', '')

    # Validation
    if not username or not email or not password:
        return jsonify({'error': 'Username, email and password are required'}), 400

    if len(username) < 3 or len(username) > 50:
        return jsonify({'error': 'Username must be 3-50 characters'}), 400

    if not validate_email(email):
        return jsonify({'error': 'Invalid email address'}), 400

    valid, msg = validate_password(password)
    if not valid:
        return jsonify({'error': msg}), 400

    if User.query.filter_by(email=email).first():
        return jsonify({'error': 'Email already registered'}), 409

    if User.query.filter_by(username=username).first():
        return jsonify({'error': 'Username already taken'}), 409

    # ── Create user (only columns that exist in DB) ────────
    user = User(
        username=username,
        email=email,
        is_verified=False,
        is_suspended=False,
        is_admin=False,
        two_factor_enabled=False,
        storage_used=0,
        storage_quota=10737418240,
        login_attempts=0,
    )
    user.set_password(password)
    db.session.add(user)
    db.session.flush()

    # Email verification token
    token = secrets.token_urlsafe(32)
    email_token = EmailToken(
        user_id=user.id,
        token=token,
        token_type='verify',
        expires_at=datetime.now(timezone.utc) + timedelta(hours=24)
    )
    db.session.add(email_token)
    db.session.commit()

    verify_url = f"{current_app.config.get('APP_URL', 'http://127.0.0.1:5000')}/verify-email?token={token}"
    send_email(
        to=email,
        subject='Verify your SecureShare account',
        body=f'Click to verify: {verify_url}',
        html=f'''
        <h2>Welcome to SecureShare!</h2>
        <p>Click the button below to verify your email address:</p>
        <a href="{verify_url}" style="background:#6366f1;color:white;padding:12px 24px;border-radius:8px;text-decoration:none;display:inline-block;">Verify Email</a>
        <p>This link expires in 24 hours.</p>
        '''
    )

    log_activity('register', 'user', user.id, user.email, user_id=user.id)

    return jsonify({
        'message': 'Registration successful. Please check your email to verify your account.',
        'user': user.to_dict()
    }), 201


# ──────────────────────────────────────────────────────────────
# VERIFY EMAIL
# ──────────────────────────────────────────────────────────────
@auth_bp.route('/verify-email', methods=['POST'])
def verify_email():
    data = request.get_json()
    token_str = data.get('token', '')

    token = EmailToken.query.filter_by(token=token_str, token_type='verify').first()
    if not token or not token.is_valid():
        return jsonify({'error': 'Invalid or expired verification token'}), 400

    user = User.query.get(token.user_id)
    if not user:
        return jsonify({'error': 'User not found'}), 404

    user.is_verified = True
    token.used_at = datetime.now(timezone.utc)
    db.session.commit()

    log_activity('email_verified', 'user', user.id, user.email, user_id=user.id)
    return jsonify({'message': 'Email verified successfully'})


# ──────────────────────────────────────────────────────────────
# LOGIN
# ──────────────────────────────────────────────────────────────
@auth_bp.route('/login', methods=['POST'])
def login():
    data = request.get_json()
    if not data:
        return jsonify({'error': 'No data provided'}), 400

    email     = data.get('email', '').strip().lower()
    password  = data.get('password', '')
    totp_code = data.get('totp_code', '')

    user = User.query.filter_by(email=email).first()

    if not user:
        log_activity('login_failed', status='failed', details={'reason': 'user_not_found', 'email': email})
        return jsonify({'error': 'Invalid credentials'}), 401

    if user.is_suspended:
        return jsonify({'error': 'Account suspended. Contact support.'}), 403

    if user.is_locked():
        remaining = (user.locked_until - datetime.now(timezone.utc)).seconds // 60
        return jsonify({'error': f'Account locked. Try again in {remaining} minutes.'}), 429

    if not user.check_password(password):
        user.login_attempts = (user.login_attempts or 0) + 1
        max_attempts = current_app.config.get('MAX_LOGIN_ATTEMPTS', 5)
        if user.login_attempts >= max_attempts:
            lockout = current_app.config.get('LOCKOUT_DURATION', 900)
            user.locked_until = datetime.now(timezone.utc) + timedelta(seconds=lockout)
            db.session.commit()
            log_activity('account_locked', 'user', user.id, user.email, user_id=user.id, status='warning')
            return jsonify({'error': f'Too many failed attempts. Account locked for {lockout // 60} minutes.'}), 429
        db.session.commit()
        log_activity('login_failed', 'user', user.id, user.email, user_id=user.id, status='failed',
                     details={'attempts': user.login_attempts})
        return jsonify({'error': 'Invalid credentials',
                        'attempts_remaining': max_attempts - user.login_attempts}), 401

    # 2FA check
    if user.two_factor_enabled:
        if not totp_code:
            return jsonify({'error': '2FA code required', 'requires_2fa': True}), 200
        totp = pyotp.TOTP(user.two_factor_secret)
        if not totp.verify(totp_code, valid_window=1):
            return jsonify({'error': 'Invalid 2FA code'}), 401

    # ── Success ────────────────────────────────────────────
    user.login_attempts = 0
    user.locked_until   = None
    # NOTE: last_login removed — column does not exist in DB
    db.session.commit()

    access_token  = create_access_token(identity=user.id)
    refresh_token = create_refresh_token(identity=user.id)

    log_activity('login', 'user', user.id, user.email, user_id=user.id)

    return jsonify({
        'access_token':  access_token,
        'refresh_token': refresh_token,
        'user':          user.to_dict()
    })


# ──────────────────────────────────────────────────────────────
# REFRESH TOKEN
# ──────────────────────────────────────────────────────────────
@auth_bp.route('/refresh', methods=['POST'])
@jwt_required(refresh=True)
def refresh():
    user_id = get_jwt_identity()
    user = User.query.get(user_id)
    if not user or user.is_suspended:
        return jsonify({'error': 'Unauthorized'}), 401
    access_token = create_access_token(identity=user_id)
    return jsonify({'access_token': access_token})


# ──────────────────────────────────────────────────────────────
# LOGOUT
# ──────────────────────────────────────────────────────────────
@auth_bp.route('/logout', methods=['POST'])
@jwt_required_custom
def logout():
    user_id = get_jwt_identity()
    log_activity('logout', 'user', user_id, user_id=user_id)
    return jsonify({'message': 'Logged out successfully'})


# ──────────────────────────────────────────────────────────────
# ME
# ──────────────────────────────────────────────────────────────
@auth_bp.route('/me', methods=['GET'])
@jwt_required_custom
def me():
    user_id = get_jwt_identity()
    user = User.query.get(user_id)
    if not user:
        return jsonify({'error': 'User not found'}), 404
    return jsonify({'user': user.to_dict()})


# ──────────────────────────────────────────────────────────────
# FORGOT PASSWORD
# ──────────────────────────────────────────────────────────────
@auth_bp.route('/forgot-password', methods=['POST'])
def forgot_password():
    data = request.get_json()
    email = data.get('email', '').strip().lower()

    user = User.query.filter_by(email=email).first()
    # Always return success to prevent enumeration
    if user:
        token = secrets.token_urlsafe(32)
        email_token = EmailToken(
            user_id=user.id,
            token=token,
            token_type='reset',
            expires_at=datetime.now(timezone.utc) + timedelta(hours=1)
        )
        db.session.add(email_token)
        db.session.commit()

        reset_url = f"{current_app.config.get('APP_URL', 'http://127.0.0.1:5000')}/reset-password?token={token}"
        send_email(
            to=email,
            subject='Reset your SecureShare password',
            body=f'Reset link: {reset_url}',
            html=f'''
            <h2>Password Reset Request</h2>
            <p>Click below to reset your password. This link expires in 1 hour.</p>
            <a href="{reset_url}" style="background:#6366f1;color:white;padding:12px 24px;border-radius:8px;text-decoration:none;display:inline-block;">Reset Password</a>
            '''
        )

    return jsonify({'message': 'If that email is registered, a reset link has been sent.'})


# ──────────────────────────────────────────────────────────────
# RESET PASSWORD
# ──────────────────────────────────────────────────────────────
@auth_bp.route('/reset-password', methods=['POST'])
def reset_password():
    data = request.get_json()
    token_str    = data.get('token', '')
    new_password = data.get('password', '')

    valid, msg = validate_password(new_password)
    if not valid:
        return jsonify({'error': msg}), 400

    token = EmailToken.query.filter_by(token=token_str, token_type='reset').first()
    if not token or not token.is_valid():
        return jsonify({'error': 'Invalid or expired reset token'}), 400

    user = User.query.get(token.user_id)
    if not user:
        return jsonify({'error': 'User not found'}), 404

    user.set_password(new_password)
    user.login_attempts = 0
    user.locked_until   = None
    token.used_at = datetime.now(timezone.utc)
    db.session.commit()

    log_activity('password_reset', 'user', user.id, user.email, user_id=user.id)
    return jsonify({'message': 'Password reset successfully'})


# ──────────────────────────────────────────────────────────────
# 2FA SETUP
# ──────────────────────────────────────────────────────────────
@auth_bp.route('/2fa/setup', methods=['POST'])
@jwt_required_custom
def setup_2fa():
    user_id = get_jwt_identity()
    user = User.query.get(user_id)

    secret  = pyotp.random_base32()
    totp    = pyotp.TOTP(secret)
    otp_uri = totp.provisioning_uri(name=user.email, issuer_name='SecureShare')

    # Generate QR code
    qr = qrcode.QRCode(version=1, box_size=8, border=2)
    qr.add_data(otp_uri)
    qr.make(fit=True)
    img    = qr.make_image(fill_color='black', back_color='white')
    buf    = io.BytesIO()
    img.save(buf, format='PNG')
    qr_b64 = base64.b64encode(buf.getvalue()).decode()

    # Store temp secret (user must confirm before it activates)
    user.two_factor_secret = secret
    db.session.commit()

    return jsonify({
        'secret':       secret,
        'qr_code':      f'data:image/png;base64,{qr_b64}',
        'otpauth_url':  otp_uri
    })


# ──────────────────────────────────────────────────────────────
# 2FA CONFIRM
# ──────────────────────────────────────────────────────────────
@auth_bp.route('/2fa/confirm', methods=['POST'])
@jwt_required_custom
def confirm_2fa():
    user_id = get_jwt_identity()
    user    = User.query.get(user_id)
    data    = request.get_json()
    code    = data.get('code', '')

    if not user.two_factor_secret:
        return jsonify({'error': '2FA not set up'}), 400

    totp = pyotp.TOTP(user.two_factor_secret)
    if not totp.verify(code, valid_window=1):
        return jsonify({'error': 'Invalid code'}), 400

    user.two_factor_enabled = True
    db.session.commit()

    log_activity('2fa_enabled', 'user', user.id, user.email, user_id=user.id)
    return jsonify({'message': '2FA enabled successfully'})


# ──────────────────────────────────────────────────────────────
# 2FA DISABLE
# ──────────────────────────────────────────────────────────────
@auth_bp.route('/2fa/disable', methods=['POST'])
@jwt_required_custom
def disable_2fa():
    user_id  = get_jwt_identity()
    user     = User.query.get(user_id)
    data     = request.get_json()
    password = data.get('password', '')

    if not user.check_password(password):
        return jsonify({'error': 'Invalid password'}), 401

    user.two_factor_enabled = False
    user.two_factor_secret  = None
    db.session.commit()

    log_activity('2fa_disabled', 'user', user.id, user.email, user_id=user.id)
    return jsonify({'message': '2FA disabled'})