import os
from flask import Flask, jsonify, send_from_directory, request
from flask_jwt_extended import JWTManager
from flask_mail import Mail
from flask_cors import CORS
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

from config import config
from models import db, bcrypt

mail = Mail()
jwt = JWTManager()
limiter = Limiter(key_func=get_remote_address)


def create_app(config_name=None):
    if config_name is None:
        config_name = os.getenv('FLASK_ENV', 'development')

    app = Flask(__name__)
    app.config.from_object(config[config_name])
    config[config_name].init_app(app)

    # ── Extensions ────────────────────────────────────────
    db.init_app(app)
    bcrypt.init_app(app)
    jwt.init_app(app)
    mail.init_app(app)
    limiter.init_app(app)

    # ── CORS — allow both localhost and 127.0.0.1 ─────────
    CORS(app,
         origins=[
             'http://localhost:5000',
             'http://127.0.0.1:5000',
             'http://localhost:3000',
             'http://127.0.0.1:3000',
         ],
         supports_credentials=True,
         allow_headers=['Content-Type', 'Authorization'],
         methods=['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS', 'PATCH']
    )

    # ── Handle OPTIONS preflight globally ─────────────────
    @app.before_request
    def handle_preflight():
        if request.method == 'OPTIONS':
            response = app.make_default_options_response()
            origin = request.headers.get('Origin', '')
            response.headers['Access-Control-Allow-Origin']      = origin
            response.headers['Access-Control-Allow-Headers']     = 'Content-Type, Authorization'
            response.headers['Access-Control-Allow-Methods']     = 'GET, POST, PUT, DELETE, OPTIONS, PATCH'
            response.headers['Access-Control-Allow-Credentials'] = 'true'
            return response

    # ── JWT callbacks ─────────────────────────────────────
    @jwt.expired_token_loader
    def expired_token_callback(jwt_header, jwt_payload):
        return jsonify({'error': 'Token has expired', 'code': 'TOKEN_EXPIRED'}), 401

    @jwt.invalid_token_loader
    def invalid_token_callback(error):
        return jsonify({'error': 'Invalid token', 'code': 'INVALID_TOKEN'}), 401

    @jwt.unauthorized_loader
    def missing_token_callback(error):
        return jsonify({'error': 'Authorization token required', 'code': 'MISSING_TOKEN'}), 401

    # ── Blueprints ────────────────────────────────────────
    from auth_routes import auth_bp
    from file_routes import file_bp
    from other_routes import folder_bp, admin_bp, notif_bp, dashboard_bp

    app.register_blueprint(auth_bp,      url_prefix='/api/auth')
    app.register_blueprint(file_bp,      url_prefix='/api/files')
    app.register_blueprint(folder_bp,    url_prefix='/api/folders')
    app.register_blueprint(admin_bp,     url_prefix='/api/admin')
    app.register_blueprint(notif_bp,     url_prefix='/api/notifications')
    app.register_blueprint(dashboard_bp, url_prefix='/api/dashboard')

    # ── Rate limiting on auth routes ──────────────────────
    limiter.limit("10/minute")(auth_bp)

    # ── Health check ──────────────────────────────────────
    @app.route('/api/health')
    def health():
        return jsonify({'status': 'ok', 'service': 'SecureShare API'})

    # ── Serve frontend ────────────────────────────────────
    @app.route('/')
    def serve_frontend():
        return send_from_directory('.', 'index.html')

    @app.route('/<path:path>')
    def serve_static(path):
        return send_from_directory('.', path)

    # ── Error handlers ────────────────────────────────────
    @app.errorhandler(404)
    def not_found(e):
        return jsonify({'error': 'Resource not found'}), 404

    @app.errorhandler(405)
    def method_not_allowed(e):
        return jsonify({'error': 'Method not allowed'}), 405

    @app.errorhandler(413)
    def too_large(e):
        return jsonify({'error': 'File too large'}), 413

    @app.errorhandler(429)
    def rate_limit_exceeded(e):
        return jsonify({'error': 'Too many requests. Please slow down.'}), 429

    @app.errorhandler(500)
    def internal_error(e):
        db.session.rollback()
        return jsonify({'error': 'Internal server error'}), 500

    # ── CLI commands ──────────────────────────────────────
    @app.cli.command('init-db')
    def init_db():
        """Initialize database tables."""
        with app.app_context():
            db.create_all()
            print('Database tables created.')

    @app.cli.command('create-admin')
    def create_admin():
        """Create an admin user."""
        import getpass
        username = input('Admin username: ')
        email    = input('Admin email: ')
        password = getpass.getpass('Admin password: ')

        from models import User
        user = User(
            username=username,
            email=email,
            full_name='Administrator',
            is_active=True,
            is_verified=True,
            is_admin=True,
        )
        user.set_password(password)
        db.session.add(user)
        db.session.commit()
        print(f'Admin user "{username}" created.')

    return app


app = create_app()

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)