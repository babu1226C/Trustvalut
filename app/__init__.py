import os
from datetime import timedelta
from flask import Flask
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager
from flask_session import Session
from flask_wtf.csrf import CSRFProtect
from flask_migrate import Migrate
from dotenv import load_dotenv
from werkzeug.middleware.proxy_fix import ProxyFix

load_dotenv()
db = SQLAlchemy()
login_manager = LoginManager()
session_ext = Session()
csrf = CSRFProtect()


def _normalize_database_url(url: str) -> str:
    """Ensure PostgreSQL URLs use the installed psycopg (v3) driver."""
    if url.startswith('postgres://'):
        return 'postgresql+psycopg://' + url[len('postgres://'):]
    if url.startswith('postgresql://'):
        return 'postgresql+psycopg://' + url[len('postgresql://'):]
    return url


def create_app(test_config=None):
    app = Flask(__name__, instance_relative_config=True)
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
    os.makedirs(app.instance_path, exist_ok=True)
    app.config.update(
        SECRET_KEY=os.getenv('SECRET_KEY', 'dev-only-change-this-secret'),
        SQLALCHEMY_DATABASE_URI=_normalize_database_url(
            os.getenv('DATABASE_URL', 'sqlite:///trustvault.db')
        ),
        SQLALCHEMY_TRACK_MODIFICATIONS=False,
        UPLOAD_FOLDER=os.path.abspath(os.getenv('UPLOAD_FOLDER', os.path.join(app.instance_path, 'private_uploads'))),
        MAX_CONTENT_LENGTH=int(os.getenv('MAX_CONTENT_LENGTH', 15 * 1024 * 1024)),
        SESSION_TYPE='sqlalchemy',
        SESSION_PERMANENT=True,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE='Lax',
        SESSION_COOKIE_SECURE=os.getenv('SESSION_COOKIE_SECURE', 'false').lower() == 'true',
        PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
        SEND_FILE_MAX_AGE_DEFAULT=0 if os.getenv('FLASK_DEBUG', '1') == '1' else 43200,
        TEMPLATES_AUTO_RELOAD=True,
    )
    if test_config:
        app.config.update(test_config)
    if not app.testing and not os.getenv('SECRET_KEY'):
        raise RuntimeError('SECRET_KEY must be set')
    os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)
    db.init_app(app)
    Migrate(app, db)
    app.config['SESSION_SQLALCHEMY'] = db
    session_ext.init_app(app)
    login_manager.init_app(app)
    login_manager.login_view = 'auth.login'
    login_manager.login_message = 'Please sign in to continue.'
    csrf.init_app(app)

    from . import models
    from .auth import bp as auth_bp
    from .routes import documents_bp, sharing_bp, audit_bp, admin_bp
    app.register_blueprint(auth_bp)
    app.register_blueprint(documents_bp)
    app.register_blueprint(sharing_bp)
    app.register_blueprint(audit_bp)
    app.register_blueprint(admin_bp)

    @app.cli.command('make-admin')
    def make_admin():
        """Promote an existing account: flask --app run.py make-admin"""
        import click
        email = click.prompt('Account email').strip().lower()
        user = models.User.query.filter_by(email=email).first()
        if not user:
            click.echo('No account found. Register it first.')
            return
        user.role = 'admin'
        db.session.commit()
        click.echo(f'{email} is now an admin.')

    if app.testing:
        with app.app_context():
            db.create_all()
            install_audit_guards()
    elif os.getenv('ADMIN_EMAIL', '').strip():
        with app.app_context():
            try:
                admin_email = os.getenv('ADMIN_EMAIL', '').strip().lower()
                admin_user = models.User.query.filter_by(email=admin_email).first()
                if admin_user and admin_user.role != 'admin':
                    admin_user.role = 'admin'
                    db.session.commit()
            except Exception:
                db.session.rollback()

    @app.after_request
    def security_headers(response):
        response.headers.setdefault('X-Content-Type-Options', 'nosniff')
        response.headers.setdefault('Referrer-Policy', 'strict-origin-when-cross-origin')
        response.headers.setdefault('X-Frame-Options', 'DENY')
        response.headers.setdefault('Permissions-Policy', 'camera=(), microphone=(), geolocation=()')
        return response

    @app.errorhandler(413)
    def too_large(_):
        from flask import flash, redirect, url_for
        flash('That file is too large. The maximum upload size is 15 MB.', 'error')
        return redirect(url_for('documents.upload'))

    @app.errorhandler(403)
    def forbidden(_):
        from flask import render_template
        return render_template('error.html', code=403, message='You do not have permission to do that.'), 403

    @app.errorhandler(404)
    def not_found(_):
        from flask import render_template
        return render_template('error.html', code=404, message='The page or document could not be found.'), 404

    return app


def ensure_schema_columns():
    """Add new columns to existing tables if upgrading an existing database."""
    from sqlalchemy import text
    dialect = db.engine.dialect.name
    if dialect == 'sqlite':
        perm_cols = [row[1] for row in db.session.execute(text("PRAGMA table_info(permissions)")).fetchall()]
        if 'expires_at' not in perm_cols:
            db.session.execute(text("ALTER TABLE permissions ADD COLUMN expires_at DATETIME"))
        doc_cols = [row[1] for row in db.session.execute(text("PRAGMA table_info(documents)")).fetchall()]
        if 'file_data' not in doc_cols:
            db.session.execute(text("ALTER TABLE documents ADD COLUMN file_data BLOB"))
        user_cols = [row[1] for row in db.session.execute(text("PRAGMA table_info(users)")).fetchall()]
        if 'is_verified' not in user_cols:
            db.session.execute(text("ALTER TABLE users ADD COLUMN is_verified BOOLEAN NOT NULL DEFAULT 1"))
        db.session.commit()
    elif dialect == 'postgresql':
        db.session.execute(text("ALTER TABLE permissions ADD COLUMN IF NOT EXISTS expires_at TIMESTAMPTZ"))
        db.session.execute(text("ALTER TABLE documents ADD COLUMN IF NOT EXISTS file_data BYTEA"))
        db.session.execute(text("ALTER TABLE users ADD COLUMN IF NOT EXISTS is_verified BOOLEAN NOT NULL DEFAULT TRUE"))
        db.session.commit()


def install_audit_guards():
    """Install database triggers that reject UPDATE/DELETE on audit records."""
    from sqlalchemy import text
    dialect = db.engine.dialect.name
    if dialect == 'sqlite':
        db.session.execute(text("CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_logs BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END"))
        db.session.execute(text("CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_logs BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END"))
    elif dialect == 'postgresql':
        db.session.execute(text("CREATE OR REPLACE FUNCTION trustvault_reject_audit_mutation() RETURNS trigger AS $$ BEGIN RAISE EXCEPTION 'audit log is append-only'; END; $$ LANGUAGE plpgsql"))
        db.session.execute(text("DROP TRIGGER IF EXISTS audit_no_mutation ON audit_logs"))
        db.session.execute(text("CREATE TRIGGER audit_no_mutation BEFORE UPDATE OR DELETE ON audit_logs FOR EACH ROW EXECUTE FUNCTION trustvault_reject_audit_mutation()"))
    db.session.commit()
