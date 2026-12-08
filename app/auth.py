import hashlib
import os
import secrets
import smtplib
from datetime import timedelta
from email.message import EmailMessage

from flask import Blueprint, render_template, request, redirect, url_for, flash, current_app
from flask_login import login_user, logout_user, current_user
from . import db
from .models import User, PasswordResetToken, utcnow
from .audit import append_audit

bp = Blueprint('auth', __name__)


def _hash_reset_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode('utf-8')).hexdigest()


def _send_reset_email(recipient: str, reset_url: str) -> None:
    """Send password reset email if SMTP is configured; otherwise log link locally."""
    mail_server = os.getenv('MAIL_SERVER', '').strip()
    if not mail_server:
        current_app.logger.info('TrustVault password reset link for %s: %s', recipient, reset_url)
        return

    mail_port = int(os.getenv('MAIL_PORT', '587'))
    mail_user = os.getenv('MAIL_USERNAME', '').strip()
    mail_pass = os.getenv('MAIL_PASSWORD', '').strip()
    mail_from = os.getenv('MAIL_FROM', mail_user or 'no-reply@trustvault.local')
    use_tls = os.getenv('MAIL_USE_TLS', 'true').lower() == 'true'

    msg = EmailMessage()
    msg['Subject'] = 'Reset your TrustVault password'
    msg['From'] = mail_from
    msg['To'] = recipient
    msg.set_content(
        f'We received a request to reset your TrustVault password.\n\n'
        f'Open this link within 30 minutes to choose a new password:\n{reset_url}\n\n'
        f'If you did not request this, you can safely ignore this email.'
    )

    try:
        with smtplib.SMTP(mail_server, mail_port, timeout=10) as smtp:
            if use_tls:
                smtp.starttls()
            if mail_user and mail_pass:
                smtp.login(mail_user, mail_pass)
            smtp.send_message(msg)
    except Exception as exc:
        current_app.logger.warning('Failed to send reset email to %s: %s', recipient, exc)


@bp.route('/register', methods=['GET', 'POST'])
def register():
    if current_user.is_authenticated:
        return redirect(url_for('main.dashboard'))
    if request.method == 'POST':
        name = request.form.get('name', '').strip()
        email = request.form.get('email', '').strip().lower()
        password = request.form.get('password', '')
        if not name or len(name) > 100 or not email or len(password) < 10:
            flash('Enter your name and email, and use a password with at least 10 characters.', 'error')
        elif User.query.filter_by(email=email).first():
            flash('An account with that email already exists.', 'error')
        else:
            user = User(name=name, email=email)
            user.set_password(password)
            db.session.add(user)
            db.session.commit()
            login_user(user, fresh=True)
            append_audit(user.id, 'REGISTER', details='Account created')
            db.session.commit()
            flash('Your TrustVault account is ready.', 'success')
            return redirect(url_for('main.dashboard'))
    return render_template('register.html')


@bp.route('/login', methods=['GET', 'POST'])
def login():
    if current_user.is_authenticated:
        return redirect(url_for('main.dashboard'))
    if request.method == 'POST':
        email = request.form.get('email', '').strip().lower()
        password = request.form.get('password', '')
        user = User.query.filter_by(email=email).first()
        if user and user.check_password(password):
            login_user(user, fresh=True)
            append_audit(user.id, 'LOGIN', details='Successful login')
            db.session.commit()
            flash('Welcome back.', 'success')
            return redirect(url_for('main.dashboard'))
        flash('Email or password is incorrect.', 'error')
    return render_template('login.html')


@bp.post('/logout')
def logout():
    if current_user.is_authenticated:
        append_audit(current_user.id, 'LOGOUT', details='User logged out')
        db.session.commit()
        logout_user()
    flash('You have been signed out.', 'success')
    return redirect(url_for('auth.login'))


@bp.route('/forgot-password', methods=['GET', 'POST'])
def forgot_password():
    if current_user.is_authenticated:
        return redirect(url_for('main.dashboard'))
    submitted = False
    submitted_email = ''
    dev_reset_url = None
    smtp_configured = bool(os.getenv('MAIL_SERVER', '').strip())
    if request.method == 'POST':
        email = request.form.get('email', '').strip().lower()
        if not email or '@' not in email:
            flash('Please enter a valid email address.', 'error')
        else:
            submitted = True
            submitted_email = email
            user = User.query.filter_by(email=email).first()
            if user:
                now = utcnow()
                PasswordResetToken.query.filter_by(user_id=user.id, used_at=None).update({'used_at': now})
                raw_token = secrets.token_urlsafe(32)
                reset_entry = PasswordResetToken(
                    user_id=user.id,
                    token_hash=_hash_reset_token(raw_token),
                    expires_at=now + timedelta(minutes=30),
                )
                db.session.add(reset_entry)
                append_audit(user.id, 'PASSWORD_RESET_REQUESTED', details='Password reset link generated')
                db.session.commit()
                reset_url = url_for('auth.reset_password', token=raw_token, _external=True)
                _send_reset_email(user.email, reset_url)
                if not smtp_configured:
                    dev_reset_url = reset_url
            flash('If an account with that email exists, password reset instructions have been sent.', 'success')
    return render_template(
        'forgot_password.html',
        submitted=submitted,
        submitted_email=submitted_email,
        dev_reset_url=dev_reset_url,
        smtp_configured=smtp_configured,
    )


@bp.route('/reset-password/<token>', methods=['GET', 'POST'])
def reset_password(token):
    if current_user.is_authenticated:
        return redirect(url_for('main.dashboard'))
    token_hash = _hash_reset_token(token)
    reset_entry = PasswordResetToken.query.filter_by(token_hash=token_hash).first()
    if not reset_entry or not reset_entry.is_valid:
        return render_template('reset_password.html', token_valid=False), 400 if request.method == 'POST' else 200

    if request.method == 'POST':
        password = request.form.get('password', '')
        confirm = request.form.get('confirm_password', '')
        if len(password) < 10:
            flash('Use a password with at least 10 characters.', 'error')
        elif password != confirm:
            flash('Passwords do not match.', 'error')
        else:
            user = reset_entry.user
            user.set_password(password)
            reset_entry.used_at = utcnow()
            append_audit(user.id, 'PASSWORD_RESET_COMPLETED', details='Password updated via reset link')
            db.session.commit()
            flash('Your password has been reset. Please sign in with your new password.', 'success')
            return redirect(url_for('auth.login'))

    return render_template('reset_password.html', token_valid=True, token=token)
