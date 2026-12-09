import hashlib
import json
import os
import secrets
import smtplib
import socket
import urllib.request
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


def _post_json(url: str, payload: dict, headers: dict | None = None) -> None:
    req_headers = {'Content-Type': 'application/json', 'User-Agent': 'TrustVault/1.0'}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode('utf-8'),
        headers=req_headers,
        method='POST',
    )
    with urllib.request.urlopen(req, timeout=8) as resp:
        if resp.status >= 400:
            raise RuntimeError(f'HTTP {resp.status}')


def _send_via_http_api(
    recipient: str,
    subject: str,
    text_body: str,
    html_body: str,
    from_header: str,
    mail_from: str,
) -> bool | None:
    """Send email over HTTPS if an API key or webhook URL is configured. Returns None if none configured."""
    resend_key = os.getenv('RESEND_API_KEY', '').strip()
    if resend_key:
        _post_json(
            'https://api.resend.com/emails',
            {'from': from_header, 'to': [recipient], 'subject': subject, 'text': text_body, 'html': html_body},
            {'Authorization': f'Bearer {resend_key}'},
        )
        return True

    brevo_key = os.getenv('BREVO_API_KEY', '').strip()
    if brevo_key:
        _post_json(
            'https://api.brevo.com/v3/smtp/email',
            {
                'sender': {'name': 'TrustVault Security', 'email': mail_from},
                'to': [{'email': recipient}],
                'subject': subject,
                'textContent': text_body,
                'htmlContent': html_body,
            },
            {'api-key': brevo_key},
        )
        return True

    webhook_url = os.getenv('MAIL_WEBHOOK_URL', '').strip()
    if webhook_url:
        _post_json(
            webhook_url,
            {'to': recipient, 'from': from_header, 'subject': subject, 'text': text_body, 'html': html_body},
        )
        return True

    return None


def _smtp_send(mail_server: str, mail_port: int, mail_user: str, mail_pass: str, use_tls: bool, use_ssl: bool, msg: EmailMessage, ipv4_only: bool = False) -> None:
    connect_host = mail_server
    if ipv4_only:
        infos = socket.getaddrinfo(mail_server, mail_port, socket.AF_INET, socket.SOCK_STREAM)
        if not infos:
            raise OSError(f'No IPv4 address for {mail_server}')
        connect_host = infos[0][4][0]

    smtp_cls = smtplib.SMTP_SSL if use_ssl else smtplib.SMTP
    with smtp_cls(connect_host, mail_port, timeout=3) as smtp:
        if ipv4_only:
            smtp._host = mail_server
        if not use_ssl and use_tls:
            smtp.starttls()
        if mail_user and mail_pass:
            smtp.login(mail_user, mail_pass)
        smtp.send_message(msg)


def _send_reset_email(recipient: str, reset_url: str) -> bool:
    """Send password reset email via HTTPS API or SMTP if configured; otherwise log link locally."""
    mail_server = os.getenv('MAIL_SERVER', '').strip()
    has_http_mail = any(os.getenv(k, '').strip() for k in ('RESEND_API_KEY', 'BREVO_API_KEY', 'MAIL_WEBHOOK_URL'))
    if current_app.testing or (not mail_server and not has_http_mail):
        current_app.logger.info('TrustVault password reset link for %s: %s', recipient, reset_url)
        return True

    mail_port = int(os.getenv('MAIL_PORT', '587'))
    mail_user = os.getenv('MAIL_USERNAME', '').strip()
    mail_pass = os.getenv('MAIL_PASSWORD', '').replace(' ', '').strip()
    mail_from = os.getenv('MAIL_FROM', mail_user or 'no-reply@trustvault.local').strip()
    from_header = mail_from if '<' in mail_from else f'TrustVault Security <{mail_from}>'
    use_tls = os.getenv('MAIL_USE_TLS', 'true').lower() == 'true'
    use_ssl = os.getenv('MAIL_USE_SSL', 'false').lower() == 'true'

    subject = 'Reset your TrustVault password'
    text_body = (
        f'We received a request to reset your TrustVault password.\n\n'
        f'Open this link within 30 minutes to choose a new password:\n{reset_url}\n\n'
        f'If you did not request this, you can safely ignore this email.'
    )
    html_body = f"""
        <div style="font-family:Arial,sans-serif;max-width:520px;margin:0 auto;padding:24px;background:#f6f8fc;color:#15213c;">
          <div style="background:#ffffff;border:1px solid #e8edf5;border-radius:14px;padding:28px;">
            <h2 style="margin:0 0 12px;color:#142348;">Reset your TrustVault password</h2>
            <p style="margin:0 0 18px;line-height:1.6;color:#50607b;">
              We received a request to reset the password for your TrustVault account.
              Click the button below within <strong>30 minutes</strong> to set a new password.
            </p>
            <p style="margin:0 0 20px;">
              <a href="{reset_url}" style="display:inline-block;padding:12px 22px;background:#2459e8;color:#ffffff;text-decoration:none;border-radius:9px;font-weight:700;">
                Reset password
              </a>
            </p>
            <p style="margin:0 0 8px;font-size:12px;color:#77839a;">
              Or copy and paste this link into your browser:<br>
              <a href="{reset_url}" style="color:#2459e8;word-break:break-all;">{reset_url}</a>
            </p>
            <hr style="border:0;border-top:1px solid #eef1f6;margin:18px 0;">
            <p style="margin:0;font-size:12px;color:#9aa5b6;">
              If you did not request a password reset, you can safely ignore this email.
            </p>
          </div>
        </div>
        """

    try:
        if _send_via_http_api(recipient, subject, text_body, html_body, from_header, mail_from):
            return True

        msg = EmailMessage()
        msg['Subject'] = subject
        msg['From'] = from_header
        msg['To'] = recipient
        msg.set_content(text_body)
        msg.add_alternative(html_body, subtype='html')

        try:
            _smtp_send(mail_server, mail_port, mail_user, mail_pass, use_tls, use_ssl, msg, ipv4_only=False)
        except OSError:
            _smtp_send(mail_server, mail_port, mail_user, mail_pass, use_tls, use_ssl, msg, ipv4_only=True)
        return True
    except Exception as exc:
        current_app.logger.warning('Failed to send reset email to %s: %s', recipient, exc)
        return False


@bp.route('/register', methods=['GET', 'POST'])
def register():
    if current_user.is_authenticated:
        return redirect(url_for('main.dashboard'))
    if request.method == 'POST':
        name = request.form.get('name', '').strip()
        email = request.form.get('email', '').strip().lower()
        password = request.form.get('password', '')
        confirm_password = request.form.get('confirm_password', '')
        if not name or len(name) > 100 or not email or len(password) < 10:
            flash('Enter your name and email, and use a password with at least 10 characters.', 'error')
        elif password != confirm_password:
            flash('Passwords do not match.', 'error')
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
        remember = bool(request.form.get('remember'))
        user = User.query.filter_by(email=email).first()
        if user and user.check_password(password):
            login_user(user, remember=remember, fresh=True)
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
    not_found_email = ''
    if request.method == 'POST':
        email = request.form.get('email', '').strip().lower()
        if not email or '@' not in email:
            flash('Please enter a valid email address.', 'error')
        else:
            user = User.query.filter_by(email=email).first()
            if not user:
                not_found_email = email
                flash('No account exists with that email address.', 'error')
            else:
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
                if _send_reset_email(user.email, reset_url):
                    submitted = True
                    submitted_email = email
                    flash('Reset link sent! Check your email for password reset instructions.', 'success')
                else:
                    flash('Unable to send reset email right now. Please check your mail settings and try again.', 'error')
    return render_template(
        'forgot_password.html',
        submitted=submitted,
        submitted_email=submitted_email,
        not_found_email=not_found_email,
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
