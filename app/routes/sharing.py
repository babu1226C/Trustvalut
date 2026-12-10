from datetime import datetime, timedelta, timezone
from flask import Blueprint, render_template, request, redirect, url_for, flash, jsonify
from flask_login import login_required, current_user
from .. import db
from ..audit import append_audit
from ..models import User, Document, Permission, AuditLog, utcnow
from ..permissions import authorize, is_admin

bp = Blueprint('sharing', __name__)

EXPIRY_DELTAS = {
    'never': (None, 'no expiration'),
    '1h': (timedelta(hours=1), '1 hour'),
    '24h': (timedelta(hours=24), '24 hours'),
    '7d': (timedelta(days=7), '7 days'),
    '30d': (timedelta(days=30), '30 days'),
}


def _grant_document_access(doc, email, level, expires_in):
    """Validate and apply a view/download share permission for a document."""
    recipient = User.query.filter_by(email=email).first()
    if not recipient or recipient.id == doc.owner_id or recipient.role == 'admin':
        flash('Choose a valid registered user.', 'error')
        return False
    if level not in {'view', 'download'}:
        flash('Choose a valid permission level.', 'error')
        return False
    if expires_in not in EXPIRY_DELTAS:
        flash('Choose a valid expiration window.', 'error')
        return False
    delta, expiry_label = EXPIRY_DELTAS[expires_in]
    expires_at = (utcnow() + delta) if delta else None
    permission = Permission.query.filter_by(document_id=doc.id, user_id=recipient.id).first()
    if permission:
        permission.level = level
        permission.revoked = False
        permission.revoked_at = None
        permission.expires_at = expires_at
    else:
        permission = Permission(document_id=doc.id, user_id=recipient.id, level=level, expires_at=expires_at)
        db.session.add(permission)
    append_audit(current_user.id, 'SHARE', doc.id, f'Granted {level} ({expiry_label}) to {recipient.email}')
    db.session.commit()
    flash(f'{doc.original_name} shared with {recipient.name}.', 'success')
    return True


@bp.get('/shared')
@login_required
def shared():
    all_rows = Permission.query.join(Document).filter(
        Permission.user_id == current_user.id,
        Permission.revoked.is_(False),
        Document.is_deleted.is_(False),
    ).order_by(Permission.created_at.desc()).all()
    rows = [r for r in all_rows if not r.is_expired]
    return render_template('shared.html', rows=rows)


@bp.get('/api/users/lookup')
@login_required
def lookup_users():
    """Return matching registered recipients only after at least 2 characters are typed."""
    q = request.args.get('q', '').strip().lower()
    if len(q) < 2:
        return jsonify(matches=[])
    safe_q = q.replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_')
    pattern = f'%{safe_q}%'
    users = (
        User.query.filter(
            User.id != current_user.id,
            User.role != 'admin',
            (User.email.ilike(pattern, escape='\\')) | (User.name.ilike(pattern, escape='\\')),
        )
        .order_by(User.name.asc())
        .limit(5)
        .all()
    )
    return jsonify(matches=[{'name': u.name, 'email': u.email} for u in users])


@bp.route('/access', methods=['GET', 'POST'])
@login_required
def manage_access():
    if is_admin():
        docs = Document.query.filter_by(is_deleted=False).order_by(Document.created_at.desc()).all()
    else:
        docs = Document.query.filter_by(owner_id=current_user.id, is_deleted=False).order_by(Document.created_at.desc()).all()
    if request.method == 'POST':
        doc_id = request.form.get('document_id', type=int)
        doc = db.session.get(Document, doc_id) if doc_id else None
        if not doc or doc.is_deleted:
            flash('Choose a valid document.', 'error')
        else:
            authorize(doc, current_user, 'manage')
            email = request.form.get('email', '').strip().lower()
            level = request.form.get('level', '')
            expires_in = request.form.get('expires_in', 'never')
            if _grant_document_access(doc, email, level, expires_in):
                return redirect(url_for('sharing.manage_access'))
    doc_ids = [d.id for d in docs]
    permissions = (
        Permission.query.filter(Permission.document_id.in_(doc_ids)).order_by(Permission.created_at.desc()).all()
        if doc_ids else []
    )
    return render_template('access.html', docs=docs, permissions=permissions)


@bp.route('/documents/<int:document_id>/share', methods=['GET', 'POST'])
@login_required
def share(document_id):
    doc = db.session.get(Document, document_id)
    authorize(doc, current_user, 'manage')
    if request.method == 'POST':
        email = request.form.get('email', '').strip().lower()
        level = request.form.get('level', '')
        expires_in = request.form.get('expires_in', 'never')
        if _grant_document_access(doc, email, level, expires_in):
            return redirect(url_for('sharing.share', document_id=doc.id))
    permissions = Permission.query.filter_by(document_id=doc.id).order_by(Permission.created_at.desc()).all()
    doc_audit = AuditLog.query.filter_by(document_id=doc.id).order_by(AuditLog.id.desc()).limit(20).all()
    return render_template('share.html', doc=doc, permissions=permissions, doc_audit=doc_audit)


@bp.post('/documents/<int:document_id>/revoke/<int:user_id>')
@login_required
def revoke(document_id, user_id):
    doc = db.session.get(Document, document_id)
    authorize(doc, current_user, 'manage')
    permission = Permission.query.filter_by(document_id=doc.id, user_id=user_id, revoked=False).first()
    if not permission:
        flash('No active permission was found for that user.', 'error')
    else:
        permission.revoked = True
        permission.revoked_at = datetime.now(timezone.utc)
        append_audit(current_user.id, 'REVOKE', doc.id, f'Revoked access for {permission.user.email}')
        db.session.commit()
        flash('Access revoked. All future requests will be checked against this updated permission.', 'success')
    if request.form.get('next') == 'access':
        return redirect(url_for('sharing.manage_access'))
    return redirect(url_for('sharing.share', document_id=doc.id))
