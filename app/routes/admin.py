import json
from flask import Blueprint, render_template, redirect, url_for, flash, abort, Response
from flask_login import login_required, current_user
from .. import db
from ..audit import append_audit, verify_audit_chain
from ..models import User, Document, Permission, AuditLog, utcnow
from ..permissions import is_admin

bp = Blueprint('admin', __name__)


@bp.get('/admin')
@login_required
def admin_panel():
    if not is_admin():
        abort(403)
    users = User.query.order_by(User.created_at.desc()).all()
    stats = {
        'users': len(users),
        'documents': Document.query.filter_by(is_deleted=False).count(),
        'active_shares': Permission.query.filter_by(revoked=False).count(),
        'audit_events': AuditLog.query.count(),
        'chain_ok': verify_audit_chain(),
    }
    return render_template('admin.html', users=users, stats=stats)


@bp.post('/admin/users/<int:user_id>/role')
@login_required
def admin_toggle_role(user_id):
    if not is_admin():
        abort(403)
    target = db.session.get(User, user_id)
    if not target:
        abort(404)
    if target.id == current_user.id:
        flash('You cannot demote your own admin account.', 'error')
        return redirect(url_for('admin.admin_panel'))
    target.role = 'user' if target.role == 'admin' else 'admin'
    append_audit(current_user.id, 'ROLE_CHANGED', details=f'Set {target.email} role to {target.role}')
    db.session.commit()
    flash(f'{target.email} is now {target.role}.', 'success')
    return redirect(url_for('admin.admin_panel'))


@bp.get('/admin/backup.json')
@login_required
def admin_backup_json():
    if not is_admin():
        abort(403)
    payload = {
        'exported_at': utcnow().isoformat(),
        'users': [
            {'id': u.id, 'name': u.name, 'email': u.email, 'role': u.role, 'is_verified': u.is_verified}
            for u in User.query.order_by(User.id.asc()).all()
        ],
        'documents': [
            {'id': d.id, 'owner_id': d.owner_id, 'original_name': d.original_name, 'size_bytes': d.size_bytes, 'is_deleted': d.is_deleted}
            for d in Document.query.order_by(Document.id.asc()).all()
        ],
        'permissions': [
            {'id': p.id, 'document_id': p.document_id, 'user_id': p.user_id, 'level': p.level, 'revoked': p.revoked}
            for p in Permission.query.order_by(Permission.id.asc()).all()
        ],
        'audit_logs': [
            {'id': a.id, 'actor_id': a.actor_id, 'action': a.action, 'document_id': a.document_id, 'details': a.details, 'entry_hash': a.entry_hash}
            for a in AuditLog.query.order_by(AuditLog.id.asc()).all()
        ],
    }
    append_audit(current_user.id, 'BACKUP_EXPORT', details='Exported JSON metadata backup')
    db.session.commit()
    return Response(
        json.dumps(payload, indent=2),
        mimetype='application/json',
        headers={'Content-Disposition': 'attachment; filename=trustvault_backup.json'},
    )
