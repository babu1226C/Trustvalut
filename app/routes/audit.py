import csv
import io
from flask import Blueprint, render_template, Response, jsonify
from flask_login import login_required, current_user
from .. import db
from ..audit import verify_audit_chain
from ..models import Document, AuditLog
from ..permissions import is_admin

bp = Blueprint('audit', __name__)


def _visible_audit_rows(limit=300):
    if is_admin():
        return AuditLog.query.order_by(AuditLog.id.desc()).limit(limit).all()
    owned_ids = db.select(Document.id).where(Document.owner_id == current_user.id)
    return AuditLog.query.filter(
        (AuditLog.document_id.in_(owned_ids)) | (AuditLog.actor_id == current_user.id)
    ).order_by(AuditLog.id.desc()).limit(limit).all()


def _csv_safe(value):
    text = str(value or '')
    if text and text[0] in ('=', '+', '-', '@', '\t', '\r'):
        return "'" + text
    return text


@bp.get('/audit')
@login_required
def audit():
    rows = _visible_audit_rows(limit=300)
    return render_template('audit.html', rows=rows, chain_ok=verify_audit_chain())


@bp.get('/audit/export')
@login_required
def export_audit():
    rows = _visible_audit_rows(limit=1000)
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(['ID', 'Date', 'Time (UTC)', 'Actor Name', 'Actor Email', 'Action', 'Document', 'Details'])
    for row in rows:
        writer.writerow([
            row.id,
            row.timestamp.strftime('%d %b %Y'),
            row.timestamp.strftime('%H:%M:%S'),
            _csv_safe(row.actor.name if row.actor else 'System'),
            _csv_safe(row.actor.email if row.actor else ''),
            _csv_safe(row.action),
            _csv_safe(row.document.original_name if row.document else ''),
            _csv_safe(row.details),
        ])
    return Response(
        buf.getvalue(),
        mimetype='text/csv; charset=utf-8',
        headers={'Content-Disposition': 'attachment; filename="trustvault-audit-trail.csv"'},
    )


@bp.get('/health')
def health_check():
    """Minimal public liveness endpoint without exposing internal audit or DB state."""
    return jsonify(status='ok'), 200
