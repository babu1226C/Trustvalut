from flask import abort
from flask_login import current_user
from . import db
from .audit import append_audit
from .models import Permission

SAFE_INLINE = {'pdf', 'png', 'jpg', 'jpeg', 'gif', 'webp'}
SAFE_TEXT = {'txt', 'csv', 'md', 'json', 'xml'}
MIME_BY_EXT = {
    'pdf': 'application/pdf',
    'png': 'image/png',
    'jpg': 'image/jpeg',
    'jpeg': 'image/jpeg',
    'gif': 'image/gif',
    'webp': 'image/webp',
    'txt': 'text/plain; charset=utf-8',
    'csv': 'text/plain; charset=utf-8',
    'md': 'text/plain; charset=utf-8',
    'json': 'text/plain; charset=utf-8',
    'xml': 'text/plain; charset=utf-8',
}


def is_admin(user=None):
    target = user if user is not None else current_user
    return bool(target and target.is_authenticated and target.role == 'admin')


def can_manage(document, user=None):
    target = user if user is not None else current_user
    return bool(target and target.is_authenticated and (target.id == document.owner_id or is_admin(target)))


def active_permission(document_id, user=None):
    target = user if user is not None else current_user
    if not target or not target.is_authenticated:
        return None
    perm = Permission.query.filter_by(document_id=document_id, user_id=target.id, revoked=False).first()
    if perm and perm.is_expired:
        return None
    return perm


def authorize(doc, user, action):
    """Enforce server-side document authorization.

    Returns 404 when the document is missing/deleted or the caller has no relationship to it,
    and 403 when the caller has view permission but requests download or a non-renderable type.
    """
    if doc is None or doc.is_deleted:
        abort(404)

    if action == 'manage':
        if not can_manage(doc, user):
            abort(404)
        return None

    if action not in {'view', 'download'}:
        abort(404)

    if can_manage(doc, user):
        return None

    perm = active_permission(doc.id, user)
    if not perm or perm.level not in {'view', 'download'}:
        append_audit(user.id, 'ACCESS_DENIED', doc.id, f'{action.title()} request denied')
        db.session.commit()
        abort(404)

    if action == 'download' and perm.level != 'download':
        append_audit(user.id, 'ACCESS_DENIED', doc.id, 'Download request denied')
        db.session.commit()
        abort(403)

    if action == 'view' and perm.level == 'view':
        ext = doc.original_name.rsplit('.', 1)[-1].lower() if '.' in doc.original_name else ''
        if ext not in (SAFE_INLINE | SAFE_TEXT):
            append_audit(user.id, 'ACCESS_DENIED', doc.id, 'View-only restricted for non-renderable type')
            db.session.commit()
            abort(403)

    return perm
