import csv
import io
import os
import uuid
import zipfile
from datetime import datetime, timedelta, timezone
from flask import Blueprint, render_template, request, redirect, url_for, flash, current_app, send_file, abort, Response, jsonify
from flask_login import login_required, current_user
from werkzeug.utils import secure_filename
from . import db
from .models import User, Document, Permission, AuditLog, utcnow
from .audit import append_audit, verify_audit_chain

bp = Blueprint('main', __name__)
IMAGE_EXTENSIONS = {'png', 'jpg', 'jpeg', 'gif', 'webp', 'bmp', 'ico', 'tif', 'tiff', 'heic', 'avif'}
ALLOWED_EXTENSIONS = IMAGE_EXTENSIONS | {
    'pdf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx',
    'txt', 'csv', 'md', 'rtf', 'odt', 'ods', 'odp',
    'json', 'xml', 'zip', 'rar', '7z',
}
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

_MAGIC_PREFIXES = {
    'pdf': (b'%PDF-',),
    'png': (b'\x89PNG\r\n\x1a\n',),
    'jpg': (b'\xff\xd8\xff',),
    'jpeg': (b'\xff\xd8\xff',),
    'gif': (b'GIF87a', b'GIF89a'),
    'bmp': (b'BM',),
    'ico': (b'\x00\x00\x01\x00',),
    'tif': (b'II*\x00', b'MM\x00*'),
    'tiff': (b'II*\x00', b'MM\x00*'),
    'docx': (b'PK\x03\x04', b'PK\x05\x06'),
    'xlsx': (b'PK\x03\x04', b'PK\x05\x06'),
    'pptx': (b'PK\x03\x04', b'PK\x05\x06'),
    'odt': (b'PK\x03\x04', b'PK\x05\x06'),
    'ods': (b'PK\x03\x04', b'PK\x05\x06'),
    'odp': (b'PK\x03\x04', b'PK\x05\x06'),
    'zip': (b'PK\x03\x04', b'PK\x05\x06'),
    'doc': (b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1',),
    'xls': (b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1',),
    'ppt': (b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1',),
    'rtf': (b'{\\rtf',),
    'rar': (b'Rar!\x1a\x07',),
    '7z': (b"7z\xbc\xaf'\x1c",),
}
_EXECUTABLE_PREFIXES = (b'MZ', b'\x7fELF', b'\xca\xfe\xba\xbe', b'\xcf\xfa\xed\xfe', b'#!')
_DANGEROUS_ARCHIVE_EXTS = {'.exe', '.dll', '.bat', '.cmd', '.ps1', '.vbs', '.js', '.jse', '.scr', '.msi', '.sh'}
_EICAR_SIG = b'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'


def _validate_file_magic(ext: str, raw_bytes: bytes) -> bool:
    """Validate file magic bytes, reject executables, and scan for EICAR/macros/active PDF scripts/XXE."""
    if _EICAR_SIG in raw_bytes:
        return False
    if any(raw_bytes.startswith(sig) for sig in _EXECUTABLE_PREFIXES):
        return False
    if ext == 'pdf':
        if not raw_bytes.startswith(b'%PDF-'):
            return False
        lowered = raw_bytes.lower()
        if any(tok in lowered for tok in (b'/javascript', b'/js ', b'/js\n', b'/launch', b'/openaction')):
            return False
        return True
    if ext == 'webp':
        return len(raw_bytes) >= 12 and raw_bytes[:4] == b'RIFF' and raw_bytes[8:12] == b'WEBP'
    if ext in {'heic', 'avif'}:
        return len(raw_bytes) >= 8 and raw_bytes[4:8] == b'ftyp'
    if ext in {'docx', 'xlsx', 'pptx', 'odt', 'ods', 'odp', 'zip'}:
        if not any(raw_bytes.startswith(sig) for sig in _MAGIC_PREFIXES[ext]):
            return False
        if len(raw_bytes) > 22:
            try:
                with zipfile.ZipFile(io.BytesIO(raw_bytes)) as zf:
                    for info in zf.infolist():
                        name_l = info.filename.lower()
                        if '..' in info.filename or name_l.endswith('vbaproject.bin'):
                            return False
                        if any(name_l.endswith(bad_ext) for bad_ext in _DANGEROUS_ARCHIVE_EXTS):
                            return False
            except zipfile.BadZipFile:
                pass
        return True
    if ext in _MAGIC_PREFIXES:
        return any(raw_bytes.startswith(sig) for sig in _MAGIC_PREFIXES[ext])
    if ext in {'txt', 'csv', 'md', 'json', 'xml'}:
        if b'\x00' in raw_bytes:
            return False
        try:
            text = raw_bytes.decode('utf-8')
        except UnicodeDecodeError:
            return False
        stripped = text.lstrip('\ufeff \t\r\n')
        if ext == 'json' and stripped and stripped[0] not in '{[':
            return False
        if ext == 'xml':
            if stripped and not stripped.startswith('<'):
                return False
            if '<!entity' in text.lower():
                return False
        return True
    return True


def is_admin():
    return current_user.is_authenticated and current_user.role == 'admin'


def can_manage(document):
    return current_user.id == document.owner_id or is_admin()


def active_permission(document_id):
    perm = Permission.query.filter_by(document_id=document_id, user_id=current_user.id, revoked=False).first()
    if perm and perm.is_expired:
        return None
    return perm


def visible_documents(query):
    return query.filter_by(is_deleted=False)


@bp.get('/')
def home():
    if current_user.is_authenticated:
        return redirect(url_for('main.dashboard'))
    return render_template('landing.html')


@bp.get('/dashboard')
@login_required
def dashboard():
    owned_docs = visible_documents(Document.query.filter_by(owner_id=current_user.id)).order_by(Document.created_at.desc()).all()
    owned = len(owned_docs)
    total_kb = round(sum(d.size_bytes for d in owned_docs) / 1024, 1)
    storage_pct = min(100, round((sum(d.size_bytes for d in owned_docs) / (100 * 1024 * 1024)) * 100, 1)) if owned_docs else 0
    pdf_count = sum(1 for d in owned_docs if d.original_name.lower().endswith('.pdf'))
    img_count = sum(1 for d in owned_docs if d.original_name.lower().rsplit('.', 1)[-1] in IMAGE_EXTENSIONS)
    doc_count = max(0, owned - pdf_count - img_count)

    shared_rows = Permission.query.join(Document).filter(
        Permission.user_id == current_user.id,
        Permission.revoked.is_(False),
        Document.is_deleted.is_(False),
    ).all()
    shared = sum(1 for p in shared_rows if not p.is_expired)
    owned_shares = Permission.query.join(Document).filter(
        Document.owner_id == current_user.id,
        Document.is_deleted.is_(False),
        Permission.revoked.is_(False),
    ).all()
    active_shares = sum(1 for p in owned_shares if not p.is_expired)
    owned_ids = [d.id for d in owned_docs]
    total_views = (
        AuditLog.query.filter(
            AuditLog.document_id.in_(owned_ids),
            AuditLog.action.in_(['VIEW', 'DOWNLOAD']),
        ).count()
        if owned_ids else 0
    )
    recent = owned_docs[:6]
    recent_events = AuditLog.query.filter_by(actor_id=current_user.id).order_by(AuditLog.id.desc()).limit(6).all()
    return render_template(
        'dashboard.html',
        owned=owned,
        shared=shared,
        active_shares=active_shares,
        total_views=total_views,
        total_kb=total_kb,
        storage_pct=storage_pct,
        pdf_count=pdf_count,
        img_count=img_count,
        doc_count=doc_count,
        recent=recent,
        recent_events=recent_events,
        chain_ok=verify_audit_chain(),
    )


@bp.route('/documents/upload', methods=['GET', 'POST'])
@login_required
def upload():
    if request.method == 'POST':
        file = request.files.get('file')
        if not file or not file.filename:
            flash('Choose a file to upload.', 'error')
            return redirect(url_for('main.upload'))
        safe_name = secure_filename(file.filename)
        ext = safe_name.rsplit('.', 1)[-1].lower() if '.' in safe_name else ''
        if ext not in ALLOWED_EXTENSIONS:
            flash('Unsupported file type. Upload documents, spreadsheets, presentations, archives, or images (PNG, JPG, JPEG, GIF, WEBP).', 'error')
            return redirect(url_for('main.upload'))
        stored_name = uuid.uuid4().hex
        raw_bytes = file.read()
        if not _validate_file_magic(ext, raw_bytes):
            flash('File content does not match its extension or is not permitted.', 'error')
            return redirect(url_for('main.upload'))
        path = os.path.join(current_app.config['UPLOAD_FOLDER'], stored_name)
        with open(path, 'wb') as out_f:
            out_f.write(raw_bytes)
        size = len(raw_bytes)
        doc = Document(owner_id=current_user.id, original_name=safe_name[:255], stored_name=stored_name,
                       mime_type=MIME_BY_EXT.get(ext, 'application/octet-stream'), size_bytes=size, file_data=raw_bytes)
        db.session.add(doc)
        db.session.flush()
        append_audit(current_user.id, 'UPLOAD', doc.id, f'Uploaded {doc.original_name}')
        db.session.commit()
        flash('Document uploaded privately. Only you can access it until you share it.', 'success')
        return redirect(url_for('main.documents'))
    return render_template('upload.html')


@bp.get('/documents')
@login_required
def documents():
    docs = visible_documents(Document.query.filter_by(owner_id=current_user.id)).order_by(Document.created_at.desc()).all()
    return render_template('documents.html', docs=docs, title='My documents', subtitle='Files you own stay private until you share them.')


@bp.get('/shared')
@login_required
def shared():
    all_rows = Permission.query.join(Document).filter(Permission.user_id == current_user.id,
        Permission.revoked.is_(False), Document.is_deleted.is_(False)).order_by(Permission.created_at.desc()).all()
    rows = [r for r in all_rows if not r.is_expired]
    return render_template('shared.html', rows=rows)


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
        permission.created_at = utcnow()
    else:
        db.session.add(Permission(document_id=doc.id, user_id=recipient.id, level=level, expires_at=expires_at))
    append_audit(current_user.id, 'SHARE', doc.id, f'Shared with {recipient.email} ({level}, {expiry_label})')
    db.session.commit()
    flash(f'{doc.original_name} shared with {recipient.name}.', 'success')
    return True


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
        elif not can_manage(doc):
            abort(403)
        else:
            email = request.form.get('email', '').strip().lower()
            level = request.form.get('level', '')
            expires_in = request.form.get('expires_in', 'never')
            if _grant_document_access(doc, email, level, expires_in):
                return redirect(url_for('main.manage_access'))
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
    if not doc or doc.is_deleted:
        abort(404)
    if not can_manage(doc):
        abort(403)
    if request.method == 'POST':
        email = request.form.get('email', '').strip().lower()
        level = request.form.get('level', '')
        expires_in = request.form.get('expires_in', 'never')
        if _grant_document_access(doc, email, level, expires_in):
            return redirect(url_for('main.share', document_id=doc.id))
    permissions = Permission.query.filter_by(document_id=doc.id).order_by(Permission.created_at.desc()).all()
    return render_template('share.html', doc=doc, permissions=permissions)


@bp.post('/documents/<int:document_id>/revoke/<int:user_id>')
@login_required
def revoke(document_id, user_id):
    doc = db.session.get(Document, document_id)
    if not doc or doc.is_deleted:
        abort(404)
    if not can_manage(doc):
        abort(403)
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
        return redirect(url_for('main.manage_access'))
    return redirect(url_for('main.share', document_id=doc.id))


def _serve_document_file(doc, as_attachment=False):
    """Serve document from local disk cache or fall back to PostgreSQL/DB binary storage."""
    ext = doc.original_name.rsplit('.', 1)[-1].lower() if '.' in doc.original_name else ''
    safe_mime = MIME_BY_EXT.get(ext, 'application/octet-stream')
    path = os.path.join(current_app.config['UPLOAD_FOLDER'], doc.stored_name)
    if os.path.isfile(path):
        return send_file(path, mimetype=safe_mime,
                         as_attachment=as_attachment, download_name=doc.original_name, conditional=True)
    if doc.file_data is not None:
        return send_file(io.BytesIO(doc.file_data), mimetype=safe_mime,
                         as_attachment=as_attachment, download_name=doc.original_name)
    abort(404)


@bp.get('/documents/<int:document_id>/view')
@login_required
def view_document(document_id):
    doc = db.session.get(Document, document_id)
    if not doc or doc.is_deleted:
        abort(404)
    permission = None if can_manage(doc) else active_permission(doc.id)
    if not can_manage(doc) and (not permission or permission.level not in {'view', 'download'}):
        append_audit(current_user.id, 'ACCESS_DENIED', doc.id, 'View request denied')
        db.session.commit()
        abort(403)
    ext = doc.original_name.rsplit('.', 1)[-1].lower() if '.' in doc.original_name else ''
    if not can_manage(doc) and permission.level == 'view' and ext not in (SAFE_INLINE | SAFE_TEXT):
        append_audit(current_user.id, 'ACCESS_DENIED', doc.id, 'View-only restricted for non-renderable type')
        db.session.commit()
        abort(403)
    path = os.path.join(current_app.config['UPLOAD_FOLDER'], doc.stored_name)
    if not os.path.isfile(path) and doc.file_data is None:
        abort(404)
    append_audit(current_user.id, 'VIEW', doc.id, 'Document viewed')
    db.session.commit()
    response = _serve_document_file(doc, as_attachment=ext not in (SAFE_INLINE | SAFE_TEXT))
    response.headers['X-Frame-Options'] = 'SAMEORIGIN'
    response.headers['Content-Security-Policy'] = "frame-ancestors 'self'; sandbox"
    return response


@bp.get('/documents/<int:document_id>/download')
@login_required
def download_document(document_id):
    doc = db.session.get(Document, document_id)
    if not doc or doc.is_deleted:
        abort(404)
    permission = None if can_manage(doc) else active_permission(doc.id)
    if not can_manage(doc) and (not permission or permission.level != 'download'):
        append_audit(current_user.id, 'ACCESS_DENIED', doc.id, 'Download request denied')
        db.session.commit()
        abort(403)
    path = os.path.join(current_app.config['UPLOAD_FOLDER'], doc.stored_name)
    if not os.path.isfile(path) and doc.file_data is None:
        abort(404)
    append_audit(current_user.id, 'DOWNLOAD', doc.id, 'Document downloaded')
    db.session.commit()
    return _serve_document_file(doc, as_attachment=True)


@bp.post('/documents/<int:document_id>/delete')
@login_required
def delete_document(document_id):
    doc = db.session.get(Document, document_id)
    if not doc or doc.is_deleted:
        abort(404)
    if not can_manage(doc):
        abort(403)
    doc.is_deleted = True
    doc.file_data = None
    path = os.path.join(current_app.config['UPLOAD_FOLDER'], doc.stored_name)
    if os.path.isfile(path):
        try:
            os.remove(path)
        except OSError:
            pass
    for permission in doc.permissions:
        permission.revoked = True
        permission.revoked_at = datetime.now(timezone.utc)
    path = os.path.join(current_app.config['UPLOAD_FOLDER'], doc.stored_name)
    if os.path.isfile(path):
        os.remove(path)
    append_audit(current_user.id, 'DELETE', doc.id, 'Document deleted by owner/admin')
    db.session.commit()
    flash('Document deleted and all active shares revoked.', 'success')
    return redirect(url_for('main.documents'))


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


@bp.route('/profile', methods=['GET', 'POST'])
@login_required
def profile():
    if request.method == 'POST':
        form_type = request.form.get('form_type', 'profile')
        if form_type == 'profile':
            name = request.form.get('name', '').strip()
            if not name or len(name) > 100:
                flash('Enter a valid name (1 to 100 characters).', 'error')
            else:
                current_user.name = name
                append_audit(current_user.id, 'PROFILE_UPDATE', details='Updated account display name')
                db.session.commit()
                flash('Profile updated.', 'success')
                return redirect(url_for('main.profile'))
        elif form_type == 'password':
            current_pw = request.form.get('current_password', '')
            new_pw = request.form.get('new_password', '')
            confirm_pw = request.form.get('confirm_password', '')
            if not current_user.check_password(current_pw):
                flash('Current password is incorrect.', 'error')
            elif len(new_pw) < 10:
                flash('New password must be at least 10 characters.', 'error')
            elif new_pw != confirm_pw:
                flash('New passwords do not match.', 'error')
            else:
                current_user.set_password(new_pw)
                append_audit(current_user.id, 'PASSWORD_CHANGE', details='Account password changed')
                db.session.commit()
                flash('Password updated successfully.', 'success')
                return redirect(url_for('main.profile'))
        elif form_type == 'revoke_all_shares':
            owned_doc_ids = [d.id for d in visible_documents(Document.query.filter_by(owner_id=current_user.id)).all()]
            revoked_count = 0
            if owned_doc_ids:
                active_perms = Permission.query.filter(
                    Permission.document_id.in_(owned_doc_ids),
                    Permission.revoked.is_(False),
                ).all()
                now = datetime.now(timezone.utc)
                for perm in active_perms:
                    if perm.is_active:
                        perm.revoked = True
                        perm.revoked_at = now
                        append_audit(current_user.id, 'REVOKE', perm.document_id, f'Bulk-revoked access for {perm.user.email}')
                        revoked_count += 1
                db.session.commit()
            if revoked_count:
                flash(f'Revoked {revoked_count} active share(s) across your documents.', 'success')
            else:
                flash('No active shares to revoke.', 'success')
            return redirect(url_for('main.profile'))
    owned_docs = visible_documents(Document.query.filter_by(owner_id=current_user.id)).all()
    owned_count = len(owned_docs)
    storage_kb = round(sum(d.size_bytes for d in owned_docs) / 1024, 1)
    owned_ids = [d.id for d in owned_docs]
    granted_rows = (
        Permission.query.filter(Permission.document_id.in_(owned_ids), Permission.revoked.is_(False)).all()
        if owned_ids else []
    )
    active_shares_granted = sum(1 for p in granted_rows if p.is_active)
    shared_rows = Permission.query.join(Document).filter(
        Permission.user_id == current_user.id,
        Permission.revoked.is_(False),
        Document.is_deleted.is_(False),
    ).all()
    shared_count = sum(1 for p in shared_rows if not p.is_expired)
    recent_security = AuditLog.query.filter_by(actor_id=current_user.id).order_by(AuditLog.id.desc()).limit(5).all()
    return render_template(
        'profile.html',
        owned_count=owned_count,
        shared_count=shared_count,
        storage_kb=storage_kb,
        active_shares_granted=active_shares_granted,
        recent_security=recent_security,
    )


@bp.cli.command('make-admin')
def make_admin():
    """Promote an existing account: flask make-admin user@example.com"""
    import click
    email = click.prompt('Account email').strip().lower()
    user = User.query.filter_by(email=email).first()
    if not user:
        click.echo('No account found. Register it first.')
        return
    user.role = 'admin'
    db.session.commit()
    click.echo(f'{email} is now an admin.')


@bp.get('/health')
def health_check():
    """Lightweight monitoring endpoint checking database connectivity and audit chain status."""
    from sqlalchemy import text
    db_ok = True
    try:
        db.session.execute(text('SELECT 1'))
    except Exception:
        db_ok = False
    return jsonify(
        status='ok' if db_ok else 'degraded',
        database='ok' if db_ok else 'error',
        audit_chain_ok=verify_audit_chain() if db_ok else False,
        timestamp=utcnow().isoformat(),
    ), (200 if db_ok else 503)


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
        return redirect(url_for('main.admin_panel'))
    target.role = 'user' if target.role == 'admin' else 'admin'
    append_audit(current_user.id, 'ROLE_CHANGED', details=f'Set {target.email} role to {target.role}')
    db.session.commit()
    flash(f'{target.email} is now {target.role}.', 'success')
    return redirect(url_for('main.admin_panel'))


@bp.get('/admin/backup.json')
@login_required
def admin_backup_json():
    if not is_admin():
        abort(403)
    import json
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
