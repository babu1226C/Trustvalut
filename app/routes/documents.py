import io
import os
import uuid
import zipfile
from datetime import datetime, timezone
from flask import Blueprint, render_template, request, redirect, url_for, flash, current_app, send_file, abort
from flask_login import login_required, current_user
from werkzeug.utils import secure_filename
from .. import db
from ..audit import append_audit
from ..models import Document, Permission, AuditLog
from ..permissions import authorize, MIME_BY_EXT, SAFE_INLINE, SAFE_TEXT

bp = Blueprint('documents', __name__)
IMAGE_EXTENSIONS = {'png', 'jpg', 'jpeg', 'gif', 'webp', 'bmp', 'ico', 'tif', 'tiff', 'heic', 'avif'}
ALLOWED_EXTENSIONS = IMAGE_EXTENSIONS | {
    'pdf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx',
    'txt', 'csv', 'md', 'rtf', 'odt', 'ods', 'odp',
    'json', 'xml', 'zip', 'rar', '7z',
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


def validate_file_magic(ext: str, raw_bytes: bytes) -> bool:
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


def visible_documents(query):
    return query.filter_by(is_deleted=False)


@bp.get('/')
def home():
    if current_user.is_authenticated:
        return redirect(url_for('documents.dashboard'))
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
    )


@bp.route('/documents/upload', methods=['GET', 'POST'])
@login_required
def upload():
    if request.method == 'POST':
        file = request.files.get('file')
        if not file or not file.filename:
            flash('Choose a file to upload.', 'error')
            return redirect(url_for('documents.upload'))
        safe_name = secure_filename(file.filename)
        ext = safe_name.rsplit('.', 1)[-1].lower() if '.' in safe_name else ''
        if ext not in ALLOWED_EXTENSIONS:
            flash('Unsupported file type. Upload documents, spreadsheets, presentations, archives, or images (PNG, JPG, JPEG, GIF, WEBP).', 'error')
            return redirect(url_for('documents.upload'))
        stored_name = uuid.uuid4().hex
        raw_bytes = file.read()
        if not validate_file_magic(ext, raw_bytes):
            flash('File content does not match its extension or is not permitted.', 'error')
            return redirect(url_for('documents.upload'))
        path = os.path.join(current_app.config['UPLOAD_FOLDER'], stored_name)
        with open(path, 'wb') as out_f:
            out_f.write(raw_bytes)
        size = len(raw_bytes)
        doc = Document(
            owner_id=current_user.id,
            original_name=safe_name[:255],
            stored_name=stored_name,
            mime_type=MIME_BY_EXT.get(ext, 'application/octet-stream'),
            size_bytes=size,
            file_data=raw_bytes,
        )
        db.session.add(doc)
        db.session.flush()
        append_audit(current_user.id, 'UPLOAD', doc.id, f'Uploaded {doc.original_name}')
        db.session.commit()
        flash('Document uploaded privately. Only you can access it until you share it.', 'success')
        return redirect(url_for('documents.documents'))
    return render_template('upload.html')


@bp.get('/documents')
@login_required
def documents():
    docs = visible_documents(Document.query.filter_by(owner_id=current_user.id)).order_by(Document.created_at.desc()).all()
    return render_template('documents.html', docs=docs, title='My documents', subtitle='Files you own stay private until you share them.')


def _serve_document_file(doc, as_attachment=False):
    """Serve document from local disk cache or fall back to PostgreSQL/DB binary storage."""
    ext = doc.original_name.rsplit('.', 1)[-1].lower() if '.' in doc.original_name else ''
    safe_mime = MIME_BY_EXT.get(ext, 'application/octet-stream')
    path = os.path.join(current_app.config['UPLOAD_FOLDER'], doc.stored_name)
    if os.path.isfile(path):
        return send_file(path, mimetype=safe_mime, as_attachment=as_attachment, download_name=doc.original_name, conditional=True)
    if doc.file_data is not None:
        return send_file(io.BytesIO(doc.file_data), mimetype=safe_mime, as_attachment=as_attachment, download_name=doc.original_name)
    abort(404)


@bp.get('/documents/<int:document_id>/view')
@login_required
def view_document(document_id):
    doc = db.session.get(Document, document_id)
    authorize(doc, current_user, 'view')
    path = os.path.join(current_app.config['UPLOAD_FOLDER'], doc.stored_name)
    if not os.path.isfile(path) and doc.file_data is None:
        abort(404)
    append_audit(current_user.id, 'VIEW', doc.id, 'Document viewed')
    db.session.commit()
    ext = doc.original_name.rsplit('.', 1)[-1].lower() if '.' in doc.original_name else ''
    response = _serve_document_file(doc, as_attachment=ext not in (SAFE_INLINE | SAFE_TEXT))
    response.headers['X-Frame-Options'] = 'SAMEORIGIN'
    response.headers['Content-Security-Policy'] = "frame-ancestors 'self'; sandbox"
    return response


@bp.get('/documents/<int:document_id>/download')
@login_required
def download_document(document_id):
    doc = db.session.get(Document, document_id)
    authorize(doc, current_user, 'download')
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
    authorize(doc, current_user, 'manage')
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
    append_audit(current_user.id, 'DELETE', doc.id, f'Deleted {doc.original_name}')
    db.session.commit()
    flash('Document deleted and all active shares revoked.', 'success')
    return redirect(url_for('documents.documents'))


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
                return redirect(url_for('documents.profile'))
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
                return redirect(url_for('documents.profile'))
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
            return redirect(url_for('documents.profile'))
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
