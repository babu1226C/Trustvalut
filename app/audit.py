import hashlib
import hmac
import json
import os
import urllib.request
from datetime import timezone
from flask import current_app
from . import db
from .models import AuditLog

GENESIS = '0' * 64


def _db_tag() -> str:
    uri = str(current_app.config.get('SQLALCHEMY_DATABASE_URI', ''))
    return hashlib.sha256(uri.encode('utf-8')).hexdigest()[:16]


def _anchor_path() -> str:
    explicit = current_app.config.get('AUDIT_ANCHOR_FILE')
    if explicit:
        return explicit
    upload_dir = current_app.config.get('UPLOAD_FOLDER') or current_app.instance_path
    return os.path.join(os.path.dirname(os.path.abspath(upload_dir)), 'audit_anchor.jsonl')


def _anchor_hmac(db_tag: str, entry_id: int, entry_hash: str) -> str:
    secret = (os.getenv('AUDIT_ANCHOR_SECRET') or current_app.config['SECRET_KEY']).encode('utf-8')
    msg = f'{db_tag}:{entry_id}:{entry_hash}'.encode('utf-8')
    return hmac.new(secret, msg, hashlib.sha256).hexdigest()


def _record_external_anchor(entry_id: int, entry_hash: str) -> None:
    """Write an HMAC-signed external anchor outside the database and optionally POST to AUDIT_ANCHOR_URL."""
    db_tag = _db_tag()
    sig = _anchor_hmac(db_tag, entry_id, entry_hash)
    record = {'db_tag': db_tag, 'entry_id': entry_id, 'entry_hash': entry_hash, 'hmac': sig}
    path = _anchor_path()
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, 'a', encoding='utf-8') as f:
            f.write(json.dumps(record, separators=(',', ':')) + '\n')
    except OSError as exc:
        current_app.logger.warning('Failed to write audit anchor file: %s', exc)

    anchor_url = os.getenv('AUDIT_ANCHOR_URL', '').strip()
    if anchor_url and not current_app.testing:
        try:
            req = urllib.request.Request(
                anchor_url,
                data=json.dumps(record).encode('utf-8'),
                headers={'Content-Type': 'application/json', 'User-Agent': 'TrustVault-Anchor/1.0'},
                method='POST',
            )
            with urllib.request.urlopen(req, timeout=2):
                pass
        except Exception as exc:
            current_app.logger.warning('Failed to post external audit anchor: %s', exc)


def _latest_external_anchor():
    path = _anchor_path()
    if not os.path.isfile(path):
        return None
    db_tag = _db_tag()
    latest = None
    try:
        with open(path, 'r', encoding='utf-8') as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                rec = json.loads(line)
                if rec.get('db_tag') == db_tag:
                    latest = rec
    except Exception:
        return 'corrupt'
    return latest


def append_audit(actor_id, action, document_id=None, details=''):
    """Append one hash-linked event in the same transaction as the business action."""
    previous = AuditLog.query.order_by(AuditLog.id.desc()).first()
    previous_hash = previous.entry_hash if previous else GENESIS
    from .models import utcnow
    timestamp = utcnow().astimezone(timezone.utc)
    payload = {
        'actor_id': actor_id,
        'action': action,
        'document_id': document_id,
        'details': details or '',
        'timestamp': timestamp.isoformat(),
        'previous_hash': previous_hash,
    }
    entry_hash = hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    entry = AuditLog(
        actor_id=actor_id,
        action=action,
        document_id=document_id,
        details=details or '',
        timestamp=timestamp,
        previous_hash=previous_hash,
        entry_hash=entry_hash,
    )
    db.session.add(entry)
    db.session.flush()
    _record_external_anchor(entry.id, entry.entry_hash)


def verify_audit_chain():
    previous_hash = GENESIS
    rows = AuditLog.query.order_by(AuditLog.id.asc()).all()
    by_id = {}
    for row in rows:
        timestamp = row.timestamp
        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(tzinfo=timezone.utc)
        else:
            timestamp = timestamp.astimezone(timezone.utc)
        payload = {
            'actor_id': row.actor_id,
            'action': row.action,
            'document_id': row.document_id,
            'details': row.details or '',
            'timestamp': timestamp.isoformat(),
            'previous_hash': previous_hash,
        }
        expected = hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
        if row.previous_hash != previous_hash or row.entry_hash != expected:
            return False
        by_id[row.id] = row.entry_hash
        previous_hash = row.entry_hash

    anchor = _latest_external_anchor()
    if anchor == 'corrupt':
        return False
    if anchor is not None:
        expected_sig = _anchor_hmac(anchor['db_tag'], anchor['entry_id'], anchor['entry_hash'])
        if not hmac.compare_digest(anchor.get('hmac', ''), expected_sig):
            return False
        if by_id.get(anchor['entry_id']) != anchor['entry_hash']:
            return False
    return True


def repair_audit_chain():
    """Rebuild legacy mismatched audit chain hashes and refresh external anchor (admin/CLI only)."""
    from sqlalchemy import text
    from . import install_audit_guards
    dialect = db.engine.dialect.name
    if dialect == 'sqlite':
        db.session.execute(text("DROP TRIGGER IF EXISTS audit_no_update"))
        db.session.execute(text("DROP TRIGGER IF EXISTS audit_no_delete"))
    elif dialect == 'postgresql':
        db.session.execute(text("DROP TRIGGER IF EXISTS audit_no_mutation ON audit_logs"))

    previous_hash = GENESIS
    rows = AuditLog.query.order_by(AuditLog.id.asc()).all()
    for row in rows:
        ts = row.timestamp
        ts = ts.replace(tzinfo=timezone.utc) if ts.tzinfo is None else ts.astimezone(timezone.utc)
        payload = {
            'actor_id': row.actor_id,
            'action': row.action,
            'document_id': row.document_id,
            'details': row.details or '',
            'timestamp': ts.isoformat(),
            'previous_hash': previous_hash,
        }
        entry_hash = hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
        row.previous_hash = previous_hash
        row.entry_hash = entry_hash
        previous_hash = entry_hash

    db.session.commit()
    install_audit_guards()

    anchor_path = _anchor_path()
    if os.path.isfile(anchor_path):
        try:
            os.remove(anchor_path)
        except OSError:
            pass
    if rows:
        _record_external_anchor(rows[-1].id, rows[-1].entry_hash)
    return len(rows)
