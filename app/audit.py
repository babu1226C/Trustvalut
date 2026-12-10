import hashlib
import json
from datetime import timezone
from sqlalchemy import text
from . import db
from .models import AuditLog

GENESIS = '0' * 64
AUDIT_LOCK_KEY = 948271635


def append_audit(actor_id, action, document_id=None, details=''):
    """Append one hash-linked event in the same transaction as the business action."""
    if db.engine.dialect.name == 'postgresql':
        db.session.execute(text('SELECT pg_advisory_xact_lock(:key)'), {'key': AUDIT_LOCK_KEY})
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
    db.session.add(AuditLog(actor_id=actor_id, action=action, document_id=document_id,
                            details=details or '', timestamp=timestamp,
                            previous_hash=previous_hash, entry_hash=entry_hash))
    db.session.flush()


def verify_audit_chain():
    previous_hash = GENESIS
    for row in AuditLog.query.order_by(AuditLog.id.asc()).all():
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
        previous_hash = row.entry_hash
    return True
