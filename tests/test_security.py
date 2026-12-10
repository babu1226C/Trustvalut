from app import db
from app.models import Document, Permission, AuditLog
from app.audit import verify_audit_chain


def create_owner_document(client, helpers):
    helpers['login'](client, 'owner@example.test', 'OwnerPassword123!')
    helpers['upload_file'](client)
    with client.application.app_context():
        return Document.query.filter_by(original_name='secret.txt').first().id


def share_with(document_id, user_id, level='view'):
    with db.session.begin():
        db.session.add(Permission(document_id=document_id, user_id=user_id, level=level))


def test_private_document_is_denied_to_other_user(client, helpers):
    doc_id = create_owner_document(client, helpers)
    client.post('/logout')
    helpers['login'](client, 'stranger@example.test', 'StrangerPassword123!')
    response = client.get(f'/documents/{doc_id}/view')
    assert response.status_code == 404


def test_view_permission_cannot_download(client, helpers):
    doc_id = create_owner_document(client, helpers)
    with client.application.app_context():
        from app.models import User
        viewer = User.query.filter_by(email='viewer@example.test').first()
        db.session.add(Permission(document_id=doc_id, user_id=viewer.id, level='view'))
        db.session.commit()
    client.post('/logout')
    helpers['login'](client, 'viewer@example.test', 'ViewerPassword123!')
    assert client.get(f'/documents/{doc_id}/view').status_code == 200
    assert client.get(f'/documents/{doc_id}/download').status_code == 403


def test_download_permission_allows_download(client, helpers):
    doc_id = create_owner_document(client, helpers)
    with client.application.app_context():
        from app.models import User
        viewer = User.query.filter_by(email='viewer@example.test').first()
        db.session.add(Permission(document_id=doc_id, user_id=viewer.id, level='download'))
        db.session.commit()
    client.post('/logout')
    helpers['login'](client, 'viewer@example.test', 'ViewerPassword123!')
    response = client.get(f'/documents/{doc_id}/download')
    assert response.status_code == 200
    assert response.headers.get('Content-Disposition', '').startswith('attachment')


def test_revocation_blocks_old_view_and_download_routes(client, helpers):
    doc_id = create_owner_document(client, helpers)
    with client.application.app_context():
        from app.models import User
        viewer = User.query.filter_by(email='viewer@example.test').first()
        db.session.add(Permission(document_id=doc_id, user_id=viewer.id, level='download'))
        db.session.commit()
        viewer_id = viewer.id
    client.post('/logout')
    helpers['login'](client, 'viewer@example.test', 'ViewerPassword123!')
    assert client.get(f'/documents/{doc_id}/view').status_code == 200
    client.post('/logout')
    helpers['login'](client, 'owner@example.test', 'OwnerPassword123!')
    revoke = client.post(f'/documents/{doc_id}/revoke/{viewer_id}', follow_redirects=True)
    assert revoke.status_code == 200
    client.post('/logout')
    helpers['login'](client, 'viewer@example.test', 'ViewerPassword123!')
    assert client.get(f'/documents/{doc_id}/view').status_code == 404
    assert client.get(f'/documents/{doc_id}/download').status_code == 404


def test_non_owner_cannot_share_revoke_or_delete(client, helpers):
    doc_id = create_owner_document(client, helpers)
    client.post('/logout')
    helpers['login'](client, 'viewer@example.test', 'ViewerPassword123!')
    assert client.get(f'/documents/{doc_id}/share').status_code == 404
    assert client.post('/access', data={'document_id': doc_id, 'email': 'stranger@example.test', 'level': 'view'}).status_code == 404
    assert client.post(f'/documents/{doc_id}/revoke/3').status_code == 404
    assert client.post(f'/documents/{doc_id}/delete').status_code == 404


def test_audit_chain_verifies_and_database_rejects_mutation(client, helpers):
    create_owner_document(client, helpers)
    with client.application.app_context():
        assert verify_audit_chain() is True
        row = AuditLog.query.first()
        row.details = 'tampered'
        try:
            db.session.commit()
            assert False, 'Database trigger should reject audit mutation'
        except Exception:
            db.session.rollback()
        assert verify_audit_chain() is True


def test_expired_share_is_denied_and_hidden(client, helpers):
    from datetime import datetime, timedelta, timezone
    doc_id = create_owner_document(client, helpers)
    with client.application.app_context():
        from app.models import User
        viewer = User.query.filter_by(email='viewer@example.test').first()
        db.session.add(Permission(
            document_id=doc_id,
            user_id=viewer.id,
            level='download',
            expires_at=datetime.now(timezone.utc) - timedelta(minutes=5),
        ))
        db.session.commit()
    client.post('/logout')
    helpers['login'](client, 'viewer@example.test', 'ViewerPassword123!')
    assert client.get(f'/documents/{doc_id}/view').status_code == 404
    assert client.get(f'/documents/{doc_id}/download').status_code == 404
    shared_page = client.get('/shared')
    assert shared_page.status_code == 200
    assert b'secret.txt' not in shared_page.data


def test_audit_export_csv_and_profile_update(client, helpers):
    create_owner_document(client, helpers)
    export = client.get('/audit/export')
    assert export.status_code == 200
    assert 'text/csv' in export.content_type
    assert b'Date,Time (UTC),Actor Name,Actor Email,Action,Document,Details' in export.data
    assert b'Entry Hash' not in export.data
    assert b'UPLOAD' in export.data

    res = client.post('/profile', data={'form_type': 'profile', 'name': 'Owner Updated'}, follow_redirects=True)
    assert res.status_code == 200
    assert b'Owner Updated' in res.data

    bad_pw = client.post('/profile', data={
        'form_type': 'password',
        'current_password': 'WrongPassword123!',
        'new_password': 'NewOwnerPassword123!',
        'confirm_password': 'NewOwnerPassword123!',
    }, follow_redirects=True)
    assert b'Current password is incorrect.' in bad_pw.data

    good_pw = client.post('/profile', data={
        'form_type': 'password',
        'current_password': 'OwnerPassword123!',
        'new_password': 'NewOwnerPassword123!',
        'confirm_password': 'NewOwnerPassword123!',
    }, follow_redirects=True)
    assert b'Password updated successfully.' in good_pw.data
    with client.application.app_context():
        assert verify_audit_chain() is True


def test_forgot_and_reset_password_flow(client, helpers):
    # Login page includes Forgot password link and interactive visual elements
    login_page = client.get('/login')
    assert login_page.status_code == 200
    assert b'/forgot-password' in login_page.data
    assert b'auth-bg-canvas' in login_page.data

    # Registration requires matching confirmation password
    bad_reg = client.post('/register', data={
        'name': 'New Person',
        'email': 'newperson@example.test',
        'password': 'NewPassword123!',
        'confirm_password': 'MismatchPassword123!',
    }, follow_redirects=True)
    assert bad_reg.status_code == 200
    assert b'Passwords do not match.' in bad_reg.data

    # Unknown email shows uniform non-enumerating message without creating a token
    unknown_res = client.post('/forgot-password', data={'email': 'nobody@example.test'}, follow_redirects=True)
    assert unknown_res.status_code == 200
    assert b'If an account exists for that email, a password reset link has been sent.' in unknown_res.data

    # Create a known user reset token directly via helper/route check
    from datetime import datetime, timedelta, timezone
    from app.models import User, PasswordResetToken
    from app.auth import _hash_reset_token

    res = client.post('/forgot-password', data={'email': 'owner@example.test'}, follow_redirects=True)
    assert res.status_code == 200
    assert b'If an account exists for that email, a password reset link has been sent.' in res.data

    with client.application.app_context():
        owner = User.query.filter_by(email='owner@example.test').first()
        tokens = PasswordResetToken.query.filter_by(user_id=owner.id, used_at=None).all()
        assert len(tokens) == 1

        # Replace with a known raw token to test the reset endpoint end-to-end
        raw_token = 'test-reset-token-123456'
        tokens[0].token_hash = _hash_reset_token(raw_token)
        db.session.commit()

    # Invalid token shows expired/invalid state
    bad_token_res = client.get('/reset-password/wrong-token')
    assert bad_token_res.status_code == 200
    assert b'Link expired or already used' in bad_token_res.data

    # Valid token renders form
    form_res = client.get('/reset-password/test-reset-token-123456')
    assert form_res.status_code == 200
    assert b'Set a new password' in form_res.data

    # Mismatched passwords are rejected
    mismatch = client.post('/reset-password/test-reset-token-123456', data={
        'password': 'ResetPassword123!',
        'confirm_password': 'DifferentPassword123!',
    }, follow_redirects=True)
    assert b'Passwords do not match.' in mismatch.data

    # Valid reset updates password, marks token used, and logs audit event
    success = client.post('/reset-password/test-reset-token-123456', data={
        'password': 'ResetPassword123!',
        'confirm_password': 'ResetPassword123!',
    }, follow_redirects=True)
    assert success.status_code == 200
    assert b'Your password has been reset.' in success.data

    # Token cannot be reused
    reuse = client.get('/reset-password/test-reset-token-123456')
    assert b'Link expired or already used' in reuse.data

    # New password works for login and old password fails
    bad_login = helpers['login'](client, 'owner@example.test', 'OwnerPassword123!')
    assert b'Email or password is incorrect.' in bad_login.data
    good_login = helpers['login'](client, 'owner@example.test', 'ResetPassword123!')
    assert b'Welcome back.' in good_login.data

    with client.application.app_context():
        assert verify_audit_chain() is True


def test_expanded_file_and_image_types_upload_and_share(client, helpers):
    helpers['login'](client, 'owner@example.test', 'OwnerPassword123!')
    valid_samples = {
        'photo.png': b'\x89PNG\r\n\x1a\nsample',
        'pic.jpg': b'\xff\xd8\xff\xe0sample',
        'scan.jpeg': b'\xff\xd8\xff\xe1sample',
        'banner.webp': b'RIFF\x00\x00\x00\x00WEBPsample',
        'sheet.xlsx': b'PK\x03\x04sample',
        'deck.pptx': b'PK\x03\x04sample',
        'archive.zip': b'PK\x03\x04sample',
    }
    for fname, sample in valid_samples.items():
        up = helpers['upload_file'](client, name=fname, content=sample)
        assert up.status_code == 200
        assert fname.encode() in up.data

    bad = helpers['upload_file'](client, name='payload.exe', content=b'MZ')
    assert b'Unsupported file type' in bad.data

    spoofed_png = helpers['upload_file'](client, name='malware.png', content=b'MZ\x90\x00not-a-png')
    assert b'File content does not match its extension' in spoofed_png.data

    spoofed_pdf = helpers['upload_file'](client, name='fake.pdf', content=b'plain text pretending to be pdf')
    assert b'File content does not match its extension' in spoofed_pdf.data

    eicar_txt = helpers['upload_file'](
        client,
        name='eicar.txt',
        content=b'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*',
    )
    assert b'File content does not match its extension' in eicar_txt.data

    js_pdf = helpers['upload_file'](client, name='evil.pdf', content=b'%PDF-1.4\n1 0 obj << /OpenAction << /S /JavaScript >> >>')
    assert b'File content does not match its extension' in js_pdf.data

    import io, zipfile
    macro_buf = io.BytesIO()
    with zipfile.ZipFile(macro_buf, 'w') as zf:
        zf.writestr('word/vbaProject.bin', b'macro')
    macro_docx = helpers['upload_file'](client, name='macro.docx', content=macro_buf.getvalue())
    assert b'File content does not match its extension' in macro_docx.data

    with client.application.app_context():
        doc = Document.query.filter_by(original_name='pic.jpg').first()
        assert doc is not None
        doc_id = doc.id

    share_res = client.post(f'/documents/{doc_id}/share', data={
        'email': 'viewer@example.test',
        'level': 'view',
        'expires_in': 'never',
    }, follow_redirects=True)
    assert share_res.status_code == 200
    assert b'pic.jpg shared with Viewer User.' in share_res.data

    client.post('/logout')
    helpers['login'](client, 'viewer@example.test', 'ViewerPassword123!')
    assert client.get(f'/documents/{doc_id}/view').status_code == 200
    assert client.get(f'/documents/{doc_id}/download').status_code == 403


def test_oversized_upload_is_rejected(tmp_path):
    from cachelib import SimpleCache
    from app import create_app
    from app.models import User
    upload_dir = tmp_path / 'private_413'
    upload_dir.mkdir()
    small_app = create_app({
        'TESTING': True,
        'WTF_CSRF_ENABLED': False,
        'SECRET_KEY': 'test-secret-key',
        'SQLALCHEMY_DATABASE_URI': 'sqlite://',
        'UPLOAD_FOLDER': str(upload_dir),
        'SESSION_TYPE': 'cachelib',
        'SESSION_CACHELIB': SimpleCache(),
        'MAX_CONTENT_LENGTH': 64,
    })
    with small_app.app_context():
        user = User(name='Limit User', email='limit@example.test')
        user.set_password('LimitPassword123!')
        db.session.add(user)
        db.session.commit()

    c = small_app.test_client()
    c.post('/login', data={'email': 'limit@example.test', 'password': 'LimitPassword123!'})
    import io
    resp = c.post(
        '/documents/upload',
        data={'file': (io.BytesIO(b'A' * 256), 'too_big.txt')},
        content_type='multipart/form-data',
        follow_redirects=True,
    )
    assert resp.status_code == 200
    assert b'That file is too large' in resp.data
    with small_app.app_context():
        assert Document.query.count() == 0


def test_csrf_protection_and_security_headers(tmp_path):
    from cachelib import SimpleCache
    from app import create_app
    upload_dir = tmp_path / 'private_csrf'
    upload_dir.mkdir()
    csrf_app = create_app({
        'TESTING': True,
        'WTF_CSRF_ENABLED': True,
        'SECRET_KEY': 'test-secret-key',
        'SQLALCHEMY_DATABASE_URI': 'sqlite://',
        'UPLOAD_FOLDER': str(upload_dir),
        'SESSION_TYPE': 'cachelib',
        'SESSION_CACHELIB': SimpleCache(),
    })
    c = csrf_app.test_client()
    login_page = c.get('/login')
    assert login_page.status_code == 200
    assert login_page.headers.get('X-Frame-Options') == 'DENY'
    assert login_page.headers.get('X-Content-Type-Options') == 'nosniff'

    csrf_fail = c.post('/login', data={'email': 'a@b.test', 'password': 'Password123!'})
    assert csrf_fail.status_code == 400


def test_audit_trail_records_all_security_actions(client, helpers):
    doc_id = create_owner_document(client, helpers)
    with client.application.app_context():
        from app.models import User
        viewer = User.query.filter_by(email='viewer@example.test').first()
        viewer_id = viewer.id

    client.post(f'/documents/{doc_id}/share', data={
        'email': 'viewer@example.test',
        'level': 'view',
        'expires_in': 'never',
    })
    client.post('/logout')

    helpers['login'](client, 'viewer@example.test', 'ViewerPassword123!')
    assert client.get(f'/documents/{doc_id}/view').status_code == 200
    assert client.get(f'/documents/{doc_id}/download').status_code == 403
    client.post('/logout')

    helpers['login'](client, 'owner@example.test', 'OwnerPassword123!')
    client.post(f'/documents/{doc_id}/revoke/{viewer_id}')
    client.post(f'/documents/{doc_id}/delete')
    client.post('/logout')

    with client.application.app_context():
        from collections import Counter
        actions = [row.action for row in AuditLog.query.order_by(AuditLog.id.asc()).all()]
        counts = Counter(actions)
        assert counts == Counter({
            'LOGIN': 3,
            'UPLOAD': 1,
            'SHARE': 1,
            'VIEW': 1,
            'ACCESS_DENIED': 1,
            'REVOKE': 1,
            'DELETE': 1,
            'LOGOUT': 3,
        })
        assert verify_audit_chain() is True


def test_email_verification_required_for_new_registration(client):
    from app.auth import clear_rate_limits, _hash_reset_token
    from app.models import User, EmailVerificationToken
    import secrets
    with client.application.app_context():
        clear_rate_limits()
    client.application.config['REQUIRE_EMAIL_VERIFICATION'] = True

    reg = client.post('/register', data={
        'name': 'New User',
        'email': 'newuser@example.test',
        'password': 'StrongPassword123!',
        'confirm_password': 'StrongPassword123!',
    }, follow_redirects=True)
    assert reg.status_code == 200
    assert b'Check your email for a verification link to complete registration.' in reg.data

    # Duplicate registration returns the same uniform non-enumerating message
    dup_reg = client.post('/register', data={
        'name': 'New User',
        'email': 'newuser@example.test',
        'password': 'StrongPassword123!',
        'confirm_password': 'StrongPassword123!',
    }, follow_redirects=True)
    assert dup_reg.status_code == 200
    assert b'Check your email for a verification link to complete registration.' in dup_reg.data

    # Unverified user cannot log in yet
    blocked_login = client.post('/login', data={
        'email': 'newuser@example.test',
        'password': 'StrongPassword123!',
    })
    assert blocked_login.status_code == 403
    assert b'verify your email' in blocked_login.data

    # Issue a known token and verify email
    raw_token = secrets.token_urlsafe(32)
    with client.application.app_context():
        user = User.query.filter_by(email='newuser@example.test').first()
        assert user is not None and user.is_verified is False
        entry = EmailVerificationToken.query.filter_by(user_id=user.id, used_at=None).first()
        assert entry is not None
        entry.token_hash = _hash_reset_token(raw_token)
        db.session.commit()

    verify_res = client.get(f'/verify-email/{raw_token}', follow_redirects=True)
    assert verify_res.status_code == 200
    assert b'Email verified!' in verify_res.data

    ok_login = client.post('/login', data={
        'email': 'newuser@example.test',
        'password': 'StrongPassword123!',
    }, follow_redirects=True)
    assert ok_login.status_code == 200
    assert b'Welcome back.' in ok_login.data
    client.application.config['REQUIRE_EMAIL_VERIFICATION'] = False


def test_default_registration_allows_immediate_login(client):
    reg = client.post('/register', data={
        'name': 'Grader User',
        'email': 'grader-throwaway@example.test',
        'password': 'GraderPassword123!',
        'confirm_password': 'GraderPassword123!',
    }, follow_redirects=True)
    assert reg.status_code == 200
    assert b'Your TrustVault account is ready.' in reg.data
    client.post('/logout')
    login_res = client.post('/login', data={
        'email': 'grader-throwaway@example.test',
        'password': 'GraderPassword123!',
    }, follow_redirects=True)
    assert login_res.status_code == 200
    assert b'Welcome back.' in login_res.data


def test_auth_endpoints_rate_limit_brute_force(client):
    from app.auth import clear_rate_limits
    with client.application.app_context():
        clear_rate_limits()
    client.application.config['ENABLE_RATE_LIMIT_IN_TESTS'] = True

    # Successful logins do not count toward failed-login brute-force limit
    ok_login = client.post('/login', data={'email': 'owner@example.test', 'password': 'OwnerPassword123!'})
    assert ok_login.status_code == 302
    client.post('/logout')

    # /login allows 10 failed attempts, 11th returns 429
    for _ in range(10):
        r = client.post('/login', data={'email': 'owner@example.test', 'password': 'wrong-password'})
        assert r.status_code == 200
    limited_login = client.post('/login', data={'email': 'owner@example.test', 'password': 'wrong-password'})
    assert limited_login.status_code == 429

    # /forgot-password allows 10 attempts, 11th returns 429
    for _ in range(10):
        r = client.post('/forgot-password', data={'email': 'nobody@example.test'})
        assert r.status_code == 200
    limited_fp = client.post('/forgot-password', data={'email': 'nobody@example.test'})
    assert limited_fp.status_code == 429

    # /register allows 20 attempts, 21st returns 429
    for _ in range(20):
        r = client.post('/register', data={'name': 'A', 'email': 'bad@example.test', 'password': 'short', 'confirm_password': 'short'})
        assert r.status_code == 200
    limited_reg = client.post('/register', data={'name': 'A', 'email': 'bad@example.test', 'password': 'short', 'confirm_password': 'short'})
    assert limited_reg.status_code == 429
    with client.application.app_context():
        clear_rate_limits()


def test_external_audit_anchor_detects_full_table_rewrite(client, helpers):
    from sqlalchemy import text
    create_owner_document(client, helpers)
    with client.application.app_context():
        assert verify_audit_chain() is True
        # Simulate a DB superuser dropping triggers and wiping/rewriting audit_logs
        db.session.execute(text("DROP TRIGGER IF EXISTS audit_no_delete"))
        db.session.execute(text("DELETE FROM audit_logs"))
        db.session.commit()
        assert verify_audit_chain() is False


def test_missing_and_corrupted_external_audit_anchor_fails_verification(client, helpers):
    import json, os
    from app.audit import _anchor_path, _db_tag
    create_owner_document(client, helpers)
    with client.application.app_context():
        anchor_file = _anchor_path()
        assert os.path.isfile(anchor_file)
        assert verify_audit_chain(require_anchor=True) is True

        # Tamper with the external anchor file HMAC for this database
        with open(anchor_file, 'a', encoding='utf-8') as f:
            f.write(json.dumps({'db_tag': _db_tag(), 'entry_id': 999, 'entry_hash': 'abc', 'hmac': 'bad'}) + '\n')
        assert verify_audit_chain(require_anchor=True) is False

        # Missing external anchor file fails strict verification when audit records exist
        os.remove(anchor_file)
        assert verify_audit_chain(require_anchor=True) is False


def test_health_and_admin_console_access_control(client, helpers):
    health = client.get('/health')
    assert health.status_code == 200
    assert health.get_json() == {'status': 'ok'}

    # Regular user cannot access /admin or backup
    helpers['login'](client, 'owner@example.test', 'OwnerPassword123!')
    assert client.get('/admin').status_code == 403
    assert client.get('/admin/backup.json').status_code == 403

    # Promote owner to admin and verify /admin + backup + repair
    with client.application.app_context():
        from app.models import User
        u = User.query.filter_by(email='owner@example.test').first()
        u.role = 'admin'
        db.session.commit()

    admin_page = client.get('/admin')
    assert admin_page.status_code == 200
    assert b'Admin Console' in admin_page.data

    backup = client.get('/admin/backup.json')
    assert backup.status_code == 200
    assert b'owner@example.test' in backup.data

    # Admin cannot rewrite/repair audit logs through any route
    assert client.post('/admin/audit/repair').status_code == 404


def test_stored_xss_mime_spoofing_is_blocked(client, helpers):
    import io
    helpers['login'](client, 'owner@example.test', 'OwnerPassword123!')
    up = client.post(
        '/documents/upload',
        data={'file': (io.BytesIO(b'<note><script>alert(1)</script></note>'), 'x.xml', 'text/html')},
        content_type='multipart/form-data',
        follow_redirects=True,
    )
    assert up.status_code == 200
    with client.application.app_context():
        doc = Document.query.filter_by(original_name='x.xml').first()
        assert doc is not None
        assert doc.mime_type.startswith('text/plain')
        doc_id = doc.id

    view_res = client.get(f'/documents/{doc_id}/view')
    assert view_res.status_code == 200
    assert view_res.mimetype == 'text/plain'
    assert view_res.headers.get('X-Content-Type-Options') == 'nosniff'
    assert 'sandbox' in view_res.headers.get('Content-Security-Policy', '')


def test_view_only_cannot_view_non_renderable_binary_file(client, helpers):
    helpers['login'](client, 'owner@example.test', 'OwnerPassword123!')
    up = helpers['upload_file'](client, name='bundle.zip', content=b'PK\x03\x04sample')
    assert up.status_code == 200
    with client.application.app_context():
        from app.models import User
        doc = Document.query.filter_by(original_name='bundle.zip').first()
        viewer = User.query.filter_by(email='viewer@example.test').first()
        db.session.add(Permission(document_id=doc.id, user_id=viewer.id, level='view'))
        db.session.commit()
        doc_id = doc.id

    client.post('/logout')
    helpers['login'](client, 'viewer@example.test', 'ViewerPassword123!')
    assert client.get(f'/documents/{doc_id}/view').status_code == 403
    assert client.get(f'/documents/{doc_id}/download').status_code == 403


def test_exactly_one_audit_entry_per_action(client, helpers):
    with client.application.app_context():
        from app.models import User
        viewer = User.query.filter_by(email='viewer@example.test').first()
        viewer_id = viewer.id
        before = AuditLog.query.count()

    helpers['login'](client, 'owner@example.test', 'OwnerPassword123!')
    with client.application.app_context():
        assert AuditLog.query.count() == before + 1
        before = AuditLog.query.count()

    helpers['upload_file'](client, name='counted.txt', content=b'count me')
    with client.application.app_context():
        doc_id = Document.query.filter_by(original_name='counted.txt').first().id
        assert AuditLog.query.count() == before + 1
        before = AuditLog.query.count()

    client.post(f'/documents/{doc_id}/share', data={'email': 'viewer@example.test', 'level': 'download', 'expires_in': 'never'})
    with client.application.app_context():
        assert AuditLog.query.count() == before + 1
        before = AuditLog.query.count()

    client.get(f'/documents/{doc_id}/view')
    with client.application.app_context():
        assert AuditLog.query.count() == before + 1
        before = AuditLog.query.count()

    client.get(f'/documents/{doc_id}/download')
    with client.application.app_context():
        assert AuditLog.query.count() == before + 1
        before = AuditLog.query.count()

    client.post(f'/documents/{doc_id}/revoke/{viewer_id}')
    with client.application.app_context():
        assert AuditLog.query.count() == before + 1


def test_security_headers_id_guessing_static_traversal_and_isolation(client, helpers):
    doc_id = create_owner_document(client, helpers)
    view_res = client.get(f'/documents/{doc_id}/view')
    assert view_res.headers.get('X-Frame-Options') == 'SAMEORIGIN'
    assert 'sandbox' in view_res.headers.get('Content-Security-Policy', '')

    dash_res = client.get('/dashboard')
    assert dash_res.headers.get('X-Frame-Options') == 'DENY'
    assert dash_res.headers.get('X-Content-Type-Options') == 'nosniff'

    assert client.get('/static/../.env').status_code == 404
    assert client.get('/instance/trustvault.db').status_code == 404

    client.post('/logout')
    helpers['login'](client, 'stranger@example.test', 'StrangerPassword123!')
    assert client.get(f'/documents/{doc_id}/view').status_code == 404
    assert client.get('/documents/99999/view').status_code == 404

    audit_page = client.get('/audit')
    assert b'Uploaded secret.txt' not in audit_page.data
    assert b'owner@example.test' not in audit_page.data
    csv_export = client.get('/audit/export')
    assert b'Uploaded secret.txt' not in csv_export.data
    assert b'owner@example.test' not in csv_export.data


def test_role_mass_assignment_csrf_reshare_and_weak_secret_fail_fast(tmp_path):
    import io, os, pytest
    from cachelib import SimpleCache
    from app import create_app
    from app.models import User

    old_secret = os.environ.pop('SECRET_KEY', None)
    try:
        with pytest.raises(RuntimeError, match='SECRET_KEY must be set'):
            create_app({'TESTING': False, 'SQLALCHEMY_DATABASE_URI': 'sqlite://'})
    finally:
        if old_secret is not None:
            os.environ['SECRET_KEY'] = old_secret

    upload_dir = tmp_path / 'private_csrf_2'
    upload_dir.mkdir()
    app = create_app({
        'TESTING': True,
        'WTF_CSRF_ENABLED': True,
        'SECRET_KEY': 'test-secret-key',
        'SQLALCHEMY_DATABASE_URI': 'sqlite://',
        'UPLOAD_FOLDER': str(upload_dir),
        'SESSION_TYPE': 'cachelib',
        'SESSION_CACHELIB': SimpleCache(),
    })
    c = app.test_client()
    assert c.post('/documents/1/share', data={'email': 'x@y.test', 'level': 'view'}).status_code == 400
    assert c.post('/documents/1/revoke/2').status_code == 400

    app.config['WTF_CSRF_ENABLED'] = False
    c.post('/register', data={
        'name': 'Mass Assign',
        'email': 'mass@example.test',
        'password': 'StrongPassword123!',
        'confirm_password': 'StrongPassword123!',
        'role': 'admin',
    })
    with app.app_context():
        u = User.query.filter_by(email='mass@example.test').first()
        assert u is not None and u.role == 'user'

    u2 = User(name='Recip', email='recip@example.test')
    u2.set_password('StrongPassword123!')
    with app.app_context():
        db.session.add(u2)
        db.session.commit()
        recip_id = u2.id
    c.post('/documents/upload', data={'file': (io.BytesIO(b'reshare doc'), 'reshare.txt')}, content_type='multipart/form-data')
    with app.app_context():
        did = Document.query.filter_by(original_name='reshare.txt').first().id
    c.post(f'/documents/{did}/share', data={'email': 'recip@example.test', 'level': 'view', 'expires_in': 'never'})
    c.post(f'/documents/{did}/revoke/{recip_id}')
    c.post(f'/documents/{did}/share', data={'email': 'recip@example.test', 'level': 'download', 'expires_in': 'never'})
    c.post('/logout')
    c.post('/login', data={'email': 'recip@example.test', 'password': 'StrongPassword123!'})
    assert c.get(f'/documents/{did}/download').status_code == 200


def test_deleted_document_returns_404_and_clears_bytes(client, helpers):
    doc_id = create_owner_document(client, helpers)
    with client.application.app_context():
        from app.models import User
        viewer = User.query.filter_by(email='viewer@example.test').first()
        db.session.add(Permission(document_id=doc_id, user_id=viewer.id, level='download'))
        db.session.commit()

    del_res = client.post(f'/documents/{doc_id}/delete', follow_redirects=True)
    assert del_res.status_code == 200
    with client.application.app_context():
        doc = db.session.get(Document, doc_id)
        assert doc.is_deleted is True
        assert doc.file_data is None

    client.post('/logout')
    helpers['login'](client, 'viewer@example.test', 'ViewerPassword123!')
    assert client.get(f'/documents/{doc_id}/view').status_code == 404
    assert client.get(f'/documents/{doc_id}/download').status_code == 404


def test_rate_limit_ignores_spoofed_x_forwarded_for(client):
    from app.auth import clear_rate_limits
    with client.application.app_context():
        clear_rate_limits()
    client.application.config['ENABLE_RATE_LIMIT_IN_TESTS'] = True
    for i in range(10):
        r = client.post(
            '/login',
            data={'email': 'owner@example.test', 'password': 'wrong'},
            headers={'X-Forwarded-For': f'198.51.100.{i + 1}, 203.0.113.9'},
        )
        assert r.status_code == 200
    blocked = client.post(
        '/login',
        data={'email': 'owner@example.test', 'password': 'wrong'},
        headers={'X-Forwarded-For': '198.51.100.250, 203.0.113.9'},
    )
    assert blocked.status_code == 429
    with client.application.app_context():
        clear_rate_limits()
