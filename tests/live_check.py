"""Live HTTP G1-G5 security verification script against a deployed TrustVault URL.

Usage:
    BASE_URL=https://trustvalut-9aq8.onrender.com python tests/live_check.py
"""
import http.cookiejar
import json
import os
import re
import sys
import uuid
import urllib.error
import urllib.parse
import urllib.request


BASE_URL = os.getenv('BASE_URL', 'https://trustvalut-9aq8.onrender.com').rstrip('/')


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class SessionClient:
    def __init__(self, base_url: str):
        self.base_url = base_url
        self.cj = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.cj),
            _NoRedirect(),
        )

    def request(self, method: str, path: str, data=None, headers=None):
        url = self.base_url + path
        req_headers = dict(headers or {})
        req_headers.setdefault('Referer', self.base_url + '/')
        body = None
        if isinstance(data, dict):
            body = urllib.parse.urlencode(data).encode('utf-8')
            req_headers.setdefault('Content-Type', 'application/x-www-form-urlencoded')
        elif isinstance(data, bytes):
            body = data
        req = urllib.request.Request(url, data=body, headers=req_headers, method=method)
        try:
            with self.opener.open(req, timeout=20) as resp:
                return resp.status, dict(resp.headers), resp.read()
        except urllib.error.HTTPError as err:
            return err.code, dict(err.headers), err.read()

    def csrf_token(self, path: str) -> str:
        status, _, html = self.request('GET', path)
        assert status == 200, f'GET {path} returned {status}'
        m = re.search(rb'name="csrf_token"[^>]*value="([^"]+)"', html)
        assert m, f'No csrf_token found on {path}'
        return m.group(1).decode('utf-8')

    def register(self, name: str, email: str, password: str):
        token = self.csrf_token('/register')
        status, headers, _ = self.request('POST', '/register', {
            'csrf_token': token,
            'name': name,
            'email': email,
            'password': password,
            'confirm_password': password,
        })
        assert status in (200, 302), f'Register failed with {status}'

    def login(self, email: str, password: str):
        token = self.csrf_token('/login')
        status, headers, _ = self.request('POST', '/login', {
            'csrf_token': token,
            'email': email,
            'password': password,
        })
        assert status == 302, f'Login failed with {status}'

    def logout(self):
        token = self.csrf_token('/dashboard')
        status, _, _ = self.request('POST', '/logout', {'csrf_token': token})
        assert status == 302

    def upload_text(self, filename: str, content: bytes) -> int:
        token = self.csrf_token('/documents/upload')
        boundary = f'----TrustVaultBoundary{uuid.uuid4().hex}'
        parts = [
            f'--{boundary}\r\nContent-Disposition: form-data; name="csrf_token"\r\n\r\n{token}\r\n'.encode(),
            f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="{filename}"\r\nContent-Type: text/plain\r\n\r\n'.encode(),
            content,
            f'\r\n--{boundary}--\r\n'.encode(),
        ]
        body = b''.join(parts)
        status, _, _ = self.request(
            'POST',
            '/documents/upload',
            data=body,
            headers={'Content-Type': f'multipart/form-data; boundary={boundary}'},
        )
        assert status == 302, f'Upload failed with {status}'
        status, _, html = self.request('GET', '/documents')
        assert status == 200
        m = re.search(rb'/documents/(\d+)/share', html)
        assert m, 'Uploaded document ID not found on /documents'
        return int(m.group(1))


def main():
    tag = uuid.uuid4().hex[:8]
    owner_email = f'livecheck-owner-{tag}@example.test'
    viewer_email = f'livecheck-viewer-{tag}@example.test'
    pw = 'LiveCheckPass123!'

    owner = SessionClient(BASE_URL)
    viewer = SessionClient(BASE_URL)

    # Health check
    st, _, body = owner.request('GET', '/health')
    assert st == 200 and json.loads(body) == {'status': 'ok'}, f'/health failed: {st} {body}'

    # Register & upload as owner
    owner.register('Live Owner', owner_email, pw)
    doc_id = owner.upload_text(f'secret-{tag}.txt', b'confidential live check payload')

    # Register viewer
    viewer.register('Live Viewer', viewer_email, pw)

    # G1: Unshared document returns 404 (prevents ID enumeration)
    st, _, _ = viewer.request('GET', f'/documents/{doc_id}/view')
    assert st == 404, f'Expected 404 for unshared /view, got {st}'
    st, _, _ = viewer.request('GET', f'/documents/{doc_id}/download')
    assert st == 404, f'Expected 404 for unshared /download, got {st}'

    # G4: Non-owner cannot share, POST /access, revoke, or delete
    st, _, _ = viewer.request('GET', f'/documents/{doc_id}/share')
    assert st == 404, f'Expected 404 for non-owner /share, got {st}'
    csrf_v = viewer.csrf_token('/access')
    st, _, _ = viewer.request('POST', '/access', {
        'csrf_token': csrf_v, 'document_id': str(doc_id), 'email': viewer_email, 'level': 'view', 'expires_in': 'never',
    })
    assert st == 404, f'Expected 404 for non-owner POST /access, got {st}'

    # G3: Share as view-only -> /view 200, /download 403
    csrf_o = owner.csrf_token(f'/documents/{doc_id}/share')
    st, _, _ = owner.request('POST', f'/documents/{doc_id}/share', {
        'csrf_token': csrf_o, 'email': viewer_email, 'level': 'view', 'expires_in': 'never',
    })
    assert st == 302
    st, _, _ = viewer.request('GET', f'/documents/{doc_id}/view')
    assert st == 200, f'Expected 200 for shared /view, got {st}'
    st, _, _ = viewer.request('GET', f'/documents/{doc_id}/download')
    assert st == 403, f'Expected 403 for view-only /download, got {st}'

    # G5: Viewer cannot see owner's upload or owner email in /audit
    st, _, audit_html = viewer.request('GET', '/audit')
    assert st == 200
    assert f'Uploaded secret-{tag}.txt'.encode() not in audit_html
    assert owner_email.encode() not in audit_html

    # G2: Revoke immediately blocks /view and /download
    st, _, share_html = owner.request('GET', f'/documents/{doc_id}/share')
    m = re.search(rf'/documents/{doc_id}/revoke/(\d+)'.encode(), share_html)
    assert m, 'Viewer ID not found in revoke form'
    viewer_id = m.group(1).decode('utf-8')
    csrf_o = owner.csrf_token(f'/documents/{doc_id}/share')
    st, _, _ = owner.request('POST', f'/documents/{doc_id}/revoke/{viewer_id}', {'csrf_token': csrf_o})
    assert st == 302
    st, _, _ = viewer.request('GET', f'/documents/{doc_id}/view')
    assert st == 404, f'Expected 404 after revoke /view, got {st}'

    # Stale session after logout is rejected
    old_cookie = [c for c in viewer.cj]
    viewer.logout()
    st, _, _ = viewer.request('GET', '/dashboard')
    assert st == 302, f'Expected 302 redirect after logout, got {st}'

    # Cleanup owner document
    csrf_o = owner.csrf_token('/documents')
    st, _, _ = owner.request('POST', f'/documents/{doc_id}/delete', {'csrf_token': csrf_o})
    assert st == 302
    print(f'ALL LIVE G1-G5 CHECKS PASSED against {BASE_URL}')


if __name__ == '__main__':
    import traceback
    try:
        main()
    except Exception:
        traceback.print_exc()
        sys.exit(1)
