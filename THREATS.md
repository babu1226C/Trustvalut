# TrustVault Threat Model

## Scope and assets

Assets: confidential uploaded files, account credentials, active permission records, session cookies and audit history. Trust boundaries: browser to Flask application, Flask application to PostgreSQL, and Flask application to private file storage.

## Threats, controls and proof

| Threat | Control | Test / evidence |
|---|---|---|
| Guessing or changing document IDs (G1) | Every view/download route loads the document and checks owner or current active permission on the server. Files are outside `static/`. | `test_private_document_is_denied_to_other_user`; `test_view_permission_cannot_download` |
| Direct API request bypasses hidden UI controls (G1/G3) | Authorization is performed in the Flask route; frontend visibility is not trusted. | Tests call the Flask endpoints directly with a recipient session. Repeat against deployed URL with separate accounts. |
| Reusing a link after revoke (G2) | No bearer file URL is issued. Every request re-queries the active permission row. | `test_revocation_blocks_old_view_and_download_routes` |
| Recipient changes another user's sharing (G4) | Share (`/documents/<id>/share`, `/access`), revoke, and delete routes call `can_manage()` and require owner or admin. | `test_non_owner_cannot_share_revoke_or_delete` |
| Same-origin preview vs clickjacking | Global `X-Frame-Options: DENY` on all routes except `/documents/<id>/view`, which uses `X-Frame-Options: SAMEORIGIN` and `Content-Security-Policy: frame-ancestors 'self'`. | Verified in `app/main.py` `view_document()` and `app/__init__.py` `security_headers()`. |
| Password reset token abuse | Reset tokens are `secrets.token_urlsafe(32)`, stored as SHA-256 hashes, single-use (`used_at`), expire in 30 minutes, and are sent only via email to registered accounts. | `test_forgot_and_reset_password_flow` |
| View-only user downloads (G3) | Download route requires permission level exactly `download`; `view` is insufficient. | `test_view_permission_cannot_download` |
| Unauthorized file type / oversized upload | Extension allowlist and Flask `MAX_CONTENT_LENGTH` (15 MB) limit. Files receive random server-side names. | `test_expanded_file_and_image_types_upload_and_share` (rejects `.exe`); `test_oversized_upload_is_rejected` (rejects > `MAX_CONTENT_LENGTH`) |
| Session theft / CSRF | HTTP-only, SameSite cookies; secure cookie flag for HTTPS; Flask-WTF CSRF protection on state-changing forms. | `test_csrf_protection_and_security_headers` (verifies `400` on missing CSRF token and `X-Frame-Options` / `X-Content-Type-Options`) |
| Audit entry alteration or deletion (G5) | SHA-256 previous-hash chain; SQLite/PostgreSQL triggers reject UPDATE/DELETE; PostgreSQL advisory lock serializes chain appends. | `test_audit_chain_verifies_and_database_rejects_mutation`; `test_audit_trail_records_all_security_actions` |
| Malicious insider rewrites the whole database | Hash chain detects ordinary row edits but cannot defeat a database superuser rewriting all rows and hashes. | Production hardening: anchor chain head outside the database in independently controlled immutable storage; test restoration and verification. |
| Public storage exposure | Random stored filename, private upload directory, no static route or public object URL. | Inspect deployment bucket/disk ACLs and try to access the storage path without the app session. |

## Authorization rules

1. The owner can view and download their own non-deleted document.
2. An admin can manage and access documents as an explicitly privileged role.
3. A recipient with an active `view` permission can view, but cannot download.
4. A recipient with an active `download` permission can view and download.
5. A revoked, missing or unknown permission grants no access.
6. Only the owner or an admin can share, revoke or delete a document.

## Audit event policy

The application appends audit records for registration, successful login, logout, upload, share, revoke, view, download, denied file access and delete. Each record contains actor (nullable for system-originated events), action, document reference (nullable for account events), timestamp, details, previous hash and entry hash. The audit page is read-only. Database triggers reject UPDATE and DELETE statements.

## Known limitations and next hardening steps

- Revocation prevents future server requests; it cannot recall downloaded or screenshotted content.
- A hash chain without an external anchor cannot prove integrity against a database superuser capable of rewriting the full database. Anchor the chain head in a separately administered immutable service.
- Add rate limiting, email verification, malware scanning, MIME/content sniffing, security headers, centralized monitoring, encrypted backups and periodic restore tests before production use.
- Run the full security suite against the deployed URL and inspect actual cloud storage permissions before submission.

## Live deployment verification (`https://trustvalut-9aq8.onrender.com/`)

Verified on `2026-12-10` against the live Render deployment using two separate registered accounts (`verify_owner_*` and `verify_viewer_*`):

- **G1 (Unauthorised access):** Unshared viewer received `403` on `/documents/<id>/view` and `/documents/<id>/download`.
- **G2 (Immediate revocation):** After owner revoked viewer access, both `/documents/<id>/view` and `/documents/<id>/download` immediately returned `403`.
- **G3 (Permission levels):** With `view` permission, `/documents/<id>/view` returned `200` and `/documents/<id>/download` returned `403`; after upgrading to `download`, `/documents/<id>/download` returned `200` (`attachment; filename=...`).
- **G4 (Owners only):** Non-owner received `403` on `GET /documents/<id>/share`, `POST /access`, and `POST /documents/<id>/delete`.
- **G5 (Audit trail):** `/audit` recorded `UPLOAD`, `SHARE`, `VIEW`, `ACCESS_DENIED`, `DOWNLOAD`, and `REVOKE`, and `X-Frame-Options: DENY` was confirmed on `/` (`SAMEORIGIN` on `/documents/<id>/view`).
