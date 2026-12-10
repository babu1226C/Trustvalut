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
| Password reset & opt-in email verification | Tokens are `secrets.token_urlsafe(32)`, stored as SHA-256 hashes, single-use (`used_at`), expire in 30 minutes; email verification is opt-in via `REQUIRE_EMAIL_VERIFICATION=true` (off by default so testers with throwaway emails can sign in immediately). | `test_forgot_and_reset_password_flow`; `test_email_verification_required_for_new_registration`; `test_default_registration_allows_immediate_login` |
| Brute-force auth attempts & IP spoofing | Persistent DB-backed sliding-window rate limiter (`RateLimitAttempt`) behind `ProxyFix(x_for=1)` counting failed `/login` attempts (`10`/5m), `/forgot-password` (`10`/5m), and `/register` (`20`/5m). | `test_auth_endpoints_rate_limit_brute_force`; `test_rate_limit_ignores_spoofed_x_forwarded_for` |
| Account enumeration | `/register` and `/forgot-password` return uniform non-enumerating messages regardless of whether an email exists. | `test_forgot_and_reset_password_flow`; `test_email_verification_required_for_new_registration` |
| Stored XSS via client MIME spoofing | `MIME_BY_EXT` derives MIME type from the validated extension on both upload and serve, forces `attachment` for non-PDF/image types, and adds `Content-Security-Policy: frame-ancestors 'self'; sandbox`. | `test_stored_xss_mime_spoofing_is_blocked` |
| Deleted file access & residual bytes | `delete_document()` revokes shares, deletes the disk file, clears `Document.file_data = None`, and returns `404` to prior recipients. | `test_deleted_document_returns_404_and_clears_bytes` |
| View-only user downloads (G3) | Download route requires permission level exactly `download`; `view` is insufficient. View-only modal adds forensic watermarks, focus-blur, and print/copy deterrents. | `test_view_permission_cannot_download` |
| Unauthorized file type / oversized / spoofed upload | Extension allowlist, Flask `MAX_CONTENT_LENGTH` (15 MB), and `_validate_file_magic()` magic-byte, EICAR signature, PDF `/JavaScript`/`/OpenAction`, XML `<!ENTITY`, and ZIP macro/executable inspection. | `test_expanded_file_and_image_types_upload_and_share` (rejects `.exe`, spoofed `.png`/`.pdf`, EICAR, PDF JS, and `vbaProject.bin`); `test_oversized_upload_is_rejected` |
| Session theft / CSRF | HTTP-only, SameSite cookies; secure cookie flag for HTTPS; Flask-WTF CSRF protection on state-changing forms. | `test_csrf_protection_and_security_headers` (verifies `400` on missing CSRF token and `X-Frame-Options` / `X-Content-Type-Options`) |
| Audit entry alteration or deletion (G5) | SHA-256 previous-hash chain serialized with `pg_advisory_xact_lock(727001)` (PostgreSQL) / `BEGIN IMMEDIATE` (SQLite); triggers reject `UPDATE`/`DELETE` (also in Alembic migration `c7a1f3b92e10`); no admin repair/rewrite route; HMAC-SHA256 external anchor (`REQUIRE_EXTERNAL_ANCHOR=true` enforces presence). | `test_audit_chain_verifies_and_database_rejects_mutation`; `test_audit_trail_records_all_security_actions`; `test_external_audit_anchor_detects_full_table_rewrite`; `test_missing_and_corrupted_external_audit_anchor_fails_verification` |
| Admin console & monitoring | Role-gated `/admin` console, `/admin/backup.json` metadata export, and `/health` JSON monitoring endpoint. | `test_health_and_admin_console_access_control` |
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

- Revocation prevents future server requests; it cannot recall downloaded or OS-screenshotted content.
- `AUDIT_ANCHOR_URL` and `AUDIT_ANCHOR_SECRET` (with `REQUIRE_EXTERNAL_ANCHOR=true`) should be configured to an independently controlled immutable store in production; on Render Free tier without a persistent disk, local `audit_anchor.jsonl` is ephemeral across restarts.
- Add an antivirus/malware scanner (e.g., ClamAV) and centralized alerting before regulated production use.
- Run the full security suite against the deployed URL and inspect actual cloud storage permissions before submission.

## Live deployment verification (`https://trustvalut-9aq8.onrender.com/`)

Verified on `2026-12-10` against the live Render deployment using two separate registered accounts (`verify_owner_*` and `verify_viewer_*`):

- **G1 (Unauthorised access):** Unshared viewer received `403` on `/documents/<id>/view` and `/documents/<id>/download`.
- **G2 (Immediate revocation):** After owner revoked viewer access, both `/documents/<id>/view` and `/documents/<id>/download` immediately returned `403`.
- **G3 (Permission levels):** With `view` permission, `/documents/<id>/view` returned `200` and `/documents/<id>/download` returned `403`; after upgrading to `download`, `/documents/<id>/download` returned `200` (`attachment; filename=...`).
- **G4 (Owners only):** Non-owner received `403` on `GET /documents/<id>/share`, `POST /access`, and `POST /documents/<id>/delete`.
- **G5 (Audit trail):** `/audit` recorded `UPLOAD`, `SHARE`, `VIEW`, `ACCESS_DENIED`, `DOWNLOAD`, and `REVOKE`, and `X-Frame-Options: DENY` was confirmed on `/` (`SAMEORIGIN` on `/documents/<id>/view`).
