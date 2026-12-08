# AI-assisted Development Log — TrustVault

> Keep this file honest and update it while building. The entries below describe the initial implementation brief and validation work; add the exact prompts you personally use, mistakes you actually observe, and the tests you actually run. Do not claim a model made a mistake unless you observed it.

## Development session 1 — Architecture

**Prompt / task:** Design a secure document-sharing app with accounts, private uploads, View/Download permissions, immediate revocation, owner-only controls and a tamper-evident audit trail.

**Implementation decision:** Use Flask, SQLAlchemy, Flask-Login, Flask-Session, PostgreSQL-compatible models, private filesystem storage for local development and server-rendered responsive templates.

**Risk checked:** Avoid relying on frontend button visibility or public static file paths for authorization.

**Validation to record:** Verify every protected route with at least two separately authenticated users.

## Development session 2 — Authorization and revocation

**Prompt / task:** Implement permission checks for viewing and downloading, plus owner-only share/revoke/delete operations.

**Important review points:** Confirm that View permission cannot call the download endpoint; ensure permission state is queried on every request; ensure the old document route stops working after revoke.

**Validation to record:** Record the actual pytest output and deployed direct-API test results here.

## Development session 3 — Audit integrity

**Prompt / task:** Implement an append-only hash-linked audit history.

**Implementation decision:** Hash each canonical event payload together with the preceding entry hash; add database triggers that reject UPDATE and DELETE.

**Important limitation:** A database superuser could rewrite the complete chain unless its latest hash is anchored independently. This limitation is documented in THREATS.md.

**Validation to record:** Run the chain verification test and attempt direct database UPDATE/DELETE; record exact results.

## Personal review log — fill in during your work

For every meaningful AI interaction, add:

- Date/time:
- Exact prompt or task:
- AI suggestion:
- What was wrong, incomplete or risky (if anything):
- What I changed and why:
- Test or manual check I ran:
- Result:

## Final reflection — complete before submission

Explain which security decisions you understand well enough to defend in a live code walkthrough, which AI-generated code you changed, and what limitations remain. Do not invent test results or claim features that are not deployed and working.
