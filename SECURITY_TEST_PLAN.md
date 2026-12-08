# Manual deployed security test plan

Run these tests against your deployed URL using two separate browser profiles (Owner and Recipient). Do not test against anyone else's system.

1. Register Owner and Recipient accounts.
2. As Owner, upload a small PDF or TXT file. Confirm it appears in My Documents.
3. Copy the numeric document ID from the URL only for your own test. Sign out and sign in as Recipient. Request `/documents/<id>/view` directly. Expected: 403.
4. As Owner, share with Recipient using View. As Recipient, open the document. Expected: success. Request `/documents/<id>/download` directly. Expected: 403.
5. As Owner, change or re-share with Download. As Recipient, request download. Expected: attachment is returned.
6. As Owner, revoke Recipient. As Recipient, reuse both the old view and download routes. Expected: 403 on the next request.
7. As Recipient, POST to the owner's share, revoke and delete endpoints using the owner's document ID. Expected: 403.
8. As Owner, open Audit Trail and confirm upload, share, view, download, revoke and denied-access events are present.
9. Verify a database UPDATE or DELETE against `audit_logs` is rejected by the database trigger. Do this only in your own test database.
10. Repeat the tests against HTTPS deployment, confirm the session cookie has Secure, HttpOnly and SameSite=Lax attributes, and confirm the private storage directory/bucket cannot be accessed directly.

Save screenshots and exact HTTP status codes for your own submission evidence. Do not claim a test passed until you have run it.
