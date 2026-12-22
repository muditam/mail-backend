# HR provisioning API

This branch adds the protected `/api/hr/v1` API and Mongo-backed provisioning worker used by the separate `hr-dashboard` frontend. No separate backend is required. Disabled by default (`HR_ENABLED=false`); enabling requires `HR_ADMIN_ACCOUNT_IDS`, `HR_ALLOWED_DOMAINS`, and `HR_MANAGEMENT_TOKEN`, plus either `HR_ORIGIN` for standalone access or the complete ShipTrack SSO configuration.

Use verified canonical Stalwart account IDs in the HR allowlist, not email addresses. HR users authenticate with their existing company credentials after completing webmail password setup. When standalone access is enabled, production HR_ORIGIN must be an exact HTTPS origin. APP_ORIGIN remains the ordinary webmail origin. Keep the management credential only on Railway, and issue only the domain-query/get and ordinary account-query/get/create/update permissions required by the existing Stalwart 0.16 management JMAP protocol.

Routes:

| Method | Path after `/api/hr/v1`    | Purpose                                                               |
| ------ | -------------------------- | --------------------------------------------------------------------- |
| POST   | `/auth/login`              | Company login; server checks HR allowlist and completed onboarding    |
| GET    | `/auth/session`            | Restore one-hour HR session; return CSRF token and allowed domains    |
| POST   | `/auth/logout`             | Revoke this HR session                                                |
| POST   | `/batches/preview`         | Validate up to 100 employees and check directory; no account creation |
| GET    | `/batches`                 | Latest 50 batches for this HR administrator                           |
| GET    | `/batches/:id`             | Owner-scoped safe rows and persistent status                          |
| POST   | `/batches/:id/start`       | Explicitly confirm the preview; idempotent batch transition           |
| POST   | `/batches/:id/credentials` | Retrieve successful accounts' passwords once within 24 hours          |
| GET    | `/audit`                   | Latest 200 HR events; no passwords                                    |

Writes require the configured request origin/referer and `X-CSRF-Token` (login needs origin but has no session yet). Sessions use a separate path-scoped HttpOnly SameSite Strict cookie, Secure in production, with a one-hour maximum age. Shared Mongo login/write throttles protect every replica. Revoking an HR account ID prevents both requests and queued creation after configuration reload/deploy.

Account creation uses fixed ordinary User roles and inherited permissions. Existing accounts are skipped and never updated during creation. Names are preserved; addresses default to lowercase first.last; single-name addresses require explicit consent or a username. Duplicate batch addresses block confirmation. The worker rechecks directory state and reserves each email uniquely before sending a create request, then verifies the resulting account ID/name and enrolls the existing webmail onboarding requirement.

A lost response, interrupted create or verification failure becomes `attention`; it is never automatically recreated. Permanent address reservations prevent concurrent duplicate creation across replicas. IT must reconcile such rows with the real directory and audit history; do not clear reservations blindly. Failed explicit policy responses are reported as failed and also keep their reservation. No arbitrary update/delete/reconcile operation is publicly exposed.

Temporary passwords are encrypted using the session encryption key with a separate AAD purpose, excluded from all regular responses/audits, and atomically removed at retrieval. A lost retrieval response requires an IT reset. Encrypted passwords expire 24 hours after preview creation; the running worker removes expired ciphertext. Metadata/audits are retained until an organizational retention policy is configured. Do not enable backend sleeping for this worker.

The onboarding requirement gates webmail, not all Stalwart IMAP/SMTP clients. No welcome email is automatically sent. HR must privately deliver each credential and ask the employee to set a password in webmail first.

The frontend's `vercel.json` proxies `/api/hr/v1/*` to the existing Railway backend. Configure the HR host on Railway and deploy this backend branch before enabling the frontend. Staging deployments must change that explicit proxy destination and use their own HR origin and test domain.

Run `npm run check`, `npm test`, and `npm run build`. The HR test suite uses isolated in-memory MongoDB and a mock directory; it cannot create production employees. A real staging smoke test (HR login, one employee creation, first webmail password setup, relogin, duplicate skip) is still required before launch. Full frontend setup and workflow instructions are in `../hr-dashboard/README.md`.

Employee directory reads are HR-authorized, audited, limited to 20/minute per account and restricted to `HR_ALLOWED_DOMAINS` regardless of client query parameters. Provider query/get pagination is bounded, group and cross-domain rows are filtered out, and responses project only id/fullName/email/domain/createdAt. Passwords, API keys, permissions and roles are never exposed. The endpoint fails explicitly on incomplete reads rather than returning partial domain data. Creation history remains in MongoDB and is independent of the Stalwart directory.

## HR employee password reset

The directory now offers a separate confirmed password-reset action for ordinary User accounts. `POST /api/hr/v1/employees/:accountId/password-reset` accepts a UUID operationId, exact email and optional temporaryPassword (8–128 characters, provider strength rules apply); `GET /api/hr/v1/password-resets/:id` returns owner-scoped status only. Requires HR auth, origin and CSRF checks plus `sysAccountUpdate` on the server management credential. The management caller must hold the target User permissions too.

The provider resolves the canonical ID and domain from Stalwart, rejects administrators/custom permissions/group memberships/ambiguous password credentials, and patches only the verified Password credential's secret. HR/self targets are also rejected using the configured HR account ID list. All other credentials and account fields remain intact. Directory responses expose only a canResetPassword boolean, never raw roles/permissions/credentials.

The service stores operation metadata and an HMAC-bound request fingerprint, not the password. An operation UUID can dispatch at most one password update; a shared account lock prevents simultaneous requests. It uses the existing onboarding policy record to coordinate with self-service setup, revokes local webmail sessions, preserves completed onboarding after success (direct sign-in with the new password); only first-time employees retain setup requirements, and invalidates any unclaimed old provisioning password. Explicit rejection restores the previous policy; local sessions may already have been signed out. Uncertain outcomes retain their account lock and require IT review; no background retry or automatic lock release is attempted. The reset password appears only in its original successful response; neither status nor repeated requests reveal it.

Reset lifecycle events are recorded in the existing HR audit trail. Reset attempts are limited to 10/hour per administrator. Test using a dedicated employee and the same webmail backend/database as the HR service. No live password resets were performed during implementation; tests cover mocked provider patches, protected targets, CSRF/auth, idempotency/concurrency, policy restoration/uncertainty, session revocation and the subsequent employee password-setup flow.

Password reset behavior preserves the pre-reset completion state through the shared onboarding lock. The policy version still changes, and existing webmail sessions are revoked, but a previous `complete` state and completion timestamp are retained. Required/missing policies remain required. The operation/status response records `passwordChangeRequired`; client input cannot choose that state. Reset UI wording distinguishes a new password for an onboarded employee from initial setup for a new employee. No automatic migration of historical reset records is performed.

Explicit IT-managed mailboxes: abhishek@muditam.in, devesh@muditam.in and vaibhav@muditam.in. The centralized normalized-address policy in `src/hr/resetSafety.ts` is enforced in directory eligibility, target resolution, and both submitted/canonical reset checks. These addresses remain visible in the directory but cannot be reset through HR. No Stalwart roles or credentials are changed by this restriction.

## Temporary account access control

`POST /api/hr/v1/employees/:accountId/access` accepts only operationId (UUID), exact employee email and disabled (boolean); `GET /api/hr/v1/account-access/:id` is an owner-scoped status read. HR auth applies to both, with CSRF/origin checks on POST and 20 changes/hour/administrator. The existing management key needs sysAccountUpdate and the ordinary target User permissions.

Disable denies authenticate and emailSend while preserving emailReceive, credentials and mailbox data. It lasts until manually re-enabled. Re-enable is allowed only for an HR-owned suspension with unchanged ordinary-user permission state, and removes only those two deny paths. The Merge permission representation is retained with inherited effective permissions restored. Custom/manual IT restrictions are not cleared. Administrator, self, all configured HR and explicitly IT-managed emails are blocked in listing and canonical backend target checks. Directory responses contain derived accessPolicy/accessState/canToggleAccount flags, never raw permissions.

The account access service stores operation outcomes and suspension ownership snapshots, shares per-account locks with HR password resets, rechecks before dispatch and verifies after the remote response, revokes local webmail sessions, and audits the action. Passwords and onboarding policies are untouched. Uncertain results hold their lock and are not replayed. Stalwart governs existing non-webmail protocol connections. Tests use fake accounts and no live account access was changed.


## Optional ShipTrack SSO

The standalone dashboard and its login remain unchanged. ShipTrack can serve a native Email Accounts tab with an independent `permissions.manageEmailAccounts` flag. Server-to-server, 30-second, request-bound assertions use `HR_SHIPTRACK_SSO_SECRET`; `HR_SHIPTRACK_ACCOUNT_MAP` links stable platform Mongo IDs to verified canonical Stalwart IDs and company emails. Mapped IDs must also be in `HR_ADMIN_ACCOUNT_IDS`, with completed onboarding. `HR_SHIPTRACK_API_URL` identifies the actual API origin for the signed current-permission callback. HTTPS is required in production; local HTTP is restricted to loopback. Configure all three together, or omit all three. Keep `APP_ORIGIN` pointing at webmail. Set `HR_ORIGIN` only when standalone HR access is desired.

Each request and each queued creation verifies current platform permission; a callback outage prevents new dispatches. Platform source IDs are retained on creation batches/rows and SSO authorization audit records. Previously dispatched operations cannot be cancelled by revoking access. No platform cookies/passwords or Stalwart management credentials pass through the browser bridge. Signing out of ShipTrack does not affect an independent standalone HR login. Full local and deployment instructions are in ShipTrack `docs/EMAIL-ACCOUNTS.md`.

## ShipTrack-only deployment

A standalone dashboard deployment is not required. With `HR_ENABLED=true`, omit `HR_ORIGIN` entirely and configure all three SSO variables together:

```ini
HR_SHIPTRACK_SSO_SECRET=<same-dedicated-secret-as-ShipTrack>
HR_SHIPTRACK_API_URL=https://shiptrack-api.60brands.com
HR_SHIPTRACK_ACCOUNT_MAP={"507f1f77bcf86cd799439011":{"accountId":"verified-stalwart-id","email":"hr@muditam.in"}}
```

Replace the example identities with verified real values. Retain `HR_ADMIN_ACCOUNT_IDS`, `HR_ALLOWED_DOMAINS`, `HR_MANAGEMENT_TOKEN`, and existing production database, encryption key and webmail `APP_ORIGIN` values. ShipTrack's backend still needs `HR_EMAIL_BACKEND_URL` and the matching `HR_EMAIL_SSO_SECRET`.

When `HR_ORIGIN` is absent, direct HR password login and cookie-based HR reads/writes return `HR_STANDALONE_DISABLED`, including sessions issued before standalone access was disabled. Authenticated ShipTrack requests still require request-bound assertions, the canonical identity mapping, HR allowlists, completed webmail setup and the live platform authorization callback. Startup rejects incomplete or invalid SSO configuration and rejects enabled HR with neither access method. Webmail and IT-managed protections are unchanged. Restore a valid `HR_ORIGIN` later to enable the existing standalone dashboard again; its files are retained.
