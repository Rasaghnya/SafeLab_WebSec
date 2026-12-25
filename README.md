# SafeLab — Web Application Security Scanner

SafeLab is a defensive, educational web application security assessment console built for student developers and security learners to inspect websites they own or have explicit written authorization to assess.

## Runtime & Persistence Architecture

SafeLab runs as a full-stack **React + Vite + Express + Firebase (Google Auth + Cloud Firestore)** application on port 3000:

- **Authentication**: Firebase Authentication using Google Sign-In (`signInWithPopup`). Verified Google ID tokens are required on both Cloud Firestore security rules and protected Express API routes.
- **Database**: Cloud Firestore (`users`, `scans/{scanId}/findings`, `schedules`, `webhooks`, `webhook_deliveries`), strictly scoped per authenticated owner via `firestore.rules`.
- **Stateless Express Scanning Engine**: Executes non-invasive passive security checks, generates binary PDF reports (`pdfkit`), validates targets against SSRF/DNS rebinding, and dispatches Critical/High webhook alerts signed with server-derived HMAC-SHA256 keys (no plaintext webhook secrets are stored in Firestore).
- **Django Reference Equivalents**: Reference Python implementations for local Django projects remain in `docs/django_reference/`.

## Modular Project Structure

```text
server.ts                              # Express API (Firebase token verification) + Vite middleware
server/
  authMiddleware.ts                    # Verifies Firebase Google ID tokens via firebase-admin/auth
  safety.ts                            # SSRF protection, DNS pinning, IP blocking, rate limiter
  types.ts                             # Shared server domain types
  webhookDispatcher.ts                 # Stateless SSRF-safe webhook dispatcher + HMAC-SHA256 signing
  scanner/
    headerScanner.ts                   # Module 1: CSP, HSTS, XCTO, XFO, Referrer, Permissions
    cookieScanner.ts                   # Module 2: Secure, HttpOnly, SameSite, expiry (values redacted)
    tlsScanner.ts                      # Module 3: Native TLS cert trust, hostname, expiry, protocol
    directoryScanner.ts                # Module 4: Fixed 6-path directory listing detector
    misconfigurationScanner.ts         # Module 5: Banners, robots.txt, sitemap.xml, dotfile indicators
    runner.ts                          # Stateless scan orchestrator & transparent scoring engine
    pdfReport.ts                       # Binary PDF report generator (pdfkit)
src/
  lib/firebase.ts                      # Firebase client SDK initialization & error helpers
  context/AuthContext.tsx              # Google Sign-In state, readiness gate, private user profile sync
  services/firestoreService.ts         # Owner-scoped, limit-bounded Firestore CRUD & aggregations
  services/api.ts                      # Authenticated Fetch client (Bearer ID token)
  components/                          # Layout, ErrorBoundary, SeverityLabel, ConfirmDialog
  pages/
    LoginPage.tsx                      # Google Sign-In entry screen
    Dashboard.tsx                      # Real Firestore metrics, severity distribution & trend chart
    NewScan.tsx                        # Validation, 6 scan profiles, authorization checkbox
    ScanResults.tsx                    # Summary metrics, module checks, filterable findings
    FindingDetails.tsx                 # 5-part beginner-friendly breakdown + config snippets
    ScanHistory.tsx                    # Searchable Firestore archive + delete confirmation
    Reports.tsx                        # Authenticated downloadable PDF assessment reports
    Schedules.tsx                      # Daily/weekly schedule definitions + due-run execution
    WebhookAlerts.tsx                  # Webhook alert endpoints + immutable delivery audit log
docs/
  django_reference/
    webhook_notifier.py                # Python/Django reference webhook module
    run_scheduled_scans.py             # Python/Django reference cron-like management command
firestore.rules                        # Owner-isolated Firestore security rules
firebase-blueprint.json                # Database entity & field schema blueprint
```

## Transparent Scoring Rubric

Every scan starts at **100 points**. Deductions apply once per unique finding (deduplicated by `checkKey`):

| Severity | Deduction | Examples |
| --- | :---: | --- |
| Critical | -25 | Untrusted/expired TLS certificate, hostname mismatch, exposed `/.env` or `/.git/HEAD` indicator |
| High | -15 | Plain HTTP target, deprecated TLS 1.0/1.1, sensitive cookie missing `Secure`/`HttpOnly` |
| Medium | -8 | Missing CSP, missing HSTS on HTTPS, open directory listing, sensitive cookie missing `SameSite` |
| Low | -4 | Missing XCTO/XFO/Referrer-Policy, weak CSP directives, verbose server version header |
| Informational | 0 | Missing Permissions-Policy, `robots.txt` presence, passing baseline checks |

Missing security headers are never classified as Critical vulnerabilities.

## Express API Endpoints

- `GET /api/meta` — Public scoring rubric metadata.
- `POST /api/validate-target` — Validates target URL and DNS resolution against SSRF rules *(requires verified Google ID token)*.
- `POST /api/scans/run` — Executes passive scan modules and returns structured results for Firestore persistence *(requires verified Google ID token)*.
- `POST /api/reports/pdf` — Generates and streams a binary PDF report from an authenticated scan payload *(requires verified Google ID token)*.
- `POST /api/webhooks/test` — Dispatches a safe synthetic test alert with server-derived HMAC-SHA256 signing *(requires verified Google ID token)*.
- `POST /api/webhooks/dispatch-scan` — Evaluates Critical/High thresholds and dispatches matching webhook alerts *(requires verified Google ID token)*.

## Environment Configuration

Optional server environment variable (defined in `.env.example` if overriding default ephemeral key):

- `WEBHOOK_SIGNING_MASTER_KEY` — Optional secret used to derive persistent per-webhook HMAC-SHA256 signing keys (`X-SafeLab-Signature`). If omitted, a cryptographically random key is generated per server boot.

## Security Safeguards

- All Cloud Firestore documents and operational API endpoints require a verified Google account (`email_verified === true`) and strict `ownerId` isolation.
- Explicit authorization confirmation enforced on both frontend and backend.
- Strict `http://` and `https://` scheme validation; embedded URL credentials rejected.
- DNS resolution checks with IP pinning prevent loopback, RFC 1918 private networks, link-local/cloud metadata (`169.254.169.254`), and DNS rebinding attacks.
- Loopback testing requires explicitly enabling **Local Lab Mode**.
- Redirects are re-validated at every hop (maximum 5 hops); response size capped at 256 KB.
- Raw cookie values, sensitive file contents, and plaintext webhook secrets are never stored in Firestore.
- **Note**: Before sharing this app broadly, review and further harden `firestore.rules` (for example, adding App Check or tighter server-side validation as needed).
