# SafeLab — Web Application Security Scanner

SafeLab is a defensive, educational web application security assessment console built for student developers and security learners to inspect websites they own or have explicit written authorization to assess.

## Runtime Note

Inside this live preview environment, SafeLab runs as a complete full-stack **React + Vite + Express + SQLite (`node:sqlite`)** application on port 3000 with **zero external APIs, zero mock data, and zero billing requirements**.

Because this sandbox hosts Node.js rather than a Python/Django runtime, the live server mirrors the exact modular Django REST Framework architecture requested—including a dedicated **Django reference webhook notifier** at `docs/django_reference/webhook_notifier.py` for local Windows 11 Django projects.

## Live Modular Architecture

```text
server.ts                              # Express REST API + Vite middleware
server/
  db.ts                                # SQLite persistence (data/safelab.db) with prepared statements
  safety.ts                            # SSRF protection, DNS pinning, IP blocking, rate limiter
  types.ts                             # Shared domain types
  webhookNotifier.ts                   # Critical/High webhook alert engine + HMAC-SHA256 signing
  scheduler.ts                         # Daily/weekly recurring scan scheduler worker
  scanner/
    headerScanner.ts                   # Module 1: CSP, HSTS, XCTO, XFO, Referrer, Permissions
    cookieScanner.ts                   # Module 2: Secure, HttpOnly, SameSite, expiry (values redacted)
    tlsScanner.ts                      # Module 3: Native TLS cert trust, hostname, expiry, protocol
    directoryScanner.ts                # Module 4: Fixed 6-path directory listing detector
    misconfigurationScanner.ts         # Module 5: Banners, robots.txt, sitemap.xml, dotfile indicators
    assessmentEngine.ts                # Module 6: Deduplication, transparent scoring, alert dispatch
    pdfReport.ts                       # Binary PDF report generator (pdfkit)
src/
  services/api.ts                      # Fetch API client for all backend endpoints
  components/                          # Sidebar Layout, SeverityLabel, ConfirmDialog
  pages/
    Dashboard.tsx                      # Real SQLite metrics + Recharts severity chart
    NewScan.tsx                        # Validation, 6 scan profiles, authorization checkbox
    ScanResults.tsx                    # Live polling progress + filterable findings
    FindingDetails.tsx                 # 5-part beginner-friendly breakdown + config snippets
    ScanHistory.tsx                    # Searchable SQLite archive + delete confirmation
    Reports.tsx                        # Downloadable PDF assessment reports
    Schedules.tsx                      # Daily/weekly recurring scan scheduler
    WebhookAlerts.tsx                  # Webhook alert management + delivery audit log
docs/
  django_reference/
    webhook_notifier.py                # Python/Django reference webhook module
    run_scheduled_scans.py             # Python/Django reference cron-like management command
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

## REST API Endpoints

- `GET /api/dashboard` — Aggregated metrics, severity distribution, and recent scans from SQLite.
- `GET /api/scans` — Searchable and status-filterable scan history.
- `POST /api/scans` — Validates URL/DNS/authorization and initiates an asynchronous scan (`202 Accepted`).
- `GET /api/scans/:id` — Returns live progress, metadata, and persisted findings.
- `GET /api/scans/:id/findings/:findingId` — Detailed educational view for a single finding.
- `DELETE /api/scans/:id` — Deletes a scan and cascades to its findings.
- `GET /api/scans/:id/report.pdf` — Generates and downloads a binary PDF report.
- `GET /api/webhooks` — Lists registered webhook endpoints (secrets omitted) and delivery audit log.
- `POST /api/webhooks` — Registers an SSRF-validated webhook alert endpoint.
- `PATCH /api/webhooks/:id` — Enables/pauses or updates threshold/name.
- `POST /api/webhooks/:id/test` — Dispatches a safe synthetic test alert.
- `DELETE /api/webhooks/:id` — Deletes a webhook endpoint.

## Security Safeguards

- Explicit authorization confirmation enforced on both frontend and backend.
- Strict `http://` and `https://` scheme validation; embedded URL credentials rejected.
- DNS resolution checks with IP pinning prevent loopback, RFC 1918 private networks, link-local/cloud metadata (`169.254.169.254`), and DNS rebinding attacks.
- Loopback testing requires explicitly enabling **Local Lab Mode**.
- Redirects are re-validated at every hop (maximum 5 hops).
- Response size capped at 256 KB with configurable timeouts (2–10s) and per-client cooldown rate limiting.
- Raw cookie values and sensitive file contents are never stored or returned.
- All SQLite operations use prepared statements with parameterized bindings.
- Webhook payloads support optional HMAC-SHA256 signing (`X-SafeLab-Signature`), and signing secrets are never returned by the API.
