# Manual Review Checklist — RefundDesk

**Status: NOT YET EXECUTED.** This is a planned manual verification checklist for Burp Suite and a browser. Nothing in this file should be reported as a finding, Burp result, or completed test until you have run it and filled in the Result / Evidence columns.

## 0. Setup

- [ ] Create a clean venv and install `requirements-dev.txt`.
- [ ] Set `SECRET_KEY` to a throwaway value; point `REFUNDDESK_DATABASE` and `REFUNDDESK_UPLOAD_FOLDER` at a temp directory.
- [ ] Run `flask --app refund_portal init-db` and `flask --app refund_portal seed-demo`; save the printed passwords.
- [ ] Run `python -m refund_portal` and confirm it listens only on `127.0.0.1:5000`.
- [ ] Start Burp Suite with a temporary project; configure browser proxy and install Burp's CA certificate.
- [ ] Add `127.0.0.1` to Burp's scope; enable intercept only as needed.
- [ ] Seed at least: a merchant refund within the limit, one above the limit, and one refund with evidence. The helper `seed_demo` creates payments; create refunds via the UI.

Demo accounts from `seed-demo`:

| Role | Email |
| --- | --- |
| Merchant | `merchant@demo.local` |
| Merchant 2 | `merchant2@demo.local` |
| Support | `support@demo.local` |
| Admin | `admin@demo.local` |

## 1. Transport, headers, and cookies

| ID | Check | Expected | Result | Evidence |
| --- | --- | --- | --- | --- |
| H-01 | Browse `/login` and inspect response headers | `Content-Security-Policy` matches exact policy with `script-src 'none'`, `frame-ancestors 'none'`; `X-Content-Type-Options: nosniff`; `X-Frame-Options: DENY`; `Referrer-Policy: no-referrer`; `Permissions-Policy`; `Cache-Control: no-store` | | |
| H-02 | Inspect `Set-Cookie` after login | `refunddesk_session`; `HttpOnly`; `SameSite=Lax`; no `Secure` on local HTTP; with `REFUNDDESK_COOKIE_SECURE=1` and HTTPS, `Secure` present | | |
| H-03 | Log in, then press Back to a cached page after logout | Authenticated pages not served from cache (`no-store`) | | |
| H-04 | Open `/login` and any authenticated page in an iframe test page (or Burp Inspector) | Framing blocked (`X-Frame-Options: DENY` / `frame-ancestors 'none'`) | | |
| H-05 | Set `REFUNDDESK_ENABLE_HSTS=1`, restart, inspect HTTPS/HTTP response | `Strict-Transport-Security` present; absent by default | | |
| H-06 | Check static CSS response | Only CSS from `'self'`; no inline styles/scripts needed for the page to render | | |

## 2. Authentication and session management

| ID | Check | Expected | Result | Evidence |
| --- | --- | --- | --- | --- |
| A-01 | Submit valid merchant login in Burp | `303` to `/`, then dashboard; session cookie and CSRF token differ from pre-login values | | |
| A-02 | Submit wrong password for existing user and unknown user; compare status, body, and timing in Burp Comparer | Same status `401`, same generic message; no account existence difference; no password echoed | | |
| A-03 | Send five failed logins for one email+IP, then a correct password | First five `401`; sixth `429` with `Retry-After`; no session created | | |
| A-04 | Send five failed logins for one email, then log in with a different account from the same IP | Different account still succeeds | | |
| A-05 | Remove `_csrf_token` from login POST; also send a forged token | `400` error page; no login | | |
| A-06 | Log in, copy session cookie, log out, replay the copied cookie to `/dashboard` | Redirect to `/login`; old session invalid | | |
| A-07 | Send `GET /logout` | `405` error page; `POST /logout` without CSRF returns `400`; valid POST clears session | | |
| A-08 | Log in as a user, then set `is_active = 0` in SQLite and refresh | Redirected to `/login`; session cleared | | |
| A-09 | After login, mutate the session cookie and replay | Signature rejected; redirected to `/login` | | |
| A-10 | Try logging in as merchant, support, admin | Each lands on their own queue/dashboard; admin can see `/queue` (admin stage) and `/admin/*` | | |

## 3. Access control (vertical and horizontal)

| ID | Check | Expected | Result | Evidence |
| --- | --- | --- | --- | --- |
| AC-01 | As merchant, request `/queue`, `/admin/users`, `/admin/audit`, `/admin/settings` | `403` for each | | |
| AC-02 | As support, request `/dashboard`, `/payments/pay_demo_001/refunds/new`, `/admin/*` | `403` for each | | |
| AC-03 | As admin, request `/dashboard` and `/payments/pay_demo_001/refunds/new` | `403` for each | | |
| AC-04 | Log in as merchant1, create a refund, then as merchant2 request `/refunds/<merchant1_refund_id>` | `404` (not `403`) | | |
| AC-05 | As merchant2, request `/payments/pay_demo_001/refunds/new` (GET and valid POST with merchant2 CSRF) | `404`; no refund created | | |
| AC-06 | Create refund with evidence as merchant1; as merchant2 request `/refunds/<id>/evidence` | `404` | | |
| AC-07 | As merchant, send valid CSRF `POST /refunds/<own_id>/approve` and `/reject` | `403`; status unchanged | | |
| AC-08 | As support, send valid CSRF `POST /refunds/<id>/approve` for a refund already in `PENDING_ADMIN` | Flash error; status remains `PENDING_ADMIN`; no ledger update | | |
| AC-09 | As admin, send valid CSRF `POST /refunds/<id>/approve` for a refund still in `PENDING_SUPPORT` | Flash error; status remains `PENDING_SUPPORT` | | |
| AC-10 | As admin, send valid CSRF `POST /refunds/<id>/reject` for a refund in `PENDING_SUPPORT` | Flash error; unchanged | | |
| AC-11 | Open another merchant's refund ID in Burp Intruder with sequential/random hex IDs | All `404`; no error/stack trace | | |
| AC-12 | As support or admin, open a foreign refund detail and evidence | Allowed for review (by design); confirm no decision buttons appear for the wrong stage | | |

## 4. CSRF

| ID | Check | Expected | Result | Evidence |
| --- | --- | --- | --- | --- |
| C-01 | Drop `_csrf_token` from refund creation POST | `400`; no refund created | | |
| C-02 | Drop `_csrf_token` from support approve/reject POST | `400`; status unchanged | | |
| C-03 | Drop `_csrf_token` from admin settings POST | `400`; limit unchanged | | |
| C-04 | Use a token from a different session | `400` | | |
| C-05 | Send `X-CSRF-Token` header with valid token on an unsafe request | Accepted (header path works) | | |
| C-06 | Send unsafe method (DELETE/PUT) to `/dashboard` with and without token | `400` without token; `405` with token; CSRF checked before routing | | |

## 5. Refund workflow and business logic

| ID | Check | Expected | Result | Evidence |
| --- | --- | --- | --- | --- |
| W-01 | Create refund at `500000` minor units; support approves | `PROCESSED`; payment refunded amount increases by `500000`; detail shows support as first approver, no second approver | | |
| W-02 | Create refund at `500001`; support approves | `PENDING_ADMIN`; no payment ledger change; admin queue shows it; support queue does not | | |
| W-03 | Admin approves the forwarded refund | `PROCESSED`; second approver recorded and differs from first; payment ledger updated once | | |
| W-04 | Support rejects a request; admin rejects a forwarded request | `REJECTED` at respective stage; payment ledger unchanged | | |
| W-05 | Attempt to create refund above `captured - refunded - pending` | `400` form error showing remaining amount; no row created | | |
| W-06 | Create multiple pending refunds that sum to captured; try one more for `1` minor unit | Rejected with remaining `0.00` | | |
| W-07 | Reject a pending refund, then create another for the released amount | Accepted | | |
| W-08 | After processing, try another refund against the same payment for the same total | Rejected with remaining `0.00` | | |
| W-09 | Replay identical refund POST (same key, payment, amount, reason) using Burp Repeater | `303` to the same refund; one row; info flash | | |
| W-10 | Replay same key with changed amount, changed payment, or changed reason | `409` form error; no new row | | |
| W-11 | Reuse the same idempotency key from merchant2 on merchant2's payment | Allowed; separate row per merchant | | |
| W-12 | Admin changes support limit to `100000`; test refunds at `100000` and `100001` | Boundary follows new limit; audit entry records old and new values | | |
| W-13 | Admin sets limit `0`; support approves a `1` minor-unit refund | Forced to `PENDING_ADMIN` | | |
| W-14 | Admin POST invalid limits (`-1`, `abc`, `1.5`, empty, over max) | Form error; limit unchanged | | |
| W-15 | Submit decision note > 2000 chars, reason < 5 chars, invalid idempotency key (`bad key!`) | Rejected with form/flash error; unchanged state | | |
| W-16 | Test `amount_minor` as `1e3`, `1.5`, `+100`, `-5`, `0`, spaces | Only valid whole non-negative digit strings behave as designed; zero/negative rejected; no 500 | | |
| W-17 | Trigger twice a refund through Burp Repeater, then inspect `payments.refunded_amount_minor` and audit entries | One `PROCESSED` transition; ledger increment once; one `refund.approved` audit entry | | |

## 6. Concurrency and race conditions

Use Burp Repeater's "Send group in parallel" or Turbo Intruder (single-packet attack where supported) on the same baseline request.

| ID | Check | Expected | Result | Evidence |
| --- | --- | --- | --- | --- |
| R-01 | Create 8 parallel refunds of `100000` each against a payment with `400000` available | Exactly 4 succeed; 4 rejected; sum of created = `400000`; pending never exceeds available | | |
| R-02 | Send 6 parallel support approvals for the same `PENDING_SUPPORT` refund within limit | Exactly 1 succeeds; others flash "no longer awaiting"; ledger increment once; one approval audit entry | | |
| R-03 | Create an above-limit refund, forward it, then send 4 parallel admin approvals | Exactly 1 succeeds; one ledger increment; second approver recorded | | |
| R-04 | Send parallel identical refund requests with the same idempotency key | One row created; all responses point to the same refund | | |
| R-05 | Send parallel requests with the same idempotency key but different amounts | Exactly one amount wins; other requests get `409`; one row | | |
| R-06 | After R-01/R-02, run `flask --app refund_portal verify-audit` and open `/admin/audit` | Chain valid; integrity verified | | |

## 7. Evidence upload and download

| ID | Check | Expected | Result | Evidence |
| --- | --- | --- | --- | --- |
| E-01 | Upload a real PDF, PNG, and JPG (small, valid files) | Accepted; detail shows filename, type, size, SHA-256; download returns identical bytes | | |
| E-02 | Rename an HTML file to `.pdf` and upload | `400` "do not match the allowed evidence formats"; no file stored | | |
| E-03 | Rename a PNG to `.pdf`, a PDF to `.png`, a PDF to `.exe`, an HTML file to `.pdf` | All rejected; upload folder remains empty for failed attempts | | |
| E-04 | Upload a valid PNG with `Content-Type: text/html` in the multipart part (Burp) | `400` content type mismatch | | |
| E-05 | Upload a valid PNG with `Content-Type: application/octet-stream` | Accepted (bytes sniffed as PNG, stored/served as `image/png`) | | |
| E-06 | Upload file of exactly 2 MiB and 2 MiB + 1 byte (PDF header prefix) | Exact limit accepted; one byte over rejected with 2 MB message | | |
| E-07 | Send request body over 3 MiB | `413` error page "Upload too large"; no stack trace | | |
| E-08 | Upload filename `../../evil.pdf` (URL-encoded or raw in multipart) | Original name displays as `evil.pdf`; stored name is random; file only in upload folder; download `Content-Disposition` is attachment | | |
| E-09 | Upload valid file with declared type `application/pdf`; inspect download response | `Content-Disposition: attachment`; `Content-Type: application/pdf`; `X-Content-Type-Options: nosniff`; `Content-Security-Policy: sandbox`; `Cache-Control: no-store` | | |
| E-10 | Try `/uploads/<stored_name>`, `/static/<stored_name>`, `/static/../uploads/<stored_name>` while logged in/out | Not served (`404`/redirect) | | |
| E-11 | As merchant2, request `/refunds/<id>/evidence` | `404` | | |
| E-12 | Replay same idempotency key with a different evidence file | Existing refund returned; only original evidence kept | | |
| E-13 | Upload valid PDF containing JavaScript (`/OpenAction`); download and open in a sandboxed browser/PDF viewer only | Server accepts based on magic bytes; forced attachment and sandbox CSP apply in browser; note client PDF viewer behavior as residual risk (do not execute untrusted scripts) | | |

## 8. Injection and client-side

| ID | Check | Expected | Result | Evidence |
| --- | --- | --- | --- | --- |
| I-01 | Refund reason `"><script>alert(1)</script>`; view merchant dashboard, detail, support queue, admin audit, admin users (after setting support display name via DB) | Payload HTML-escaped everywhere; no script execution console entry | | |
| I-02 | Decision note with `<img src=x onerror=alert(1)>` on approve/reject | Escaped on detail page and flashes; no alert | | |
| I-03 | Login email `' OR 1=1 --`, `merchant@demo.local' --`, union payloads | `401` generic; no SQL error | | |
| I-04 | Payment/refund path IDs with SQL metacharacters and encoded traversal | `404`; no SQL error | | |
| I-05 | Admin settings value `1; DROP TABLE users` and `1' OR '1'='1` | `400` form error; users table intact | | |
| I-06 | Idempotency key with quotes/semicolons | `400` invalid characters | | |
| I-07 | Open browser DevTools console on every page while submitting forms | No CSP violations needed for normal use; no script executes at all | | |
| I-08 | Try changing `Host` header and absolute redirect behavior | Redirects stay relative/same-origin; no user-controlled redirect parameters in app | | |

## 9. Audit log and admin

| ID | Check | Expected | Result | Evidence |
| --- | --- | --- | --- | --- |
| AU-01 | Perform login, refund creation, support forward, admin approval, rejection, limit change, logout; open `/admin/audit` | All actions present with actor, role, timestamp, summary; integrity verified; totals match | | |
| AU-02 | Inspect audit rows in SQLite; check no passwords/tokens/evidence bytes present | Only IDs, amounts, summaries, booleans, limit values; no secrets | | |
| AU-03 | `UPDATE audit_logs SET summary='x' WHERE id=1` via `sqlite3` CLI | Aborted: "audit_logs is append-only" | | |
| AU-04 | Drop `audit_logs_no_update` trigger, edit one summary, reload `/admin/audit` and run `verify-audit` | Page shows "Integrity check failed" with entry id; CLI exits non-zero | | |
| AU-05 | Drop `audit_logs_no_delete` trigger, delete a middle entry | Verification reports broken link at next entry | | |
| AU-06 | Non-admin requests `/admin/audit`, `/admin/users`, `/admin/settings` | `403` | | |
| AU-07 | Admin users page | Lists accounts with roles; no passwords or hashes rendered | | |

## 10. Error handling and misc

| ID | Check | Expected | Result | Evidence |
| --- | --- | --- | --- | --- |
| M-01 | Request unknown path, unknown refund, malformed numeric fields, oversized upload | Custom error pages / form errors; no traceback, SQL, or filesystem path | | |
| M-02 | Send unusual methods (PUT/DELETE/PATCH) with valid CSRF header | `405` error page | | |
| M-03 | Browse all pages at mobile width | Usable layout; no horizontal scroll except tables | | |
| M-04 | Run `python -m pytest`, `bandit`, `pip-audit`; record versions and totals | 83 tests pass; bandit no issues; pip-audit no known vulnerabilities | | |
| M-05 | Verify upload folder and DB are outside `static/` and git-ignored | True after fresh run | | |

## 11. Results log (fill during execution)

| Date | Tester | Tool versions | Items passed | Items failed / observations | Follow-up issue links |
| --- | --- | --- | --- | --- | --- |
| | | | / | | |

## 12. How to report honestly

- Mark only what you actually ran and observed. Cite request/response pairs or Burp project screenshots before putting "Burp Suite" on a resume.
- If an item is skipped, record "Not run" rather than "Pass".
- If a check fails, create a finding with severity, steps, impact, remediation, and retest evidence; add a regression test where feasible.
