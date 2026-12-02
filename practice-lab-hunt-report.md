# Invoicer Practice Lab — Hunt Report

**Target:** `http://127.0.0.1:8081` (locally hosted training app, `lab/invoicer_lab.py`)
**Scope:** self-owned local instance only. No third-party asset was touched.
**Testing window:** single session, 2026-11-18
**Method:** the bug-bounty skill's Phase 1 (map) → Phase 3 (hunt checklists) → Phase 4 (7-Question Gate) → Phase 5 (report)

This is the skill applied to a deliberately vulnerable app, so every finding is "known-good" by construction. The point is to practise the workflow and the writing, not to discover something new.

---

## Threat model (from the skill's template)

```
TARGET: Invoicer (invoice management SaaS, 3 seeded accounts)
CROWN JEWELS: 1. other tenants' invoice + card data
              2. admin account / role assignment
              3. internal DB replica credentials
ATTACK SURFACE:
  [x] Unauthenticated: login, public search
  [x] Authenticated: dashboard, invoice API, import feature
  [x] Cross-tenant: invoice IDs in /api/invoices/{id}
  [x] Admin: /admin/users, /internal/debug
HIGHEST PRIORITY (crown jewel x easiest entry):
  1. session cookie trust (no signature at all)
  2. invoice ID ownership check
  3. URL-fetching import feature (classic SSRF)
```

---

## Findings

| # | Finding | Severity | CVSS 3.1 | Status |
|---|---------|----------|----------|--------|
| 1 | Session cookie is the raw user ID — any visitor can become admin | Critical | 9.8 | Confirmed |
| 2 | SQL injection in `POST /login` — unauthenticated admin login | Critical | 9.8 | Confirmed |
| 3 | SSRF in `POST /api/import` reaches internal debug service and its secret | High | 8.6 | Confirmed |
| 4 | IDOR in `GET /api/invoices/{id}` — read any customer's invoice, card last-4 and email | Medium | 6.5 | Confirmed |
| 5 | Reflected XSS in `GET /search?q=` | Medium | 6.1 | Confirmed |
| — | `GET /admin/users` has no role check (any signed-in user sees all accounts) | Info alone | — | Chains into #1/#2, not submitted separately |

---

### 1. Session cookie is the raw user ID

**Title:** Session cookie stores an unsigned user ID, allowing any unauthenticated visitor to take over any account including admin

**Summary**
The app sets `sid=<users.id>` at login and trusts whatever value comes back in the `Cookie` header. There is no signature, HMAC or server-side session store, and the IDs are sequential starting at 1, where ID 1 is the admin account. Setting the cookie by hand is enough to be that user.

**Steps to reproduce**
1. Send the request below — no login, no credentials:
```http
GET /admin/users HTTP/1.1
Host: 127.0.0.1:8081
Cookie: sid=1
```
2. Observe `200 OK` with every account listed:
```
id  username  role   email
1   admin     admin  admin@invoicer.lab
2   alice     user   alice@example.com
3   bob       user   bob@example.com
```
3. The same cookie on `/dashboard` and `/api/invoices/104` returns the admin's $88,000 invoice.

**Impact**
Any unauthenticated visitor who changes one number becomes the administrator: full account list, every tenant's invoices, and anything the admin role can reach. No password, no email, no user interaction. This is the highest-severity issue in the app and it makes the login page decorative.

**Severity:** CVSS 3.1 9.8 (Critical) — AV:N / AC:L / PR:N / UI:N / S:U / C:H / I:H / A:H

**Fix:** Replace the client-side ID with a server-side session (random 128-bit identifier mapped to a user in a store), or a signed token that is verified before use. Never accept an identity value the client can choose.

---

### 2. SQL injection in the login form

**Title:** SQL injection in `POST /login` allows unauthenticated login as any user, including admin

**Summary**
The login handler builds its query with string formatting: `... WHERE username='%s' AND password='%s'`. A quote in the username closes the string and `--` comments out the password check, so the first matching row (admin, ID 1) is returned without a valid password.

**Steps to reproduce**
1. Send:
```http
POST /login HTTP/1.1
Host: 127.0.0.1:8081
Content-Type: application/x-www-form-urlencoded

username=admin' -- &password=whatever
```
2. Observe the server hand out an admin session:
```
HTTP/1.0 302 Found
Location: /dashboard
Set-Cookie: sid=1; Path=/
```
3. Follow the redirect and the admin dashboard loads.

**Impact**
Authentication is bypassed entirely. Combined with finding 1 the account is fully taken over; on its own it still grants admin access with no credentials. Any attacker who can reach the login page gets the highest privilege in the product.

**Severity:** CVSS 3.1 9.8 (Critical) — AV:N / AC:L / PR:N / UI:N / S:U / C:H / I:H / A:H

**Fix:** Use parameterised queries (`cursor.execute("... WHERE username=? AND password=?", (u, p))`). Separately, stop storing and comparing plaintext passwords — hash with bcrypt/argon2 and compare with a constant-time check.

---

### 3. SSRF in the invoice import feature

**Title:** SSRF via `url` parameter in `POST /api/import` reaches the internal debug service and discloses the DB replica credential

**Summary**
The import feature takes a user-supplied URL and fetches it server-side with `urllib.request.urlopen` and no allowlist, scheme check or private-address blocking. Pointing it at `127.0.0.1` reaches a service that is meant to be internal-only.

**Steps to reproduce**
1. Signed in as alice (the lowest-privilege user), send:
```http
POST /api/import HTTP/1.1
Host: 127.0.0.1:8081
Content-Type: application/x-www-form-urlencoded

url=http://127.0.0.1:8081/internal/debug
```
2. Response:
```json
{"service":"invoicer-db-replica","role":"readwrite",
 "secret":"db_replica_password=s3cr3t-r3pl1ca-8831 (internal only)"}
```
3. `/internal/debug` is not reachable for normal users any other way — it trusts the source address, and the server fetches from itself.

**Impact**
A standard user can reach the internal network, enumerate internal services and read their responses. Here that is the database replica's read/write credential, which means read and write access to production data — and the same primitive reaches cloud metadata endpoints (`169.254.169.254`) on real infrastructure, which is how SSRF turns into cloud account takeover.

**Severity:** CVSS 3.1 8.6 (High) — AV:N / AC:L / PR:L / UI:N / S:C / C:H / I:N / A:N

**Fix:** Treat the import URL as untrusted: allow only `https`, resolve the hostname and reject private/loopback/link-local ranges (including after redirects), and run the fetch from a separate egress-restricted service. Do not return raw upstream bodies to the client.

---

### 4. IDOR on the invoice API

**Title:** IDOR in `GET /api/invoices/{id}` allows any authenticated user to read any customer's invoice, card last-4 and email

**Summary**
The endpoint checks that someone is logged in, then loads the invoice by ID only. `user_id` is returned but never compared to the caller, so invoice IDs are enough to walk the whole table.

**Steps to reproduce**
1. Log in as alice (`alice` / `ladybug`) — she owns invoices 101 and 102 only.
2. Request Bob's invoice:
```http
GET /api/invoices/103 HTTP/1.1
Host: 127.0.0.1:8081
Cookie: sid=2
```
3. Response:
```json
{"id":103,"owner_id":3,"customer":"Bob - Initech","amount":15750.0,
 "card_last4":"9010","owner_email":"bob@example.com"}
```
4. `104` returns the admin's $88,000 invoice the same way.

**Impact**
Any customer can read every other customer's billing data — customer names, invoice amounts, card last-4 and account email — by incrementing an ID. Sequential IDs make it a full table dump, and the data is exactly the kind of personal and financial record that triggers breach-notification obligations.

**Severity:** CVSS 3.1 6.5 (Medium) — AV:N / AC:L / PR:L / UI:N / S:U / C:H / I:N / A:N
(Write or delete exposure would push this to High; only reads are exposed here.)

**Fix:** Scope the query to the caller: `WHERE id=? AND user_id=?`. Prefer random, non-sequential identifiers as a second layer.

---

### 5. Reflected XSS in search

**Title:** Reflected XSS in `GET /search?q=` executes script in the victim's session

**Summary**
The search term is interpolated into the HTML response with no escaping. The payload is reflected verbatim in a `<p>` tag.

**Steps to reproduce**
1. Open (or send to a victim):
```
http://127.0.0.1:8081/search?q=%3Cscript%3Ealert(document.domain)%3C/script%3E
```
2. The response body contains:
```html
<p>Results for: <script>alert(document.domain)</script></p>
```
3. In a browser the script runs in the app's origin with the user's `sid` cookie.

**Impact**
Script runs with the victim's session, so an attacker can act as them — including reading the session value and using it elsewhere, or driving the admin UI if an admin opens the link. Requires the victim to open a crafted URL, which is why it is Medium and not High.

**Severity:** CVSS 3.1 6.1 (Medium) — AV:N / AC:L / PR:N / UI:R / S:C / C:L / I:L / A:N

**Fix:** HTML-escape all reflected values (or use a templating engine with auto-escaping on), and add a restrictive Content-Security-Policy as defence in depth.

---

## 7-Question Gate (Phase 4)

| Gate | 1. Cookie forgery | 2. SQLi | 3. SSRF | 4. IDOR | 5. XSS |
|------|------|------|------|------|------|
| Q1 working PoC | Yes | Yes | Yes | Yes | Yes |
| Q2 real victim, no odd action | Yes | Yes | Yes | Yes | Yes (one click) |
| Q3 concrete impact | Admin ATO | Admin ATO | Internal creds | PII + card data | Session action |
| Q4 in scope | Yes (local) | Yes | Yes | Yes | Yes |
| Q5 duplicate check | N/A (lab) | N/A | N/A | N/A | N/A |
| Q6 not on rejected list | Yes | Yes | Yes | Yes | Yes |
| Q7 triager says "real bug" | Yes | Yes | Yes | Yes | Yes |

## What I would *not* submit on its own

- **`/admin/users` missing a role check.** With a working session this is real, but alone it reads as "authenticated user sees usernames" — an Informative. It earns its place as the impact proof for findings 1 and 2, so it stays in the chain and out of the report list.
- **`/internal/debug` reachable on loopback.** Internal-by-address checks are not a vulnerability by themselves; only the SSRF that reaches it is.
- **Server banner `InvoicerLab/1.0`.** Version disclosure with no exploit attached is on the always-rejected list.

## Chain view (A → B)

```
unsigned sid  →  set sid=1  →  admin session            (Critical, 1 step)
SQLi in login →  sid=1      →  admin session            (Critical, 1 step)
any user      →  /api/import?url=127.0.0.1/internal/debug → DB replica creds → data access
alice         →  increment invoice id → other tenants' PII and card last-4
crafted link  →  reflected XSS in admin's browser → actions as admin
```

## Remediation order

1. Server-side, signed sessions (kills finding 1, and shrinks 4 to a normal bug).
2. Parameterised queries + password hashing (finding 2).
3. Ownership checks on every object lookup, not just on the route (finding 4).
4. Allowlist egress for the import feature and never echo upstream bodies (finding 3).
5. Output escaping plus CSP (finding 5).

---

## Notes for next session

- Practise the same flow against a target with real auth complexity: multi-tenant org IDs, invitations, password reset tokens, OAuth callback — the skill's A→B table has open redirect + OAuth code theft and host header + reset poisoning as next drills.
- Build a habit of saving the raw request/response for every claim before writing it up. On this run every finding was proven with a pasted request, which is what made the report quick to write.
