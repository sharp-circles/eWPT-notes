# Phase 5 — Common Attacks: WSTG Ledger

**Format 2 of 3 — single ledger table.** No prose, no stages — one row per WSTG control. Find the ID or the plain-English check, read across for the one-line test, the pass/fail signal, and the payload. Built to be scanned top to bottom in under a minute, or searched by `Ctrl+F` for a keyword mid-exam. Authorized targets only.

---

## How to read a row

`Test` is the single cheapest action that produces a signal. `Signal` is what a positive (vulnerable) result looks like — if you see the opposite, the control is working and you move to the next row. `Payload / command` is copy-pasteable; swap in `<USER_A>`/`<USER_B>`/`<ID>`/`<TOKEN>` as needed.

---

| WSTG ID | Check | Test | Signal (= vulnerable) | Payload / command |
|---|---|---|---|---|
| `IDNT-01` | Role definitions | Find role names in errors/JS/docs | A role is tamperable at signup/profile | `role=admin` in a registration or profile-update body |
| `IDNT-02` | Registration process | Tamper a privilege field at signup | Elevated account created | `{"username":"x","role":"admin"}` |
| `IDNT-03` | Account provisioning | Inspect an admin-issued temp password | Predictable/sequential/plaintext-channel | Compare two provisioned accounts' temp passwords |
| `IDNT-04` | Account enumeration | Diff login/register/reset responses, valid vs. invalid user | Status/text/timing differs | `user=<valid>` vs. `user=not-a-user`, same wrong password |
| `IDNT-05` | Username policy | Look for a canonical username format | Every username is guessable from a pattern | `firstname.lastname`, sequential IDs |
| `ATHN-01` | Encrypted channel | Request the login form over plain HTTP | `200` with a real form, not a redirect | `curl -I http://<VHOST>/login` |
| `ATHN-02` | Default credentials | Try shipped/generic defaults | Login succeeds | `admin:admin`, `admin:password`, `root:root` |
| `ATHN-03` | Weak lockout | Send 5–10 wrong attempts, vary a header | No lockout, or it resets on a spoofable header | `X-Forwarded-For: 10.10.10.$i` incremented per attempt |
| `ATHN-04` | Bypassing auth schema | Request a protected page with no login; tamper a flag | Page loads / flag flip grants access | `GET /dashboard`; `Cookie: authenticated=false→true` |
| `ATHN-05` | Remember-me | Decode the persistent cookie | Forgeable/weakly-encoded pattern | `echo "<COOKIE>" \| base64 -d` |
| `ATHN-06` | Browser cache | Check headers on a sensitive page after logout | No `Cache-Control: no-store` | `curl -I .../account -b "<COOKIE>"` |
| `ATHN-07` | Password policy | Set a trivial password at register/change | Accepted with no complexity check | `password=123456` |
| `ATHN-08` | Security questions | Read the question(s) offered | Low-entropy/guessable (DOB, pet name) | Manual review |
| `ATHN-09` | Password change/reset | Change password without current password; reuse old token | Either succeeds | `POST /change-password {new_password}` with no `current_password` |
| `ATHN-10` | Alternative channel | Test a mobile/legacy/API login path | Weaker rules than the main web login | Compare lockout/MFA behaviour across channels |
| `ATHN-11` | MFA | Request the post-MFA page directly after step 1 | Page loads without a code | `GET /dashboard` (session only has step-1 auth) |
| `ATHZ-02` | Bypassing authz schema | Hit the same resource via another version/verb | Older/alternate path lacks the check | `GET /api/v1/admin/report` vs. `v2` |
| `ATHZ-03` | Privilege escalation | Request an admin-only endpoint as a low-privilege user | Access granted | `GET /admin/users` with a user-role session |
| `ATHZ-04` | IDOR | Swap an object ID in your own authenticated request | Another user's real data renders | `GET /api/orders/<OTHER_ID>` as `<USER_A>` |
| `ATHZ-05` | (vault-mapped extra authz check) | Parameter pollution on an ID/role field | Business logic and authz layer disagree | `?user_id=<A>&user_id=<B>` |
| `SESS-01` | Session mgmt schema | Capture several session IDs, compare | Short/sequential/low-entropy | Compare 3–5 captured `SESSIONID` values |
| `SESS-02` | Cookie attributes | Inspect `Set-Cookie` | Missing `Secure`/`HttpOnly`/`SameSite` | `curl -I .../login -c - \| grep -i set-cookie` |
| `SESS-03` | Session fixation | Set a session ID pre-login, log in, recheck it | Same ID survives login | `GET /login;jsessionid=<CHOSEN>` |
| `SESS-04` | Exposed session variables | Check URLs/Referer for the session ID | ID appears outside the cookie | Inspect outbound links and query strings |
| `SESS-05` | CSRF | Check for a validated per-session token on a state change | Missing/predictable/unbound token | Build an auto-submit HTML PoC |
| `SESS-06` | Logout | Replay the pre-logout cookie | Still works | `curl .../account -b "SESSIONID=<old>"` |
| `SESS-07` | Session timeout | Replay a cookie after the stated idle window | Still works | `sleep <N>; curl .../account -b "<cookie>"` |
| `SESS-08` | Session puzzling | Start flow A partway, jump to flow B in the same session | B trusts A's partial state | e.g. a reset flow's `session.user` read by the login flow |
| `SESS-09` | Session hijacking | Combine `SESS-01`/`02` weaknesses; test concurrent sessions | Two IPs, same session, no challenge | Open the same `SESSIONID` from two source IPs |
| `SESS-10` | JWT | Decode header/payload; test `alg`, secret, expiry | Forged/expired token accepted | `jwt_tool <JWT> -X a` |
| `CONF-07` | HSTS | Check the header on the HTTPS response, and the HTTP→HTTPS redirect | Missing header, or no redirect | `curl -I .../ \| grep -i strict-transport` |
| `BUSL-01` | Data validation | Tamper price/quantity, check the real total | Total reflects your tampered value | `{"price":0.01}` → check response total |
| `BUSL-02` | Forging requests | Replay a one-time action | Effect repeats | Resend a captured "redeem coupon" request |
| `BUSL-03` | Integrity checks | Tamper a client-trusted signed/hashed value | Server accepts it unchanged | Edit a value protected only by a client-side hash |
| `BUSL-04` | Process timing (race) | Fire a one-time action in parallel | More than one succeeds | Burp "Send group in parallel", 5x `POST /redeem` |
| `BUSL-05` | Function limits | Exceed a stated limit | Limit not enforced | More requests/items than the stated cap |
| `BUSL-06` | Workflow circumvention | Request a later step directly | Earlier step never verified | `POST /checkout/confirm` without `/checkout/pay` |
| `BUSL-07` | Abuse defenses | Test a CAPTCHA/rate-limit is server-enforced | Bypassable (e.g. reusable token, client-only check) | Resubmit without solving/re-checking the control |
| `BUSL-10` | Payment functionality | Currency/amount tamper, coupon reuse | Server trusts the client value | Negative amount, foreign currency, reused discount code |

---

## Troubleshooting ledger

| Symptom | Row to recheck |
|---|---|
| No enumeration signal anywhere | `IDNT-04` — try register/reset forms too, not just login |
| Tamper accepted but nothing changes | `BUSL-01`/`03` — server recomputed server-side, not a finding |
| IDOR swap returns `403`/`404` | `ATHZ-04` — try a GUID/encoded ID format, a different verb, a different API version (`ATHZ-02`) |
| JWT forgery rejected | `SESS-10` — recheck the decoded `alg` actually matches the attack attempted |
| Everything looks correctly enforced | Move to the next row — a fully-defended control is a valid (negative) answer too |

Primary playbook and worked prose explanations: [🧭 phase-walkthrough.md](<../🧭 phase-walkthrough.md>). Extended payload variants: [📜 cheatsheet.md](<../📜 cheatsheet.md>).
