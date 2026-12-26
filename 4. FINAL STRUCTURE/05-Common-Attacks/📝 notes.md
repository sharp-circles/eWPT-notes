# 📝 Phase 5: Common Attacks – Study Notes

Theory, concept reference, and "why/when" from the INE tutorials, OWASP WSTG 4.2 (`WSTG-IDNT-01`–`05`, `WSTG-ATHN-01`–`11`, `WSTG-ATHZ-02`–`05`, `WSTG-SESS-01`–`10`, `WSTG-CONF-07`, `WSTG-BUSL-01`–`07`,`10`) and the PortSwigger Authentication / Access Control / CSRF / JWT labs. Commands for the exam live in [🧭 phase-walkthrough.md](<./🧭 phase-walkthrough.md>). Variants and flag references live in [📜 cheatsheet.md](<./📜 cheatsheet.md>). This file explains *why* and *when*.

Placeholders: `<USER_A>`, `<USER_B>`, `<ID>`, `<TOKEN>`, `<JWT>`.

---

## Quick Decision Table

| Question during the exam | Do | Type |
|---|---|---|
| Can I tell if a username exists? | Compare login/register/reset error text and timing | Manual |
| Is there a known/default account? | Try the default-credential bank | Manual |
| Does the account ever lock? | Bounded wrong-attempt sweep | Manual |
| Can I skip login entirely? | Forced browsing, flag/cookie tamper, verb tampering | Manual |
| Is the reset link forgeable? | Host-header poisoning, token predictability/reuse | Manual |
| Is MFA just a UI step? | Direct post-MFA navigation, flag tamper | Manual |
| Is the session cookie safe? | Check `Secure`/`HttpOnly`/`SameSite`, HSTS header | Manual |
| Does login rotate the session ID? | Fixation test — same ID before/after login | Manual |
| Does logout actually kill the session? | Replay the old cookie after logout | Manual |
| Can I read/forge this token? | Decode, then `alg:none`/secret-crack/key-confusion | Manual + tool |
| Can I see another user's/role's data? | Swap the ID/role in an authenticated request | Manual |
| Can I change a price/quantity/step order? | Tamper the client-controlled value, check the real total | Manual |
| Is a state-changing request CSRF-able? | Check for a validated per-session token, build a PoC | Manual |

---

## 1. Methodology (WSTG)

- **The broadest scope in the vault.** Five WSTG categories collapse into this one folder: Identity Management (`IDNT`), Authentication (`ATHN`), Authorization minus directory traversal (`ATHZ-02`–`05`; `ATHZ-01` is Phase 4's), Session Management (`SESS`), one Configuration item (`CONF-07`, HSTS), and Business Logic (`BUSL-01`–`07`,`10`; `BUSL-08`/`09`, file upload, are Phase 4's).
- **Every technique here is a logic flaw, not an injection.** Nothing in this phase breaks SQL/XML/shell syntax — the bug is always the server trusting a value the client should not be trusted to set (a role, a flag, an ID, a token claim, a workflow step).
- **Use when:** this phase runs after Phase 1 has produced the account/session surface list — login, registration, password reset, MFA, logout, and any endpoint carrying an object ID or role name. A surface this phase never probes is a surface never tested.

---

## 2. Identity Management (`WSTG-IDNT-01`–`05`)

| Sub-check | What it tests | Why it matters |
|---|---|---|
| `IDNT-01` Role definitions | Are roles documented/discoverable, and consistently enforced? | Feeds the role-tamper test in block B and privilege escalation in block K |
| `IDNT-02` Registration process | Can a client-controlled field (role, email verification) be abused at signup? | A direct path to an elevated account, no credential-guessing needed |
| `IDNT-03` Account provisioning | Are admin-issued credentials predictable or sent over a weak channel? | A provisioning flaw compromises every newly created account, not just one |
| `IDNT-04` Account enumeration | Do responses differ for valid vs. invalid usernames? | Turns a credential-stuffing list into a confirmed-username list first |
| `IDNT-05` Username policy | Is there a guessable, predictable username format? | Narrows every other block's target list without any enumeration oracle needed |

**Why enumeration matters beyond "it's a minor info leak":** a confirmed valid username halves the work of every later credential attack (block C) and makes a bounded lockout/MFA test actually worth running against a known-real target instead of a guess.

---

## 3. Authentication (`WSTG-ATHN-01`–`11`)

| Sub-check | Core idea |
|---|---|
| `ATHN-01` Encrypted channel | Credentials must never travel over plain HTTP, including a fallback/legacy endpoint |
| `ATHN-02` Default credentials | Shipped or framework-default accounts are still the fastest full compromise when present |
| `ATHN-03` Lockout | A control that should exist specifically to make brute-forcing impractical; test it exists, and that its key (account vs. IP vs. a spoofable header) is not trivially reset |
| `ATHN-04` Bypassing auth schema | The server trusting a client-visible decision — forced browsing, a tampered flag, a multi-step flow's unchecked second step |
| `ATHN-05` Remember-me | A long-lived credential substitute; its encoding and entropy matter as much as a password would |
| `ATHN-06` Browser cache | Sensitive pages must not be cacheable after logout, or content survives on shared machines |
| `ATHN-07` Password policy | Weak policy enables both the initial compromise and credential-stuffing reuse |
| `ATHN-08` Security questions | Low-entropy, guessable or OSINT-able answers are a second password with none of a password's protections |
| `ATHN-09` Password change/reset | Must require the current password (change) and invalidate old sessions; reset tokens must be high-entropy, single-use, and expiring |
| `ATHN-10` Alternative channel | A mobile API, legacy endpoint, or Basic-Auth path that enforces weaker rules than the main web login |
| `ATHN-11` MFA | The second factor must be enforced server-side at every protected request, not presented once and then trusted |

**Why detection-before-exploitation still applies here, just differently than SQLi:** instead of confirming a syntax break, you confirm the *decision point* exists and is client-visible before trying to flip it — a flag you never saw in the response is not something you can tamper blindly.

**Host-header password-reset poisoning, in detail:** many frameworks build an "absolute" reset link by reading the `Host` header off the incoming request rather than a hardcoded, trusted domain. If the server does this, a reset request sent with a forged `Host` (or `X-Forwarded-Host`) causes the *victim's own reset token* to be emailed inside a link pointing at an attacker-controlled domain — the attacker then only needs that domain's access/request log to capture the token when the victim (or an automated scanner, or your own test) visits it. This is a full account-takeover primitive from a single forged request, which is why it is the highest-value test in block E.

---

## 4. Authorization (`WSTG-ATHZ-02`–`05`)

- **`ATHZ-02` Bypassing authorization schema:** access control applied inconsistently across HTTP methods, API versions, or content types — the check exists, but not everywhere the data is actually reachable.
- **`ATHZ-03` Privilege escalation:** vertical movement — a low-privilege account reaching admin-only functionality, usually via a direct URL, a tamperable role field, or a replayed admin action.
- **`ATHZ-04` IDOR (Insecure Direct Object Reference):** horizontal movement — an authenticated user reaching *another user's* object by changing an ID the server never re-checks for ownership. The single most commonly tested flaw in this whole phase, because it needs nothing more exotic than "change a number and resend".
- **Why horizontal is tested before vertical:** horizontal access almost always reuses the exact same request shape (same endpoint, same method, only the ID differs) as a legitimate action already captured — it is the cheapest authorization test to build. Vertical escalation often needs a second, previously-unseen endpoint (an admin panel) to even target.

**GUIDs are not automatically safe.** A GUID/UUID object reference removes the ability to *guess* another object's ID by incrementing, but it does not add an authorization check by itself — if the real ID is ever disclosed elsewhere (another API response, a URL in an email, a shared link), the same missing ownership check is still exploitable.

---

## 5. Session Management (`WSTG-SESS-01`–`10`)

| Sub-check | Core idea |
|---|---|
| `SESS-01` Session management schema | The session identifier itself must be long and genuinely random, not guessable/incrementable |
| `SESS-02` Cookie attributes | `Secure`, `HttpOnly`, `SameSite`, and sane expiry — each defends against a distinct channel (plain-HTTP interception, XSS theft, CSRF, stale reuse) |
| `SESS-03` Session fixation | Login must rotate the session identifier; an attacker who pre-sets a victim's session ID before login must not be able to reuse it after |
| `SESS-04` Exposed session variables | A session ID or sensitive value must never travel in a URL, a `Referer` header, or a hidden field where it can leak |
| `SESS-05` CSRF | A state-changing request must require a value an attacker's page cannot read or predict — not just "some token", but one bound to the victim's session |
| `SESS-06` Logout | Logout must invalidate the session **server-side**; a client-side cookie deletion alone leaves the old session ID still valid if replayed |
| `SESS-07` Session timeout | Idle sessions must expire server-side after a stated window, independent of the client ever sending a logout request |
| `SESS-08` Session puzzling | A session attribute set in one feature/workflow must not be silently trusted by an unrelated one |
| `SESS-09` Session hijacking | The practical consequence of weak entropy (`SESS-01`), missing `Secure`/`HttpOnly` (`SESS-02`), or missing re-authentication for concurrent/new-location sessions |
| `SESS-10` JWT | A JSON Web Token is a *self-contained, signed* session credential — its own algorithm, claim and signature-validation weaknesses replace the traditional "guess the session ID" attack entirely |

**Why CSRF needs `SameSite` discussed alongside it, not as a separate topic:** a cookie with `SameSite=Strict` (or, for most real attacks, even `Lax`) already blocks the browser from attaching it to most cross-site requests, which independently mitigates CSRF regardless of whether a token is present — testing `SESS-02`'s cookie attributes and `SESS-05`'s CSRF token are two angles on the same underlying defense-in-depth question.

**Why JWT is not "just another session ID":** a traditional session ID is an opaque reference the server looks up; a JWT carries its own claims and proves their integrity via a signature the server must *correctly* verify. Every JWT attack in block J targets a way that verification step can be skipped (`alg:none`), confused (RS256→HS256), or defeated by a weak secret — none of them involve guessing the token's "value" the way session hijacking guesses a session ID.

---

## 6. Business Logic Flaws (`WSTG-BUSL-01`–`07`, `10`)

- **Not a vulnerability class with a payload — a process flaw.** Every row in block L's table is the same underlying issue: the server accepted a client's claim about the world (a price, a step already completed, an action not yet taken) without independently verifying it.
- **`BUSL-01`/`03` (data validation / integrity checks):** the server must recompute or independently verify any value with real consequence (price, total, a signed state) rather than trusting what the client echoes back.
- **`BUSL-02` (forging requests):** a request legitimately sent once must not be replayable to repeat its effect, unless idempotency is actually intended.
- **`BUSL-04` (process timing) → race conditions:** a check-then-act sequence (check coupon unused → mark it used) has a window between the two where concurrent requests can both pass the check before either marks it used.
- **`BUSL-05`/`07` (function limits / abuse defenses):** stated limits (rate, quantity, attempts) and anti-automation controls must be enforced server-side, not merely displayed or checked client-side.
- **`BUSL-06` (workflow circumvention):** a multi-step process's later steps must independently verify the earlier steps actually happened, not just that *a* request claiming they happened arrived.
- **`BUSL-10` (payment functionality):** the same data-validation and integrity-check ideas applied specifically to monetary values — currency confusion, negative amounts, and discount/coupon logic are the recurring exam patterns.

**Why this block is tested last, by design:** every technique here needs an authenticated session already established by the earlier blocks, and benefits from already knowing (from block K) whether object-level authorization is weak — a business-logic flaw combined with a confirmed IDOR often chains into a bigger finding than either alone (e.g., tampering another user's cart via IDOR, then exploiting the price tamper on it).

---

## 7. Lab Patterns (INE / PortSwigger)

- **Enumeration → credential stuffing pattern:** a login form's distinct error messages (or timing) confirm valid usernames first; a small, confirmed-username-scoped credential list succeeds where a blind full brute force would have been impractical under exam time.
- **Broken access control lab pattern:** a predictable ID (sequential integer) swapped on an already-authenticated request is the most common single lab pattern across OWASP/PortSwigger material — confirm it before assuming a GUID-based app is safe from the same underlying flaw.
- **Password reset lab pattern:** the vulnerable version almost always skips one of three checks — token binding to the requesting account, token single-use invalidation, or a trusted (not request-derived) link domain. Test all three independently; a fix for one does not imply the others are fixed.
- **JWT lab pattern:** labs escalate from `alg:none` (no cracking needed) → weak HS256 secret (wordlist) → algorithm confusion (needs the public key) → `kid`/`jwk` header injection (needs a controllable key-resolution path) — in roughly that order of required sophistication.
- **CSRF lab pattern:** a state-changing `GET` with no token at all is the simplest case; a present-but-unvalidated token, or a token not bound to the session, are the more realistic variants that still need a working PoC to demonstrate impact, not just a missing-token observation.
- **Business logic lab pattern:** a checkout flow where the discount/price is computed client-side and merely passed to the server, or a multi-step flow whose final "confirm" endpoint never re-validates the state of the earlier steps, are the two most repeated patterns.

---

## 8. Scenario → Commands

| Scenario | Start with | Then |
|---|---|---|
| "Can you tell which usernames are real?" | Enumeration diff (block B) | Credential bank (C) scoped to confirmed usernames |
| "Is there a default/weak account?" | Default-credential bank (C) | Lockout check if guessing continues |
| "Can you log in without a password?" | Forced browsing / flag tamper (D) | Multi-step flow replay if D alone fails |
| "The reset link looks forgeable" | Host-header poisoning, token diffing (E) | Confirm takeover by resetting and logging in |
| "Is MFA actually required?" | Direct post-MFA navigation, flag tamper (F) | Bounded OTP sweep only if the code space is small |
| "Is the session cookie configured safely?" | `curl -I`, cookie/HSTS check (G) | Pair a missing `HttpOnly` with any found XSS lead |
| "Does logging in rotate the session?" | Fixation test (H) | — |
| "Does logout actually work?" | Replay old cookie post-logout (H) | — |
| "Can you forge/read this token?" | Decode (J) | `alg:none`, then secret/confusion attacks per the header |
| "Can user A see/change user B's data?" | ID swap on an authenticated request (K) | Escalate to vertical if the same flaw reaches an admin object |
| "Can you manipulate the price/quantity/order of steps?" | Tamper the client-controlled value (L) | Confirm the response total/state actually reflects it |
| "Is this request CSRF-able?" | Check for a validated per-session token (M) | Build and confirm a PoC |

Exact commands for each row are in the walkthrough, with variants and the tool/flag reference in the cheatsheet.
