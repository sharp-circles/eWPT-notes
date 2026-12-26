## FAQ

Block letters (A–M) refer to [🧭 phase-walkthrough.md](<./🧭 phase-walkthrough.md>); *cheatsheet* means [📜 cheatsheet.md](<./📜 cheatsheet.md>).

---

**1. This phase has the widest WSTG scope of any folder — identity, auth, sessions, authorization, business logic. How do I decide where to even start on a fresh target, instead of randomly poking at everything?**

> Start exactly where block A points: the account/session surfaces Phase 1 already inventoried, then follow the stage order, because each stage either feeds the next or is independent of it:
>
> 1. **Register the second account first** (block A), before testing anything else. Nearly every later block — IDOR, privilege escalation, CSRF, session puzzling — needs two identities to compare, and discovering mid-test that you only have one account costs more time than registering upfront.
> 2. **Let the scenario pick the entry block**, not a fixed order. "Can user A see user B's data" starts at K. "The reset link looks odd" starts at E. A scenario with no obvious hook starts at B/C — enumeration and credentials are the cheapest, fastest tests and often surface a lead for everything else.
> 3. **Blocks B through F (identity/auth) and G through J (session) are mostly independent of each other** — you don't need to finish all of authentication before starting on session cookies. Block K (authorization) is the one exception: it wants the two-account baseline from block A, which you already built first.
>
> In short: build the two-account baseline once, then let the question — not a fixed checklist order — decide which block you open first.

---

**2. Almost every technique here says "compare two states" instead of giving one fixed payload. How do I actually build that comparison quickly under exam time pressure, for say, IDOR or privilege escalation?**

> Two Repeater tabs (or two browser profiles), one per account, is the whole technique — the comparison itself takes seconds once both are open:
>
> - **Log in as both accounts once, at the start of the phase** (block A), and keep both sessions alive in separate tabs/profiles for the rest of the exam. Re-establishing a session mid-test is the actual time sink, not the comparison itself.
> - **For IDOR (block K):** take `<USER_A>`'s own request to their object, change only the ID to one you expect belongs to `<USER_B>`, and resend it *while still authenticated as `<USER_A>`*. You are testing whether the server checks ownership, not whether the ID exists — so you never need to actually look at the request as `<USER_B>` first.
> - **For privilege escalation (block K):** the same idea, but the swapped value is a role or an admin-only path instead of an object ID, and the baseline account is the low-privilege one.
> - **For session puzzling (block I):** start workflow A, stop partway (after it sets a session attribute), then open workflow B's endpoint in the *same* session and see if A's half-finished state leaks in — this is the one comparison that uses one account's session against itself, not two accounts.
>
> The pattern is always "same request shape, one value swapped, sent against/as the other identity (or the same identity at a different workflow step)" — once both sessions are open, every block's comparison is a single Repeater edit, not a rebuild.

---

**3. For password reset, the walkthrough treats Host-header poisoning as the highest-value test. But what if the app's reset email doesn't obviously build the link from the request — how do I even know this applies before spending a request on it?**

> You don't need certainty before trying it — it's a single cheap request, and the signal is unambiguous either way, so test it opportunistically rather than trying to predict it from the app's behaviour first:
>
> - **The request costs nothing to send speculatively.** Block E's Host-header payload is one `POST /forgot-password` with a tampered `Host`/`X-Forwarded-Host` header — if you have access to the mailbox the reset goes to (your own test account), you see the result directly; if you don't, the request is still harmless to send and worth doing the moment a reset flow is in scope.
> - **A plausible hint, not a prerequisite:** an app that already shows absolute URLs built from request data elsewhere (a canonical link, a password-reset confirmation page echoing the domain back) raises the odds, but its absence doesn't rule it out — many frameworks build email links from the request host by default without any other visible tell.
> - **If you can't see the emailed link at all** (no mailbox access in the exam environment), fall back to the other reset tests in block E that don't need it: token predictability (request several, diff them) and token reuse after consumption — both are testable purely through the HTTP responses, no email access required.
>
> Try it whenever a reset flow is in scope and move on quickly if there's no way to observe the result — it's not worth guessing at before testing, but it's also not worth dwelling on if you can't verify the outcome.

---

**4. JWT attacks (alg:none, weak secret, RS256→HS256 confusion) all sound similar — forging a token the server shouldn't accept. How do I pick which one to try first instead of running all of them blind?**

> Let the decoded header tell you which attacks are even possible, then try them cheapest-first — this is exactly why block J starts with decoding before any attack payload:
>
> 1. **Decode the header first, always.** The `alg` field directly rules attacks in or out: `"alg":"HS256"` means weak-secret cracking is the one that can possibly work (there's no RSA key involved at all); `"alg":"RS256"`/`"ES256"` means the key-confusion attack is the one worth trying, and secret-cracking doesn't apply.
> 2. **`alg:none` is universal and free — try it regardless of what the header says.** It costs one request and only succeeds if the server's verification logic genuinely never checks that `alg` isn't `none`; a miss here rules nothing else out.
> 3. **Weak-secret cracking (HS256 only) needs a wordlist pass** (`hashcat`/`jwt_tool -C`) — budget it like a bounded hash-cracking attempt, not an instant test; a short, common-wordlist run (`rockyou.txt`) is reasonable, a multi-hour exhaustive run is not.
> 4. **RS256→HS256 confusion needs the server's own public key reachable** (a JWKS endpoint, a certificate, a documented key) — confirm that's actually available before building the attack; without it, this one is a dead end regardless of how the header looks.
> 5. **`kid` injection and expired-token replay are the cheap, no-cracking-needed checks** — try them any time, independent of the algorithm, since they just test whether the server validates the header field or the expiry at all.
>
> In short: decode first, try `alg:none` for free regardless, then branch on the algorithm for the one attack family (secret cracking vs. key confusion) that actually applies.

---

**5. Business logic flaws (block L) feel the least structured — price tampering, step skipping, race conditions, coupon reuse. How do I know which one a scenario is actually pointing at, instead of trying all of them on every workflow?**

> Read what the feature itself does, the same way block F's sister-phase question reads a feature's apparent purpose to pick between command/code/LFI — the *kind* of workflow narrows it to one or two rows of block L's table immediately:
>
> - **Anything involving money, quantity, or a total the page displays** (cart, checkout, an invoice) → price/quantity tamper (`BUSL-01`) is the first thing to try: intercept the request and change a price/quantity/discount field the server should be recomputing itself.
> - **A multi-page wizard with a clear "next step" structure** (signup → verify → pay → confirm) → step-skipping (`BUSL-06`): request the later step's endpoint directly, using whatever identifier the flow passes between steps, without completing the one before it.
> - **A one-time action with a visible "used/unused" state** (a coupon, a vote, a "claim your reward" button) → replay/reuse (`BUSL-02`) first, race condition (`BUSL-04`) second if a plain replay is rejected but might still race past a check-then-act gap.
> - **A feature with an explicit stated limit** ("3 attempts", "5 items max", "100 requests/minute") → function/rate limits (`BUSL-05`): exceed the stated number and see if it's actually enforced.
> - **No obvious signal at all** → this is the scenario telling you business logic (block L) probably isn't the answer here; don't force it onto every workflow by default, the same way NoSQL or deserialization aren't swept by default in earlier phases.
>
> The question almost always names the workflow (checkout, a coupon, a multi-step form) — that naming is the hint for which row of block L's table to open first, not a reason to test every row against every workflow in scope.

---
