## FAQ

Block letters (A–K) refer to [🧭 phase-walkthrough.md](<./🧭 phase-walkthrough.md>); *cheatsheet* means [📜 cheatsheet.md](<./📜 cheatsheet.md>).

---

**1. One of the first elemental actions is identifying the parameters. But how can you (quickly and efficiently) identify all of them? Meaning parameters, form fields, cookies, headers...**

> Block A pulls this straight from Phase 1 instead of re-discovering it — this phase attacks entry points already found, it does not go looking for new ones. Merge these sources once, before any payload:
>
> 1. **Phase 1's parameter inventory** (its block J): every GET/POST parameter ffuf or Burp's Site map already confirmed. `cat recon/ffuf-get-params-*.csv recon/ffuf-post-params-*.csv` (block A) pulls the ones that returned `200`/`301`/`302`.
> 2. **Form fields:** `grep -rohE '<input[^>]*name="[^"]+"' recon/` (block A) over any saved HTML, or `grep -Eio '<(form|input|textarea|select)[^>]*>'` on a live page — prioritise the login and search fields, the two most commonly injectable.
> 3. **Cookies:** the `Set-Cookie` lines already sitting in Burp's HTTP history from Phase 1 — no new discovery needed, just read the cookie jar for the site.
> 4. **Headers:** no discovery needed either, there is a fixed candidate list Burp logs by default: `User-Agent`, `Referer`, `X-Forwarded-For`, and any custom header an admin panel echoes or logs.
>
> `sort -u` the merged list once, decide the `sqlmap -r` request-file convention (block A's second step), then hand every entry to block B. A parameter this phase itself turns up later — a hidden field, a header only visible after login — re-enters at block B under the restart rule.

---

**2. In SQLi, when identifying source parameters, regular ones, such as GET/POST parameters, text fields, search boxes or form values, are clear. But what happens with cookies and headers? How can I know if a cookie or header, and which one, is involved in an injection? Should I try them all or, rather, leverage on the question context?**

> Both, in that order of priority — lean on the scenario first, then fall back to the fixed candidate list so nothing is skipped blind:
>
> - **Leverage the question context first.** If the scenario names a tracking cookie, a custom `X-` header an admin panel logs, or "the application remembers your session", that is the one to probe immediately — it is almost certainly the one the question is about.
> - **Otherwise, the candidate list is short and fixed**, so testing "all of them" costs very little: `User-Agent`, `Referer`, `X-Forwarded-For` (cheatsheet → *Detection probe variants* has the ready-made loop), plus every cookie name Burp's history already shows for the site.
> - **You don't need one test per URL.** The same syntax probe (block B) on one representative page per cookie/header is enough — reflection or query use depends on the template/code path that reads that cookie or header, not on which specific page served it. Re-test a specific header/cookie on a different page only if a question points there (e.g. a header only logged on an admin panel).
> - **Read the diff the same way as any other candidate:** status, size, an error string, or nothing — the *What the response did, and what it means* table in Conventions applies identically whether the input came from a query parameter, a cookie, or a header.
>
> In short: don't skip headers/cookies by default, but don't exhaustively sweep every header on every page either — the fixed list plus the scenario's own hint covers it in a handful of requests.