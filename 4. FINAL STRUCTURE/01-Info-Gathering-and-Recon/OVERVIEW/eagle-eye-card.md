# 🦅 Phase 01 — Recon Decision Card

**Question to keep asking:** What did I find → what does it unlock → where does it go?

## Before touching a target

- [ ] Read the questions and authorized scope. Note target, exact answer or count, and dependencies.
- [ ] Set Burp scope; Intercept off. Plan to use the remote Kali and internal targets.
- [ ] Confirm exam-day timer, rules and reset behavior with INE. Older candidate reports and newer sources disagree on duration; see [exam context](<./eagle-eye.md>).
- [ ] Assume Kali may have no internet and a reset may erase local work. Preserve useful text outside Kali where permitted.

## Main checklist

| ✓ | Action | Tool / switch reminder | Result → next |
|---|---|---|---|
| ☐ | Find scoped hosts and web ports | `nmap -sn` for an authorized subnet; `-p- -sV -sC -oN` per assigned host | Each HTTP/S **scheme + host + port** → map below. A discovery probe can miss hosts. |
| ☐ | Walk each application | Burp browser, Site map, HTTP history, Repeater | Paths, requests, forms, fields, cookies, headers and JS → route each lead below. |
| ☐ | Identify the stack | `whatweb`, `curl` headers, local `searchsploit` | Extension → content discovery; product/version → CMS or exploit lead. |
| ☐ | Find hidden content | Compare nonexistent-path baseline; `ffuf -ac -t 10`; inspect robots, sitemap, backups, JS and API docs | Verify hits, then walk new pages and add inputs to the queue. |
| ☐ | Follow triggered branches | Domain/HTTPS: `dig`, `openssl`, vhost scan. CMS: `wpscan` if available. Hidden inputs: targeted parameter discovery. | New **in-scope** origin → map it; new input → route it. A discovered name is not permission. |
| ☐ | Re-map after login | Repeat walk and relevant discovery with each available session/role | New authenticated paths and inputs → same queue; compare with anonymous access. |
| ☐ | Verify and close | Burp; save clean requests and exact answers | Confirm each lead; for counts, revisit every relevant entry point; submit and preserve notes. |

**While scans run:** browse known sites. Go wide before going deep; keep fuzzing modest and run heavy tools alone. `200`, `403`, a version match or a response difference is a lead, not proof.

## I found this → do this next

| If I see… | Then queue… | Carry forward… |
|---|---|---|
| Reflected input | [02 — reflected XSS](<../02-XSS-and-Client-Side/🪶 phase-walkthrough-lite.md>) | Request, parameter and rendering page |
| Saved field, comment, profile or filename | [02 — stored XSS](<../02-XSS-and-Client-Side/🪶 phase-walkthrough-lite.md>) | Submit request, viewer page and role |
| JS using URL/fragment or other untrusted data | [02 — DOM XSS](<../02-XSS-and-Client-Side/🪶 phase-walkthrough-lite.md>) | Page, script, possible source and sink |
| Login, search, filter, ID or database error | [03 — SQLi](<../03-SQL-Injection/🪶 phase-walkthrough-lite.md>) | Clean request and parameter; SQLi need not cause an error |
| File, page, path, include or download parameter | [04 — traversal / LFI](<../04-File-and-Resource-Attacks/🪶 phase-walkthrough-lite.md>) | Endpoint, parameter and stack/OS clues |
| Upload, XML import or system-tool feature | [04 — file/resource attacks](<../04-File-and-Resource-Attacks/🪶 phase-walkthrough-lite.md>) | Request and file/input type |
| Object ID, login/reset, cookie or roles | Auth / session / access control | Requests, roles, sessions and object IDs |
| API description, JSON/XML or GraphQL | Web services / APIs | Spec, methods, parameters and authentication |
| CMS, plugin/theme or version | CMS / known-exploit lookup | Product, component and version |
| Encoded, altered or blocked requests | Encoding / filters | Original request, response and transformation |

**One input can go to multiple tests.** For example: `/search?q=...` → save request → XSS **and** SQLi. A queue item is a candidate, not a confirmed finding. Auth, API, CMS and filter phase folders are not yet present; see the [exam guideline](<../../3. EXAM STRATEGY/guideline.md>).

## Restart and stop rules

```text
New authorized host / port / vhost → fingerprint + walk + content checks
New credentials / role            → authenticated walk + relevant checks
New page / parameter              → add to the test queue
Blocked or inconclusive            → record next action; park and return
```

Track: `question → origin → path/method/input → role → next test → answer + source`. Stop recon **for now** when known origins have basic maps, branches are checked or queued, and notes are safe. Wordlists and crawlers do not prove absolute completeness.

Need executable steps? Open the [lite walkthrough](<./🪶 phase-walkthrough-lite.md>). Need the broader overview? Open [eagle-eye](<./eagle-eye.md>).
