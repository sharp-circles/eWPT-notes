# 🦅 Phase 01 — Recon: Eagle Eye

**Purpose:** Turn the assigned scope into a prioritized map of web applications, entry points and leads for the later phases. Use this page to keep your bearings; use the [lite walkthrough](<./🪶 phase-walkthrough-lite.md>) for commands and decisions.

## Picture the exam

```text
Questions + authorized scope
        ↓
Remote Kali → discover hosts and web origins → map each application
                                                    ↓
                         entry points + stack + sessions + leads
                                                    ↓
                          XSS / SQLi / files / auth / API / CMS
                                                    ↓
                            confirm → answer → preserve notes
                                                    ↺
                New host, port or login? Return to the relevant recon step.
```

The [exam notes](<../../3. EXAM STRATEGY/exam_doubts_faq.md>) describe a browser-accessed Kali, internal targets, preinstalled tools and questions that may require exact values or counts. They also warn that Kali may lack internet and a reset may erase local work. Plan for those constraints; copy useful text to the host where permitted.

**Confirm the current rules with INE and your exam instructions.** The repository's 2024 candidate reports describe 10 hours and 50 questions; a [newer third-party summary](https://www.immunitysec.com/certifications/ewpt/) lists 18 hours and does not publish a question count. Neither establishes the format of your specific sitting. Check the timer, permitted resources, scope, tool limits, reset behavior and submission rules before relying on them.

## The route

| Step | Action and useful tools | Output → next step |
|---|---|---|
| **0. Orient** | Read questions and scope; note target, answer type, dependencies and counts. Set Burp scope; turn Intercept off. | Target/question map → focus discovery and avoid out-of-scope traffic. |
| **1. Find doors** | For an authorized subnet, discover live hosts (`nmap -sn`); scan assigned hosts for ports and services (`-p-`, `-sV`, `-sC`, `-oN`). Browse known sites while scans run. | IP + port + HTTP/HTTPS → one web origin to map. Probe uncertain services; discovery can miss hosts. |
| **2. Walk the app** | Use Burp browser, Site map and HTTP history. Click links, submit harmless inputs, read source and JS, and save useful requests to Repeater. | URLs, methods, parameters, forms, cookies, headers and workflows → later-phase worklist. |
| **3. Identify the stack** | Run `whatweb`, inspect headers with `curl`, and check product/version with local `searchsploit`. | Stack/extension → content search; product/version → known-exploit or CMS lead. A version match is not proof. |
| **4. Find hidden surface** | Check a nonexistent-path baseline, then `ffuf -ac -t 10` for paths and backups; inspect robots, sitemap, `.env`, source, JS and API descriptions. | New pages, files, inputs and API routes → add to the map and walk/test them. Verify hits against baseline; a status code alone proves little. |
| **5. Follow branches** | Domain or HTTPS → `dig`, `openssl` and vhost discovery. CMS → `wpscan` if available. Suspected hidden inputs → targeted parameter discovery. | New **in-scope** origin → steps 2–4; new input → route below. DNS/certificate names alone do not authorize testing. |
| **6. Repeat behind login** | When credentials or a session work, walk the app again and repeat relevant discovery with that identity. Compare roles and anonymous results. | Authenticated paths, requests and workflows → add to the worklist; each new login can reveal a different surface. |
| **7. Hand off and close** | Verify leads in Burp; record exact answers and their source. For counts, revisit every relevant origin/entry point. Preserve notes before reset. | Prioritized test queue → later phases; submit answers as allowed. |

**Keep it moving:** go wide across targets before going deep. Start slow scans, then use the wait for the browser walk and quick probes. Keep fuzzing modest and avoid running heavy tools together; park a stubborn branch and return if time permits.

## Discovery → where to go next

These are **test candidates**, not findings. The same input can belong to several rows.

| Recon discovery | Hand off to | Why / what to carry forward |
|---|---|---|
| Search, form or other input reflected in a page | [02 — XSS](<../02-XSS-and-Client-Side/🪶 phase-walkthrough-lite.md>) | Capture request and rendering page; mark input and inspect its output context. |
| Comment, profile, filename or other saved field | [02 — stored XSS](<../02-XSS-and-Client-Side/🪶 phase-walkthrough-lite.md>) | Record submit and later viewer URLs, including available roles. |
| JS using URL/fragment or other untrusted input | [02 — DOM XSS](<../02-XSS-and-Client-Side/🪶 phase-walkthrough-lite.md>) | Carry the page, script and possible source/sink; confirm in the browser. |
| Login, search, filter, ID or other database-backed input; SQL error | [03 — SQL injection](<../03-SQL-Injection/🪶 phase-walkthrough-lite.md>) | Save the clean request and parameter; compare controlled responses. No error is required for SQLi. |
| `file`, `page`, `path`, download or include parameter | [04 — traversal / LFI](<../04-File-and-Resource-Attacks/🪶 phase-walkthrough-lite.md>) | Carry endpoint, parameter and stack/OS clues. A name is a clue, not proof. |
| Upload, import, XML input or functionality invoking system tools | [04 — file/resource attacks](<../04-File-and-Resource-Attacks/🪶 phase-walkthrough-lite.md>) | Preserve the request and file type; route to upload, XXE or command-injection checks as applicable. |
| IDs, login/reset flows, cookies, multiple roles or privileged pages | Auth / session / access control | Carry roles, sessions, object IDs and requests; compare authorized access between roles. |
| OpenAPI/WSDL, `/api`, JSON/XML or GraphQL endpoint | Web services / APIs | Carry spec, paths, methods, parameters and authentication into API testing. |
| WordPress, Joomla or identified plugin/theme | CMS | Carry product, component and version; enumerate and verify version-specific leads. |
| Encoding, altered payloads or a block page | Encoding / filters | Carry the original request, response and transformation; a block is not proof of a particular WAF. |

Auth, API, CMS and filter phases are planned in the [exam guideline](<../../3. EXAM STRATEGY/guideline.md>); their phase folders are not yet present in this vault.

## One example chain

`IP → web port → application → /search?q=... → saved request → XSS + SQLi tests`

If that application also exposes a login, authenticate when possible → map the new pages → add their inputs to the same XSS/SQLi/file/auth queue. A newly discovered authorized hostname or port starts a **new per-origin map**, not just another path under the old one.

## Keep a minimal map

```text
Question → target → origin (scheme://host:port) → path + method + parameter
         → session/role → lead / next phase → status → exact answer + source
```

**Done for now:** every known origin has a basic map; applicable branches and authenticated surfaces are queued or checked; promising requests are saved; answers and notes are preserved. No wordlist or crawler proves you found everything.
