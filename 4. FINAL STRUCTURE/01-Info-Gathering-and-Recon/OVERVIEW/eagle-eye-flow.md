# 🦅 Phase 01 — Recon Flow Map

**Mission:** Find the web applications, map their entry points, and hand each lead to the right test. This is the map; the [lite walkthrough](<./🪶 phase-walkthrough-lite.md>) has the commands.

## Exam picture

```text
Exam questions + authorized scope
             ↓
Browser → remote Kali → internal targets
             ↓
 Discover → map → route → confirm → answer
```

Expect limited resources: the [exam notes](<../../3. EXAM STRATEGY/exam_doubts_faq.md>) describe no internet on Kali and a reset that erases its local work. Copy useful notes out where permitted. **Confirm the current timer, format, scope, tool limits and reset rules with INE:** existing candidate reports and newer sources disagree on duration; see the [original eagle-eye](<./eagle-eye.md>).

## Main flow

```mermaid
flowchart TD
    A["0. ORIENT<br/>Questions, scope, Burp"] --> B["1. FIND DOORS<br/>Hosts → ports → HTTP/S origins"]
    B --> C["2. MAP EACH ORIGIN<br/>Browse, fingerprint, discover content"]
    C --> D["3. BUILD THE WORKLIST<br/>Paths, inputs, stack, sessions"]
    D --> E["4. ROUTE LEADS<br/>XSS, SQLi, files, auth, API, CMS"]
    E --> F["5. CONFIRM AND ANSWER<br/>Evidence, exact answer, saved notes"]
    C --> G{"New in-scope<br/>host, port or name?"}
    G -- Yes --> C
    D --> H{"Working credentials<br/>or new role?"}
    H -- Yes --> I["Walk and discover<br/>authenticated surface"]
    I --> D
    F -. "New lead or unanswered count" .-> C
```

**Parallel, not a gate:** start the port scan, then walk any already-known website while it runs. Go wide across targets before going deep. Queue branches as their triggers appear; a new hostname is not automatically in scope.

## Zoom in: what each box does

| Box | Do | Hand forward |
|---|---|---|
| **0 · Orient** | Read questions and scope; note exact values and counts. Set Burp scope; Intercept off. | Target/question list |
| **1 · Doors** | `nmap -sn` for an authorized subnet; `nmap -p- -sV -sC -oN` per assigned host. Probe unknown ports. | IP + port + scheme; a web service can be on any port |
| **2 · Map** | Burp browser/Site map + `whatweb` + `curl`; baseline nonexistent paths, then `ffuf -ac -t 10`. Read source, JS, robots, backups and API docs. | URLs, requests, inputs, stack and leads; verify scanner hits |
| **3 · Branch** | Domain/HTTPS → `dig`, `openssl`, vhost discovery. CMS → `wpscan` if available. Hidden input → targeted parameter discovery. | Verified in-scope origins and new inputs back into the map |
| **4 · Route** | Match each discovery to the table below. Save the original request, session and context. | Prioritized test queue; one input may have several destinations |
| **5 · Close** | Confirm leads; submit exact answers as allowed. Recheck all relevant entries for count questions; save notes outside Kali. | Answer + source + next action |

Use the [lite walkthrough](<./🪶 phase-walkthrough-lite.md>) for wordlists, baseline checks, session handling and tool fallbacks. Treat `200`, `403`, a version match or a changed response as a **lead**, not proof.

## Zoom out: recon → testing

```text
ENTRY POINT / CLUE                         DESTINATION
────────────────────────────────────────────────────────────────────
Reflected input ─────────────────────────→ 02  Reflected XSS
Saved comment / profile / filename ───────→ 02  Stored XSS
JS source → browser sink ────────────────→ 02  DOM XSS
Login / search / filter / ID / SQL error ─→ 03  SQL injection
File / page / path / download parameter ─→ 04  Traversal / LFI
Upload / XML / system-tool feature ───────→ 04  Upload / XXE / command injection
Login / role / object ID / cookie ───────→      Auth / session / access control
API spec / JSON / XML / GraphQL ─────────→      Web services / APIs
CMS / plugin / theme + version ───────────→      CMS
Encoded / rewritten / blocked input ─────→      Encoding / filters
```

Each arrow means **candidate → test**, not vulnerability confirmed. Carry the origin, path, method, parameter, clean request and role; for stored output also carry the page that renders it. Some categories have no phase folder yet; see the [exam guideline](<../../3. EXAM STRATEGY/guideline.md>).

**Example:** `/search?q=...` → save the request → test the same parameter for [XSS](<../02-XSS-and-Client-Side/🪶 phase-walkthrough-lite.md>) **and** [SQLi](<../03-SQL-Injection/🪶 phase-walkthrough-lite.md>). A `file=` parameter → [file attacks](<../04-File-and-Resource-Attacks/🪶 phase-walkthrough-lite.md>). New login → remap → route the newly visible inputs.

## When to move on

Every known origin has a basic map, relevant branches and authenticated surfaces are checked or queued, and requests/answers are saved. A wordlist or crawler cannot prove absolute completeness. If stuck, record the next action and switch targets; run heavy tools one at a time.
