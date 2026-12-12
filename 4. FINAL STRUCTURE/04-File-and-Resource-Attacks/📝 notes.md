# 📝 Phase 4: File and Resource Attacks – Study Notes

Theory, syntax reference, and "why/when" from the INE tutorials, OWASP WSTG 4.2 (`WSTG-ATHZ-01`, `WSTG-INPV-07`, `WSTG-INPV-11`, `WSTG-INPV-12`, `WSTG-CONF-03`, `WSTG-CONF-04`, `WSTG-CONF-09`, `WSTG-BUSL-08`, `WSTG-BUSL-09`) and the PortSwigger Path Traversal / File Upload / OS Command Injection / XXE labs. Commands for the exam live in [🧭 phase-walkthrough.md](<./🧭 phase-walkthrough.md>). Variants and reference banks live in [📜 cheatsheet.md](<./📜 cheatsheet.md>). This file explains *why* and *when*.

Placeholders: `<PARAM>`, `<FILE>`, `<OS>`, `<WEBROOT>`, `<TABLE>`, `<N>`.

---

## Quick Decision Table

| Question during the exam | Do | Type |
|---|---|---|
| Does this parameter read a file at all? | `../../../etc/passwd` / `..\..\..\windows\win.ini`, read the diff | Manual |
| The file reads but I need source, not output | `php://filter` base64 wrapper around the path | Manual |
| I can read files but need code execution | Log/session poisoning, or `php://input`/`data://` if remote include is on | Manual |
| Can I store a file on the server? | Upload form: confirm storage path, then confirm execution | Manual |
| Upload is accepted but not executed as code | Check Content-Type/extension/magic-byte filters; try bypasses | Manual |
| A field appears to run on the OS shell | Separator probe, confirm with time delay | Manual, then automate |
| An endpoint consumes XML/SOAP/a document format | `DOCTYPE`+`SYSTEM` entity, read a file or force a callback | Manual |
| "What's in this backup/config/sensitive file?" | Backup & extension fuzzing (block H), then read via traversal/LFI | Manual + automated |
| I need every parameter/path swept quickly | ffuf/commix, scoped to the confirmed entry point | Automated |
| The scenario is really about hidden subdomains | Not this phase — Phase 1's vhost/DNS discovery | Manual (Phase 1) |

---

## 1. Methodology (WSTG)

- **This phase is broader than Phase 3.** Nine WSTG IDs sit under it: `WSTG-ATHZ-01` (directory traversal / file include), `WSTG-INPV-07` (XML injection / XXE), `WSTG-INPV-11` (code injection), `WSTG-INPV-12` (command injection), `WSTG-CONF-03` (file extensions handling), `WSTG-CONF-04` (backup and unreferenced files), `WSTG-CONF-09` (file permission), `WSTG-BUSL-08` (upload of unexpected file types) and `WSTG-BUSL-09` (upload of malicious files). Unlike Phase 3's single-ID scope, expect the exam to test several of these independently, often on different endpoints of the same target.
- **`WSTG-CONF-11` (subdomain takeover) is mapped to this folder in some vault indexes but belongs to Phase 1's vhost/DNS discovery in practice.** Treat it as out of this phase's primary scope; if a question clearly points there, use Phase 1's block F instead of reinventing it here.
- **Insecure deserialization is not prioritised.** It surfaces only as a side effect of a PHP `phar://` wrapper or a spotted serialized blob (`O:8:"stdClass"`, Java's `rO0AB...`), never as a default sweep — treat it the same way Phase 3 treats NoSQL: test only when a concrete symptom appears.
- **Use when:** this phase runs only after Phase 1 has produced the entry-point list — file parameters, upload forms, import/export features, and any endpoint that consumes XML, SOAP, SVG or office-document formats. An entry point this phase never probes is a parameter never tested.

---

## 2. Types of file and resource attacks

| Type | Channel | What it means for you |
|---|---|---|
| Path traversal / Local File Inclusion (LFI) | A parameter builds a filesystem path | Read arbitrary files; on PHP, escalate to code execution via wrappers or poisoning |
| Remote File Inclusion (RFI) | A parameter is passed to an `include`/`require` that accepts a URL | Direct code execution by hosting a payload the server fetches — rare, needs `allow_url_include` |
| File upload | A form stores a file server-side | Code execution if the stored file is both reachable and executable by the server |
| OS command injection | User input reaches a shell call | Arbitrary OS command execution, in-band or blind |
| Code injection | User input reaches a language `eval`/`assert`-style sink | Arbitrary code in the application's own language, not the OS shell |
| XML External Entity (XXE) | An XML (or XML-based format) parser resolves external entities | File read, SSRF, or blind exfiltration via an out-of-band channel |
| Backup / unreferenced files | Predictable or leftover filenames | Source code, credentials or configuration disclosure, no injection needed |
| File extension handling | The server treats some extensions as executable, others as static | Confirms whether a stored file will run, and which extensions to try on upload |
| File permission | Files are reachable or writable beyond their intended scope | Confirms impact once access is already established (not a standalone entry point) |

**Why fingerprinting always comes before escalation:** the OS (Windows vs. Linux), the backend language (PHP in particular) and the web server decide which path separators, which wrappers and which upload bypasses are even possible. Spending a payload before confirming these wastes exam time on a technique that cannot apply.

---

## 3. Path syntax primer

| Fragment | Meaning | Notes |
|---|---|---|
| `../` | Parent directory (POSIX) | Repeat to climb to the filesystem root before specifying an absolute path |
| `..\` | Parent directory (Windows) | Windows also accepts `/` in many contexts; try both |
| `%2e%2e%2f` / `%2e%2e%5c` | URL-encoded traversal | Defeats a filter that only matches literal `../` |
| `%252e%252e%252f` | Double URL-encoded traversal | Defeats a filter applied *before* the server's own URL-decode pass |
| `....//` | Non-recursive filter bypass | A filter that strips `../` once, but not recursively, leaves `../` behind |
| `%00` | Null byte | Truncates the string in C-based file functions; patched since PHP 5.3.4, still worth one try |
| `/var/www/html/../../../etc/passwd` | Satisfies a "must start with base path" check | The check only inspects the string's prefix, not the resolved path |

**Sensitive files worth knowing by heart:**

| OS / stack | Path | Why |
|---|---|---|
| Linux | `/etc/passwd` | Universal traversal confirmation, no privilege needed |
| Linux | `/etc/shadow` | Needs root-owned process; a miss here does not disprove traversal |
| Linux | `/proc/self/environ` | Can carry injected code via `User-Agent` for LFI-to-RCE |
| Linux | `/var/log/apache2/access.log`, `/var/log/nginx/access.log` | Log poisoning target |
| Linux | `~/.ssh/id_rsa`, app's `config.php`/`.env` | Credentials and secrets |
| Windows | `C:\Windows\win.ini` | Universal traversal confirmation |
| Windows | `C:\inetpub\wwwroot\web.config` | IIS configuration, often has credentials |
| Windows | `C:\Windows\System32\drivers\etc\hosts` | Confirms OS and traversal depth |

---

## 4. Finding file and resource vulnerabilities

**Common injectable entry points**, roughly in the order the exam tends to surface them: a `file=`/`page=`/`template=`/`doc=`/`path=` parameter that renders or downloads content, an upload form (profile picture, document, import feature), any endpoint accepting XML/SOAP/SVG/DOCX, and any feature that shells out to the OS (ping, image conversion, PDF/report generation, archive extraction).

**The manual process, in order:**

1. Try a traversal payload matching the suspected OS; a visible file's content (not just a changed error) confirms it.
2. If nothing shows, try an encoded or double-encoded variant — a filter may strip the literal sequence once.
3. For uploads, send a legitimate file first to learn the storage path and naming convention, then test whether that location executes server-side code.
4. For anything resembling an OS call, test a separator; a timing difference confirms blind execution when output never returns.
5. For XML-consuming endpoints, a `DOCTYPE` declaration with a `SYSTEM` entity is the fastest confirmation; a parser error mentioning the file path is still a positive signal.

**Why confirmation before escalation:** every technique in blocks D–G of the walkthrough is an escalation of a *confirmed* read or injection primitive. A guessed wrapper or payload against an unconfirmed parameter burns exam time without the fingerprinting step (block C) narrowing which ones can possibly work.

---

## 5. LFI escalation to code execution (PHP)

- **`php://filter` is read-only, always worth trying first.** It requires neither `allow_url_fopen` nor `allow_url_include`, so it is the lowest-friction way to pull a file's **source**, base64-encoded, instead of its rendered output — essential when the file is PHP and would otherwise just execute instead of display.
- **Log poisoning turns a write-anywhere-in-a-log primitive into code execution.** Inject a PHP payload into a value the server logs verbatim (`User-Agent`, `Referer`, a failed login username), then `include` that log file through the confirmed LFI. The log must be both attacker-writable (trivially true) and reachable through the traversal depth already confirmed.
- **Session file inclusion follows the same idea** with the PHP session file (`sess_<PHPSESSID>`) instead of a log: set a session value to a PHP payload, then include the session file by its predictable path.
- **`data://` and `php://input` require `allow_url_include=On`**, disabled by default since PHP 5.2 — confirm this is plausible (an older/misconfigured stack) before spending time here; a failure does not retest the same way twice.
- **RFI is rare and needs the same setting.** It is the most direct path to code execution when present, since the server fetches and executes a URL you control.

---

## 6. File upload attacks

- **Validation happens in layers, and only the server-side layers matter.** Client-side JavaScript checks are cosmetic; the real gate is Content-Type inspection, extension allow/deny lists, and (rarely, but it exists) magic-byte/content inspection.
- **Bypassing a layer is not the same as achieving execution.** A successfully uploaded `.php` file is worthless if the upload directory disables script execution (a common real-world mitigation) — always confirm the server actually *runs* the file before calling it a finding.
- **`.htaccess` upload is a mitigation-bypass in itself**, when the upload directory allows arbitrary filenames: an uploaded `.htaccess` can register a normally-static extension (`.jpg`) as executable PHP for that directory, turning every other uploaded "image" into a web shell.
- **Polyglots and magic bytes satisfy content-inspection, not execution policy.** Embedding PHP in a JPEG's EXIF comment or prefixing a `GIF89a` header only helps when the *extension* is already accepted; it does nothing against an extension allow-list by itself.
- **Path traversal in the filename field** (`../../shell.php` inside `Content-Disposition: form-data; filename="..."`) escapes an upload directory that is otherwise execution-blocked, reaching one that is not.

---

## 7. OS and code command injection

- **The split matters for the exam's own WSTG IDs**: `WSTG-INPV-12` (OS command injection) targets a shell call; `WSTG-INPV-11` (code injection) targets the application's own interpreter (PHP `eval`, Python `eval`/`pickle`, Node `vm`). The confirmation payloads differ — a shell separator for the former, a language-native expression for the latter.
- **In-band vs. blind is the same split as SQLi.** If the command's output renders in the response, read it directly. If not, a time-delay (`ping -c 10 127.0.0.1` / `ping -n 10 127.0.0.1`) confirms execution without needing output.
- **Blind extraction needs a channel, same as blind SQLi.** Redirect output to a web-reachable static path (`> /var/www/static/out.txt`) when the app serves static files, or exfiltrate out-of-band (DNS lookup, HTTP callback) when it does not.
- **Why this hands off to commix the same way SQLi hands off to sqlmap:** once injection is confirmed, enumerating separators, encodings and blind extraction by hand does not scale under exam time pressure.

---

## 8. XML External Entity (XXE) injection

- **Core idea:** a standards-compliant XML parser will fetch external resources referenced in a `DOCTYPE` unless external entity resolution is explicitly disabled — a default that is unsafe in most older or misconfigured parsers.
- **In-band vs. blind, same pattern as SQLi/LFI:** if the entity's value is reflected in the response, read the file directly. If the response is identical either way, use an out-of-band channel (a parameter entity referencing an external DTD) to exfiltrate data via a callback, since a raw `file://` entity cannot cross a newline into an HTTP request.
- **XXE is not limited to a raw XML body.** Any format built on XML — SVG image uploads, DOCX/XLSX/PPTX (zip archives of XML parts), SOAP requests — carries the same risk if the parser underneath is vulnerable.
- **XInclude is the fallback when you don't control the `DOCTYPE`,** only a value inside an existing XML document (e.g., a single field of a larger request) — it performs a similar file-read without needing a full external entity declaration.
- **Kali has no internet on exam day:** classic out-of-band XXE expects an attacker-controlled external server. On the exam network this means using a reachable listener on the same subnet (another lab host, or a local HTTP server) instead of a public collaborator-style service — confirm reachability before relying on this technique.

---

## 9. Backup, unreferenced files, and extension handling

- **No injection needed — this is pure enumeration.** Predictable backup suffixes (`.bak`, `.old`, `.orig`, `~`, `.swp`) and leftover version-control directories (`.git/`, `.svn/`) routinely disclose source code or credentials outright.
- **Extension handling tells you what will execute.** Before trusting an upload bypass, confirm independently which extensions the server actually executes versus serves as static text — this is the same fact `WSTG-CONF-03` asks about, and it is reusable evidence for the upload block.
- **File permission (`WSTG-CONF-09`) is a consequence, not an entry point.** It confirms impact once a file is already reachable (world-readable config, writable upload directory) rather than opening a new technique on its own.

---

## 10. Tools

- **ffuf** replaces manual guessing for both directory/backup discovery and extension fuzzing — reuse Phase 1's calibration discipline (a baseline "not found" response) so results are not false positives.
- **commix** is to command injection what sqlmap is to SQLi: confirm manually first, then let it handle encoding variants and blind extraction. It accepts a saved raw request the same way sqlmap does.
- **No automated tool reliably exploits XXE or upload bypasses end-to-end** — both need the manual technique selection in blocks E and G; Burp Repeater remains the primary tool for both.

---

## 11. Lab Patterns (INE / PortSwigger)

- **Path traversal lab pattern:** a file-serving parameter (`?file=image.png`) takes a traversal payload with little or no filtering in the easiest labs, and needs an encoding/non-recursive/prefix-check bypass as filtering increases — always re-confirm with the *simplest* payload first before reaching for a bypass.
- **File upload lab pattern:** the labs escalate identically — unrestricted upload, then Content-Type check, then extension blacklist (bypassed via `.htaccess` or an alternate executable extension), then obfuscated extension, then a polyglot that must also pass a magic-byte/content check.
- **OS command injection lab pattern:** a feature that visibly shells out (a `ping` utility, a diagnostic tool) accepts a separator in-band first; where output never renders, time delay confirms, and output redirection or OOB channels extract the answer.
- **XXE lab pattern:** direct file retrieval first, then SSRF via an internal `SYSTEM` URL, then blind/OOB via parameter entities when nothing reflects — and separately, the same payload adapted into an uploaded SVG or office document when the raw XML body is not directly reachable.

---

## 12. Scenario → Commands

| Scenario | Start with | Then |
|---|---|---|
| A parameter visibly builds a file path | Traversal probe (block B) | Fingerprint OS/stack (C), escalate per D/E |
| "What's in this config/source file?" | `php://filter` base64 wrapper (D) | Decode the response, read the source |
| "Get a shell" / "execute code" on a PHP target | Confirm LFI (B) | Log/session poisoning or RFI (D), as the stack allows |
| An upload form is in scope | Upload a benign file, locate it (E) | Bypass the weakest layer first, confirm execution |
| A diagnostic/utility feature takes input | Separator probe (F) | Time delay if blind, then commix |
| An endpoint accepts XML/SOAP/SVG/DOCX | `DOCTYPE`+`SYSTEM` entity (G) | SSRF variant or OOB/parameter entities if blind |
| "What's an exposed backup/config file?" | Backup & extension fuzzing (H) | Read via traversal/LFI once found |
| No visible difference anywhere | Re-check OS/encoding/context | Troubleshooting, then the next entry point |

Exact commands for each row are in the walkthrough, with variants and the full payload/tool reference in the cheatsheet.
