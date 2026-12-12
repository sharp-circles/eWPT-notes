## FAQ

Block letters (A–K) refer to [🧭 phase-walkthrough.md](<./🧭 phase-walkthrough.md>); *cheatsheet* means [📜 cheatsheet.md](<./📜 cheatsheet.md>).

---

**1. This phase has way more techniques than SQLi — path traversal, uploads, command injection, XXE. When I confirm a traversal read, how do I know whether to go for `php://filter`, log poisoning, or straight to an upload bypass, instead of just trying everything?**

> Follow the escalation order in block D, and only leave it for block E/F if the fingerprint (block C) rules D out entirely:
>
> 1. **`php://filter` first, always, if the backend is PHP.** It costs one request, needs no special server configuration, and only reads — it never risks breaking anything. If the question only needs a file's content or source, you are already done after this step.
> 2. **Log/session poisoning only if the question needs execution**, not just a read. Both need the same confirmed traversal depth, just pointed at a different, predictable file — they are the natural next step precisely because they reuse what block B/C already confirmed, instead of opening a new technique.
> 3. **Upload bypass (block E) is a separate entry point**, not an escalation of the same traversal — reach for it only when an upload form is independently in scope, or when log/session poisoning's paths are both unreachable on this stack and the scenario still needs a shell.
> 4. **Remote/data wrappers last**, because `allow_url_include=On` is the exception, not the default, since PHP 5.2 — confirm plausibility (an old or deliberately vulnerable stack) before spending a request on them.
>
> In short: read-only first, then the escalation that reuses your already-confirmed primitive, and only reach for a wholly separate technique (upload, remote wrapper) when the cheaper ones are confirmed unavailable.

---

**2. Classic LFI/RFI material always mentions `allow_url_include`/`allow_url_fopen`, but doesn't that mean RFI almost never applies on a modern exam box? How much time should I actually spend on it?**

> Very little, and only after confirming it is plausible — treat it the way Phase 3 treats time-based blind SQLi: a last-resort technique, not a default step.
>
> - **Check plausibility before testing.** `allow_url_include=Off` has been the default since PHP 5.2 (released 2006) — a current, default-configured stack will not have it. A clue that the box is deliberately old/vulnerable (an outdated PHP version banner, a scenario that explicitly calls out a legacy app) is what justifies spending a request here.
> - **One confirmation attempt is enough.** `php://input` or `data://` either executes or it does not; there is no partial signal to chase, unlike a blind SQLi oracle. A failure here is informative — it means fall back to log/session poisoning (block D) instead of retrying variants.
> - **Classic `http://` RFI needs the same setting *and* a reachable listener.** On the exam network that listener is a same-subnet host, not a public server — confirm reachability (the same discipline as OOB XXE) before building a payload around it.
>
> If `allow_url_include` is off (the common case), you are not stuck — `php://filter` still reads source, and log/session poisoning still gets execution, through the exact same confirmed traversal.

---

**3. For file upload bypasses, there are so many variants (Content-Type, extension, null byte, `.htaccess`, polyglot). How do I figure out which one to try without burning through every combination?**

> Use block H's extension-handling check to learn the fact first, then pick the one bypass that fact points to — this is exactly why block H exists before block E's bypass list:
>
> 1. **Upload a legitimate file, then request your own already-known executable extension directly** (block H). A rendered/executed response tells you the filter is purely about *acceptance*, not execution — so a simple Content-Type or extension swap (block E's first two lines) is enough.
> 2. **If a known-executable extension is itself rejected at upload time**, the filter is an extension blacklist/whitelist — reach for an alternate executable extension (`.phtml`, `.php5`, `.phar`) before anything more exotic.
> 3. **If the extension is accepted but the file is served as static/plain text**, the *directory* blocks execution regardless of extension — a Content-Type/extension trick will not help; go straight to the directory-escape (`filename="../../..."`) or `.htaccess` override in block E.
> 4. **Only reach for magic-byte/polyglot tricks** (EXIF-embedded payloads, `GIF89a` headers) when a response or error specifically suggests content inspection (e.g., "invalid image file") on top of the extension check — it is the most request-expensive option and should be last, not first.
>
> Guessing the bypass before knowing which layer is actually failing is the single biggest way to burn exam time on this block.

---

**4. XXE's classic technique is in-band, but blind/OOB XXE assumes an internet-reachable collaborator server. Kali has no internet on exam day — does that mean blind XXE is basically untestable, and I should skip it?**

> Not untestable, just adapted — replace the public collaborator-style service with a listener you control on the same network, the identical adaptation the walkthrough and cheatsheet already make for OOB command-injection exfiltration:
>
> - **If another lab host (or your own Kali box, if the target can reach it) is reachable from the vulnerable server**, `nc -lvnp 80` or `python3 -m http.server 80` on that host is a working listener — host `evil.dtd` there and point the payload's `SYSTEM` URL at it.
> - **Confirm reachability before relying on this.** A simple SSRF-style probe (block G's SSRF variant, pointed at your own listener instead of an internal host) tells you in one request whether the target can actually reach back to you, before you build the full parameter-entity exfiltration chain.
> - **If nothing on the exam network can receive the callback**, the technique genuinely does not apply this time — fall back to the in-band classic/error-based/XInclude variants (block G) and treat blind/OOB as out of reach for this specific target, the same way a confirmed timing-only SQLi oracle with no reachable callback is still reported as a limitation, not forced through anyway.
>
> Don't skip testing for it outright — just don't assume a public-internet-style collaborator service exists; verify a reachable listener first.

---

**5. Command injection, code injection and even some LFI payloads all look like they're "breaking out" of something with similar-looking special characters. How do I avoid wasting a request testing the wrong vulnerability class on a field?**

> Let the feature's *apparent purpose* decide which class to test first, then confirm with that class's specific payload shape, not a generic special character:
>
> - **A feature that visibly calls an OS utility** (a ping/traceroute tool, an image-conversion step, an archive extractor) is the OS command injection candidate (block F) — test with a shell separator (`;`, `|`, `&&`) first.
> - **A feature backed by the application's own interpreter** (a "calculate", "preview", or "evaluate" feature with no obvious OS tool behind it) is the code injection candidate (block F's extra) — a shell separator does nothing here; it needs a language-native payload (`phpinfo()`, `__import__('os').system(...)`) instead.
> - **A parameter that only ever builds a file path** (a `file=`/`page=` style value, no visible OS or interpreter behaviour) is the traversal/LFI candidate (block B) — test with `../` first, not a shell separator.
> - **When genuinely unsure, the detection payloads are cheap and distinct enough to try in sequence without real cost**: a traversal payload either renders file content or it does not; a shell separator either changes output/timing or it does not; a language-native payload either evaluates or it does not. Running all three costs three requests, not a wasted technique — the expensive mistake is skipping straight to an *escalation* (a wrapper, a bypass chain, an OOB exfiltration) before any of the three basic detections has actually confirmed which class applies.

---
