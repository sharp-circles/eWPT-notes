# 🪶 Information Gathering & Recon — Live Walkthrough

Use only against authorized targets. Read the questions and scope first; prioritize their targets and answer types. Recon produces **leads**, not confirmed vulnerabilities. For count questions, finish the relevant discovery and verify each candidate.

## Summary

1. **Prepare:** set scope, workspace and Burp; note the target, question and required answer.
2. **Discover:** scan each in-scope host for web ports; walk known sites in Burp while scans run.
3. **Map each web origin:** fingerprint, discover content, read metafiles and map APIs.
4. **Follow leads:** new in-scope hosts, names and sessions restart the relevant checks; DNS, CMS and parameter discovery are triggered branches.
5. **Verify and close:** compare hits to a nonexistent-path baseline, record exact answers and preserve notes outside Kali.

| What you see | Next |
|---|---|
| Open HTTP(S) port or new in-scope vhost | Fingerprint and run the per-origin checks in C–E |
| Domain or DNS question | DNS, vhost and certificate checks in F |
| `200`, redirect, `401`, `403`, `405`, `500` | Candidate, not proof: compare body/redirect with baseline; open in Burp |
| API description or API-looking path | Read the spec, map endpoints and methods in E |
| Working credentials or session | Walk and repeat discovery authenticated in G |
| CMS or product/version | CMS branch in H; look up the exact product/version locally |
| Many identical results or no hits | Check wildcard responses, calibration, session and wordlist in Troubleshooting |

**Conventions:** Run the commands in Kali, replacing placeholders including the angle brackets. `<BASE>` is the complete origin, e.g. `http://app.example:8080` (include the port on **every** command). `<IP>` is the scoped address, `<DOMAIN>` a known in-scope DNS name, `<PORT>` the service port, `<ID>` a unique filename-safe label per host/port/session, and `<COOKIE>` the complete session cookie value, e.g. `PHPSESSID=...`. Only add an address or hostname to scope if the exam authorizes it; a DNS or certificate hit alone does not grant authorization.

## A. Prepare and scope

```bash
mkdir -p recon
command -v nmap ffuf curl whatweb dig openssl searchsploit
ls -d /usr/share/seclists/Discovery/Web-Content /usr/share/seclists/Discovery/DNS /usr/share/wordlists/dirb 2>/dev/null
```

In Burp, configure scope for the **authorized** hosts and ports, turn Intercept off and use its browser. Record each question's target, exact value/count and dependencies. Add confirmed IP/name mappings to `/etc/hosts` (one line per IP, names separated by spaces); keep the actual IP if DNS maps a name elsewhere. If a tool or list is missing, use the [cheatsheet](<./📜 cheatsheet.md>); do not assume internet or install tools during the exam.

**Resource budget:** start the port scan, then browse while it runs. Scan hosts sequentially; use `ffuf -t 10`, at most two fuzzers, and run heavy scanners alone. Save outputs under a different `<ID>` per origin and copy notes/results to host storage before a reset.

## B. Find hosts and ports

If a **subnet** is explicitly in scope, discover hosts first; discovery can miss filtered hosts. Scan known assigned IPs even if they do not answer discovery.

```bash
sudo nmap -sn -n "<SUBNET>" -oN recon/nmap-discovery.txt
nmap -Pn -n -sV -sC -p- "<IP>" -oN "recon/nmap-full-<ID>.txt"
```

Read open ports and services. A web service may use any port; probe unknown candidates with `curl -sk --max-time 5 http://<IP>:<PORT>/` and the `https://` equivalent. Note non-web services only when in scope and relevant to web files or credentials; anonymous FTP and exposed backups can be useful. If DNS is relevant but TCP 53 is absent:

```bash
sudo nmap -Pn -n -sU -p 53 "<IP>" -oN "recon/nmap-udp53-<ID>.txt"
dig @<IP> <DOMAIN> A +short
```

`open|filtered` or no DNS answer is inconclusive. Record every web **scheme, IP/name and port**. For a known web port, optional HTTP scripts give additional leads:

```bash
nmap -Pn -n -sV -p <PORT> --script http-title,http-methods,http-robots.txt,http-enum "<IP>" -oN "recon/nmap-http-<ID>.txt"
```

## C. Walk and fingerprint each origin

In Burp's browser, visit the root and every in-scope link, submit forms with harmless data, read page source and scripts, and walk workflows. In **Target → Site map** and **Proxy → HTTP history**, record paths, methods, GET/POST/JSON fields, headers, cookies, file uploads, JS files and API calls. Send interesting requests to Repeater. Repeat after login and for each role available. A crawler can supplement, not replace, this walk.

```bash
whatweb -v "<BASE>/" | tee "recon/whatweb-<ID>.txt"
curl -sk -D - -o /dev/null "<BASE>/"
searchsploit "<PRODUCT> <VERSION>"
```

Read the body and headers for stack, product/version, redirects, cookies and security controls. Match searchsploit's product, component and version; its results are leads, not proof. Choose `.php`, `.aspx` or `.jsp` as `<EXT>` when supported by the observed stack; omit `-e <EXT>` below if unknown. Check redirects remain in scope before following them.

## D. Find content and backups

First request two random nonexistent paths in Burp or curl and compare status, size, body and redirects. A `200` may be a custom 404; a `403` alone does not prove a path exists.

```bash
curl -sk -o /dev/null -w '%{http_code} %{size_download} %{redirect_url}\n' "<BASE>/no-such-path-zz91"
curl -sk -o /dev/null -w '%{http_code} %{size_download} %{redirect_url}\n' "<BASE>/no-such-path-zz92"
ffuf -u "<BASE>/FUZZ" -w /usr/share/seclists/Discovery/Web-Content/raft-medium-words.txt -e <EXT> -mc all -fc 404 -ac -t 10 -o "recon/ffuf-dirs-<ID>.csv" -of csv
ffuf -u "<BASE>/FUZZ" -w /usr/share/seclists/Discovery/Web-Content/raft-small-words.txt -e .bak,.old,.swp,.tmp,~,.zip,.tar.gz,.sql,.orig -mc all -fc 404 -ac -t 10 -o "recon/ffuf-backups-<ID>.csv" -of csv
```

Open the CSV or ffuf output and verify hits in Burp against the baseline. Inspect redirects, listings, backups and error bodies; `401`, `403`, `405` and `500` are leads, not existence proofs. Scan a discovered directory by replacing `/FUZZ` with `/directory/FUZZ`; also try a **known filename** with backup suffixes such as `index.php.bak` and `index.php~`. Read exposed source/configs for paths and credentials. If `-ac` hides real results or misses wildcard responses, compare multiple random paths and replace it with a measured filter such as `-fs <SIZE>`; manually check borderline results.

## E. Metafiles, scripts, methods and APIs

On each origin, probe these paths and **read the bodies** of candidates; status alone is not enough:

```bash
for p in robots.txt sitemap.xml .well-known/security.txt crossdomain.xml clientaccesspolicy.xml .git/HEAD .svn/entries .env phpinfo.php actuator/env server-status '?wsdl' swagger.json openapi.json v2/api-docs v3/api-docs api-docs graphql services api; do
  curl -sk -o /dev/null -w "%{http_code} %{size_download} $p\n" "<BASE>/$p"
done
curl -sk -i -X OPTIONS "<BASE>/<PATH>"
```

- Follow in-scope `robots.txt` and sitemap paths; inspect HTML comments, hidden fields and linked JS in Burp/DevTools for routes, parameters, keys and internal hosts.
- Read WSDL/OpenAPI/Swagger when present; record endpoints, verbs, parameters and authentication. `401`, `405`, `415` or `400` can be useful clues, not proof of an API. Try appropriate **non-destructive** methods/content types in Repeater.
- `Allow` is a hint, not proof a method works or a vulnerability. For a relevant `403`, compare GET, HEAD and a harmless POST in Repeater, checking the actual response and authorization; do not blindly send PUT/DELETE.
- If an API base is found, fuzz its paths with the available API wordlist and the same baseline/limits as D. Hand endpoints to the API phase.

## F. Names, DNS and TLS — when a domain is known

Check redirects, page links and HTTPS certificates for names. Every **authorized**, verified new origin goes back to C; do not map every DNS result to the original IP without checking.

```bash
openssl s_client -connect "<IP>:<PORT>" -servername "<DOMAIN>" </dev/null 2>/dev/null | openssl x509 -noout -subject -ext subjectAltName
for t in A AAAA NS MX TXT SOA; do echo "== $t"; dig @<NAMESERVER> <DOMAIN> "$t" +short; done
dig @<NAMESERVER> -x <IP> +short
dig @<NAMESERVER> <DOMAIN> AXFR
```

Use the authorized DNS server as `<NAMESERVER>`; AXFR needs TCP 53 and may be refused. Check `SRV` or a reverse zone when a question names it. Count the requested record type from a **successful** response, not the repeated SOA or header lines. No name yet: omit `-servername` to inspect the default certificate.

Vhost discovery does not require DNS, but does require an in-scope domain and web port. Compare random Host responses before and after the scan:

```bash
ffuf -u "<SCHEME>://<IP>:<PORT>/" -H "Host: FUZZ.<DOMAIN>" -w /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt -ac -t 10 -o "recon/ffuf-vhosts-<ID>.csv" -of csv
dnsenum --dnsserver <NAMESERVER> --noreverse -f /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt -o "recon/dnsenum-<ID>.xml" <DOMAIN>
```

`dnsenum` requires a reachable DNS server; verify each result and its address. For HTTPS, the IP-based ffuf request uses the IP for TLS/SNI: SNI-dependent vhosts may be missed. Recheck candidate names using the name in the URL and the correct mapping. Wildcard DNS/default vhosts can generate false hits. Public OSINT is only for explicitly permitted domains and resources; use the host PC if the lab has no internet.

## G. Parameters and authenticated surface

Use Burp's recorded requests first; preserve the method, other fields, session and CSRF tokens. If a question or behavior suggests hidden input, fuzz one **read-only** request at low rate:

```bash
ffuf -u "<BASE>/<PAGE>?FUZZ=test" -w /usr/share/seclists/Discovery/Web-Content/burp-parameter-names.txt -mc all -ac -t 5 -o "recon/ffuf-get-params-<ID>.csv" -of csv
```

For POST, prefer a captured request in Burp; only fuzz a known non-destructive endpoint while preserving its required body and tokens. A changed response is a candidate: compare against a random parameter and reproduce it. Record names and endpoints for SQLi, XSS and access-control tests.

Once a session works, walk the app again and repeat relevant D/E discovery with the cookie. For ffuf add `-H "Cookie: <COOKIE>"` and a distinct auth `<ID>`; compare with the anonymous run and verify the session has not expired. Map workflows and role-specific pages, not just URLs. Do not send credentials or cookies to another origin.

## H. Conditional branches and close

- **WordPress:** check source for `wp-content`/`wp-includes` and verify candidate pages. If available, `wpscan --url "<BASE>/" --no-update -e u,ap,at -o "recon/wpscan-<ID>.txt"` enumerates candidates; confirm versions and use local searchsploit. Without an API token or current local data, vulnerability information may be incomplete. For other CMS, see the [cheatsheet](<./📜 cheatsheet.md>).
- **Blocking/WAF:** compare benign and suspicious requests in Burp; a block page suggests filtering, not necessarily a specific WAF. Slow down and use the relevant filter-testing phase if needed.
- **Optional final scanner:** `nikto -h "<BASE>/" -o "recon/nikto-<ID>.txt"` only if available, permitted and time allows; run alone and verify its leads.
- **Close:** per origin check ports, browser walk, fingerprint, content/backups, metafiles, API leads, applicable DNS/CMS and authenticated surface. Record exact answer plus source/request; submit it and copy evidence to the host. For counts, define what is counted and check all in-scope origins; a finite wordlist or crawler cannot prove absolute completeness.

## Troubleshooting

| Problem | Action |
|---|---|
| All paths look valid or ffuf gives no hits | Compare several random paths, redirects and body sizes; adjust calibration/filters and verify manually. |
| No web ports | Check scan completion and unknown ports; test both schemes and assigned hosts. Host discovery can miss hosts. |
| Name shows wrong site | Check scope, DNS/hosts mapping, port, `Host` and HTTPS SNI; request the name in the URL. |
| Session scan shows only login pages | Refresh the cookie/CSRF token; compare with a known authenticated request. |
| Tool/list missing or scan too slow | Use [cheatsheet](<./📜 cheatsheet.md>) fallbacks, lower concurrency or park the branch; do not install tools. |
| Burp records nothing | Check browser proxy and scope; turn Intercept off. |
| Kali reset | Restore saved notes and mappings, recreate `recon/` and refresh sessions. |

For detailed variants and question lookup, see the [full walkthrough](<./🧭 phase-walkthrough.md>) and [cheatsheet](<./📜 cheatsheet.md>).
