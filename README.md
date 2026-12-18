# CyberSentinel — Enterprise Security Assessment Platform

A fully professional, defence-side security assessment platform in a single
Python file. Give it a company domain and it produces a complete security
picture: open ports, firewall exposure, vulnerabilities with severity,
where an attacker can come from, and the exact fix for every finding —
with a dashboard, Security Score, charts, scan history and PDF reports.

**Python 3 standard library only.** No pip installs, no build step, no
external assets. Runs on any machine with Python 3.

## Run it

```bash
python3 app.py
```

Then open <http://127.0.0.1:8000> in your browser.

## Modules

| Module | What it does |
|---|---|
| **Dashboard** | Security Score gauge, findings by severity, charts, scan history with before/after comparison |
| **Company Domain Scan** | 40 live checks: DNS records, passive subdomains (certificate transparency), SSL certificate validity/expiry, security headers grade A–F, technology fingerprint, version disclosure, cookie flags |
| **Open Ports & Firewall Exposure** | Common-ports TCP check with service validation (banner/protocol probes) — only after you confirm you own the domain or have permission. Shows which ports are exposed, how an attacker uses each, and what to close |
| **Vulnerability Findings** | Every finding: severity (Critical/High/Medium/Low), real evidence, attacker path, exact fix. No fake data, no fake CVEs |
| **Email Security** | SPF, DKIM, DMARC — can someone spoof your company's email? |
| **Exposed Files** | `.env`, `.git`, backup archives, database dumps, phpinfo, admin panels (existence only — contents are never read or shown) |
| **Phishing Link Checker** | URL tricks (@ trick, punycode, look-alike brands, shorteners, IP links), redirect chain, domain age, live PhishTank + OpenPhish databases |
| **OmniCheck** | Link / email / file / text safety checks. Files are inspected, never executed: type lies, macros, embedded PDF scripts, scam-text patterns, forged-email authentication |
| **Code Scan** | Paste/upload source code: SQL injection, hardcoded secrets, XSS sinks, command injection, weak crypto, unsafe deserialisation. Code is never executed |
| **Brute-Force Detector** | SSH `auth.log` analysis per IP, including rsyslog "message repeated" compression |
| **Internal Network** | Import Nmap / PortScan / Masscan results from inside the LAN for an asset map + findings |
| **Threat Intelligence** | Live PhishTank + OpenPhish feeds; VirusTotal (70+ antivirus) and Google Safe Browsing with your own free keys |
| **Fix Center** | Exact fix per finding; apply-commands unlock only after own-server/lab confirmation |
| **Lab Mode** | Active-testing guidance for your own lab targets only (DVWA, Metasploitable) |
| **Settings** | VirusTotal / Google Safe Browsing keys, stored locally, shown masked |
| **Reports** | PDF (dependency-free generator) + text report export |

## Optional API keys

PhishTank and OpenPhish checks work key-free. VirusTotal and Google Safe
Browsing switch on when you add free keys in **Settings**, or via
environment variables:

```bash
VIRUSTOTAL_API_KEY=... GOOGLE_SAFE_BROWSING_API_KEY=... python3 app.py
```

Without keys those checks honestly show **"not set up"** — results are
never faked.

## Honest limits

- **No 100% guarantee.** A clean result means nothing known-bad was found
  by these checks — not a safety certificate. New threats can hide from
  every scanner.
- **Permission first.** Port checks run only after you confirm you own
  the domain or have permission to test it. Private/internal addresses
  are refused in external mode.
- **Fixes need access.** CyberSentinel gives the exact fix for every
  finding. Applying it needs server access — on your own server/lab the
  Fix Center shows the commands; it never modifies a third-party website.
- **Code flaws need code.** External checks see the surface; the Code
  Scan module finds code-level flaws when the company shares source.
- **Internal PCs** sit behind the firewall and are invisible from
  outside. Scan them from inside the network and import the results.
- **No attack payloads** are sent to live websites. Active testing
  belongs in Lab Mode, on your own targets.
- If a check cannot run from your network (proxy/firewall interception),
  CyberSentinel says **"could not be checked / unverified"** instead of
  inventing a result.

## Author

**Steve** — cybersecurity student specialising in network scanning &
enumeration. GitHub: [ryanshahroz88-su](https://github.com/ryanshahroz88-su)

Built by combining my earlier tools — Phishing Link Checker, Website
Security Scanner, OmniCheck, PortScan, Brute-Force Detector and my
network scanning lab projects — into one professional platform.
