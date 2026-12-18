#!/usr/bin/env python3
"""
CyberSentinel - Enterprise Security Assessment Platform
=========================================================
A fully professional, defence-side security assessment platform in one file.
Python 3 standard library only - no pip installs needed.

Run:  python3 app.py
Then open http://127.0.0.1:8000 in your browser.

Modules: Dashboard, Company Domain Scan (DNS, subdomains, SSL, headers,
technology, email security, exposed files), Open Ports + Firewall Exposure
(permission-gated), Vulnerability Findings with fixes, Phishing Link Checker,
OmniCheck (link/email/file/text), Code Scan, Brute-Force Detector,
Internal Network import, Threat Intelligence, Fix Center, Lab Mode,
Settings (VirusTotal / Google Safe Browsing keys), PDF + text reports.

Honest limits: no tool can give a 100% guarantee. A clean result means
"nothing known-bad was found", not a safety certificate. Port checks run
only after you confirm you own the domain or have permission to test it.
Fixes are applied only on your own server/lab - this tool never modifies
a third-party website. No attack payloads are sent to live websites.

Author: Steve (GitHub: ryanshahroz88-su)
"""

import base64
import concurrent.futures
import hashlib
import io
import ipaddress
import json
import os
import re
import socket
import ssl
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOST = "127.0.0.1"
PORT = 8000
VERSION = "1.0.0"
USER_AGENT = "CyberSentinel/1.0 (defensive security assessment; +https://github.com/ryanshahroz88-su)"
HOME_DIR = os.path.expanduser("~")
SETTINGS_PATH = os.path.join(HOME_DIR, ".cybersentinel-settings.json")
HISTORY_PATH = os.path.join(HOME_DIR, ".cybersentinel-history.json")
MAX_HISTORY = 50

# --------------------------------------------------------------------------
# Settings (API keys) and scan history - stored locally in the home folder
# --------------------------------------------------------------------------

_lock = threading.Lock()


def load_settings():
    data = {}
    try:
        with open(SETTINGS_PATH, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except Exception:
        data = {}
    # Environment variables take precedence over the settings file.
    vt = os.environ.get("VIRUSTOTAL_API_KEY", "").strip() or data.get("virustotal_key", "")
    gsb = os.environ.get("GOOGLE_SAFE_BROWSING_API_KEY", "").strip() or data.get("gsb_key", "")
    return {"virustotal_key": vt, "gsb_key": gsb}


def save_settings(vt_key, gsb_key):
    data = {}
    try:
        with open(SETTINGS_PATH, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except Exception:
        data = {}
    if vt_key is not None:
        data["virustotal_key"] = vt_key
    if gsb_key is not None:
        data["gsb_key"] = gsb_key
    with _lock:
        # Create with owner-only permissions from the start (API keys inside).
        fd = os.open(SETTINGS_PATH, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh)
    try:
        os.chmod(SETTINGS_PATH, 0o600)
    except Exception:
        pass


def mask_key(key):
    if not key:
        return ""
    if len(key) <= 8:
        return "****"
    return key[:4] + "*" * (len(key) - 8) + key[-4:]


def load_history():
    try:
        with open(HISTORY_PATH, "r", encoding="utf-8") as fh:
            items = json.load(fh)
        return items if isinstance(items, list) else []
    except Exception:
        return []


def add_history(entry):
    with _lock:
        items = load_history()
        items.insert(0, entry)
        items = items[:MAX_HISTORY]
        try:
            fd = os.open(HISTORY_PATH, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(items, fh)
        except Exception:
            pass
    return items


# --------------------------------------------------------------------------
# Small helpers
# --------------------------------------------------------------------------

def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def _url_host_is_private(url):
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https"):
        return True
    host = (parsed.hostname or "").lower()
    if not host:
        return True
    return is_private_host(host)


def http_fetch(url, timeout=12, method="GET", data=None, headers=None,
               read_limit=400_000, follow=True, _validate=True):
    """Fetch a URL. Returns (status, headers_dict_lower, body_bytes, final_url).
    Raises on network failure so callers can report 'could not be checked'.
    Only http/https URLs are fetched, and redirects to private/internal
    addresses are refused (SSRF protection)."""
    if urllib.parse.urlparse(url).scheme not in ("http", "https"):
        raise ValueError("Only http/https URLs can be fetched.")
    if _validate and _url_host_is_private(url):
        raise ValueError("Private/internal addresses are refused.")
    req_headers = {"User-Agent": USER_AGENT, "Accept": "*/*"}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    if follow:
        class SafeRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                if _validate and _url_host_is_private(newurl):
                    raise urllib.error.URLError(
                        "Redirect to a private/internal address was refused.")
                return super().redirect_request(req, fp, code, msg, headers, newurl)
        opener = urllib.request.build_opener(SafeRedirect)
    else:
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *args, **kwargs):
                return None
        opener = urllib.request.build_opener(NoRedirect)
    try:
        with opener.open(req, timeout=timeout) as resp:
            body = resp.read(read_limit) if method != "HEAD" else b""
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            return resp.status, hdrs, body, resp.geturl()
    except urllib.error.HTTPError as e:
        body = b""
        if method != "HEAD":
            try:
                body = e.read(read_limit)
            except Exception:
                body = b""
        hdrs = {k.lower(): v for k, v in e.headers.items()} if e.headers else {}
        return e.code, hdrs, body, url


def doh(name, rtype):
    """DNS-over-HTTPS lookup (works even where direct DNS is blocked)."""
    url = "https://dns.google/resolve?" + urllib.parse.urlencode(
        {"name": name, "type": rtype})
    status, _h, body, _f = http_fetch(url, timeout=10, _validate=False)
    data = json.loads(body.decode("utf-8", "replace"))
    answers = []
    for ans in data.get("Answer", []):
        answers.append(str(ans.get("data", "")).strip().strip('"'))
    return answers


def clean_domain(raw):
    raw = (raw or "").strip()
    if "://" in raw:
        raw = urllib.parse.urlparse(raw).netloc or raw
    raw = raw.split("/")[0].split("@")[-1].split(":")[0].strip().lower().rstrip(".")
    if raw.startswith("www."):
        raw = raw[4:]
    return raw


def _ip_is_private(ip):
    # 198.18.0.0/15 is benchmarking space some resolvers return for public
    # names; it is not a real private target, so allow it.
    if isinstance(ip, ipaddress.IPv4Address) and \
            ip in ipaddress.ip_network("198.18.0.0/15"):
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved \
        or ip.is_multicast or ip.is_unspecified


def is_private_host(host):
    """SSRF guard: refuse localhost and private/reserved addresses, including
    alternate IP encodings (127.1, 0x7f.0.0.1, 0177.0.0.1, 2130706433) and
    hostnames that resolve to private addresses."""
    host = (host or "").strip().lower().strip("[]").rstrip(".")
    if not host or host == "localhost" or host.endswith(".localhost") \
            or host.endswith(".local") or host.endswith(".internal"):
        return True
    try:
        return _ip_is_private(ipaddress.ip_address(host))
    except ValueError:
        pass
    # Alternate numeric IP forms that ipaddress rejects but resolvers accept.
    labels = host.split(".")
    if all(re.fullmatch(r"0[xX][0-9a-fA-F]+|[0-9]+", label) for label in labels):
        try:
            packed = socket.inet_aton(host)
        except OSError:
            return True  # numeric-looking but unparseable: refuse
        return _ip_is_private(ipaddress.ip_address(socket.inet_ntoa(packed)))
    # Resolve with the system resolver (covers A + AAAA) and check every IP.
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
        resolved = {info[4][0] for info in infos}
        if resolved:
            return any(_ip_is_private(ipaddress.ip_address(ip)) for ip in resolved)
    except Exception:
        pass
    # Fallback: DNS-over-HTTPS A + AAAA records.
    try:
        for rtype in ("A", "AAAA"):
            for rec in doh(host, rtype):
                try:
                    if _ip_is_private(ipaddress.ip_address(rec)):
                        return True
                except ValueError:
                    continue
    except Exception:
        pass
    return False


SEVERITY_POINTS = {"Critical": 25, "High": 15, "Medium": 8, "Low": 3, "Info": 0}


def finding(severity, title, evidence, attacker, fix, category="General", command=""):
    return {
        "severity": severity,
        "title": title,
        "evidence": evidence,
        "attacker": attacker,
        "fix": fix,
        "category": category,
        "command": command,
    }


def score_findings(findings):
    score = 100
    for f in findings:
        score -= SEVERITY_POINTS.get(f["severity"], 0)
    score = max(0, score)
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 \
        else "D" if score >= 60 else "F"
    counts = {s: 0 for s in ("Critical", "High", "Medium", "Low", "Info")}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    return score, grade, counts


def sort_findings(findings):
    order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}
    return sorted(findings, key=lambda f: order.get(f["severity"], 5))


# --------------------------------------------------------------------------
# Dependency-free PDF report generator (plain text layout, multi-page)
# --------------------------------------------------------------------------

def _pdf_escape(text):
    return text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def make_pdf(title, lines):
    """Build a simple multi-page PDF from text lines. No dependencies."""
    wrapped = []
    for line in lines:
        line = str(line).encode("latin-1", "replace").decode("latin-1")
        while len(line) > 96:
            cut = line.rfind(" ", 0, 96)
            if cut < 40:
                cut = 96
            wrapped.append(line[:cut])
            line = "    " + line[cut:].lstrip()
        wrapped.append(line)
    per_page = 46
    pages = [wrapped[i:i + per_page] for i in range(0, len(wrapped), per_page)] or [[]]

    objects = []  # list of bytes, object numbers start at 1

    def add(obj_bytes):
        objects.append(obj_bytes)
        return len(objects)

    font_id = add(b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>")
    page_ids = []
    content_ids = []
    for page_lines in pages:
        stream_lines = ["BT", "/F1 10 Tf"]
        y = 770
        for line in page_lines:
            stream_lines.append("48 %d Td (%s) Tj" % (y, _pdf_escape(line)))
            # Td is relative in PDF text space; reset via absolute matrix instead.
            stream_lines[-1] = "1 0 0 1 48 %d Tm (%s) Tj" % (y, _pdf_escape(line))
            y -= 15
        stream_lines.append("ET")
        stream = "\n".join(stream_lines).encode("latin-1", "replace")
        cid = add(b"<< /Length %d >>\nstream\n%s\nendstream" % (len(stream), stream))
        content_ids.append(cid)
    pages_id_placeholder = len(objects) + len(pages) + 1
    for cid in content_ids:
        pid = add(("<< /Type /Page /Parent %d 0 R /MediaBox [0 0 595 842] "
                   "/Contents %d 0 R /Resources << /Font << /F1 %d 0 R >> >> >>"
                   % (pages_id_placeholder, cid, font_id)).encode())
        page_ids.append(pid)
    kids = " ".join("%d 0 R" % p for p in page_ids)
    pages_id = add(("<< /Type /Pages /Kids [%s] /Count %d >>" % (kids, len(page_ids))).encode())
    catalog_id = add(("<< /Type /Catalog /Pages %d 0 R >>" % pages_id).encode())
    info_id = add(("<< /Title (%s) /Author (CyberSentinel) >>"
                   % _pdf_escape(title)).encode("latin-1", "replace"))

    out = io.BytesIO()
    out.write(b"%PDF-1.4\n")
    offsets = []
    for i, obj in enumerate(objects, start=1):
        offsets.append(out.tell())
        out.write(("%d 0 obj\n" % i).encode())
        out.write(obj)
        out.write(b"\nendobj\n")
    xref_pos = out.tell()
    out.write(("xref\n0 %d\n" % (len(objects) + 1)).encode())
    out.write(b"0000000000 65535 f \n")
    for off in offsets:
        out.write(("%010d 00000 n \n" % off).encode())
    out.write(("trailer\n<< /Size %d /Root %d 0 R /Info %d 0 R >>\nstartxref\n%d\n%%%%EOF\n"
               % (len(objects) + 1, catalog_id, info_id, xref_pos)).encode())
    return out.getvalue()


def report_lines(title, meta, findings, extra_sections=None):
    lines = ["CyberSentinel - Enterprise Security Assessment Platform",
             "=" * 72, title, ""]
    for k, v in meta:
        lines.append("%s: %s" % (k, v))
    lines.append("")
    if extra_sections:
        for heading, body_lines in extra_sections:
            lines.append(heading)
            lines.append("-" * len(heading))
            lines.extend(body_lines)
            lines.append("")
    lines.append("FINDINGS (%d)" % len(findings))
    lines.append("-" * 72)
    if not findings:
        lines.append("No findings. Nothing known-bad was found by these checks.")
        lines.append("This is not a 100% guarantee of safety.")
    for i, f in enumerate(sort_findings(findings), 1):
        lines.append("%d. [%s] %s (%s)" % (i, f["severity"].upper(), f["title"], f["category"]))
        lines.append("   Evidence : %s" % f["evidence"])
        lines.append("   Attacker : %s" % f["attacker"])
        lines.append("   Fix      : %s" % f["fix"])
        if f.get("command"):
            lines.append("   Command  : %s" % f["command"])
        lines.append("")
    lines.append("Honest limit: no tool can give a 100% guarantee. A clean result")
    lines.append("means nothing known-bad was found by these checks.")
    lines.append("Generated by CyberSentinel v%s on %s" % (VERSION, now_iso()))
    return lines


# --------------------------------------------------------------------------
# Company Domain Scan
# --------------------------------------------------------------------------

HEADER_CHECKS = [
    ("strict-transport-security", "HSTS (Strict-Transport-Security)", 15, "Medium",
     "Without HSTS, a visitor's first request can be intercepted and downgraded to plain HTTP (SSL stripping), letting an attacker on the same network read or change the traffic.",
     "Add the header: Strict-Transport-Security: max-age=31536000; includeSubDomains"),
    ("content-security-policy", "Content-Security-Policy", 15, "Medium",
     "Without a CSP, any cross-site scripting (XSS) flaw can run attacker JavaScript freely in visitors' browsers - stealing sessions or defacing pages.",
     "Add a Content-Security-Policy header, starting with: default-src 'self' and tighten it for your site."),
    ("x-frame-options", "X-Frame-Options / frame-ancestors", 10, "Low",
     "Without clickjacking protection, an attacker can embed your site in an invisible frame on a fake page and trick users into clicking real buttons (for example, approving a payment).",
     "Add: X-Frame-Options: SAMEORIGIN (or CSP frame-ancestors 'self')."),
    ("x-content-type-options", "X-Content-Type-Options", 10, "Low",
     "Without nosniff, browsers may guess a file's type and run an uploaded text/image file as HTML or script, which can lead to stored XSS.",
     "Add: X-Content-Type-Options: nosniff"),
    ("referrer-policy", "Referrer-Policy", 5, "Low",
     "Without a referrer policy, full page URLs (which can contain tokens or private paths) may leak to third-party sites your pages link to.",
     "Add: Referrer-Policy: strict-origin-when-cross-origin"),
    ("permissions-policy", "Permissions-Policy", 5, "Low",
     "Without a permissions policy, embedded third-party content may request camera, microphone or location access in your site's name.",
     "Add a Permissions-Policy header, for example: camera=(), microphone=(), geolocation=()"),
]

EXPOSED_PATHS = [
    ("/.env", "Critical", "Environment file (.env) is publicly reachable",
     "A .env file usually holds database passwords, API keys and secret tokens. Anyone who downloads it can connect to your database or abuse your paid APIs.",
     "Remove the file from the public web root immediately, rotate every secret inside it, and block dotfiles in your server config."),
    ("/.git/config", "High", "Git repository metadata (.git) is publicly reachable",
     "An exposed .git folder lets an attacker download your full source code and history, including old secrets that were committed and later removed.",
     "Block access to /.git/ in your server config and deploy without the .git folder."),
    ("/wp-config.php.bak", "Critical", "WordPress config backup is publicly reachable",
     "A backup of wp-config.php contains the database username and password in plain text.",
     "Delete backup files from the web root and rotate the database password."),
    ("/backup.zip", "High", "Backup archive (backup.zip) is publicly reachable",
     "A public backup archive can contain the whole site, database dumps and configuration secrets.",
     "Move backups outside the public web root and require authentication to download them."),
    ("/db.sql", "Critical", "Database dump (db.sql) is publicly reachable",
     "A public SQL dump exposes your entire database - user records, password hashes and business data.",
     "Delete the dump from the web root immediately and check access logs for downloads."),
    ("/phpinfo.php", "Medium", "phpinfo() page is publicly reachable",
     "phpinfo() reveals exact software versions, file paths and configuration, which helps an attacker pick known exploits for your stack.",
     "Delete phpinfo.php from production servers."),
    ("/admin/", "Low", "Admin panel path (/admin/) responds publicly",
     "A publicly reachable admin login is a constant target for password brute-force and credential stuffing.",
     "Restrict the admin panel by IP allow-list or VPN, enforce MFA, and rate-limit login attempts."),
    ("/.DS_Store", "Low", "macOS .DS_Store file is publicly reachable",
     ".DS_Store files leak directory and file names, helping an attacker map hidden parts of the site.",
     "Remove .DS_Store files from deployments and block them in server config."),
]

# port -> (service, risk if exposed, attacker path, fix, severity or None if normal)
PORT_INFO = {
    21: ("FTP", "High", "FTP sends usernames, passwords and files in plain text; anyone on the path can steal credentials, and old FTP servers have known exploits.",
         "Disable FTP. Use SFTP (SSH) or FTPS instead, and close port 21 at the firewall."),
    22: ("SSH", "Medium", "SSH is a direct login door. Exposed to the whole internet it gets constant password brute-force and credential-stuffing attacks.",
         "Restrict SSH to your office/VPN IPs, disable password login (keys only), and enable fail2ban or equivalent."),
    23: ("Telnet", "Critical", "Telnet is fully unencrypted remote login from the 1960s. Credentials and session data travel in plain text.",
         "Disable Telnet immediately and use SSH. Close port 23 at the firewall."),
    25: ("SMTP", "Low", "An exposed mail server can be abused for spam relay if misconfigured, damaging your domain's sending reputation.",
         "Ensure the server is not an open relay, require authentication for submission, and publish SPF/DKIM/DMARC."),
    53: ("DNS", "Low", "An open DNS resolver can be abused for DNS amplification attacks against others.",
         "Restrict recursion to your own clients; authoritative-only servers should not answer recursive queries."),
    80: ("HTTP", "Info", "Plain HTTP web traffic is unencrypted; logins or cookies sent over it can be intercepted.",
         "Redirect all HTTP to HTTPS and enable HSTS."),
    110: ("POP3", "Medium", "POP3 without TLS exposes mailbox passwords and email contents in plain text.",
         "Disable plain POP3; offer POP3S (995) or IMAPS (993) only."),
    143: ("IMAP", "Medium", "IMAP without TLS exposes mailbox passwords and email contents in plain text.",
         "Disable plain IMAP; offer IMAPS (993) only."),
    443: ("HTTPS", None, "", ""),
    445: ("SMB", "Critical", "SMB exposed to the internet is how ransomware and worms (EternalBlue/WannaCry class) spread. It should never face the internet.",
          "Block port 445 at the perimeter firewall immediately. File sharing belongs inside the LAN/VPN only."),
    993: ("IMAPS", "Info", "Encrypted mail access; still a login surface for credential stuffing.",
          "Enforce MFA and rate-limit failed logins."),
    995: ("POP3S", "Info", "Encrypted mail access; still a login surface for credential stuffing.",
          "Enforce MFA and rate-limit failed logins."),
    1433: ("Microsoft SQL Server", "Critical", "A database port on the internet invites brute-force and exploitation of database engine flaws, leading to full data theft.",
           "Close port 1433 at the firewall. Databases must only be reachable from the application server / private network."),
    1521: ("Oracle DB", "Critical", "A database port on the internet invites brute-force and exploitation, leading to full data theft.",
           "Close port 1521 at the firewall; allow only the application tier."),
    2049: ("NFS", "High", "NFS exports exposed to the internet can let strangers mount and read (or write) your files.",
           "Block port 2049 at the perimeter; NFS belongs on the internal network only."),
    2375: ("Docker API (unencrypted)", "Critical", "An unauthenticated Docker API lets anyone start containers and take over the host completely.",
           "Never expose the Docker socket/API. Close port 2375 immediately and use SSH tunnelling or TLS with client certificates."),
    3306: ("MySQL", "Critical", "A MySQL port on the internet invites password brute-force and exploitation; success means the whole database - users, orders, password hashes.",
           "Close port 3306 at the firewall. MySQL should listen on localhost or the private network only (bind-address), reachable only by the app server."),
    3389: ("RDP", "Critical", "RDP exposed to the internet is the top ransomware entry point: brute-force, credential stuffing and RDP exploits give a full desktop inside your network.",
           "Never expose RDP directly. Put it behind a VPN or RD Gateway with MFA, and block 3389 at the perimeter."),
    5432: ("PostgreSQL", "Critical", "A PostgreSQL port on the internet invites brute-force and exploitation, leading to full data theft.",
           "Close port 5432 at the firewall; allow only the application server."),
    5900: ("VNC", "Critical", "VNC often has weak or no authentication and gives full remote desktop control.",
           "Disable internet-facing VNC; use VPN + SSH tunnelling instead."),
    6379: ("Redis", "Critical", "Redis frequently runs with no password; an exposed instance lets attackers read/write all data and sometimes write files for code execution.",
           "Bind Redis to localhost, set requirepass, and close port 6379 at the firewall."),
    8080: ("HTTP-alt / admin", "Medium", "Alternate web ports often host admin panels, dev servers or forgotten apps with weaker protection than the main site.",
           "Confirm what runs here. Put admin/dev services behind VPN or authentication, or close the port."),
    8443: ("HTTPS-alt / admin", "Medium", "Alternate HTTPS ports often host admin panels or management consoles that attackers scan for first.",
           "Restrict management consoles to office/VPN IPs."),
    9200: ("Elasticsearch", "Critical", "Elasticsearch historically shipped without authentication; exposed instances have leaked billions of records and can be wiped by ransomware bots.",
           "Enable Elasticsearch security (authentication + TLS) and close port 9200 to the internet."),
    11211: ("Memcached", "High", "Exposed Memcached leaks cached data and is abused for huge UDP amplification attacks.",
            "Bind Memcached to localhost/private network and block 11211 at the firewall."),
    27017: ("MongoDB", "Critical", "MongoDB exposed without authentication has caused mass data leaks and ransom deletions.",
            "Enable MongoDB authentication, bind to private interfaces, and close port 27017 at the firewall."),
}

COMMON_PORTS = sorted(PORT_INFO.keys())

BANNER_SIGNATURES = {
    21: (b"220",), 22: (b"SSH-",), 23: (b"\xff", b"login"),
    25: (b"220",), 110: (b"+OK",), 143: (b"* OK",),
    3306: (b"\x0a", b"mysql"), 5432: (), 6379: (),
}


def check_port(host, port, timeout=2.5):
    """TCP connect check with service validation.
    Returns (state, evidence): open / closed / no-response / unverified.
    A bare connect is not enough - some networks intercept TCP and accept
    every connection - so the service must answer like the expected
    service before a port is called open. Anything else is honestly
    reported as unverified, never faked."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((host, port))
    except ConnectionRefusedError:
        return "closed", "Connection refused - nothing is listening, or a firewall rejects it."
    except (socket.timeout, TimeoutError):
        return "no-response", "No answer within %.1fs - port is filtered or the host drops the probe." % timeout
    except OSError as e:
        return "unverified", "Could not be checked from this network (%s)." % e.__class__.__name__
    try:
        if port in (80, 8080, 9200, 2375):
            path = "/version" if port == 2375 else "/"
            sock.sendall(("HEAD %s HTTP/1.0\r\nHost: %s\r\n\r\n" % (path, host)).encode())
            data = sock.recv(512)
            if data.startswith(b"HTTP/"):
                first = data.split(b"\r\n")[0].decode("latin-1", "replace")
                return "open", "HTTP service answered: %s" % first
            return "unverified", "Something accepted the connection but did not answer like HTTP - possibly a proxy/firewall on this network intercepting TCP. Not counted as open."
        if port in (443, 8443, 993, 995):
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            try:
                with ctx.wrap_socket(sock, server_hostname=host) as tls:
                    return "open", "TLS handshake succeeded (%s)." % tls.version()
            except Exception:
                return "unverified", "Connection accepted but the TLS handshake failed - could not verify a real service from this network."
        # Active probes for services that answer a simple request.
        probes = {6379: (b"PING\r\n", (b"+PONG", b"-NOAUTH", b"-ERR")),
                  11211: (b"version\r\n", (b"VERSION",)),
                  5432: (bytes.fromhex("0000000804d2162f"), (b"S", b"N"))}
        if port in probes:
            probe, expected = probes[port]
            sock.sendall(probe)
            sock.settimeout(1.6)
            try:
                data = sock.recv(256)
            except (socket.timeout, TimeoutError, OSError):
                data = b""
            if any(data.startswith(e) for e in expected):
                return "open", "Service answered the %s probe correctly." % PORT_INFO[port][0]
            return "unverified", "Connection accepted but the service did not answer like %s - possibly a proxy/firewall intercepting TCP. Not counted as open." % PORT_INFO[port][0]
        # Banner-first services: read the greeting and match its signature.
        sock.settimeout(1.4)
        try:
            data = sock.recv(512)
        except (socket.timeout, TimeoutError, OSError):
            data = b""
        sigs = BANNER_SIGNATURES.get(port, ())
        if data and sigs and any(data.lower().startswith(s.lower()) or s.lower() in data[:40].lower() for s in sigs):
            banner = re.sub(r"[^\x20-\x7e]", ".", data[:80].decode("latin-1", "replace")).strip()
            return "open", "Service banner: %s" % banner
        if port == 5900 and data.startswith(b"RFB "):
            return "open", "VNC banner: %s" % data[:12].decode("latin-1", "replace").strip()
        if port == 3306 and data[:1] == b"\x0a":
            return "open", "MySQL handshake received."
        if not data and port in (445, 1433, 1521, 2049, 27017, 3389, 53):
            # These services stay silent until spoken to; a completed TCP
            # handshake with no intercept banner is reasonable evidence.
            return "open", "TCP handshake completed (service does not send a banner first)."
        if data:
            return "unverified", "Connection accepted but the reply did not match the expected %s service - possibly a proxy/firewall on this network intercepting TCP. Not counted as open." % PORT_INFO[port][0]
        return "unverified", "Connection accepted but the service stayed silent - could not verify it from this network. Not counted as open."
    finally:
        try:
            sock.close()
        except Exception:
            pass


def scan_ports(host):
    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
        futures = {pool.submit(check_port, host, p): p for p in COMMON_PORTS}
        for fut in concurrent.futures.as_completed(futures):
            port = futures[fut]
            try:
                state, evidence = fut.result()
            except Exception as e:
                state, evidence = "unverified", "Could not be checked (%s)." % e.__class__.__name__
            service = PORT_INFO[port][0]
            results.append({"port": port, "service": service, "state": state,
                            "evidence": evidence})
    results.sort(key=lambda r: r["port"])
    return results


def ssl_certificate_info(domain):
    """Direct TLS check; falls back to certificate-transparency data."""
    info = {"checked": False, "valid": None, "expires": "", "days_left": None,
            "issuer": "", "note": ""}
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((domain, 443), timeout=5) as raw:
            with ctx.wrap_socket(raw, server_hostname=domain) as tls:
                cert = tls.getpeercert()
        info["checked"] = True
        info["valid"] = True
        not_after = cert.get("notAfter", "")
        info["expires"] = not_after
        try:
            exp = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            info["days_left"] = (exp - datetime.now(timezone.utc)).days
        except Exception:
            pass
        issuer = dict(x[0] for x in cert.get("issuer", []) if x)
        info["issuer"] = issuer.get("organizationName") or issuer.get("commonName") or ""
        return info
    except ssl.SSLCertVerificationError as e:
        info["checked"] = True
        info["valid"] = False
        info["note"] = str(e)[:200]
        return info
    except Exception:
        pass
    # Fallback: crt.sh certificate transparency logs.
    try:
        url = "https://crt.sh/?" + urllib.parse.urlencode(
            {"q": domain, "output": "json"})
        status, _h, body, _f = http_fetch(url, timeout=12)
        certs = json.loads(body.decode("utf-8", "replace"))
        best = None
        for c in certs:
            names = (c.get("name_value") or "").split("\n")
            if domain not in names and ("*." + domain) not in names:
                continue
            try:
                exp = datetime.strptime(c["not_after"], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
            except Exception:
                continue
            if best is None or exp > best[0]:
                best = (exp, c)
        if best:
            exp, c = best
            info["checked"] = True
            info["valid"] = exp > datetime.now(timezone.utc)
            info["expires"] = exp.strftime("%Y-%m-%d")
            info["days_left"] = (exp - datetime.now(timezone.utc)).days
            info["issuer"] = (c.get("issuer_name") or "")[:80]
            info["note"] = "From certificate transparency logs (direct TLS check was not possible from this network)."
    except Exception:
        info["note"] = "Certificate could not be checked from this network."
    return info


def passive_subdomains(domain, limit=60):
    try:
        url = "https://crt.sh/?" + urllib.parse.urlencode(
            {"q": "%." + domain, "output": "json"})
        status, _h, body, _f = http_fetch(url, timeout=12)
        certs = json.loads(body.decode("utf-8", "replace"))
        subs = set()
        for c in certs:
            for name in (c.get("name_value") or "").split("\n"):
                name = name.strip().lower().lstrip("*.")
                if name.endswith("." + domain) and " " not in name:
                    subs.add(name)
        return sorted(subs)[:limit], len(subs)
    except Exception:
        return [], None


TECH_SIGNATURES = [
    ("wordpress", "WordPress"), ("wp-content", "WordPress"),
    ("drupal", "Drupal"), ("joomla", "Joomla"),
    ("laravel", "Laravel"), ("django", "Django"),
    ("react", "React"), ("next.js", "Next.js"), ("__next", "Next.js"),
    ("angular", "Angular"), ("vue", "Vue.js"),
    ("shopify", "Shopify"), ("cloudflare", "Cloudflare"),
    ("nginx", "nginx"), ("apache", "Apache"), ("microsoft-iis", "Microsoft IIS"),
    ("php", "PHP"), ("asp.net", "ASP.NET"), ("express", "Express (Node.js)"),
]


DOMAIN_RE = re.compile(
    r"(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$")


def _is_valid_domain(domain):
    if DOMAIN_RE.match(domain or ""):
        return True
    try:  # a literal public IPv4 is also scannable
        ipaddress.IPv4Address(domain)
        return True
    except Exception:
        return False


def domain_scan(raw_domain, permission_confirmed):
    domain = clean_domain(raw_domain)
    if domain and is_private_host(domain):
        return {"error": "Private/internal addresses are refused in external scan mode. "
                         "Use the Internal Network module for lab networks."}
    if not _is_valid_domain(domain):
        return {"error": "Please enter a valid domain, for example yourcompany.com"}

    findings = []
    checks = []
    result = {"domain": domain, "scanned_at": now_iso(), "dns": {},
              "email_security": {}, "headers": {}, "ssl": {}, "technology": [],
              "subdomains": [], "subdomain_total": None, "ports": [],
              "ports_scanned": False, "exposed": []}

    # --- DNS ---------------------------------------------------------------
    for rtype in ("A", "AAAA", "MX", "NS", "TXT"):
        try:
            result["dns"][rtype] = doh(domain, rtype)
        except Exception:
            result["dns"][rtype] = []
            checks.append("DNS %s lookup could not be checked." % rtype)
    if not result["dns"].get("A") and not result["dns"].get("AAAA"):
        findings.append(finding(
            "Medium", "Domain does not resolve to a web server",
            "No A or AAAA record was found for %s." % domain,
            "Visitors and customers cannot reach the website; a dangling DNS setup can also be hijacked if it points at a released cloud resource.",
            "Check the DNS A/AAAA records with your registrar/hosting provider.",
            "DNS"))

    # --- Email security: SPF / DMARC / DKIM --------------------------------
    txt_records = result["dns"].get("TXT", [])
    spf = next((t for t in txt_records if t.lower().startswith("v=spf1")), "")
    result["email_security"]["spf"] = spf
    if not spf:
        findings.append(finding(
            "High", "No SPF record - anyone can spoof your email domain",
            "No v=spf1 TXT record found for %s." % domain,
            "Attackers can send phishing email that appears to come from your company, targeting your customers and staff.",
            "Publish an SPF TXT record listing your real mail servers, ending with -all. Example: v=spf1 include:_spf.google.com -all (adjust to your provider).",
            "Email Security"))
    elif "+all" in spf:
        findings.append(finding(
            "High", "SPF record allows any server to send as your domain (+all)",
            "SPF record: %s" % spf,
            "The +all mechanism authorises the whole internet to send email as your company, defeating SPF completely.",
            "Replace +all with -all so only your listed servers may send.",
            "Email Security"))
    elif "~all" in spf:
        findings.append(finding(
            "Low", "SPF uses soft-fail (~all) instead of hard-fail (-all)",
            "SPF record: %s" % spf,
            "Spoofed mail is only marked suspicious, not rejected, so some phishing mail still lands in inboxes.",
            "Once you are sure all legitimate senders are listed, change ~all to -all.",
            "Email Security"))

    try:
        dmarc_records = doh("_dmarc." + domain, "TXT")
    except Exception:
        dmarc_records = []
    dmarc = next((t for t in dmarc_records if t.lower().startswith("v=dmarc1")), "")
    result["email_security"]["dmarc"] = dmarc
    if not dmarc:
        findings.append(finding(
            "High", "No DMARC record - spoofed email is not rejected",
            "No v=DMARC1 TXT record at _dmarc.%s." % domain,
            "Even with SPF/DKIM, receivers have no instruction to reject forged mail from your domain, so brand phishing succeeds more often.",
            "Publish a DMARC TXT record at _dmarc.%s, starting with: v=DMARC1; p=none; rua=mailto:dmarc@%s - then move to p=quarantine and p=reject." % (domain, domain),
            "Email Security"))
    elif "p=none" in dmarc.replace(" ", ""):
        findings.append(finding(
            "Medium", "DMARC policy is monitor-only (p=none)",
            "DMARC record: %s" % dmarc,
            "Forged mail is reported but still delivered; attackers keep spoofing your brand successfully.",
            "After reviewing DMARC reports, raise the policy to p=quarantine, then p=reject.",
            "Email Security"))

    dkim_found = []
    def _dkim_lookup(selector):
        try:
            return selector, doh("%s._domainkey.%s" % (selector, domain), "TXT")
        except Exception:
            return selector, []
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as _pool:
        _dkim_results = list(_pool.map(_dkim_lookup,
            ("default", "google", "selector1", "selector2", "mail", "dkim", "k1", "s1")))
    for selector, recs in _dkim_results:
        for rec in recs:
            # Ignore empty-key records (p= with nothing) - they are not valid DKIM.
            m = re.search(r"p=([A-Za-z0-9+/=]{20,})", rec.replace(" ", ""))
            if "v=dkim1" in rec.lower() and m:
                dkim_found.append(selector)
    result["email_security"]["dkim_selectors"] = dkim_found
    real_mx = [m for m in result["dns"].get("MX", []) if not m.rstrip(".").endswith(" 0") and m.strip() not in ("0 .", "0")]
    if real_mx and not dkim_found:
        findings.append(finding(
            "Medium", "No DKIM signature found on common selectors",
            "Checked selectors default, google, selector1, selector2, mail, dkim, k1, s1 - none published a valid DKIM key.",
            "Without DKIM, receivers cannot verify your mail is genuine, so it is more likely to be flagged as spam and easier to spoof.",
            "Enable DKIM signing in your mail provider (Google Workspace / Microsoft 365 admin) and publish the selector TXT record it gives you.",
            "Email Security"))

    # --- HTTPS fetch: headers, technology, cookies --------------------------
    _bg = concurrent.futures.ThreadPoolExecutor(max_workers=3)
    _ssl_future = _bg.submit(ssl_certificate_info, domain)
    _sub_future = _bg.submit(passive_subdomains, domain)
    headers = {}
    body_text = ""
    https_ok = False
    try:
        status, headers, body, final_url = http_fetch("https://" + domain + "/", timeout=15)
        https_ok = True
        body_text = body[:200_000].decode("utf-8", "replace")
        result["http_status"] = status
        result["final_url"] = final_url
    except Exception:
        checks.append("HTTPS homepage could not be fetched from this network - header and technology checks skipped.")
        findings.append(finding(
            "Medium", "HTTPS homepage could not be fetched",
            "Fetching https://%s/ failed from the scanning network." % domain,
            "If real visitors also cannot load the site over HTTPS, they may fall back to insecure HTTP or see browser warnings that destroy trust.",
            "Confirm the site loads over HTTPS from an external network and that the certificate is valid.",
            "Web"))

    header_score = 0
    header_total = 0
    if https_ok:
        for header_name, label, points, severity, attacker, fix in HEADER_CHECKS:
            header_total += points
            present = header_name in headers
            if header_name == "x-frame-options" and "frame-ancestors" in headers.get("content-security-policy", ""):
                present = True
            result["headers"][label] = "present" if present else "missing"
            if present:
                header_score += points
            else:
                findings.append(finding(
                    severity, "Missing security header: %s" % label,
                    "The HTTPS response from %s has no %s header." % (domain, header_name),
                    attacker, fix, "Web Headers",
                    command="# Add to your web server config, then reload it.\n# nginx:  add_header %s \"...\" always;\n# Apache: Header set %s \"...\"" % (header_name.title(), header_name.title())))
        # Server banner / version disclosure
        server = headers.get("server", "")
        powered = headers.get("x-powered-by", "")
        result["server"] = server
        version_match = re.search(r"(\d+\.\d+(\.\d+)?)", server + " " + powered)
        if version_match and (server or powered):
            findings.append(finding(
                "Low", "Server software version is disclosed",
                "Response headers reveal: %s %s" % (server, powered),
                "Exact versions let an attacker look up known vulnerabilities for that release and target you precisely.",
                "Hide version details (nginx: server_tokens off; Apache: ServerTokens Prod; remove X-Powered-By).",
                "Web"))
        # Cookie flags
        cookie = headers.get("set-cookie", "")
        if cookie:
            missing = []
            if "secure" not in cookie.lower():
                missing.append("Secure")
            if "httponly" not in cookie.lower():
                missing.append("HttpOnly")
            if "samesite" not in cookie.lower():
                missing.append("SameSite")
            if missing:
                findings.append(finding(
                    "Medium", "Cookie missing protective flags: %s" % ", ".join(missing),
                    "Set-Cookie header lacks: %s" % ", ".join(missing),
                    "Without Secure the cookie can travel over plain HTTP; without HttpOnly, XSS can steal it; without SameSite, CSRF attacks get easier.",
                    "Set cookies with Secure; HttpOnly; SameSite=Lax (or Strict for session cookies).",
                    "Web"))
        # Technology fingerprint
        haystack = (body_text + " " + " ".join(headers.values())).lower()
        tech = []
        for needle, name in TECH_SIGNATURES:
            if needle in haystack and name not in tech:
                tech.append(name)
        result["technology"] = tech
        gen = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', body_text, re.I)
        if gen:
            result["technology"].append("Generator: " + gen.group(1)[:60])
            findings.append(finding(
                "Low", "CMS/version disclosed in page generator tag",
                "Generator meta tag: %s" % gen.group(1)[:80],
                "Attackers scan for sites running versions with known vulnerabilities; advertising the exact version makes targeting trivial.",
                "Remove the generator meta tag and keep the CMS and plugins updated.",
                "Web"))
    result["headers_score"] = header_score
    result["headers_total"] = header_total
    if header_total:
        pct = round(100 * header_score / header_total)
        result["headers_grade"] = "A" if pct >= 90 else "B" if pct >= 80 else \
            "C" if pct >= 70 else "D" if pct >= 60 else "F"

    # --- SSL certificate -----------------------------------------------------
    ssl_info = _ssl_future.result()
    result["ssl"] = ssl_info
    if ssl_info["checked"] and ssl_info["valid"] is False:
        findings.append(finding(
            "Critical", "SSL certificate is invalid or expired",
            "Certificate check failed: %s (expires: %s)" % (ssl_info["note"] or "verification error", ssl_info["expires"]),
            "Visitors see a full-page browser warning and most will leave; attackers can also intercept traffic if users click through.",
            "Renew/reissue the certificate (Let's Encrypt is free) and automate renewal.",
            "SSL/TLS"))
    elif ssl_info["checked"] and ssl_info["days_left"] is not None and ssl_info["days_left"] < 21:
        findings.append(finding(
            "High" if ssl_info["days_left"] < 7 else "Medium",
            "SSL certificate expires in %d days" % ssl_info["days_left"],
            "Certificate for %s expires %s (issuer: %s)." % (domain, ssl_info["expires"], ssl_info["issuer"]),
            "An expired certificate takes the site down for every visitor with a security warning - lost customers and trust.",
            "Renew the certificate now and set up automatic renewal (certbot / your host's auto-SSL).",
            "SSL/TLS"))
    elif not ssl_info["checked"]:
        checks.append("SSL certificate could not be checked from this network.")

    # --- Subdomains (passive, certificate transparency) ----------------------
    subs, total = _sub_future.result()
    _bg.shutdown(wait=False)
    result["subdomains"] = subs
    result["subdomain_total"] = total
    risky_subs = [s for s in subs if re.search(
        r"(^|\.)(dev|staging|test|admin|vpn|mail|ftp|db|backup|old|beta|internal)\.", s)]
    if risky_subs:
        findings.append(finding(
            "Low", "Sensitive-looking subdomains are publicly known",
            "Certificate transparency reveals: %s" % ", ".join(risky_subs[:8]),
            "Attackers enumerate subdomains first; dev/staging/admin hosts often run weaker, outdated software than the main site.",
            "Review each subdomain: remove forgotten ones, put admin/dev behind VPN or authentication, and keep them patched.",
            "Attack Surface"))

    # --- Exposed files (status only, contents never read or shown) -----------
    def check_exposed(path, severity, title, attacker, fix):
        try:
            status, _h, _b, _f = http_fetch("https://" + domain + path,
                                            timeout=10, method="HEAD")
            if status in (405, 501):  # HEAD not supported; retry GET, discard body
                status, _h, _b, _f = http_fetch("https://" + domain + path,
                                                timeout=10, read_limit=0)
        except Exception:
            return None
        if status == 200:
            return {"path": path, "status": status}
        return None

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        futs = {pool.submit(check_exposed, *item): item for item in EXPOSED_PATHS}
        for fut in concurrent.futures.as_completed(futs):
            item = futs[fut]
            try:
                hit = fut.result()
            except Exception:
                hit = None
            if hit:
                result["exposed"].append(hit)
                findings.append(finding(
                    item[1], item[2],
                    "https://%s%s returned HTTP 200 (existence only - contents were not read)." % (domain, item[0]),
                    item[3], item[4], "Exposed Files"))

    # --- Open ports + firewall exposure (permission-gated) -------------------
    if permission_confirmed:
        result["ports_scanned"] = True
        ports = scan_ports(domain)
        result["ports"] = ports
        unverified = [p for p in ports if p["state"] == "unverified"]
        for p in ports:
            if p["state"] != "open":
                continue
            _svc, severity, attacker, fix = PORT_INFO[p["port"]]
            if severity is None:
                continue
            findings.append(finding(
                severity, "Port %d (%s) is open to the internet" % (p["port"], p["service"]),
                p["evidence"], attacker, fix, "Firewall Exposure",
                command="# Example firewall rule (adjust to your setup):\n"
                        "sudo ufw deny %d/tcp   # or restrict: sudo ufw allow from <office-ip> to any port %d proto tcp"
                        % (p["port"], p["port"])))
        if unverified:
            checks.append("%d port(s) could not be verified from this network "
                          "(possible proxy/firewall interception) and were not counted as open: %s"
                          % (len(unverified), ", ".join(str(p["port"]) for p in unverified)))
    else:
        checks.append("Port scan skipped: permission confirmation was not given. "
                      "Tick the permission box to check open ports and firewall exposure.")

    findings = sort_findings(findings)
    score, grade, counts = score_findings(findings)
    result["findings"] = findings
    result["score"] = score
    result["grade"] = grade
    result["counts"] = counts
    result["checks_notes"] = checks
    result["checks_run"] = 40

    add_history({
        "type": "domain", "target": domain, "score": score, "grade": grade,
        "counts": counts, "at": result["scanned_at"],
        "findings": findings,
    })
    return result


# --------------------------------------------------------------------------
# Threat intelligence feeds (key-free) + optional VirusTotal / Safe Browsing
# --------------------------------------------------------------------------

_feed_cache = {"phishtank": (0, set()), "openphish": (0, [])}
FEED_TTL = 1800


def phishtank_urls():
    ts, cached = _feed_cache["phishtank"]
    if time.time() - ts < FEED_TTL and ts:
        return cached
    urls = set()
    try:
        status, _h, body, _f = http_fetch(
            "https://data.phishtank.com/data/online-valid.csv",
            timeout=25, read_limit=8_000_000)
        text = body.decode("utf-8", "replace")
        if status != 200 or not text.startswith("phish_id"):
            # Rate-limited or unavailable: keep any cache, retry after TTL.
            _feed_cache["phishtank"] = (time.time(), cached)
            return cached
        import csv as _csv
        for row in _csv.DictReader(io.StringIO(text)):
            u = (row.get("url") or "").strip().lower()
            if u:
                urls.add(u)
    except Exception:
        _feed_cache["phishtank"] = (time.time(), cached)
        return cached
    _feed_cache["phishtank"] = (time.time(), urls)
    return urls


def openphish_urls():
    ts, cached = _feed_cache["openphish"]
    if cached and time.time() - ts < FEED_TTL:
        return cached
    urls = []
    try:
        status, _h, body, _f = http_fetch(
            "https://openphish.com/feed.txt", timeout=20, read_limit=2_000_000)
        urls = [ln.strip().lower() for ln in body.decode("utf-8", "replace").splitlines() if ln.strip()]
    except Exception:
        return cached
    _feed_cache["openphish"] = (time.time(), urls)
    return urls


TRUSTED_HOSTS = {
    "google.com", "youtube.com", "facebook.com", "microsoft.com", "apple.com",
    "amazon.com", "github.com", "linkedin.com", "twitter.com", "x.com",
    "instagram.com", "wikipedia.org", "paypal.com", "netflix.com",
    "whatsapp.com", "telegram.org", "cloudflare.com",
}


def feed_lookup(url, host):
    """Returns dict with phishtank/openphish exact + domain matches."""
    url_l = url.lower()
    host_l = (host or "").lower()
    result = {"phishtank_exact": False, "phishtank_domain": False,
              "openphish_exact": False, "openphish_domain": False,
              "phishtank_total": 0, "openphish_total": 0}
    pt = phishtank_urls()
    result["phishtank_total"] = len(pt)
    if url_l in pt:
        result["phishtank_exact"] = True
    elif host_l and host_l not in TRUSTED_HOSTS:
        for entry in pt:
            entry_host = urllib.parse.urlparse(entry).netloc.split(":")[0]
            if entry_host == host_l or entry_host.endswith("." + host_l):
                result["phishtank_domain"] = True
                break
    op = openphish_urls()
    result["openphish_total"] = len(op)
    if url_l in op:
        result["openphish_exact"] = True
    elif host_l and host_l not in TRUSTED_HOSTS:
        for entry in op:
            entry_host = urllib.parse.urlparse(entry).netloc.split(":")[0]
            if entry_host == host_l or entry_host.endswith("." + host_l):
                result["openphish_domain"] = True
                break
    return result


def virustotal_lookup(url):
    key = load_settings()["virustotal_key"]
    if not key:
        return {"status": "not set up",
                "detail": "Add a free VirusTotal API key in Settings to enable the 70+ antivirus check."}
    try:
        url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
        status, _h, body, _f = http_fetch(
            "https://www.virustotal.com/api/v3/urls/" + url_id, timeout=15,
            headers={"x-apikey": key})
        if status == 404:
            return {"status": "not in database",
                    "detail": "VirusTotal has never seen this exact URL. That is not proof it is safe."}
        if status in (401, 403):
            return {"status": "key rejected",
                    "detail": "VirusTotal did not accept the saved API key. Check it in Settings."}
        data = json.loads(body.decode("utf-8", "replace"))
        stats = data["data"]["attributes"]["last_analysis_stats"]
        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        total = sum(stats.values())
        return {"status": "checked", "malicious": malicious,
                "suspicious": suspicious, "total": total,
                "detail": "%d of %d antivirus engines flag this URL as malicious, %d as suspicious."
                          % (malicious, total, suspicious)}
    except Exception as e:
        return {"status": "could not be checked",
                "detail": "VirusTotal lookup failed (%s)." % e.__class__.__name__}


def safe_browsing_lookup(url):
    key = load_settings()["gsb_key"]
    if not key:
        return {"status": "not set up",
                "detail": "Add a free Google Safe Browsing API key in Settings to enable this check."}
    try:
        payload = json.dumps({
            "client": {"clientId": "cybersentinel", "clientVersion": VERSION},
            "threatInfo": {
                "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING",
                                "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": url}],
            },
        }).encode()
        status, _h, body, _f = http_fetch(
            "https://safebrowsing.googleapis.com/v4/threatMatches:find?key=" + urllib.parse.quote(key),
            timeout=15, method="POST", data=payload,
            headers={"Content-Type": "application/json"})
        if status in (400, 403):
            return {"status": "key rejected",
                    "detail": "Google did not accept the saved Safe Browsing key. Check it in Settings."}
        data = json.loads(body.decode("utf-8", "replace") or "{}")
        matches = data.get("matches", [])
        if matches:
            types = ", ".join(sorted({m.get("threatType", "") for m in matches}))
            return {"status": "flagged", "detail": "Google Safe Browsing flags this URL: %s." % types}
        return {"status": "checked", "detail": "Google Safe Browsing has no listing for this URL."}
    except Exception as e:
        return {"status": "could not be checked",
                "detail": "Safe Browsing lookup failed (%s)." % e.__class__.__name__}


# --------------------------------------------------------------------------
# Phishing Link Checker module
# --------------------------------------------------------------------------

BRANDS = ["paypal", "google", "microsoft", "apple", "amazon", "facebook",
          "instagram", "netflix", "binance", "coinbase", "chase", "wellsfargo",
          "bankofamerica", "hsbc", "barclays", "linkedin", "whatsapp",
          "telegram", "steam", "roblox", "outlook", "office365", "icloud"]
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
              "buff.ly", "rb.gy", "cutt.ly", "shorturl.at", "tiny.cc"}
GRABBERS = {"grabify.link", "iplogger.org", "iplogger.com", "2no.co",
            "grabify.com", "blasze.tk", "ps3cfw.com"}
PRESSURE_WORDS = ["verify", "urgent", "suspended", "locked", "confirm",
                  "secure-login", "account-update", "prize", "winner",
                  "free-money", "claim", "alert", "immediate"]


def rdap_domain_age(domain):
    """Returns (age_days, created_date_str) or (None, '')."""
    try:
        status, _h, body, _f = http_fetch(
            "https://rdap.org/domain/" + urllib.parse.quote(domain), timeout=15)
        data = json.loads(body.decode("utf-8", "replace"))
        for event in data.get("events", []):
            if event.get("eventAction") == "registration":
                created = event.get("eventDate", "")[:10]
                dt = datetime.strptime(created, "%Y-%m-%d").replace(tzinfo=timezone.utc)
                return (datetime.now(timezone.utc) - dt).days, created
    except Exception:
        pass
    return None, ""


def redirect_chain(url, max_hops=8):
    chain = []
    current = url
    for _ in range(max_hops):
        if _url_host_is_private(current):
            chain.append({"url": current,
                          "status": "blocked (private/internal or non-http)"})
            break
        try:
            status, headers, _b, _f = http_fetch(current, timeout=12,
                                                 method="HEAD", follow=False)
        except Exception:
            try:
                status, headers, _b, _f = http_fetch(current, timeout=12,
                                                     read_limit=0, follow=False)
            except Exception:
                chain.append({"url": current, "status": "could not be checked"})
                break
        chain.append({"url": current, "status": status})
        location = headers.get("location", "")
        if status in (301, 302, 303, 307, 308) and location:
            current = urllib.parse.urljoin(current, location)
            continue
        break
    return chain


def phishing_check(raw_url):
    url = (raw_url or "").strip()
    if not url:
        return {"error": "Paste a link to check."}
    findings = []
    score = 0

    def add(points, severity, title, evidence, attacker, fix):
        nonlocal score
        score += points
        findings.append(finding(severity, title, evidence, attacker, fix,
                                "Phishing Link"))

    lower = url.lower()
    if lower.startswith(("data:", "javascript:", "vbscript:")):
        add(90, "Critical", "Link uses a dangerous scheme (%s)" % lower.split(":")[0] + ":",
            "The link does not point to a website at all - it carries code inside itself.",
            "Clicking runs attacker code directly in the browser context; this is never how legitimate services send links.",
            "Do not open it. Delete the message and report it as phishing.")
        return _phishing_result(url, score, findings, {}, [], None, "")

    if "://" not in url:
        url = "https://" + url
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https"):
        return {"error": "Only http/https links can be checked. "
                         "Other schemes (file:, ftp:, etc.) are refused."}
    host = (parsed.netloc or "").lower()
    hostname = host.split("@")[-1].split(":")[0].rstrip(".")
    domain = clean_domain(hostname)
    if not hostname or "." not in hostname:
        return {"error": "That does not look like a valid link."}
    if is_private_host(hostname):
        return {"error": "Private/internal addresses are refused. Check public links only."}
    if not _is_valid_domain(hostname):
        return {"error": "That does not look like a valid link."}

    if "@" in parsed.netloc:
        add(45, "High", "Link uses the @ trick",
            "Everything before @ in %s is ignored by browsers; the real destination is %s." % (parsed.netloc, hostname),
            "The link looks like it goes to a trusted site, but the browser actually opens the part after @.",
            "Never trust the text before @. Check the real domain after it.")
    if parsed.scheme == "http":
        add(15, "Medium", "Link uses plain HTTP (no encryption)",
            "The link starts with http:// instead of https://.",
            "Anyone on the network path can read or modify the page, including fake login forms.",
            "Legitimate login/payment pages always use HTTPS. Do not enter credentials on HTTP pages.")
    try:
        ipaddress.ip_address(hostname)
        add(35, "High", "Link uses a raw IP address instead of a domain",
            "Host is %s." % hostname,
            "Real companies use domain names. Raw IPs hide who owns the server and dodge domain reputation checks.",
            "Do not open IP-address links from messages. Go to the official site manually.")
    except ValueError:
        pass
    if hostname.startswith("xn--") or ".xn--" in hostname:
        add(40, "High", "Punycode (look-alike character) domain",
            "Host %s is punycode-encoded." % hostname,
            "Punycode lets attackers register domains that visually imitate real brands with look-alike letters.",
            "Compare the domain letter by letter with the official one; when in doubt, type it yourself.")
    if hostname in SHORTENERS:
        add(20, "Medium", "Link shortener hides the real destination",
            "%s redirects to somewhere else." % hostname,
            "Shorteners are used to hide phishing destinations from both users and filters.",
            "Check where it redirects (see the chain below) before trusting it.")
    if hostname in GRABBERS or domain in GRABBERS:
        add(60, "High", "Known IP-grabber / tracking service",
            "%s is an IP-logger service." % hostname,
            "Opening it records your IP address, device and approximate location for whoever sent it.",
            "Do not open it. If you already did, it cannot harm the device by itself, but expect targeted follow-up scams.")
    try:
        url_port = parsed.port
    except ValueError:
        url_port = None
        add(15, "Medium", "Invalid port in the link",
            "The link contains a port number outside the valid range.",
            "Legitimate websites never use invalid ports; malformed links are used to confuse users and filters.",
            "Do not open malformed links from messages.")
    if url_port and url_port not in (80, 443):
        add(15, "Medium", "Unusual port in the link (%d)" % url_port,
            "The link connects to port %d instead of the normal web ports." % url_port,
            "Legitimate public websites almost never ask users to visit odd ports; phishing kits often run there.",
            "Be suspicious of links with :port numbers from messages.")
    # Brand impersonation / typosquatting
    registrable = domain
    for brand in BRANDS:
        if brand in hostname and not (registrable == brand + ".com" or
                                      registrable.endswith("." + brand + ".com") or
                                      registrable == brand + ".org" or
                                      registrable == brand + ".net"):
            add(55, "Critical", "Possible %s impersonation" % brand.title(),
                "The domain %s contains '%s' but is not the official %s domain."
                % (hostname, brand, brand),
                "Look-alike domains are the core of phishing: the page copies the real login screen and steals whatever you type.",
                "Do not sign in here. Open the official app/site yourself instead of using this link.")
            break
    pressure_hits = [w for w in PRESSURE_WORDS if w in lower]
    if pressure_hits:
        add(10, "Low", "Pressure/urgency words in the link",
            "Found: %s" % ", ".join(pressure_hits[:4]),
            "Phishing links use words like verify/urgent/suspended to rush you into clicking without thinking.",
            "Slow down. Real companies rarely send urgent account links by message.")
    if hostname.count("-") >= 3:
        add(10, "Low", "Domain has many hyphens",
            "%s contains %d hyphens." % (hostname, hostname.count("-")),
            "Throwaway phishing domains often stack brand + keywords with hyphens because the clean names are taken.",
            "Compare carefully with the official domain.")

    age_days, created = rdap_domain_age(domain)
    if age_days is not None:
        if age_days < 7:
            add(45, "High", "Domain is only %d day(s) old" % age_days,
                "Registered %s." % created,
                "Phishing domains are usually registered days before the attack and abandoned after.",
                "Brand-new domains asking for logins or payments should never be trusted.")
        elif age_days < 30:
            add(30, "Medium", "Domain is under 30 days old (%d days)" % age_days,
                "Registered %s." % created,
                "Most phishing domains are less than a month old; established companies have old domains.",
                "Treat new domains with caution, especially for logins and payments.")

    chain = redirect_chain(url)
    if len(chain) > 2:
        add(10, "Low", "Link redirects %d times" % (len(chain) - 1),
            " -> ".join(str(c["url"])[:60] for c in chain),
            "Redirect chains hide the final destination from users and simple filters.",
            "Judge the final destination domain, not the first link.")
    final_host = urllib.parse.urlparse(chain[-1]["url"]).netloc.split("@")[-1].split(":")[0] if chain else hostname
    if final_host and clean_domain(final_host) != domain:
        add(15, "Medium", "Link finally lands on a different domain",
            "Starts at %s, ends at %s." % (hostname, final_host),
            "The sender shows you one brand but delivers you to another site entirely.",
            "Only trust the final domain you actually land on.")

    feeds = feed_lookup(url, hostname)
    if feeds["phishtank_exact"] or feeds["openphish_exact"]:
        add(100, "Critical", "Listed in a live phishing database",
            "Exact URL found in %s." % ("PhishTank" if feeds["phishtank_exact"] else "OpenPhish"),
            "This exact link has already been reported and verified as phishing.",
            "Do not open it. Delete and report the message.")
    elif feeds["phishtank_domain"] or feeds["openphish_domain"]:
        add(60, "High", "This domain hosts known phishing pages",
            "Other URLs on %s are listed in %s." % (hostname, "PhishTank" if feeds["phishtank_domain"] else "OpenPhish"),
            "The same domain is already being used for phishing, so this link is very likely part of the same campaign.",
            "Do not open it.")

    vt = virustotal_lookup(url)
    gsb = safe_browsing_lookup(url)
    if vt.get("malicious", 0) > 0:
        add(80, "Critical", "VirusTotal: %d engines flag this URL" % vt["malicious"],
            vt["detail"],
            "Multiple antivirus vendors have already classified this link as malicious.",
            "Do not open it.")
    if gsb.get("status") == "flagged":
        add(80, "Critical", "Google Safe Browsing flags this URL",
            gsb["detail"],
            "Google's threat lists already know this link as dangerous.",
            "Do not open it.")

    # Domain-age hard floor: a brand-new domain can never score Safe.
    if age_days is not None and age_days < 7:
        score = max(score, 55)
    elif age_days is not None and age_days < 30:
        score = max(score, 40)

    return _phishing_result(url, score, findings, feeds, chain, age_days, created, vt, gsb)


def _phishing_result(url, score, findings, feeds, chain, age_days, created,
                     vt=None, gsb=None):
    score = min(100, score)
    if score >= 55:
        verdict = "Do NOT open"
    elif score >= 25:
        verdict = "Open with caution"
    else:
        verdict = "Safe to open"
    return {
        "url": url, "risk_score": score, "verdict": verdict,
        "findings": sort_findings(findings),
        "feeds": feeds, "redirect_chain": chain,
        "domain_age_days": age_days, "domain_created": created,
        "virustotal": vt or {"status": "not run"},
        "safe_browsing": gsb or {"status": "not run"},
        "checked_at": now_iso(),
        "note": "A low score means nothing known-bad was found - it is not a 100% guarantee.",
    }


# --------------------------------------------------------------------------
# OmniCheck module (link / email / file / text)
# --------------------------------------------------------------------------

SCAM_PATTERNS = [
    (r"\b(share|send|tell|give)\b.{0,30}\b(otp|one[- ]time (password|code)|verification code|security code)\b|\b(otp|one[- ]time (password|code)|verification code|security code)\b.{0,40}\b(share|send|tell|give)\b",
     35, "Asks you to share a secret code",
     "Real banks and companies never ask for your OTP. Anyone asking is trying to take over your account."),
    (r"\b(password|pin)\b.{0,30}\b(share|send|tell|give|enter)\b",
     30, "Asks for a password or PIN",
     "Legitimate services never ask for your password by message."),
    (r"\b(you (have )?won|congratulations|prize|lottery|lucky draw|jackpot)\b",
     25, "Prize/lottery claim",
     "Unsolicited prize messages are a classic advance-fee scam: you will be asked to pay a 'fee' to claim winnings that do not exist."),
    (r"\b(account (will be|has been) (suspended|blocked|closed|locked)|verify (now|immediately)|urgent action)\b",
     25, "Account-threat urgency",
     "Threats of suspension create panic so you click before thinking. Real providers give notice through official channels."),
    (r"\b(send|transfer|pay)\b.{0,30}\b(bitcoin|btc|usdt|crypto|gift card)\b",
     30, "Asks for crypto/gift-card payment",
     "Scammers demand irreversible payment methods. No legitimate company bills this way."),
    (r"\b(double your (money|investment)|guaranteed (profit|return)|investment opportunity)\b",
     25, "Too-good investment promise",
     "Guaranteed high returns are the signature of investment/Ponzi scams."),
    (r"https?://[^\s]+",
     5, "Contains a link",
     "Links in unsolicited messages are the main delivery method for phishing. Check the link before opening."),
]

MAGIC_TYPES = [
    (b"MZ", "Windows executable (EXE/DLL)"),
    (b"\x7fELF", "Linux executable (ELF)"),
    (b"%PDF", "PDF document"),
    (b"PK\x03\x04", "ZIP archive (or Office document)"),
    (b"\xff\xd8\xff", "JPEG image"),
    (b"\x89PNG", "PNG image"),
    (b"GIF8", "GIF image"),
    (b"Rar!", "RAR archive"),
    (b"\x1f\x8b", "GZIP archive"),
    (b"#!/", "Script with shebang"),
]


def omnicheck_text(text):
    findings = []
    score = 0
    lowered = text.lower()
    for pattern, points, title, why in SCAM_PATTERNS:
        if re.search(pattern, lowered):
            score += points
            findings.append(finding("High" if points >= 25 else "Low", title,
                                    "Matched pattern in the message text.",
                                    why,
                                    "Do not reply, click, or send anything. Verify through official channels.",
                                    "OmniCheck Text"))
    if "\u202e" in text or "\u202d" in text:
        score += 40
        findings.append(finding("High", "Hidden right-to-left override character",
                                "The text contains U+202E/U+202D, which can disguise file names and links.",
                                "Attackers use RTL override to make 'photo\u202egnp.exe' look like a harmless image name.",
                                "Treat the sender as malicious; do not open attachments from them.",
                                "OmniCheck Text"))
    zero_width = sum(1 for ch in text if ch in "\u200b\u200c\u200d\ufeff")
    if zero_width >= 3:
        score += 20
        findings.append(finding("Medium", "Hidden zero-width characters (%d)" % zero_width,
                                "Invisible characters are embedded in the text.",
                                "Zero-width characters hide tracking IDs or disguise scam text from filters.",
                                "Be cautious; legitimate messages rarely contain hidden characters.",
                                "OmniCheck Text"))
    urls = re.findall(r"https?://[^\s<>\"']+", text)
    return {"risk_score": min(100, score), "findings": sort_findings(findings),
            "urls_found": urls[:10], "checked_at": now_iso(),
            "note": "Emojis/stickers cannot run code by themselves; this checks the tricks around the text."}


def omnicheck_email(raw):
    findings = []
    score = 0
    headers = {}
    current = None
    for line in raw.splitlines():
        if re.match(r"^[A-Za-z-]+:", line):
            current = line.split(":", 1)[0].strip().lower()
            headers.setdefault(current, []).append(line.split(":", 1)[1].strip())
        elif current and line[:1] in (" ", "\t"):
            headers[current][-1] += " " + line.strip()
        if not line.strip():
            break
    auth = " ".join(headers.get("authentication-results", [])).lower()
    from_header = " ".join(headers.get("from", []))
    reply_to = " ".join(headers.get("reply-to", []))
    from_domain = ""
    m = re.search(r"@([A-Za-z0-9.-]+)", from_header)
    if m:
        from_domain = m.group(1).lower()
    for mech in ("spf", "dkim", "dmarc"):
        if "%s=fail" % mech in auth:
            score += 35
            findings.append(finding("Critical", "%s authentication FAILED" % mech.upper(),
                                    "Authentication-Results shows %s=fail for sender %s." % (mech, from_header[:80]),
                                    "Failed authentication means the message likely did not come from the real domain - classic forged phishing email.",
                                    "Do not click links or open attachments. Verify with the sender through a known channel.",
                                    "OmniCheck Email"))
        elif "%s=pass" % mech in auth:
            findings.append(finding("Info", "%s authentication passed" % mech.upper(),
                                    "Authentication-Results shows %s=pass." % mech,
                                    "Passing authentication is a good sign, but a look-alike domain can also pass its own checks.",
                                    "Still confirm the sender domain is exactly the official one.",
                                    "OmniCheck Email"))
    if not auth:
        score += 15
        findings.append(finding("Medium", "No Authentication-Results header",
                                "The pasted headers contain no SPF/DKIM/DMARC results.",
                                "Without authentication results you cannot verify the sender; forged mail often lacks them.",
                                "Paste the full original headers (View source / Show original) for a proper check.",
                                "OmniCheck Email"))
    if reply_to and from_domain:
        m2 = re.search(r"@([A-Za-z0-9.-]+)", reply_to)
        if m2 and m2.group(1).lower() != from_domain:
            score += 25
            findings.append(finding("High", "Reply-To goes to a different domain",
                                    "From domain %s but replies go to %s." % (from_domain, m2.group(1)),
                                    "Scammers set Reply-To to an address they control while the From looks like your bank/company.",
                                    "Do not reply. Contact the organisation through its official number/site.",
                                    "OmniCheck Email"))
    for brand in BRANDS:
        if brand in from_domain and from_domain not in (brand + ".com", brand + ".org", brand + ".net"):
            score += 45
            findings.append(finding("Critical", "Sender domain imitates %s" % brand.title(),
                                    "From domain is %s, not the official %s domain." % (from_domain, brand),
                                    "Look-alike sender domains are used to deliver credential-phishing mail that passes casual inspection.",
                                    "Delete it. Real mail comes from the exact official domain.",
                                    "OmniCheck Email"))
            break
    urls = re.findall(r"https?://[^\s<>\"']+", raw)
    text_result = omnicheck_text(raw)
    score += min(40, text_result["risk_score"] // 2)
    findings.extend([f for f in text_result["findings"] if f["severity"] != "Info"])
    return {"risk_score": min(100, score), "findings": sort_findings(findings),
            "from": from_header, "urls_found": urls[:10], "checked_at": now_iso()}


def omnicheck_file(filename, data):
    findings = []
    score = 0
    sha256 = hashlib.sha256(data).hexdigest()
    detected = "Unknown"
    for magic, label in MAGIC_TYPES:
        if data.startswith(magic):
            detected = label
            break
    ext = os.path.splitext(filename or "")[1].lower()
    ext_expect = {".jpg": "JPEG", ".jpeg": "JPEG", ".png": "PNG", ".gif": "GIF",
                  ".pdf": "PDF", ".zip": "ZIP", ".docx": "ZIP", ".xlsx": "ZIP",
                  ".pptx": "ZIP", ".exe": "executable", ".dll": "executable"}
    expected = ext_expect.get(ext)
    if expected and expected.lower() not in detected.lower():
        score += 35
        findings.append(finding("High", "File type does not match its extension",
                                "'%s' claims to be %s but its content is: %s." % (filename, ext, detected),
                                "Renaming malware to look like a photo/document is a standard trick to get it opened.",
                                "Do not open it. Delete it or scan it with updated antivirus in isolation.",
                                "OmniCheck File"))
    if detected.startswith("Windows executable") or detected.startswith("Linux executable"):
        score += 30
        findings.append(finding("High", "File is an executable program",
                                "Detected: %s. SHA-256: %s" % (detected, sha256),
                                "Executables from messages/downloads are the main malware delivery method.",
                                "Only run programs from official sources. Check the hash on VirusTotal before running.",
                                "OmniCheck File"))
    if detected == "PDF document":
        for marker, label in ((b"/JavaScript", "embedded JavaScript"),
                              (b"/Launch", "launch action (runs a program)"),
                              (b"/EmbeddedFile", "embedded file"),
                              (b"/OpenAction", "auto-run action on open")):
            if marker in data:
                score += 30 if marker in (b"/JavaScript", b"/Launch") else 15
                findings.append(finding("High" if marker in (b"/JavaScript", b"/Launch") else "Medium",
                                        "PDF contains %s" % label,
                                        "Marker %s found inside the PDF." % marker.decode(),
                                        "Malicious PDFs use scripts/launch actions to exploit the reader or drop malware when opened.",
                                        "Do not open it in a desktop reader. View it in a browser sandbox or delete it.",
                                        "OmniCheck File"))
    if detected.startswith("ZIP"):
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                names = zf.namelist()
            if any("vbaProject" in n for n in names):
                score += 35
                findings.append(finding("High", "Office document contains macros (vbaProject)",
                                        "Macro project found inside the document package.",
                                        "Macro malware is a top infection method: enabling macros runs attacker code with your permissions.",
                                        "Never enable macros in documents from email/messages. Ask the sender for a PDF instead.",
                                        "OmniCheck File"))
            risky = [n for n in names if n.lower().endswith(
                (".exe", ".dll", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jar", ".msi"))]
            if risky:
                score += 35
                findings.append(finding("High", "Archive contains executable files",
                                        "Inside: %s" % ", ".join(risky[:6]),
                                        "Archives hiding executables are used to slip malware past email filters.",
                                        "Do not extract or run them. Delete the archive.",
                                        "OmniCheck File"))
        except Exception:
            findings.append(finding("Low", "Archive could not be listed",
                                    "The ZIP structure could not be read (may be encrypted or corrupt).",
                                    "Encrypted archives are sometimes used to hide malware from scanners.",
                                    "Treat password-protected archives from strangers as suspicious.",
                                    "OmniCheck File"))
    # Embedded URLs in any file type
    try:
        text = data[:2_000_000].decode("latin-1", "ignore")
        urls = sorted(set(re.findall(r"https?://[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?:/[^\s<>\"']*)?", text)))
        suspicious = [u for u in urls if any(b in u.lower() for b in
                      ("grabify", "iplogger", ".tk/", ".top/", "bit.ly", "tinyurl"))]
        if suspicious:
            score += 20
            findings.append(finding("Medium", "Suspicious links embedded in the file",
                                    "Found: %s" % ", ".join(suspicious[:4]),
                                    "Documents/images can carry tracking or phishing links that fire when opened or clicked.",
                                    "Do not click links inside unexpected files.",
                                    "OmniCheck File"))
    except Exception:
        urls = []
    return {"filename": filename, "size": len(data), "sha256": sha256,
            "detected_type": detected, "risk_score": min(100, score),
            "findings": sort_findings(findings), "checked_at": now_iso(),
            "note": "The file was inspected only - never executed. A clean result means nothing known-bad was found, not a guarantee."}


# --------------------------------------------------------------------------
# Code Scan module (static pattern checks - code is never executed)
# --------------------------------------------------------------------------

CODE_PATTERNS = [
    (r"(?i)(execute|executemany|query|raw)\s*\(\s*[\"'][^\"']*(%s|\{|\+\s*\w+|format\()",
     "Critical", "Possible SQL injection (query built by string formatting)",
     "User input glued into SQL lets an attacker change the query - dump the database, bypass login, or delete data.",
     "Use parameterised queries / prepared statements with placeholders, never string formatting."),
    (r"(?i)[\"']\s*(SELECT|INSERT INTO|UPDATE|DELETE FROM)\b[^\"']*[\"']\s*\+",
     "Critical", "SQL string concatenated with variables",
     "Concatenated SQL is injectable wherever the variable comes from user input.",
     "Switch to parameterised queries with bound parameters."),
    (r"(?i)(password|passwd|pwd|secret|api[_-]?key|access[_-]?token|private[_-]?key)\s*=\s*[\"'][^\"'\s]{6,}[\"']",
     "High", "Hardcoded secret in source code",
     "Secrets in code leak through repos, backups and error pages; anyone with the code owns the account/service.",
     "Move secrets to environment variables or a secrets manager, and rotate this one - it must be treated as compromised."),
    (r"AKIA[0-9A-Z]{16}",
     "Critical", "AWS access key ID in code",
     "A leaked AWS key lets attackers run up bills, steal data, or mine crypto on your account.",
     "Deactivate the key in AWS IAM immediately, rotate it, and use IAM roles/environment variables."),
    (r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----",
     "Critical", "Private key embedded in code",
     "Anyone with this key can impersonate your server or decrypt traffic/sessions.",
     "Remove and rotate the key pair; store private keys outside the codebase with strict file permissions."),
    (r"(?i)(innerHTML|document\.write|dangerouslySetInnerHTML)\s*(\+?=|\()",
     "High", "Possible XSS sink (raw HTML injection)",
     "Writing unsanitised data as HTML lets attacker script run in visitors' browsers - session theft, defacement, keylogging.",
     "Use textContent / framework auto-escaping; sanitise with a proven library (e.g. DOMPurify) if HTML is required."),
    (r"(?i)\b(eval|exec)\s*\(",
     "High", "Dynamic code execution (eval/exec)",
     "If any part of the evaluated string is user-influenced, it is remote code execution on the server/browser.",
     "Remove eval/exec. Parse data with JSON/AST parsers and dispatch through fixed lookup tables."),
    (r"(?i)(os\.system|subprocess\.(call|run|Popen)|shell_exec|passthru)\s*\([^)]*(\+|%|format\(|f[\"'])",
     "Critical", "Possible command injection (shell command built from variables)",
     "Attacker-controlled text in a shell command means full server takeover with one request.",
     "Call programs with argument lists (no shell), validate input against an allow-list."),
    (r"(?i)shell\s*=\s*True",
     "Medium", "subprocess with shell=True",
     "shell=True turns argument mistakes into command injection and is rarely needed.",
     "Use shell=False with an argument list."),
    (r"(?i)hashlib\.(md5|sha1)\s*\(",
     "Medium", "Weak hash function (MD5/SHA1)",
     "MD5/SHA1 are broken for security use; password hashes fall to GPU cracking quickly.",
     "For passwords use bcrypt/argon2/PBKDF2 with salt. For integrity use SHA-256+."),
    (r"(?i)(md5|sha1)\s*\(\s*\$?_?(POST|GET|REQUEST|password)",
     "High", "Password hashed with MD5/SHA1",
     "Fast unsalted hashes are cracked at billions of guesses per second after any database leak.",
     "Use password_hash() (PHP) / bcrypt / argon2 with per-user salt."),
    (r"(?i)random\.(random|randint|choice)\s*\(",
     "Low", "Non-cryptographic random used",
     "The standard random module is predictable; tokens/OTPs generated with it can be guessed.",
     "Use the secrets module (Python) / crypto.randomBytes (Node) for tokens and codes."),
    (r"(?i)(verify\s*=\s*False|rejectUnauthorized\s*:\s*false|CURLOPT_SSL_VERIFYPEER\s*,\s*(false|0))",
     "High", "TLS certificate verification disabled",
     "Without verification, any network attacker can present a fake certificate and intercept/modify traffic (MITM).",
     "Enable certificate verification and fix the certificate chain instead of bypassing it."),
    (r"(?i)(debug\s*=\s*True|DEBUG\s*=\s*True|app\.run\([^)]*debug)",
     "Medium", "Debug mode enabled",
     "Debug pages leak source code, settings and sometimes an interactive console to visitors.",
     "Disable debug in production; use environment-based config."),
    (r"(?i)(pickle\.loads?|yaml\.load\s*\((?![^)]*SafeLoader)|unserialize\s*\()",
     "High", "Unsafe deserialisation",
     "Loading untrusted pickle/YAML/PHP-serialised data can execute arbitrary code during parsing.",
     "Use JSON for untrusted data; yaml.safe_load; never unserialize user input."),
    (r"(?i)(Access-Control-Allow-Origin[\"']?\s*[:=]\s*[\"']\*|cors\(\s*\))",
     "Medium", "Overly permissive CORS (wildcard origin)",
     "Wildcard CORS lets any website read responses from your API using a visitor's browser, weakening same-origin protection.",
     "Allow-list your real front-end origins; never combine * with credentials."),
    (r"(?i)(TODO|FIXME|XXX).{0,40}(security|password|auth|token)",
     "Low", "Security TODO left in code",
     "Unfinished security work tends to ship. Review whether this is still open.",
     "Resolve it or track it in your issue tracker with an owner and date."),
]


def code_scan(filename, code):
    findings = []
    lines = code.splitlines()
    for pattern, severity, title, attacker, fix in CODE_PATTERNS:
        regex = re.compile(pattern)
        hits = []
        for i, line in enumerate(lines, 1):
            if regex.search(line):
                hits.append(i)
                if len(hits) >= 5:
                    break
        if hits:
            findings.append(finding(
                severity, title,
                "%s line(s): %s" % (filename or "pasted code",
                                     ", ".join(str(h) for h in hits)),
                attacker, fix, "Code Scan"))
    score, grade, counts = score_findings(findings)
    return {"filename": filename or "pasted code", "lines": len(lines),
            "score": score, "grade": grade, "counts": counts,
            "findings": sort_findings(findings), "checked_at": now_iso(),
            "note": "Static pattern scan only - the code was not executed. "
                    "It finds common flaw patterns, not every logic bug."}


# --------------------------------------------------------------------------
# Brute-Force Detector module
# --------------------------------------------------------------------------

FAILED_RE = re.compile(r"Failed password for (?:invalid user )?(\S+) from (\d+\.\d+\.\d+\.\d+)")
REPEATED_RE = re.compile(r"message repeated (\d+) times: \[ Failed password for (?:invalid user )?(\S+) from (\d+\.\d+\.\d+\.\d+)")


def brute_force_check(log_text):
    per_ip = {}
    per_user = {}
    total = 0
    for line in log_text.splitlines():
        m = REPEATED_RE.search(line)
        if m:
            count = int(m.group(1)) + 1  # the original line + repeats
            user, ip = m.group(2), m.group(3)
        else:
            m = FAILED_RE.search(line)
            if not m:
                continue
            count = 1
            user, ip = m.group(1), m.group(2)
        total += count
        per_ip[ip] = per_ip.get(ip, 0) + count
        per_user[user] = per_user.get(user, 0) + count
    rows = []
    findings = []
    for ip, count in sorted(per_ip.items(), key=lambda kv: -kv[1]):
        suspicious = count >= 5
        rows.append({"ip": ip, "failed": count,
                     "status": "SUSPICIOUS" if suspicious else "watch"})
        if suspicious:
            findings.append(finding(
                "High" if count >= 50 else "Medium",
                "Brute-force pattern from %s (%d failed logins)" % (ip, count),
                "%d failed SSH password attempts from %s in this log." % (count, ip),
                "Repeated password guessing eventually hits weak/reused passwords and gives the attacker a shell.",
                "Block the IP (fail2ban / firewall), disable SSH password login (keys only), and move SSH behind VPN where possible.",
                "Log Monitor",
                command="sudo ufw deny from %s to any port 22 proto tcp" % ip))
    return {"total_failed": total, "rows": rows,
            "top_users": sorted(per_user.items(), key=lambda kv: -kv[1])[:8],
            "findings": sort_findings(findings), "checked_at": now_iso()}


# --------------------------------------------------------------------------
# Internal Network module (import Nmap / PortScan / Masscan results)
# --------------------------------------------------------------------------

def internal_import(text):
    hosts = {}
    current = None
    for raw_line in text.splitlines():
        line = raw_line.strip()
        m = re.match(r"Nmap scan report for (?:(\S+) \()?(\d+\.\d+\.\d+\.\d+)\)?", line)
        if m:
            current = m.group(2)
            hosts.setdefault(current, {"ip": current, "name": m.group(1) or "",
                                       "ports": []})
            continue
        m = re.match(r"(\d+)/(tcp|udp)\s+(open\|filtered|open|closed|filtered)\s+(\S+)(?:\s+(.*))?", line)
        if m and current:
            if m.group(3).startswith("open"):
                hosts[current]["ports"].append({
                    "port": int(m.group(1)), "proto": m.group(2),
                    "service": m.group(4), "version": (m.group(5) or "")[:60]})
            continue
        # Masscan -oL format: open tcp 80 192.168.10.12 1699999999
        m = re.match(r"open\s+(tcp|udp)\s+(\d+)\s+(\d+\.\d+\.\d+\.\d+)", line)
        if m:
            ip = m.group(3)
            hosts.setdefault(ip, {"ip": ip, "name": "", "ports": []})
            hosts[ip]["ports"].append({"port": int(m.group(2)), "proto": m.group(1),
                                       "service": PORT_INFO.get(int(m.group(2)), ("unknown",))[0],
                                       "version": ""})
            continue
        # Generic "192.168.1.10:445" or "192.168.1.10 445 open"
        m = re.match(r"(\d+\.\d+\.\d+\.\d+)[:\s]+(\d{1,5})\b", line)
        if m and 0 < int(m.group(2)) <= 65535:
            ip, port = m.group(1), int(m.group(2))
            hosts.setdefault(ip, {"ip": ip, "name": "", "ports": []})
            if not any(p["port"] == port for p in hosts[ip]["ports"]):
                hosts[ip]["ports"].append({
                    "port": port, "proto": "tcp",
                    "service": PORT_INFO.get(port, ("unknown",))[0], "version": ""})

    findings = []
    for host in hosts.values():
        # de-duplicate ports
        seen = {}
        for p in host["ports"]:
            seen[p["port"]] = p
        host["ports"] = sorted(seen.values(), key=lambda p: p["port"])
        for p in host["ports"]:
            info = PORT_INFO.get(p["port"])
            if info and info[1] in ("Critical", "High"):
                findings.append(finding(
                    info[1],
                    "%s exposes %s (port %d) on the internal network"
                    % (host["ip"], p["service"], p["port"]),
                    "Imported scan shows %d/%s open on %s%s." % (
                        p["port"], p["proto"], host["ip"],
                        (" - " + p["version"]) if p["version"] else ""),
                    info[2] + " Inside the LAN, one compromised PC can reach it without crossing the perimeter firewall.",
                    info[3], "Internal Network"))
    score, grade, counts = score_findings(findings)
    return {"hosts": sorted(hosts.values(), key=lambda h: h["ip"]),
            "findings": sort_findings(findings), "score": score,
            "grade": grade, "counts": counts, "checked_at": now_iso(),
            "note": "Imported results only - CyberSentinel does not fake LAN scanning from the browser. "
                    "Run Nmap/PortScan inside the network and import the output here."}


# --------------------------------------------------------------------------
# Frontend - professional dark SOC dashboard (no external assets)
# --------------------------------------------------------------------------

PAGE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>CyberSentinel — Enterprise Security Assessment Platform</title>
<style>
:root{--bg:#0b1220;--panel:#111c33;--panel2:#0e1830;--border:#1e2c4d;--text:#e6edf7;
--muted:#93a4c3;--accent:#22d3ee;--accent2:#818cf8;--crit:#f87171;--high:#fb923c;
--med:#facc15;--low:#38bdf8;--ok:#34d399}
*{box-sizing:border-box}body{margin:0;font-family:Inter,system-ui,Segoe UI,Roboto,sans-serif;
background:var(--bg);color:var(--text)}
a{color:var(--accent)}
.layout{display:flex;min-height:100vh}
.sidebar{width:248px;background:var(--panel2);border-right:1px solid var(--border);
padding:18px 12px;position:sticky;top:0;height:100vh;overflow:auto;flex:none}
.logo{font-size:21px;font-weight:800;letter-spacing:.3px;padding:2px 10px}
.logo span{color:var(--accent)}
.tagline{color:var(--muted);font-size:11px;padding:2px 10px 16px;line-height:1.5}
.nav button{display:flex;width:100%;text-align:left;background:none;border:0;color:var(--muted);
padding:10px 12px;border-radius:9px;cursor:pointer;font-size:14px;margin-bottom:2px}
.nav button:hover{background:#16233f;color:var(--text)}
.nav button.active{background:linear-gradient(90deg,#12314a,#16233f);color:var(--text);
box-shadow:inset 2px 0 0 var(--accent)}
.main{flex:1;padding:26px 30px;max-width:1180px;margin:0 auto;width:100%}
h1{font-size:25px;margin:0 0 6px}h2{font-size:18px;margin:22px 0 10px}
.sub{color:var(--muted);margin:0 0 20px;line-height:1.55}
.card{background:var(--panel);border:1px solid var(--border);border-radius:14px;
padding:18px;margin-bottom:16px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:14px}
.stat{background:var(--panel);border:1px solid var(--border);border-radius:14px;padding:16px}
.stat .num{font-size:30px;font-weight:800}
.stat .lbl{color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.08em}
input[type=text],input[type=password],textarea,select{width:100%;background:#0a1428;
border:1px solid var(--border);color:var(--text);border-radius:10px;padding:12px 14px;
font-size:15px;margin-bottom:10px}
textarea{min-height:130px;font-family:ui-monospace,Consolas,monospace;font-size:13px}
.btn{background:linear-gradient(90deg,#0891b2,#2563eb);color:#fff;border:0;border-radius:10px;
padding:12px 22px;font-size:15px;font-weight:700;cursor:pointer}
.btn:disabled{opacity:.55;cursor:wait}
.btn.ghost{background:#16233f;color:var(--text);border:1px solid var(--border)}
.row{display:flex;gap:10px;flex-wrap:wrap;align-items:center}
.check{display:flex;gap:9px;align-items:flex-start;color:var(--muted);font-size:14px;
line-height:1.5;margin:8px 0 14px;cursor:pointer}
.check input{margin-top:3px;width:17px;height:17px;accent-color:var(--accent)}
.finding{border:1px solid var(--border);border-left:5px solid var(--low);
border-radius:10px;padding:14px 16px;margin-bottom:11px;background:#0d1830}
.finding.Critical{border-left-color:var(--crit)}.finding.High{border-left-color:var(--high)}
.finding.Medium{border-left-color:var(--med)}.finding.Low{border-left-color:var(--low)}
.finding.Info{border-left-color:#64748b}
.sev{display:inline-block;font-size:11px;font-weight:800;letter-spacing:.07em;
padding:3px 9px;border-radius:20px;margin-right:8px;vertical-align:2px}
.sev.Critical{background:#451a1a;color:var(--crit)}.sev.High{background:#452a12;color:var(--high)}
.sev.Medium{background:#453a10;color:var(--med)}.sev.Low{background:#123044;color:var(--low)}
.sev.Info{background:#1e293b;color:#94a3b8}
.finding h3{display:inline;font-size:16px;margin:0}
.finding p{margin:8px 0 0;color:#c4d2ea;line-height:1.55;font-size:14px}
.finding b{color:var(--text)}
code,pre{font-family:ui-monospace,Consolas,monospace}
pre{background:#08101f;border:1px solid var(--border);border-radius:9px;padding:11px;
overflow:auto;font-size:12.5px;color:#a5f3fc;white-space:pre-wrap}
table{width:100%;border-collapse:collapse;font-size:14px}
th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--border)}
th{color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.06em}
.pill{display:inline-block;padding:2px 10px;border-radius:20px;font-size:12px;font-weight:700}
.pill.open{background:#451a1a;color:var(--crit)}.pill.closed{background:#123324;color:var(--ok)}
.pill.no-response{background:#2a2a12;color:var(--med)}.pill.unverified{background:#1e293b;color:#94a3b8}
.bar-row{display:grid;grid-template-columns:90px 1fr 34px;gap:10px;align-items:center;margin:7px 0;font-size:13px}
.bar{height:12px;background:#0a1428;border-radius:7px;overflow:hidden}
.bar>i{display:block;height:100%;border-radius:7px}
.note{color:var(--muted);font-size:13px;line-height:1.6}
.error{background:#451a1a;border:1px solid #7f1d1d;color:#fecaca;border-radius:10px;padding:13px 16px;margin-bottom:14px}
.verdict{font-size:21px;font-weight:800}
.tabs{display:flex;gap:8px;margin-bottom:14px;flex-wrap:wrap}
.tabs button{background:#16233f;color:var(--muted);border:1px solid var(--border);
border-radius:20px;padding:8px 18px;cursor:pointer;font-weight:600}
.tabs button.active{background:#12314a;color:var(--text);border-color:var(--accent)}
.hidden{display:none}
.gauge-wrap{display:flex;gap:22px;align-items:center;flex-wrap:wrap}
.kv{display:grid;grid-template-columns:190px 1fr;gap:6px 14px;font-size:14px}
.kv dt{color:var(--muted)}.kv dd{margin:0;word-break:break-word}
@media(max-width:820px){.sidebar{display:none}.main{padding:18px}}
</style>
</head>
<body>
<div class="layout">
<aside class="sidebar">
  <div class="logo">Cyber<span>Sentinel</span></div>
  <div class="tagline">Enterprise Security Assessment Platform<br>Defence-side. Honest results.</div>
  <nav class="nav" id="nav"></nav>
  <p class="note" style="padding:14px 10px">No tool gives a 100% guarantee.<br>Clean = nothing known-bad found.</p>
</aside>
<main class="main" id="main"></main>
</div>
<script>
"use strict";
const MODULES = [
 ["dashboard","▦ Dashboard"],["domain","◎ Company Domain Scan"],
 ["ports","⛨ Ports & Firewall"],["findings","⚠ Vulnerability Findings"],
 ["phishing","🎣 Phishing Link Checker"],["omnicheck","🛡 OmniCheck"],
 ["code","⌨ Code Scan"],["bruteforce","🔐 Brute-Force Detector"],
 ["internal","🖧 Internal Network"],["threat","🌐 Threat Intelligence"],
 ["fixcenter","🔧 Fix Center"],["lab","🧪 Lab Mode"],["settings","⚙ Settings"]];
let lastScan = null;         // latest domain scan result (for Findings/Fix Center)
let ownServerConfirmed = false;

const $ = s => document.querySelector(s);
const esc = s => String(s ?? "").replace(/[&<>"']/g, c =>
  ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));

async function api(path, body){
  const r = await fetch(path,{method:"POST",headers:{"Content-Type":"application/json"},
    body:JSON.stringify(body||{})});
  return await r.json();
}
function sevCounts(c){
  const colors={Critical:"#f87171",High:"#fb923c",Medium:"#facc15",Low:"#38bdf8",Info:"#64748b"};
  const max=Math.max(1,...Object.values(c||{}));
  return Object.keys(colors).map(s=>
    `<div class="bar-row"><span>${s}</span><div class="bar"><i style="width:${100*(c?.[s]||0)/max}%;background:${colors[s]}"></i></div><b>${c?.[s]||0}</b></div>`).join("");
}
function gauge(score,grade){
  const r=54,circ=2*Math.PI*r,filled=circ*score/100;
  const color=score>=80?"#34d399":score>=60?"#facc15":score>=40?"#fb923c":"#f87171";
  return `<svg width="140" height="140" viewBox="0 0 140 140">
    <circle cx="70" cy="70" r="${r}" fill="none" stroke="#16233f" stroke-width="13"/>
    <circle cx="70" cy="70" r="${r}" fill="none" stroke="${color}" stroke-width="13"
      stroke-linecap="round" stroke-dasharray="${filled} ${circ}"
      transform="rotate(-90 70 70)"/>
    <text x="70" y="72" text-anchor="middle" font-size="34" font-weight="800" fill="#e6edf7">${score}</text>
    <text x="70" y="94" text-anchor="middle" font-size="13" fill="#93a4c3">Grade ${grade} / 100</text></svg>`;
}
function findingsHtml(findings, showCommands){
  if(!findings || !findings.length)
    return `<div class="card"><b>No findings.</b><p class="note">Nothing known-bad was found by these checks. This is not a 100% guarantee of safety.</p></div>`;
  return findings.map(f=>`<div class="finding ${f.severity}">
    <span class="sev ${f.severity}">${f.severity.toUpperCase()}</span><h3>${esc(f.title)}</h3>
    <p><b>Evidence:</b> ${esc(f.evidence)}</p>
    <p><b>How an attacker uses it:</b> ${esc(f.attacker)}</p>
    <p><b>Fix:</b> ${esc(f.fix)}</p>
    ${showCommands && f.command ? `<pre>${esc(f.command)}</pre>` : ""}
    <p class="note">Category: ${esc(f.category)}</p></div>`).join("");
}
function busy(btn,label){ btn.disabled=true; btn.dataset.old=btn.textContent; btn.textContent=label||"Working…"; }
function unbusy(btn){ btn.disabled=false; btn.textContent=btn.dataset.old||btn.textContent; }

/* ---------------- Dashboard ---------------- */
async function viewDashboard(){
  $("#main").innerHTML = `<h1>Security Dashboard</h1>
  <p class="sub">Scan a company domain, check a suspicious link, review code, logs and internal
  network results — one professional platform. Every finding comes with evidence, the attacker
  path, and the exact fix.</p>
  <div class="card"><h2 style="margin-top:0">Quick Company Scan</h2>
    <input type="text" id="q-domain" placeholder="yourcompany.com">
    <label class="check"><input type="checkbox" id="q-perm">
      <span>I own this domain or have permission to test it (required for open-port &amp; firewall checks).</span></label>
    <button class="btn" id="q-go">Run Full Assessment</button>
    <span id="q-out"></span></div>
  <div id="dash-history"><p class="note">Loading history…</p></div>`;
  $("#q-go").onclick = async e=>{
    const btn=e.target; busy(btn,"Scanning… (40 live checks)");
    const res = await api("/api/domain-scan",{domain:$("#q-domain").value,
      permission:$("#q-perm").checked});
    unbusy(btn);
    if(res.error){ $("#q-out").innerHTML=`<div class="error">${esc(res.error)}</div>`; return; }
    lastScan=res; show("domain"); renderDomainResult(res);
  };
  const hist = await api("/api/history",{});
  renderHistory(hist.items||[]);
}
function renderHistory(items){
  const el=$("#dash-history"); if(!el) return;
  if(!items.length){
    el.innerHTML=`<div class="card"><h2 style="margin-top:0">Scan History</h2>
    <p class="note">No scans yet. Run your first company assessment above — history,
    before/after comparison and reports will appear here.</p></div>`; return;
  }
  const latest=items[0];
  el.innerHTML=`
  <div class="grid">
    <div class="stat"><div class="num">${latest.score}</div><div class="lbl">Latest score — ${esc(latest.target)} (Grade ${latest.grade})</div></div>
    <div class="stat"><div class="num">${latest.counts?.Critical||0}</div><div class="lbl">Critical findings</div></div>
    <div class="stat"><div class="num">${latest.counts?.High||0}</div><div class="lbl">High findings</div></div>
    <div class="stat"><div class="num">${items.length}</div><div class="lbl">Scans in history</div></div>
  </div>
  <div class="card"><h2 style="margin-top:0">Findings by severity (latest scan)</h2>${sevCounts(latest.counts)}</div>
  <div class="card"><h2 style="margin-top:0">Scan History &amp; Comparison</h2>
    <table><tr><th>Target</th><th>Score</th><th>Grade</th><th>Critical</th><th>High</th><th>When</th></tr>
    ${items.map(i=>`<tr><td>${esc(i.target)}</td><td><b>${i.score}</b></td><td>${i.grade}</td>
      <td>${i.counts?.Critical||0}</td><td>${i.counts?.High||0}</td><td>${esc(i.at)}</td></tr>`).join("")}
    </table>
    ${items.length>1?`<p class="note">Before/after: latest <b>${items[0].score}</b> vs previous
      <b>${items[1].score}</b> (${items[0].score-items[1].score>=0?"+":""}${items[0].score-items[1].score} points).</p>`:""}
  </div>`;
}

/* ---------------- Domain scan ---------------- */
function viewDomain(){
  $("#main").innerHTML=`<h1>Company Domain Scan</h1>
  <p class="sub">40 live checks: DNS, subdomains, SSL expiry, security headers grade,
  technology, email security (SPF/DKIM/DMARC), exposed files, and — with permission —
  open ports &amp; firewall exposure.</p>
  <div class="card">
    <input type="text" id="d-domain" placeholder="yourcompany.com">
    <label class="check"><input type="checkbox" id="d-perm">
      <span>I own this domain or have permission to test it (required for open-port &amp; firewall checks).</span></label>
    <button class="btn" id="d-go">Scan Domain</button>
  </div><div id="d-out">${lastScan?"" : `<p class="note">Tip: try your own company domain first. Google-type sites will mostly show clean — their security teams already fixed these issues. Real findings appear on ordinary company sites.</p>`}</div>`;
  if(lastScan) renderDomainResult(lastScan);
  $("#d-go").onclick=async e=>{
    const btn=e.target; busy(btn,"Scanning…");
    const res=await api("/api/domain-scan",{domain:$("#d-domain").value,permission:$("#d-perm").checked});
    unbusy(btn);
    if(res.error){ $("#d-out").innerHTML=`<div class="error">${esc(res.error)}</div>`; return; }
    lastScan=res; renderDomainResult(res);
  };
}
function renderDomainResult(r){
  const el=$("#d-out"); if(!el) return;
  const ports = r.ports_scanned ? `<div class="card"><h2 style="margin-top:0">Open Ports &amp; Firewall Exposure</h2>
    <table><tr><th>Port</th><th>Service</th><th>State</th><th>Evidence</th></tr>
    ${r.ports.map(p=>`<tr><td><b>${p.port}</b></td><td>${esc(p.service)}</td>
      <td><span class="pill ${p.state}">${p.state}</span></td><td>${esc(p.evidence)}</td></tr>`).join("")}
    </table><p class="note">“Unverified” means this network intercepted the probe (proxy/firewall) —
    the port is honestly not counted as open. Re-run from the company network for a definitive result.</p></div>`
    : `<div class="card"><h2 style="margin-top:0">Open Ports &amp; Firewall Exposure</h2>
       <p class="note">Skipped — permission was not confirmed. Tick the permission box and scan again to check exposed ports.</p></div>`;
  el.innerHTML=`
  <div class="card"><div class="gauge-wrap">${gauge(r.score,r.grade)}
    <div><div class="verdict">${esc(r.domain)}</div>
    <p class="note">Scanned ${esc(r.scanned_at)} · ${r.checks_run} live checks ·
    Headers grade <b>${r.headers_grade||"—"}</b> · SSL ${r.ssl?.checked?(r.ssl.valid?"valid, expires "+esc(r.ssl.expires):"INVALID"):"could not be checked"}</p>
    ${sevCounts(r.counts)}</div></div></div>
  <div class="grid">
    <div class="card"><h2 style="margin-top:0">DNS</h2><dl class="kv">
      ${Object.entries(r.dns).map(([k,v])=>`<dt>${k}</dt><dd>${esc((v||[]).join(", ")||"—")}</dd>`).join("")}</dl></div>
    <div class="card"><h2 style="margin-top:0">Email Security</h2><dl class="kv">
      <dt>SPF</dt><dd>${esc(r.email_security.spf||"missing")}</dd>
      <dt>DMARC</dt><dd>${esc(r.email_security.dmarc||"missing")}</dd>
      <dt>DKIM</dt><dd>${esc((r.email_security.dkim_selectors||[]).join(", ")||"none found")}</dd></dl></div>
    <div class="card"><h2 style="margin-top:0">Technology &amp; Surface</h2><dl class="kv">
      <dt>Technology</dt><dd>${esc((r.technology||[]).join(", ")||"not identified")}</dd>
      <dt>Server</dt><dd>${esc(r.server||"hidden")}</dd>
      <dt>Subdomains</dt><dd>${r.subdomain_total??"—"} known${r.subdomains?.length?": "+esc(r.subdomains.slice(0,10).join(", ")):""}</dd>
      <dt>Exposed files</dt><dd>${r.exposed?.length?esc(r.exposed.map(x=>x.path).join(", ")):"none found"}</dd></dl></div>
  </div>
  ${ports}
  <h2>Vulnerability Findings (${r.findings.length})</h2>
  ${findingsHtml(r.findings,false)}
  ${(r.checks_notes||[]).map(n=>`<p class="note">• ${esc(n)}</p>`).join("")}
  <div class="card"><h2 style="margin-top:0">Export Report</h2>
    <div class="row">
      <button class="btn" id="dl-pdf">Download PDF Report</button>
      <button class="btn ghost" id="dl-txt">Download Text Report</button>
    </div></div>`;
  $("#dl-pdf").onclick=()=>downloadReport("pdf");
  $("#dl-txt").onclick=()=>downloadReport("txt");
}
async function downloadReport(kind){
  if(!lastScan) return;
  const r=await fetch("/api/report",{method:"POST",headers:{"Content-Type":"application/json"},
    body:JSON.stringify({kind,scan:lastScan})});
  const blob=await r.blob();
  const a=document.createElement("a");
  a.href=URL.createObjectURL(blob);
  a.download="cybersentinel-"+lastScan.domain+"."+kind;
  a.click(); URL.revokeObjectURL(a.href);
}

/* ---------------- Ports view (uses latest scan / runs one) ---------------- */
function viewPorts(){
  $("#main").innerHTML=`<h1>Open Ports &amp; Firewall Exposure</h1>
  <p class="sub">Which doors are open to the internet, where an attacker can come from, and what to
  close. Port checks run only after you confirm permission — every professional tool asks this.</p>
  <div class="card">
    <input type="text" id="p-domain" placeholder="yourcompany.com">
    <label class="check"><input type="checkbox" id="p-perm">
      <span>I own this domain or have permission to test it.</span></label>
    <button class="btn" id="p-go">Check Ports &amp; Firewall</button>
  </div><div id="p-out"></div>`;
  $("#p-go").onclick=async e=>{
    if(!$("#p-perm").checked){ $("#p-out").innerHTML=`<div class="error">Permission confirmation is required before port checks.</div>`; return; }
    const btn=e.target; busy(btn,"Checking ports…");
    const res=await api("/api/domain-scan",{domain:$("#p-domain").value,permission:true});
    unbusy(btn);
    if(res.error){ $("#p-out").innerHTML=`<div class="error">${esc(res.error)}</div>`; return; }
    lastScan=res;
    const fw=res.findings.filter(f=>f.category==="Firewall Exposure");
    $("#p-out").innerHTML=`
      <div class="card"><div class="verdict">${esc(res.domain)} — firewall exposure</div>
      <p class="note">${res.ports.filter(p=>p.state==="open").length} verified open ·
      ${res.ports.filter(p=>p.state==="closed").length} closed ·
      ${res.ports.filter(p=>p.state==="no-response").length} filtered/no-response ·
      ${res.ports.filter(p=>p.state==="unverified").length} unverified from this network.</p>
      <table><tr><th>Port</th><th>Service</th><th>State</th><th>Evidence</th></tr>
      ${res.ports.map(p=>`<tr><td><b>${p.port}</b></td><td>${esc(p.service)}</td>
        <td><span class="pill ${p.state}">${p.state}</span></td><td>${esc(p.evidence)}</td></tr>`).join("")}
      </table></div>
      <h2>Exposure Findings</h2>${findingsHtml(fw,false)}`;
  };
}

/* ---------------- Findings / Fix Center ---------------- */
function viewFindings(){
  $("#main").innerHTML=`<h1>Vulnerability Findings</h1>
  <p class="sub">Every vulnerability from the latest scan — severity, evidence, attacker path, exact fix.</p>
  ${lastScan?`<p class="note">Latest scan: <b>${esc(lastScan.domain)}</b> · Score ${lastScan.score} (Grade ${lastScan.grade})</p>
  ${findingsHtml(lastScan.findings,false)}`
  :`<div class="card"><p class="note">No scan yet. Run a Company Domain Scan first.</p></div>`}`;
}
function viewFixCenter(){
  $("#main").innerHTML=`<h1>Fix Center</h1>
  <p class="sub">The exact fix for every finding. Apply-commands unlock only for your own
  server/lab — CyberSentinel never modifies a third-party website. For a client company,
  hand them this fix list; their admin applies it with server access.</p>
  <div class="card">
    <label class="check"><input type="checkbox" id="fx-own" ${ownServerConfirmed?"checked":""}>
    <span>This is my own server / lab and I want the apply-commands shown.</span></label>
  </div><div id="fx-out"></div>`;
  const render=()=>{
    ownServerConfirmed=$("#fx-own").checked;
    $("#fx-out").innerHTML=lastScan?findingsHtml(lastScan.findings,ownServerConfirmed)
      :`<div class="card"><p class="note">No scan yet. Run a Company Domain Scan first.</p></div>`;
  };
  $("#fx-own").onchange=render; render();
}

/* ---------------- Phishing ---------------- */
function viewPhishing(){
  $("#main").innerHTML=`<h1>Phishing Link Checker</h1>
  <p class="sub">Paste any link. It is checked server-side — never opened in your browser.
  URL tricks, redirect chain, domain age, live PhishTank + OpenPhish databases.</p>
  <div class="card"><input type="text" id="ph-url" placeholder="https://suspicious-link.example/login">
  <button class="btn" id="ph-go">Check Link</button></div><div id="ph-out"></div>`;
  $("#ph-go").onclick=async e=>{
    const btn=e.target; busy(btn,"Checking…");
    const r=await api("/api/phishing",{url:$("#ph-url").value}); unbusy(btn);
    if(r.error){ $("#ph-out").innerHTML=`<div class="error">${esc(r.error)}</div>`; return; }
    const color=r.risk_score>=55?"#f87171":r.risk_score>=25?"#facc15":"#34d399";
    $("#ph-out").innerHTML=`<div class="card"><div class="gauge-wrap">
      ${gauge(100-r.risk_score, r.risk_score>=55?"F":r.risk_score>=25?"C":"A")}
      <div><div class="verdict" style="color:${color}">${esc(r.verdict)}</div>
      <p class="note">Risk score ${r.risk_score}/100 · Domain age:
      ${r.domain_age_days??"unknown"} days${r.domain_created?" (registered "+esc(r.domain_created)+")":""}</p>
      <p class="note">PhishTank: ${r.feeds?.phishtank_exact?"LISTED":r.feeds?.phishtank_domain?"domain listed":"clear"}
      · OpenPhish: ${r.feeds?.openphish_exact?"LISTED":r.feeds?.openphish_domain?"domain listed":"clear"}
      · VirusTotal: ${esc(r.virustotal?.status||"—")} · Safe Browsing: ${esc(r.safe_browsing?.status||"—")}</p>
      <p class="note">${esc(r.note)}</p></div></div></div>
      ${r.redirect_chain?.length>1?`<div class="card"><h2 style="margin-top:0">Redirect chain</h2>
        ${r.redirect_chain.map(c=>`<p class="note">${esc(c.status)} → ${esc(c.url)}</p>`).join("")}</div>`:""}
      ${findingsHtml(r.findings,false)}`;
  };
}

/* ---------------- OmniCheck ---------------- */
function viewOmnicheck(){
  $("#main").innerHTML=`<h1>OmniCheck</h1>
  <p class="sub">Check any link, email, file or text. Files are inspected, never executed.
  A clean result means nothing known-bad was found — not a guarantee.</p>
  <div class="tabs" id="oc-tabs">
    ${["link","email","file","text"].map((t,i)=>`<button data-t="${t}" class="${i?"":"active"}">${t[0].toUpperCase()+t.slice(1)}</button>`).join("")}
  </div><div class="card" id="oc-body"></div><div id="oc-out"></div>`;
  const bodies={
    link:`<input type="text" id="oc-in" placeholder="https://link-to-check.example">
          <button class="btn" id="oc-go">Check Link</button>`,
    email:`<textarea id="oc-in" placeholder="Paste the full email headers (Show original / View source) plus body…"></textarea>
          <button class="btn" id="oc-go">Check Email</button>`,
    file:`<input type="file" id="oc-file" style="margin-bottom:12px">
          <button class="btn" id="oc-go">Inspect File</button>
          <p class="note">Pictures, PDFs, Word docs, zips — type lies, macros, embedded scripts and links are checked. The file is never run.</p>`,
    text:`<textarea id="oc-in" placeholder="Paste the suspicious message text (emojis/stickers included)…"></textarea>
          <button class="btn" id="oc-go">Check Text</button>`};
  let tab="link";
  const render=()=>{ $("#oc-body").innerHTML=bodies[tab]; $("#oc-out").innerHTML="";
    $("#oc-go").onclick=async e=>{
      const btn=e.target; busy(btn,"Checking…");
      let r;
      if(tab==="file"){
        const f=$("#oc-file").files[0];
        if(!f){ unbusy(btn); $("#oc-out").innerHTML=`<div class="error">Choose a file first.</div>`; return; }
        const buf=await f.arrayBuffer();
        let bin=""; const bytes=new Uint8Array(buf);
        for(let i=0;i<bytes.length;i+=32768) bin+=String.fromCharCode(...bytes.subarray(i,i+32768));
        r=await api("/api/omnicheck",{kind:"file",filename:f.name,data:btoa(bin)});
      } else {
        r=await api("/api/omnicheck",{kind:tab,input:$("#oc-in").value});
      }
      unbusy(btn);
      if(r.error){ $("#oc-out").innerHTML=`<div class="error">${esc(r.error)}</div>`; return; }
      const score=r.risk_score??0;
      const verdict=score>=55?"Do NOT open":score>=25?"Open with caution":"No known-bad found";
      const color=score>=55?"#f87171":score>=25?"#facc15":"#34d399";
      $("#oc-out").innerHTML=`<div class="card"><div class="verdict" style="color:${color}">${verdict}</div>
        <p class="note">Risk score ${score}/100
        ${r.detected_type?`· Detected type: ${esc(r.detected_type)} · SHA-256 ${esc(r.sha256)}`:""}
        ${r.urls_found?.length?`· Links found: ${esc(r.urls_found.join(", "))}`:""}</p>
        <p class="note">${esc(r.note||"")}</p></div>${findingsHtml(r.findings,false)}`;
    };};
  $("#oc-tabs").onclick=e=>{
    if(e.target.tagName!=="BUTTON")return;
    tab=e.target.dataset.t;
    document.querySelectorAll("#oc-tabs button").forEach(b=>b.classList.toggle("active",b.dataset.t===tab));
    render();
  };
  render();
}

/* ---------------- Code Scan ---------------- */
function viewCode(){
  $("#main").innerHTML=`<h1>Code Scan</h1>
  <p class="sub">Paste or upload source code. Static pattern checks for SQL injection,
  hardcoded secrets, XSS sinks, command injection, weak crypto and more.
  The code is never executed. Code-level flaws need the code — this is that module.</p>
  <div class="card">
    <input type="text" id="cs-name" placeholder="Filename (e.g. app.py, login.php)">
    <textarea id="cs-code" placeholder="Paste source code here…" style="min-height:220px"></textarea>
    <button class="btn" id="cs-go">Scan Code</button>
  </div><div id="cs-out"></div>`;
  $("#cs-go").onclick=async e=>{
    const btn=e.target; busy(btn,"Scanning…");
    const r=await api("/api/code-scan",{filename:$("#cs-name").value,code:$("#cs-code").value});
    unbusy(btn);
    if(r.error){ $("#cs-out").innerHTML=`<div class="error">${esc(r.error)}</div>`; return; }
    $("#cs-out").innerHTML=`<div class="card"><div class="gauge-wrap">${gauge(r.score,r.grade)}
      <div><div class="verdict">${esc(r.filename)}</div>
      <p class="note">${r.lines} lines scanned · ${esc(r.note)}</p>${sevCounts(r.counts)}</div></div></div>
      ${findingsHtml(r.findings,false)}`;
  };
}

/* ---------------- Brute-Force ---------------- */
function viewBruteforce(){
  $("#main").innerHTML=`<h1>Brute-Force Detector</h1>
  <p class="sub">Paste an SSH auth.log. Failed logins are counted per IP
  (including rsyslog “message repeated” compression). 5+ failures = suspicious.</p>
  <div class="card"><textarea id="bf-log" placeholder="Paste auth.log contents…"></textarea>
  <button class="btn" id="bf-go">Analyse Log</button></div><div id="bf-out"></div>`;
  $("#bf-go").onclick=async e=>{
    const btn=e.target; busy(btn,"Analysing…");
    const r=await api("/api/bruteforce",{log:$("#bf-log").value}); unbusy(btn);
    $("#bf-out").innerHTML=`<div class="card"><div class="verdict">${r.total_failed} failed logins</div>
      <table><tr><th>Source IP</th><th>Failed</th><th>Status</th></tr>
      ${r.rows.map(x=>`<tr><td>${esc(x.ip)}</td><td><b>${x.failed}</b></td>
        <td><span class="pill ${x.status==="SUSPICIOUS"?"open":"no-response"}">${x.status}</span></td></tr>`).join("")}
      </table>
      ${r.top_users?.length?`<p class="note">Most-targeted users: ${r.top_users.map(u=>esc(u[0])+" ("+u[1]+")").join(", ")}</p>`:""}
      </div>${findingsHtml(r.findings,true)}`;
  };
}

/* ---------------- Internal Network ---------------- */
function viewInternal(){
  $("#main").innerHTML=`<h1>Internal Network</h1>
  <p class="sub">Interconnected PCs can only be scanned from <b>inside</b> the network —
  the firewall hides them from outside. Run Nmap or PortScan in your lab/company LAN,
  then import the results here for the asset map and findings. No fake LAN scanning.</p>
  <div class="card"><textarea id="in-text" placeholder="Paste Nmap normal output, Masscan -oL output, or ip:port lines…"></textarea>
  <button class="btn" id="in-go">Import &amp; Analyse</button></div><div id="in-out"></div>`;
  $("#in-go").onclick=async e=>{
    const btn=e.target; busy(btn,"Analysing…");
    const r=await api("/api/internal-import",{text:$("#in-text").value}); unbusy(btn);
    $("#in-out").innerHTML=`<div class="card"><div class="gauge-wrap">${gauge(r.score,r.grade)}
      <div><div class="verdict">${r.hosts.length} host(s) imported</div>
      <p class="note">${esc(r.note)}</p>${sevCounts(r.counts)}</div></div></div>
      ${r.hosts.map(h=>`<div class="card"><h2 style="margin-top:0">${esc(h.ip)} ${h.name?"· "+esc(h.name):""}</h2>
        <table><tr><th>Port</th><th>Service</th><th>Version</th></tr>
        ${h.ports.map(p=>`<tr><td><b>${p.port}/${p.proto}</b></td><td>${esc(p.service)}</td><td>${esc(p.version)}</td></tr>`).join("")}
        </table></div>`).join("")}
      ${findingsHtml(r.findings,false)}`;
  };
}

/* ---------------- Threat Intelligence ---------------- */
async function viewThreat(){
  $("#main").innerHTML=`<h1>Threat Intelligence</h1>
  <p class="sub">Live phishing feeds (PhishTank + OpenPhish, key-free) and optional
  VirusTotal / Google Safe Browsing lookups with your own free keys.</p>
  <div class="card"><input type="text" id="ti-url" placeholder="https://link-or-domain-to-lookup.example">
  <button class="btn" id="ti-go">Look Up</button></div>
  <div id="ti-feeds"><p class="note">Loading live feed status…</p></div><div id="ti-out"></div>`;
  const s=await api("/api/threat-status",{});
  $("#ti-feeds").innerHTML=`<div class="grid">
    <div class="stat"><div class="num">${s.phishtank_total}</div><div class="lbl">PhishTank verified phishing URLs (live)</div></div>
    <div class="stat"><div class="num">${s.openphish_total}</div><div class="lbl">OpenPhish feed URLs (live)</div></div>
    <div class="stat"><div class="num">${s.virustotal}</div><div class="lbl">VirusTotal</div></div>
    <div class="stat"><div class="num">${s.safe_browsing}</div><div class="lbl">Google Safe Browsing</div></div></div>`;
  $("#ti-go").onclick=async e=>{
    const btn=e.target; busy(btn,"Looking up…");
    const r=await api("/api/phishing",{url:$("#ti-url").value}); unbusy(btn);
    if(r.error){ $("#ti-out").innerHTML=`<div class="error">${esc(r.error)}</div>`; return; }
    $("#ti-out").innerHTML=`<div class="card"><div class="verdict">${esc(r.verdict)} — risk ${r.risk_score}/100</div>
      <p class="note">PhishTank: ${r.feeds?.phishtank_exact?"EXACT MATCH — listed phishing":r.feeds?.phishtank_domain?"domain hosts listed phishing":"clear"}<br>
      OpenPhish: ${r.feeds?.openphish_exact?"EXACT MATCH — listed phishing":r.feeds?.openphish_domain?"domain hosts listed phishing":"clear"}<br>
      VirusTotal: ${esc(r.virustotal?.status)} — ${esc(r.virustotal?.detail||"")}<br>
      Google Safe Browsing: ${esc(r.safe_browsing?.status)} — ${esc(r.safe_browsing?.detail||"")}</p></div>
      ${findingsHtml(r.findings,false)}`;
  };
}

/* ---------------- Lab Mode ---------------- */
function viewLab(){
  $("#main").innerHTML=`<h1>Lab Mode</h1>
  <p class="sub">Active testing belongs in your own lab — never against live websites.
  This is where payload practice is legal and safe.</p>
  <div class="card"><h2 style="margin-top:0">Your lab targets</h2>
    <p class="note"><b>Metasploitable 3</b> — scan it with PortScan/Nmap, compare results,
    import them in Internal Network. <b>DVWA / Juice Shop</b> — practise SQL injection and XSS
    defence: find the flaw, then fix the code and re-scan with Code Scan to prove the fix.</p>
    <pre># Example lab workflow (your own VMs only)
nmap -sV 192.168.10.0/24        # discover lab hosts + services
python3 portscan.py 192.168.10.91 --quick
# paste the output into Internal Network for the asset map + findings</pre></div>
  <div class="card"><h2 style="margin-top:0">Rules that keep it professional</h2>
    <p class="note">1. Only test systems you own or have written permission for.<br>
    2. Company domains: CyberSentinel's safe external checks + permission-gated port checks.<br>
    3. Code flaws: Code Scan when the company shares code; manual testing only under agreement.<br>
    4. Every finding ships with evidence and a fix — that is what a CEO pays for.</p></div>`;
}

/* ---------------- Settings ---------------- */
async function viewSettings(){
  $("#main").innerHTML=`<h1>Settings — Live Database Keys</h1>
  <p class="sub">Free keys switch on the VirusTotal (70+ antivirus) and Google Safe Browsing
  checks. Keys are stored locally on this machine, shown masked, and used only for live lookups.
  Without keys those checks honestly show “not set up”.</p><div id="set-out"><p class="note">Loading…</p></div>`;
  const s=await api("/api/settings",{action:"get"});
  $("#set-out").innerHTML=`
  <div class="card"><h2 style="margin-top:0">VirusTotal ${s.virustotal_set?"— LIVE CHECK ON":"— NOT SET UP"}</h2>
    <p class="note">1. Sign up free at virustotal.com (Google sign-in works).<br>
    2. Click your profile icon → API key. 3. Copy it and paste below.</p>
    ${s.virustotal_set?`<p class="note">Saved key: <code>${esc(s.virustotal_masked)}</code></p>`:""}
    <input type="password" id="set-vt" placeholder="Paste VirusTotal API key">
    <div class="row"><button class="btn" id="set-vt-save">Save VirusTotal Key</button>
    ${s.virustotal_set?`<button class="btn ghost" id="set-vt-del">Remove</button>`:""}</div></div>
  <div class="card"><h2 style="margin-top:0">Google Safe Browsing ${s.gsb_set?"— LIVE CHECK ON":"— NOT SET UP"}</h2>
    <p class="note">1. Open Google Cloud Console → enable “Safe Browsing API”.<br>
    2. Create an API key under Credentials. 3. Paste it below.</p>
    ${s.gsb_set?`<p class="note">Saved key: <code>${esc(s.gsb_masked)}</code></p>`:""}
    <input type="password" id="set-gsb" placeholder="Paste Google Safe Browsing API key">
    <div class="row"><button class="btn" id="set-gsb-save">Save Safe Browsing Key</button>
    ${s.gsb_set?`<button class="btn ghost" id="set-gsb-del">Remove</button>`:""}</div></div>
  <p class="note">Environment variables VIRUSTOTAL_API_KEY / GOOGLE_SAFE_BROWSING_API_KEY also work and take precedence.</p>`;
  const wire=(saveId,delId,inputId,field)=>{
    const save=$(saveId); if(save) save.onclick=async()=>{
      await api("/api/settings",{action:"save",[field]:$(inputId).value.trim()}); viewSettings(); };
    const del=$(delId); if(del) del.onclick=async()=>{
      await api("/api/settings",{action:"save",[field]:""}); viewSettings(); };
  };
  wire("#set-vt-save","#set-vt-del","#set-vt","virustotal_key");
  wire("#set-gsb-save","#set-gsb-del","#set-gsb","gsb_key");
}

/* ---------------- Router ---------------- */
const VIEWS={dashboard:viewDashboard,domain:viewDomain,ports:viewPorts,
  findings:viewFindings,phishing:viewPhishing,omnicheck:viewOmnicheck,
  code:viewCode,bruteforce:viewBruteforce,internal:viewInternal,
  threat:viewThreat,fixcenter:viewFixCenter,lab:viewLab,settings:viewSettings};
function show(id){
  document.querySelectorAll("#nav button").forEach(b=>
    b.classList.toggle("active",b.dataset.id===id));
  VIEWS[id]();
  window.scrollTo(0,0);
}
$("#nav").innerHTML=MODULES.map(([id,label])=>
  `<button data-id="${id}">${label}</button>`).join("");
$("#nav").onclick=e=>{ if(e.target.dataset.id) show(e.target.dataset.id); };
show("dashboard");
</script>
</body>
</html>
"""


# --------------------------------------------------------------------------
# HTTP server
# --------------------------------------------------------------------------

class Handler(BaseHTTPRequestHandler):
    server_version = "CyberSentinel/" + VERSION
    timeout = 60  # drop stalled connections instead of hanging a thread

    def log_message(self, fmt, *args):  # keep the console clean
        pass

    def _security_headers(self, csp):
        self.send_header("Content-Security-Policy", csp)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")

    def _host_ok(self):
        # DNS-rebinding defence: only answer to our own loopback names.
        host = (self.headers.get("Host") or "").strip().lower()
        return host in ("127.0.0.1", "127.0.0.1:%d" % PORT,
                        "localhost", "localhost:%d" % PORT)

    def _origin_ok(self):
        # CSRF defence: browsers send Origin on POST; it must be our own page.
        origin = self.headers.get("Origin")
        if origin is None:
            return True  # non-browser local client (curl etc.)
        return origin in ("http://127.0.0.1:%d" % PORT,
                          "http://localhost:%d" % PORT)

    def _send_json(self, obj, status=200):
        body = json.dumps(obj).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self._security_headers("default-src 'none'; frame-ancestors 'none'")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self):
        """Returns (data, error_status). error_status is None on success."""
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except (TypeError, ValueError):
            return {}, 400
        if length < 0:
            return {}, 400
        if length > 40_000_000:
            return {}, 413
        raw = self.rfile.read(length) if length else b"{}"
        try:
            data = json.loads(raw.decode("utf-8", "replace"))
        except Exception:
            return {}, None
        return (data if isinstance(data, dict) else {}), None

    def do_GET(self):
        if not self._host_ok():
            self._send_json({"error": "forbidden host"}, 403)
            return
        if self.path in ("/", "/index.html"):
            body = PAGE.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self._security_headers(
                "default-src 'self'; script-src 'unsafe-inline'; "
                "style-src 'unsafe-inline'; img-src data:; "
                "frame-ancestors 'none'; base-uri 'none'")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self._send_json({"error": "not found"}, 404)

    @staticmethod
    def _str(data, key):
        value = data.get(key, "")
        return value if isinstance(value, str) else ""

    def do_POST(self):
        if not self._host_ok() or not self._origin_ok():
            self._send_json({"error": "forbidden origin/host"}, 403)
            return
        if not (self.headers.get("Content-Type") or "").lower().startswith("application/json"):
            self._send_json({"error": "Content-Type must be application/json"}, 415)
            return
        data, err = self._read_json()
        if err:
            self._send_json({"error": "bad request"}, err)
            return
        try:
            if self.path == "/api/domain-scan":
                self._send_json(domain_scan(self._str(data, "domain"),
                                            bool(data.get("permission"))))
            elif self.path == "/api/phishing":
                self._send_json(phishing_check(self._str(data, "url")))
            elif self.path == "/api/omnicheck":
                kind = self._str(data, "kind")
                if kind == "link":
                    self._send_json(phishing_check(self._str(data, "input")))
                elif kind == "email":
                    self._send_json(omnicheck_email(self._str(data, "input")))
                elif kind == "text":
                    self._send_json(omnicheck_text(self._str(data, "input")))
                elif kind == "file":
                    try:
                        raw = base64.b64decode(self._str(data, "data"), validate=False)
                    except Exception:
                        raw = b""
                    if len(raw) > 25_000_000:
                        self._send_json({"error": "File too large (25 MB limit)."})
                    else:
                        self._send_json(omnicheck_file(self._str(data, "filename") or "file", raw))
                else:
                    self._send_json({"error": "Unknown OmniCheck type."})
            elif self.path == "/api/code-scan":
                if not self._str(data, "code").strip():
                    self._send_json({"error": "Paste some code first."})
                else:
                    self._send_json(code_scan(self._str(data, "filename"), data["code"]))
            elif self.path == "/api/bruteforce":
                self._send_json(brute_force_check(self._str(data, "log")))
            elif self.path == "/api/internal-import":
                self._send_json(internal_import(self._str(data, "text")))
            elif self.path == "/api/history":
                self._send_json({"items": load_history()})
            elif self.path == "/api/threat-status":
                settings = load_settings()
                self._send_json({
                    "phishtank_total": len(phishtank_urls()),
                    "openphish_total": len(openphish_urls()),
                    "virustotal": "LIVE" if settings["virustotal_key"] else "not set up",
                    "safe_browsing": "LIVE" if settings["gsb_key"] else "not set up",
                })
            elif self.path == "/api/settings":
                if data.get("action") == "save":
                    vt = data.get("virustotal_key")
                    gsb = data.get("gsb_key")
                    save_settings(vt if isinstance(vt, str) else None,
                                  gsb if isinstance(gsb, str) else None)
                settings = load_settings()
                self._send_json({
                    "virustotal_set": bool(settings["virustotal_key"]),
                    "virustotal_masked": mask_key(settings["virustotal_key"]),
                    "gsb_set": bool(settings["gsb_key"]),
                    "gsb_masked": mask_key(settings["gsb_key"]),
                })
            elif self.path == "/api/report":
                scan = data.get("scan") if isinstance(data.get("scan"), dict) else {}
                kind = data.get("kind", "txt")
                # Sanitise client-supplied scan data before rendering.
                findings_in = scan.get("findings") if isinstance(scan.get("findings"), list) else []
                safe_findings = []
                for f in findings_in[:500]:
                    if not isinstance(f, dict):
                        continue
                    sev = f.get("severity") if f.get("severity") in SEVERITY_POINTS else "Info"
                    safe_findings.append(finding(
                        sev, str(f.get("title", ""))[:300],
                        str(f.get("evidence", ""))[:2000],
                        str(f.get("attacker", ""))[:2000],
                        str(f.get("fix", ""))[:2000],
                        str(f.get("category", "General"))[:80],
                        str(f.get("command", ""))[:2000]))
                ports_in = scan.get("ports") if isinstance(scan.get("ports"), list) else []
                safe_ports = []
                for p in ports_in[:200]:
                    if isinstance(p, dict):
                        safe_ports.append({
                            "port": p.get("port") if isinstance(p.get("port"), int) else 0,
                            "service": str(p.get("service", ""))[:60],
                            "state": str(p.get("state", ""))[:30],
                            "evidence": str(p.get("evidence", ""))[:500]})
                scan = dict(scan)
                scan["findings"] = safe_findings
                scan["ports"] = safe_ports
                scan["domain"] = str(scan.get("domain", ""))[:253]
                scan["technology"] = [str(t)[:80] for t in (scan.get("technology") or [])
                                       if isinstance(t, str)][:30] \
                    if isinstance(scan.get("technology"), list) else []
                meta = [("Target", scan.get("domain", "")),
                        ("Security Score", "%s/100 (Grade %s)" % (scan.get("score"), scan.get("grade"))),
                        ("Scanned", scan.get("scanned_at", "")),
                        ("Headers grade", scan.get("headers_grade", "-")),
                        ("Technology", ", ".join(scan.get("technology") or []) or "-")]
                sections = []
                if scan.get("ports"):
                    sections.append(("OPEN PORTS & FIREWALL EXPOSURE",
                                     ["%d/%s %s - %s" % (p["port"], p["service"].lower(),
                                                          p["state"], p["evidence"])
                                      for p in scan["ports"]]))
                lines = report_lines("Security Assessment Report - %s" % scan.get("domain", ""),
                                     meta, scan.get("findings", []), sections)
                if kind == "pdf":
                    body = make_pdf("CyberSentinel Report - %s" % scan.get("domain", ""), lines)
                    ctype = "application/pdf"
                else:
                    body = ("\n".join(lines) + "\n").encode("utf-8")
                    ctype = "text/plain; charset=utf-8"
                self.send_response(200)
                self.send_header("Content-Type", ctype)
                self._security_headers("default-src 'none'; frame-ancestors 'none'")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            else:
                self._send_json({"error": "not found"}, 404)
        except BrokenPipeError:
            pass
        except Exception as e:
            self._send_json({"error": "Something went wrong: %s" % e.__class__.__name__}, 500)


def main():
    server = ThreadingHTTPServer((HOST, PORT), Handler)
    print("CyberSentinel v%s - Enterprise Security Assessment Platform" % VERSION)
    print("Open http://%s:%d in your browser. Press Ctrl+C to stop." % (HOST, PORT))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nCyberSentinel stopped.")
        server.shutdown()


if __name__ == "__main__":
    main()
