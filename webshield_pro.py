#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
WebShield Pro - Website Security Configuration Checker (Defensive Tool)
Coded by Cybersecurity Engineer Mr Sabaz Ali Khan

Reads a website's configuration with a small number of ordinary requests.
It does not exploit, brute force or crawl anything.
Use it only on websites you own or have written permission to test.

Requires Python 3.8+. No third-party packages.

Usage:
    python webshield_pro.py
    python webshield_pro.py example.com
    python webshield_pro.py https://example.com --html report.html --json report.json
"""

import argparse
import html
import http.client
import json
import os
import re
import socket
import ssl
import sys
import time
from datetime import datetime, timezone
from urllib.parse import urljoin, urlsplit

VERSION = "1.0"
AUTHOR = "Cybersecurity Engineer Mr Sabaz Ali Khan"
USER_AGENT = "WebShieldPro/" + VERSION + " (defensive configuration check)"
MAX_BODY = 512 * 1024

BANNER = r"""
⠀⠀⠀⠀⠀⠀⠀⢀⡀⠤⠔⠒⠒⠒⠲⠶⠦⠤⠤⠤⢀⣀⣀⡀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⢀⡠⠖⠉⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⣀⠄⠊⠁⠙⢆⠀⠀⠀⠀
⠀⠀⢀⠔⠻⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⣀⠠⠒⠉⠀⠀⠀⠀⠀⠈⣆⠀⠀⠀
⠀⢠⠎⠀⡆⠀⠀⢀⣀⣀⠤⠤⠖⠒⠉⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠘⡆⠀⠀
⠀⠘⡀⠀⠈⠉⠉⠁⠀⠀⠀⡀⠔⠊⠁⠀⠀⠀⠀⠀⠀⠀⠀⠀⢀⡯⠀⠀⠀
⠀⠀⠘⢄⠀⠀⠀⢀⡤⠒⠙⢦⣄⠀⠀⠀⠀⢀⣀⠤⣄⡐⢢⢸⠉⠀⠀⠀⠀
⠀⠀⠀⠀⠁⠒⠈⡄⢸⠀⠀⠀⠁⠳⠶⠴⡛⠃⠉⠁⠀⠀⠎⢸⡠⠔⠂⢶⡀
⠐⠇⠓⠂⠄⡀⣀⠰⢘⠂⠀⠀⠀⡁⠀⠀⡇⠀⠀⠀⠀⠀⠒⠦⣀⠀⢀⠄⠃
⠓⠢⡀⠀⠀⠻⡄⠈⢿⣿⣶⡀⠀⠑⣀⠔⠁⣀⣤⣤⡤⠄⠀⠀⡸⠐⠁⠀⠀
⠀⠀⠈⠑⠠⠄⣸⠐⠺⣿⣿⣿⠦⢺⣼⠲⢿⣿⣷⣞⡠⠄⠀⢰⠁⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠰⠧⠀⠠⠴⡁⠀⠀⠻⠿⠇⠀⠛⠉⠛⠉⡀⡤⠤⠡⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⢀⠤⢲⢈⣄⡄⣤⠀⡦⢰⠀⠄⢀⠎⡱⠣⣀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⢀⡠⠼⠀⠀⢠⢸⡶⢺⢻⡹⡱⣏⣯⣻⢃⢯⡀⠀⢸⠇⢄⠀⠀⠀
⠀⠀⠀⢠⠊⠀⢀⠗⠊⢸⣼⢿⣽⣿⠿⣭⡯⠟⢾⠎⠀⠈⠐⠣⡀⠀⠑⡄⠀
⠀⠀⡔⠁⡠⠒⠁⠀⠀⠺⣂⣵⠿⠥⠄⢀⣀⠴⠁⠀⠀⠀⠀⠀⠈⠐⠤⢈⣆
⠀⡼⠐⠉⠀⠀⠀⠀⠀⠀⠀⠁⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠈
"""

# status -> (label, ANSI colour, HTML colour)
STATUS = {
    "PASS": ("PASS", "\033[92m", "#3ddc84"),
    "WARN": ("WARN", "\033[93m", "#ffc857"),
    "FAIL": ("FAIL", "\033[91m", "#ff5c6c"),
    "INFO": ("INFO", "\033[96m", "#5ccfe6"),
}
PENALTY = {"critical": 30, "high": 15, "medium": 8, "low": 3, "info": 0}
USE_COLOR = True


def colour(text, code):
    return code + text + "\033[0m" if USE_COLOR else text


def clean(text, limit=160):
    """Strip control characters so server data cannot manipulate the terminal."""
    text = re.sub(r"[\x00-\x1f\x7f-\x9f]", " ", str(text))
    return text if len(text) <= limit else text[:limit] + "..."


class Report:
    def __init__(self, target):
        self.target = target
        self.started = datetime.now(timezone.utc)
        self.findings = []

    def add(self, category, name, status, detail, fix="", severity="info"):
        if status in ("PASS", "INFO"):
            severity, fix = "info", ""
        self.findings.append({
            "category": category, "check": name, "status": status,
            "severity": severity, "detail": clean(detail, 300), "fix": fix,
        })

    def score(self):
        lost = sum(PENALTY[f["severity"]] for f in self.findings)
        return max(0, 100 - lost)

    def grade(self):
        s = self.score()
        for limit, letter in ((90, "A"), (80, "B"), (65, "C"), (50, "D")):
            if s >= limit:
                return letter
        return "F"


class Response:
    def __init__(self, url, status, headers, body):
        self.url = url
        self.status = status
        self.raw_headers = headers
        self.body = body

    def header(self, name):
        values = [v for k, v in self.raw_headers if k.lower() == name.lower()]
        return ", ".join(values) if values else None

    def all(self, name):
        return [v for k, v in self.raw_headers if k.lower() == name.lower()]


def request(url, method="GET", headers=None, timeout=10):
    """One HTTP request, no automatic redirects.

    Certificate verification is off here so that a site with a broken
    certificate can still be audited. check_tls() verifies it separately.
    No credentials are ever sent.
    """
    parts = urlsplit(url)
    if parts.scheme == "https":
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        conn = http.client.HTTPSConnection(parts.hostname, parts.port or 443,
                                           timeout=timeout, context=context)
    else:
        conn = http.client.HTTPConnection(parts.hostname, parts.port or 80,
                                          timeout=timeout)
    path = (parts.path or "/") + ("?" + parts.query if parts.query else "")
    send = {"User-Agent": USER_AGENT, "Accept": "*/*"}
    send.update(headers or {})
    try:
        conn.request(method, path, headers=send)
        res = conn.getresponse()
        body = res.read(MAX_BODY).decode("utf-8", "replace")
        return Response(url, res.status, res.getheaders(), body)
    finally:
        conn.close()


def same_site(a, b):
    def strip(host):
        host = (host or "").lower()
        return host[4:] if host.startswith("www.") else host
    return strip(a) == strip(b)


def fetch_page(url, timeout):
    """Follow up to 5 redirects, staying on the authorised host."""
    host = urlsplit(url).hostname
    for _ in range(5):
        res = request(url, timeout=timeout)
        location = res.header("Location")
        if res.status not in (301, 302, 303, 307, 308) or not location:
            return res, None
        nxt = urljoin(url, location)
        parts = urlsplit(nxt)
        if parts.scheme not in ("http", "https") or not same_site(host, parts.hostname):
            return res, nxt
        url = nxt
    return res, None


def check_https(report, url, timeout):
    parts = urlsplit(url)
    if parts.scheme != "https":
        report.add("Transport", "HTTPS", "FAIL", "Site was checked over plain HTTP.",
                   "Install a TLS certificate (e.g. Let's Encrypt) and serve HTTPS only.", "high")
        return
    report.add("Transport", "HTTPS", "PASS", "Site is served over HTTPS.")
    if parts.port not in (None, 443):
        report.add("Transport", "HTTP redirect", "INFO", "Skipped: custom HTTPS port.")
        return
    try:
        res = request("http://" + parts.hostname + "/", timeout=timeout)
    except (OSError, http.client.HTTPException):
        report.add("Transport", "HTTP redirect", "INFO", "Port 80 did not answer.")
        return
    location = res.header("Location") or ""
    if res.status in (301, 302, 303, 307, 308) and location.lower().startswith("https://"):
        report.add("Transport", "HTTP redirect", "PASS", "HTTP redirects to HTTPS.")
    else:
        report.add("Transport", "HTTP redirect", "FAIL",
                   "HTTP answered %d without redirecting to HTTPS." % res.status,
                   "Add a permanent (301) redirect from HTTP to HTTPS.", "medium")


def check_tls(report, url, timeout):
    parts = urlsplit(url)
    if parts.scheme != "https":
        return
    context = ssl.create_default_context()
    try:
        with socket.create_connection((parts.hostname, parts.port or 443), timeout) as sock:
            with context.wrap_socket(sock, server_hostname=parts.hostname) as tls:
                cert, version = tls.getpeercert(), tls.version()
    except ssl.SSLCertVerificationError as exc:
        report.add("TLS", "Certificate", "FAIL",
                   "Not trusted: %s" % (exc.verify_message or exc),
                   "Install a valid certificate with the full chain for this hostname.", "critical")
        return
    except (OSError, ssl.SSLError) as exc:
        report.add("TLS", "TLS handshake", "WARN", "Could not verify: %s" % exc,
                   "Check the server's TLS settings.", "medium")
        return
    days = int((ssl.cert_time_to_seconds(cert["notAfter"]) - time.time()) // 86400)
    if days < 15:
        report.add("TLS", "Certificate", "WARN", "Valid, but expires in %d days." % days,
                   "Renew now and enable automatic renewal.", "medium")
    else:
        report.add("TLS", "Certificate", "PASS", "Valid, expires in %d days." % days)
    if version in ("TLSv1.2", "TLSv1.3"):
        report.add("TLS", "Protocol", "PASS", "Negotiated %s." % version)
    else:
        report.add("TLS", "Protocol", "FAIL", "Negotiated old protocol %s." % version,
                   "Allow only TLS 1.2 and TLS 1.3.", "high")


def check_headers(report, res):
    cat = "Headers"
    https = urlsplit(res.url).scheme == "https"

    if https:
        hsts = res.header("Strict-Transport-Security")
        match = re.search(r"max-age\s*=\s*\"?(\d+)", hsts or "", re.I)
        if match and int(match.group(1)) >= 15552000:
            report.add(cat, "HSTS", "PASS", hsts)
        else:
            report.add(cat, "HSTS", "WARN" if hsts else "FAIL",
                       "Weak value: " + hsts if hsts else "Header missing.",
                       "Strict-Transport-Security: max-age=31536000; includeSubDomains",
                       "low" if hsts else "high")

    csp = res.header("Content-Security-Policy")
    directives = {}
    for item in re.split(r"[;,]", csp or ""):
        words = item.split()
        if words:
            directives.setdefault(words[0].lower(), [w.lower() for w in words[1:]])
    if not csp:
        report.add(cat, "Content-Security-Policy", "FAIL", "Header missing.",
                   "Add a policy, e.g. default-src 'self'; object-src 'none'; "
                   "frame-ancestors 'self'. Test with Report-Only first.", "high")
    else:
        scripts = directives.get("script-src", directives.get("default-src"))
        weak = []
        if scripts is None:
            weak.append("no script-src or default-src")
        else:
            guarded = any(s.startswith(("'nonce-", "'sha")) for s in scripts)
            if "'unsafe-inline'" in scripts and not guarded:
                weak.append("'unsafe-inline' scripts")
            if "'unsafe-eval'" in scripts:
                weak.append("'unsafe-eval'")
            if "*" in scripts:
                weak.append("wildcard script source")
        if weak:
            report.add(cat, "Content-Security-Policy", "WARN", "Weak: " + ", ".join(weak),
                       "Restrict script sources; use nonces or hashes.", "medium")
        else:
            report.add(cat, "Content-Security-Policy", "PASS", "Policy present.")

    xfo = (res.header("X-Frame-Options") or "").strip().upper()
    if xfo in ("DENY", "SAMEORIGIN") or "frame-ancestors" in directives:
        report.add(cat, "Clickjacking protection", "PASS", "Framing is restricted.")
    else:
        report.add(cat, "Clickjacking protection", "FAIL", "Page can be framed by other sites.",
                   "Add X-Frame-Options: SAMEORIGIN or CSP frame-ancestors 'self'.", "medium")

    if (res.header("X-Content-Type-Options") or "").strip().lower() == "nosniff":
        report.add(cat, "X-Content-Type-Options", "PASS", "nosniff")
    else:
        report.add(cat, "X-Content-Type-Options", "FAIL", "nosniff is not set.",
                   "X-Content-Type-Options: nosniff", "low")

    referrer = res.header("Referrer-Policy")
    if referrer and "unsafe-url" not in referrer.lower():
        report.add(cat, "Referrer-Policy", "PASS", referrer)
    else:
        report.add(cat, "Referrer-Policy", "WARN", referrer or "Header missing.",
                   "Referrer-Policy: strict-origin-when-cross-origin", "low")

    if res.header("Permissions-Policy"):
        report.add(cat, "Permissions-Policy", "PASS", "Header present.")
    else:
        report.add(cat, "Permissions-Policy", "WARN", "Header missing.",
                   "Permissions-Policy: camera=(), microphone=(), geolocation=()", "low")

    leaks = []
    server = res.header("Server")
    if server and re.search(r"\d+\.\d+", server):
        leaks.append("Server: " + server)
    for name in ("X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version"):
        if res.header(name):
            leaks.append(name + ": " + res.header(name))
    if leaks:
        report.add(cat, "Information disclosure", "WARN", "; ".join(leaks),
                   "Hide software names and versions in the server configuration.", "low")
    else:
        report.add(cat, "Information disclosure", "PASS", "No version details in headers.")


def check_cookies(report, res):
    cookies = res.all("Set-Cookie")
    if not cookies:
        report.add("Cookies", "Cookie flags", "INFO", "No cookies set on this page.")
        return
    for raw in cookies:
        pieces = raw.split(";")
        name = pieces[0].split("=", 1)[0].strip()
        flags = {p.split("=", 1)[0].strip().lower() for p in pieces[1:]}
        missing = [label for label in ("Secure", "HttpOnly", "SameSite")
                   if label.lower() not in flags]
        if missing:
            report.add("Cookies", "Cookie " + clean(name, 40), "WARN",
                       "Missing: " + ", ".join(missing),
                       "Set Secure; HttpOnly; SameSite=Lax on session cookies.",
                       "medium" if "Secure" in missing or "HttpOnly" in missing else "low")
        else:
            report.add("Cookies", "Cookie " + clean(name, 40), "PASS", "All flags set.")


def check_cors(report, url, timeout):
    probe = "https://webshield-test.invalid"
    res = request(url, headers={"Origin": probe}, timeout=timeout)
    allowed = res.header("Access-Control-Allow-Origin")
    creds = (res.header("Access-Control-Allow-Credentials") or "").lower() == "true"
    if allowed == probe:
        report.add("CORS", "Cross-origin policy", "FAIL" if creds else "WARN",
                   "Server reflects any Origin" + (" and allows credentials." if creds else "."),
                   "Allow only a fixed list of trusted origins.", "high" if creds else "medium")
    elif allowed == "*":
        report.add("CORS", "Cross-origin policy", "INFO",
                   "Allows all origins (fine only for fully public data).")
    else:
        report.add("CORS", "Cross-origin policy", "PASS", "Unknown origins are not allowed.")


def check_methods(report, url, timeout):
    res = request(url, method="OPTIONS", timeout=timeout)
    allow = res.header("Allow") or ""
    risky = sorted({m.strip().upper() for m in allow.split(",")}
                   & {"TRACE", "TRACK", "PUT", "DELETE", "CONNECT"})
    if risky:
        report.add("Server", "HTTP methods", "WARN", "Advertised: " + ", ".join(risky),
                   "Disable methods the application does not need.", "medium")
    else:
        report.add("Server", "HTTP methods", "PASS", "No risky methods advertised.")


def check_exposed_files(report, url, timeout, delay):
    """Look for a few files that should never be public. Contents are not saved."""
    parts = urlsplit(url)
    base = parts.scheme + "://" + parts.netloc
    tests = [
        ("/.git/HEAD", r"\A(ref: refs/|[0-9a-f]{40}\s*\Z)", "critical"),
        ("/.env", r"(?m)\A(?![\s\S]*<html)[\s\S]*^[A-Z][A-Z0-9_]+=", "critical"),
        ("/wp-config.php.bak", r"DB_PASSWORD", "critical"),
        ("/phpinfo.php", r"<title>(PHP [\d.]+ - )?phpinfo\(\)", "high"),
        ("/server-status", r"Apache Server Status", "high"),
    ]
    exposed = 0
    errors = 0
    for path, signature, severity in tests:
        time.sleep(delay)
        try:
            res = request(base + path, timeout=timeout)
        except (OSError, http.client.HTTPException):
            errors += 1
            continue
        if res.status == 200 and re.search(signature, res.body):
            exposed += 1
            report.add("Exposure", path, "FAIL", "This file is publicly readable.",
                       "Remove it or block access, then change any secrets it contained.",
                       severity)
    if errors:
        report.add("Exposure", "Sensitive files", "INFO",
                   "%d of %d paths could not be checked." % (errors, len(tests)))
    elif not exposed:
        report.add("Exposure", "Sensitive files", "PASS",
                   "None of %d common sensitive files are exposed." % len(tests))

    time.sleep(delay)
    res = request(base + "/.well-known/security.txt", timeout=timeout)
    if res.status == 200 and "contact:" in res.body.lower():
        report.add("Best practice", "security.txt", "PASS", "Present.")
    else:
        report.add("Best practice", "security.txt", "INFO",
                   "Not found. Consider adding /.well-known/security.txt.")


def check_content(report, res):
    if urlsplit(res.url).scheme != "https":
        if re.search(r"<input[^>]+type\s*=\s*[\"']?password", res.body, re.I):
            report.add("Content", "Password form", "FAIL", "Password field on an HTTP page.",
                       "Serve login pages over HTTPS only.", "critical")
        return
    mixed = re.findall(
        r"<(?:script|img|iframe|audio|video|source)\b[^>]*?\ssrc\s*=\s*[\"']http://"
        r"|<form\b[^>]*?\saction\s*=\s*[\"']http://", res.body, re.I)
    if mixed:
        report.add("Content", "Mixed content", "FAIL",
                   "%d insecure http:// resource(s) or form(s)." % len(mixed),
                   "Load all resources and submit all forms over HTTPS.", "medium")
    else:
        report.add("Content", "Mixed content", "PASS", "None found on this page.")


def scan(url, timeout=10, delay=0.3, files=True):
    page, offsite = fetch_page(url, timeout)  # raises if the site is unreachable
    final = page.url
    report = Report(final)
    if offsite:
        report.add("Server", "External redirect", "INFO",
                   "Redirects to %s (not followed). Scan that host separately "
                   "if you are authorised." % offsite)

    steps = [
        ("HTTPS", lambda: check_https(report, final, timeout)),
        ("TLS", lambda: check_tls(report, final, timeout)),
        ("Security headers", lambda: check_headers(report, page)),
        ("Cookies", lambda: check_cookies(report, page)),
        ("CORS", lambda: check_cors(report, final, timeout)),
        ("HTTP methods", lambda: check_methods(report, final, timeout)),
        ("Page content", lambda: check_content(report, page)),
    ]
    if files:
        steps.append(("Exposed files", lambda: check_exposed_files(report, final, timeout, delay)))

    for number, (title, step) in enumerate(steps, 1):
        print("  [%d/%d] Checking %s..." % (number, len(steps), title))
        try:
            step()
        except (OSError, ValueError, http.client.HTTPException) as exc:
            report.add("Scanner", title, "INFO", "Check could not complete: %s" % exc)
        time.sleep(delay)
    return report


def print_report(report):
    print("\n" + "=" * 70)
    print("  Target : " + clean(report.target))
    print("  Time   : " + report.started.strftime("%Y-%m-%d %H:%M UTC"))
    print("=" * 70)
    category = None
    for f in report.findings:
        if f["category"] != category:
            category = f["category"]
            print("\n  --- %s ---" % category)
        label, code, _ = STATUS[f["status"]]
        print("  [%s] %s: %s" % (colour(label, code), f["check"], f["detail"]))
        if f["fix"]:
            print("         Fix (%s): %s" % (f["severity"], f["fix"]))
    counts = {s: sum(f["status"] == s for f in report.findings) for s in STATUS}
    print("\n" + "=" * 70)
    print("  SCORE: %d/100   GRADE: %s" % (report.score(), report.grade()))
    print("  " + "   ".join("%s: %d" % (k, v) for k, v in counts.items()))
    print("=" * 70)


def save_json(report, path):
    data = {
        "tool": "WebShield Pro " + VERSION, "author": AUTHOR,
        "target": report.target, "time": report.started.isoformat(),
        "score": report.score(), "grade": report.grade(), "findings": report.findings,
    }
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(data, handle, indent=2)


def save_html(report, path):
    esc = html.escape
    rows = "".join(
        "<tr><td style='color:%s'><b>%s</b></td><td>%s</td><td>%s</td>"
        "<td>%s</td><td>%s</td></tr>"
        % (STATUS[f["status"]][2], f["status"], esc(f["category"]), esc(f["check"]),
           esc(f["detail"]), esc(f["fix"]))
        for f in report.findings)
    page = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>WebShield Pro Report</title>
<style>
body{background:#0b0f14;color:#d6e2ea;font-family:Consolas,monospace;margin:24px}
h1{color:#3ddc84}pre{color:#3ddc84;line-height:1.1}
table{border-collapse:collapse;width:100%%}
td,th{border:1px solid #243241;padding:8px;text-align:left;vertical-align:top;
word-break:break-word}th{background:#131b24}
</style></head><body>
<pre>%s</pre><h1>WebShield Pro - Security Report</h1>
<p>Target: %s<br>Date: %s<br><b>Score: %d/100 &nbsp; Grade: %s</b></p>
<table><tr><th>Status</th><th>Category</th><th>Check</th><th>Detail</th><th>Fix</th></tr>
%s</table><p>Coded by %s</p></body></html>""" % (
        esc(BANNER), esc(report.target), report.started.strftime("%Y-%m-%d %H:%M UTC"),
        report.score(), report.grade(), rows, esc(AUTHOR))
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(page)


def normalise(target):
    target = target.strip()
    if "://" not in target:
        target = "https://" + target
    parts = urlsplit(target)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("Enter a valid website, e.g. example.com")
    if parts.username or parts.password:
        raise ValueError("Do not put a username or password in the URL.")
    parts.port  # raises ValueError for an invalid port
    return target


def main():
    global USE_COLOR
    parser = argparse.ArgumentParser(description="WebShield Pro - website security configuration checker")
    parser.add_argument("url", nargs="?", help="website to check, e.g. example.com")
    parser.add_argument("--html", metavar="FILE", help="save an HTML report")
    parser.add_argument("--json", metavar="FILE", help="save a JSON report")
    parser.add_argument("--timeout", type=float, default=10, help="seconds per request")
    parser.add_argument("--no-files", action="store_true", help="skip the exposed-file checks")
    parser.add_argument("--no-color", action="store_true", help="plain text output")
    parser.add_argument("--yes", action="store_true", help="confirm you are authorised to scan")
    args = parser.parse_args()

    if hasattr(sys.stdout, "reconfigure"):  # so the banner prints on Windows
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    if os.name == "nt":
        os.system("")  # enable ANSI colours
    USE_COLOR = sys.stdout.isatty() and not args.no_color

    print(colour(BANNER, "\033[92m"))
    print(colour("  WebShield Pro v%s - Website Security Configuration Checker" % VERSION, "\033[96m"))
    print(colour("  Coded by " + AUTHOR, "\033[93m"))
    print("  Defensive use only: scan sites you own or have permission to test.\n")

    try:
        interactive = args.url is None
        url = normalise(args.url or input("  Enter website (e.g. example.com): "))
        if not args.yes:
            answer = input("  Do you own this site or have permission to test it? (yes/no): ")
            if answer.strip().lower() not in ("yes", "y"):
                print("  Scan cancelled.")
                return 1
        print()
        report = scan(url, timeout=args.timeout, files=not args.no_files)
        print_report(report)

        if interactive and not args.html:
            if input("\n  Save HTML report? (yes/no): ").strip().lower() in ("yes", "y"):
                args.html = "webshield_report.html"
        if args.html:
            save_html(report, args.html)
            print("  HTML report saved: " + args.html)
        if args.json:
            save_json(report, args.json)
            print("  JSON report saved: " + args.json)
    except (KeyboardInterrupt, EOFError):
        print("\n  Stopped by user.")
        return 1
    except ValueError as exc:
        print("  Error: %s" % clean(exc))
        return 2
    except (OSError, http.client.HTTPException) as exc:
        print("  Error: could not complete (%s)" % clean(exc))
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
