<div align="center">

```text
██╗    ██╗███████╗██████╗ ███████╗██╗  ██╗██╗███████╗██╗     ██████╗
██║    ██║██╔════╝██╔══██╗██╔════╝██║  ██║██║██╔════╝██║     ██╔══██╗
██║ █╗ ██║█████╗  ██████╔╝███████╗███████║██║█████╗  ██║     ██║  ██║
██║███╗██║██╔══╝  ██╔══██╗╚════██║██╔══██║██║██╔══╝  ██║     ██║  ██║
╚███╔███╔╝███████╗██████╔╝███████║██║  ██║██║███████╗███████╗██████╔╝
 ╚══╝╚══╝ ╚══════╝╚═════╝ ╚══════╝╚═╝  ╚═╝╚═╝╚══════╝╚══════╝╚═════╝
                            [ P R O ]
```

# 🕶️ WebShield Pro

**`> We do not break in. We check if you left the door open._`**

![Python](https://img.shields.io/badge/Python-3.8%2B-00ff41?style=for-the-badge&logo=python&logoColor=00ff41&labelColor=000000)
![Dependencies](https://img.shields.io/badge/Dependencies-ZERO-00ff41?style=for-the-badge&labelColor=000000)
![Mode](https://img.shields.io/badge/Mode-DEFENSIVE-00ff41?style=for-the-badge&labelColor=000000)
![Version](https://img.shields.io/badge/Version-1.0-00ff41?style=for-the-badge&labelColor=000000)

</div>

---

## 💀 `> ./whoami`

**WebShield Pro** is a website security configuration checker written in pure Python.
It sends a small number of ordinary requests, reads how your server answers, and tells you
what is weak and how to fix it.

```diff
+ No exploits
+ No brute force
+ No crawling
+ No third-party packages
- No excuses for missing security headers
```

---

## ⚠️ `> cat RULES_OF_ENGAGEMENT.txt`

> **Scan only websites you own, or have written permission to test.**
> The tool asks you to confirm this before every scan (`--yes` confirms it in advance).
> Unauthorised testing may be illegal where you live. You are responsible for how you use it.

---

## 🧠 `> ls ./modules`

| Module | What it checks |
|---|---|
| 🔐 **Transport** | HTTPS in use, HTTP to HTTPS redirect |
| 📜 **TLS** | Certificate trust, expiry, negotiated protocol |
| 🛡️ **Headers** | HSTS, CSP, clickjacking protection, `nosniff`, Referrer-Policy, Permissions-Policy, version leaks |
| 🍪 **Cookies** | `Secure`, `HttpOnly`, `SameSite` flags |
| 🌐 **CORS** | Reflected origins, credentials, wildcard |
| ⚙️ **Methods** | Advertised `TRACE`, `TRACK`, `PUT`, `DELETE`, `CONNECT` |
| 🧩 **Content** | Mixed content, password fields on HTTP pages |
| 📂 **Exposure** | `/.git/HEAD`, `/.env`, `/wp-config.php.bak`, `/phpinfo.php`, `/server-status` |
| 📮 **Best practice** | `/.well-known/security.txt` |

---

## ⚡ `> ./install.sh`

Nothing to install except Python 3.8+.

```bash
git clone https://github.com/YOUR-USERNAME/webshield-pro.git
cd webshield-pro
python webshield_pro.py
```

---

## 🎯 `> ./run --help`

```bash
# Interactive mode
python webshield_pro.py

# Scan a target
python webshield_pro.py example.com

# Save HTML and JSON reports
python webshield_pro.py https://example.com --html report.html --json report.json
```

| Option | Description |
|---|---|
| `url` | Website to check |
| `--html FILE` | Save an HTML report |
| `--json FILE` | Save a JSON report |
| `--timeout SECONDS` | Timeout per request (default: `10`) |
| `--no-files` | Skip the exposed-file and `security.txt` checks |
| `--no-color` | Plain text output |
| `--yes` | Confirm you are authorised to scan |

---

## 🖥️ `> tail -f output.log`

*Illustrative excerpt, not a real scan:*

```text
  --- Headers ---
  [FAIL] Content-Security-Policy: Header missing.
         Fix (high): Add a policy, e.g. default-src 'self'; ...
  [PASS] X-Content-Type-Options: nosniff
  [WARN] Permissions-Policy: Header missing.
         Fix (low): Permissions-Policy: camera=(), microphone=(), geolocation=()
```

---

## 📊 `> cat scoring.db`

Every scan starts at **100**. Each problem costs points.

| Severity | Penalty |
|---|---|
| 🔴 Critical | -30 |
| 🟠 High | -15 |
| 🟡 Medium | -8 |
| 🔵 Low | -3 |

| Score | 90-100 | 80-89 | 65-79 | 50-64 | 0-49 |
|---|---|---|---|---|---|
| **Grade** | **A** | **B** | **C** | **D** | **F** |

**Exit codes:** `0` scan completed · `1` cancelled or stopped · `2` error

---

## 🕳️ `> cat limitations.txt`

- It checks one page and a few fixed paths, not your whole application.
- It does not test for SQL injection, XSS or logic flaws.
- A grade **A** means the checked settings look good, not that the site is unhackable.

---

<div align="center">

## 👤 `> echo $AUTHOR`

**Cybersecurity Engineer Mr Sabaz Ali Khan**

```text
[ STAY ANONYMOUS ]  [ STAY ETHICAL ]  [ STAY SECURE ]
