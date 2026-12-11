# sentinel-web

![Python](https://img.shields.io/badge/Python-3.9%2B-blue) ![Dependencies](https://img.shields.io/badge/Dependencies-Zero-brightgreen) ![License](https://img.shields.io/badge/License-MIT-purple)

Zero-dependency **URL Threat Intelligence** and **Defensive Web Vulnerability Auditor** CLI built for Termux and Linux workstations.

## Capabilities

- **Phishing & Malware Heuristics:** Detects IDN Punycode homographs (`xn--`), `@` URL credential masking, raw IP hosts, cross-domain redirects, hidden zero-pixel iframes, and obfuscated JavaScript (`eval`/`atob`).
- **Web Hardening Audit:** Audits TLS/X.509 cipher & expiration, HSTS, CSP, X-Frame-Options, cookie security flags (`Secure`, `HttpOnly`, `SameSite`), CORS origin reflection, exposed `/.git/HEAD` & `/.env`, and DNS SPF/DMARC records.
- **Actionable Remediation:** Outputs exact Nginx/Apache/DNS configuration fixes for every detected vulnerability.

## Installation

    git clone https://github.com/kristianorusli/sentinel-web.git
    cd sentinel-web
    chmod +x sentinel.py

## Usage

    # Standard security audit report
    python3 sentinel.py https://example.com

    # Structured JSON output for pipelines
    python3 sentinel.py https://example.com --json
