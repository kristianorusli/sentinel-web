# sentinel-web

![Python](https://img.shields.io/badge/Python-3.9%2B-blue) ![Dependencies](https://img.shields.io/badge/Dependencies-Zero-brightgreen) ![License](https://img.shields.io/badge/License-MIT-purple)

Zero-dependency **URL Threat Intelligence** and **Defensive Web Vulnerability Auditor** CLI for Termux and Linux.

## Capabilities

- **WAF / CDN Edge Fingerprinting:** Identifies Cloudflare, AWS CloudFront, Akamai, Fastly, Imperva, Sucuri, F5 BIG-IP, Vercel, and Netlify reverse proxies.
- **Multi-Threaded Batch Auditing:** Scans URL lists concurrently (`-f targets.txt -w 5`) using standard library worker pools.
- **Phishing & Malware Heuristics:** Detects IDN Punycode homographs (`xn--`), `@` URL credential masking, raw IP hosts, cross-domain redirects, hidden zero-pixel iframes, and obfuscated JavaScript.
- **Web Hardening Audit:** Audits TLS/X.509 cipher & expiration, HSTS, CSP, X-Frame-Options, session-aware cookie flags, CORS reflection, HTTP `TRACE`/`TRACK`, `security.txt`, exposed `/.git/HEAD` & `/.env`, and DNS SPF/DMARC.

## Quick Install

    curl -fsSL https://raw.githubusercontent.com/kristianorusli/sentinel-web/main/install.sh | sh

## Usage

    sentinel https://example.com
    sentinel -f targets.txt -w 5
    sentinel https://example.com --json
