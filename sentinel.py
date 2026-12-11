#!/usr/bin/env python3
import argparse
import ipaddress
import json
import re
import socket
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

R = "\033[0m"
MAUVE = "\033[38;2;203;166;247m"
BLUE = "\033[38;2;137;180;250m"
GREEN = "\033[38;2;166;227;161m"
RED = "\033[38;2;243;139;168m"
YELLOW = "\033[38;2;249;226;175m"
DIM = "\033[38;2;147;153;178m"

UA = "SentinelWeb-Auditor/2.0 (Defensive Security Scanner)"

class Finding:
    def __init__(self, severity: str, category: str, title: str, detail: str, fix: str):
        self.severity = severity  # CRITICAL, HIGH, MEDIUM, LOW
        self.category = category  # THREAT atau VULN
        self.title = title
        self.detail = detail
        self.fix = fix

def banner():
    print(f"{MAUVE}=============================================================={R}")
    print(f"{BLUE}  SENTINEL-WEB // URL Threat Intel & Vulnerability Auditor{R}")
    print(f"{MAUVE}=============================================================={R}")

def normalize_url(raw: str) -> str:
    raw = raw.strip()
    if not re.match(r"^https?://", raw, re.IGNORECASE):
        raw = "https://" + raw
    return raw

def analyze_url_heuristics(url: str, findings: list):
    parsed = urllib.parse.urlparse(url)
    host = parsed.hostname or ""
    netloc = parsed.netloc

    if parsed.scheme != "https":
        findings.append(Finding(
            "HIGH", "THREAT", "Protokol Tidak Terenkripsi (HTTP)",
            f"URL menggunakan {parsed.scheme}:// — seluruh lalu lintas rentan penyadapan MITM.",
            "Paksa redirect 301 ke HTTPS dan aktifkan HSTS di server web."
        ))

    if "@" in netloc:
        findings.append(Finding(
            "CRITICAL", "THREAT", "Teknik Manipulasi Kredensial '@' pada URL",
            f"Netloc '{netloc}' mengandung karakter '@'. Browser akan mengabaikan teks sebelum '@' dan mengarahkan ke host sebenarnya.",
            "Blokir URL ini; pola ini merupakan indikator kuat serangan phishing."
        ))

    if "xn--" in host.lower():
        findings.append(Finding(
            "CRITICAL", "THREAT", "Indikasi Serangan IDN Homograph (Punycode)",
            f"Domain '{host}' memakai encoding Punycode (xn--) yang sering dipakai meniru merek resmi dengan karakter Unicode mirip.",
            "Verifikasi kepemilikan domain asli sebelum memasukkan kredensial apa pun."
        ))

    try:
        ipaddress.ip_address(host)
        findings.append(Finding(
            "HIGH", "THREAT", "Host Menggunakan Alamat IP Mentah",
            f"URL mengarah langsung ke IP ({host}) tanpa nama domain terverifikasi.",
            "Waspadai tautan ini; infrastruktur phishing/C2 sering memakai IP langsung."
        ))
    except ValueError:
        if host.count(".") >= 4:
            findings.append(Finding(
                "MEDIUM", "THREAT", "Subdomain Berlapis Berlebihan",
                f"Domain '{host}' memiliki {host.count('.')} tingkat subdomain (pola umum penyamaran domain phishing).",
                "Periksa domain akar (registrable domain) di bagian paling kanan."
            ))

def fetch_target(url: str, findings: list):
    ctx = ssl.create_default_context()
    redirect_chain = []

    class RedirectTracker(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            redirect_chain.append((code, newurl))
            return super().redirect_request(req, fp, code, msg, headers, newurl)

    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ctx),
        RedirectTracker()
    )
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    try:
        with opener.open(req, timeout=8) as resp:
            final_url = resp.geturl()
            status = resp.status
            raw_headers = list(resp.headers.items())
            body = resp.read(262144).decode("utf-8", errors="ignore")
            orig_host = urllib.parse.urlparse(url).hostname
            final_host = urllib.parse.urlparse(final_url).hostname
            if orig_host and final_host and orig_host != final_host and not (final_host.endswith("." + orig_host) or orig_host.endswith("." + final_host)):
                findings.append(Finding(
                    "MEDIUM", "THREAT", "Redirect Lintas Domain Terdeteksi",
                    f"URL dialihkan dari '{orig_host}' ke domain berbeda '{final_host}' ({len(redirect_chain)} hop).",
                    "Pastikan domain tujuan akhir adalah entitas resmi yang diharapkan."
                ))
            return status, final_url, raw_headers, body
    except ssl.SSLCertVerificationError as e:
        findings.append(Finding(
            "CRITICAL", "THREAT", "Sertifikat SSL/TLS Tidak Valid atau Self-Signed",
            f"Validasi TLS gagal: {e}",
            "Pasang sertifikat X.509 valid (Let's Encrypt / CA tepercaya) dan perbaiki rantai intermediate CA."
        ))
    except Exception as e:
        print(f"{RED}[ERROR] Gagal terhubung ke target: {e}{R}")
    return None, url, [], ""

def audit_tls(host: str, findings: list):
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, 443), timeout=5) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                proto = ssock.version()
                cert = ssock.getpeercert()
                not_after = cert.get("notAfter", "")
                exp_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                days = (exp_dt - datetime.now(timezone.utc)).days
                if proto in ("TLSv1", "TLSv1.1"):
                    findings.append(Finding(
                        "HIGH", "VULN", f"Protokol TLS Usang Aktif ({proto})",
                        "Protokol TLS < 1.2 rentan terhadap serangan downgrade dan kelemahan kriptografi.",
                        "Setel 'ssl_protocols TLSv1.2 TLSv1.3;' di Nginx atau 'SSLProtocol -all +TLSv1.2 +TLSv1.3' di Apache."
                    ))
                if days < 14:
                    findings.append(Finding(
                        "HIGH", "VULN", f"Sertifikat TLS Hampir Kedaluwarsa ({days} hari)",
                        f"Sertifikat berakhir pada {not_after}.",
                        "Otomatiskan pembaruan sertifikat menggunakan certbot renew --quiet."
                    ))
                return proto, ssock.cipher()[0], days
    except Exception:
        return None, None, None

def audit_headers_and_cookies(raw_headers: list, final_url: str, findings: list):
    headers = {k.lower(): v for k, v in raw_headers}

    checks = [
        ("strict-transport-security", "HIGH", "Header HSTS (Strict-Transport-Security) Hilang",
         "Browser masih mengizinkan downgrade koneksi ke HTTP pada kunjungan awal (SSL Stripping).",
         "Tambahkan header: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload"),
        ("content-security-policy", "HIGH", "Content-Security-Policy (CSP) Tidak Dikonfigurasi",
         "Aplikasi tidak membatasi sumber eksekusi skrip sehingga rentan terhadap eksploitasi XSS.",
         "Tambahkan header: Content-Security-Policy: default-src 'self'; object-src 'none'; base-uri 'self';"),
        ("x-frame-options", "MEDIUM", "Proteksi Anti-Clickjacking (X-Frame-Options) Hilang",
         "Halaman dapat disematkan ke dalam <iframe> situs berbahaya untuk serangan clickjacking.",
         "Tambahkan header: X-Frame-Options: DENY (atau frame-ancestors 'none' pada CSP)."),
        ("x-content-type-options", "LOW", "Header X-Content-Type-Options Hilang",
         "Browser dapat melakukan MIME-sniffing dan mengeksekusi berkas unggahan sebagai JavaScript.",
         "Tambahkan header: X-Content-Type-Options: nosniff"),
        ("referrer-policy", "LOW", "Referrer-Policy Tidak Ditetapkan",
         "Parameter sensitif pada URL berpotensi bocor melalui header Referer saat pengguna mengeklik tautan luar.",
         "Tambahkan header: Referrer-Policy: strict-origin-when-cross-origin")
    ]

    for h_name, sev, title, detail, fix in checks:
        if h_name not in headers:
            findings.append(Finding(sev, "VULN", title, detail, fix))

    for server_hdr in ("server", "x-powered-by"):
        if server_hdr in headers and re.search(r"\d+\.\d+", headers[server_hdr]):
            findings.append(Finding(
                "LOW", "VULN", f"Kebocoran Versi Perangkat Lunak ({server_hdr}: {headers[server_hdr]})",
                "Mengungkap nomor versi server memudahkan penyerang mencocokkan eksploit CVE spesifik.",
                "Matikan eksposur versi: 'server_tokens off;' (Nginx) atau 'ServerTokens Prod' & 'expose_php = Off'."
            ))

    cookies = [v for k, v in raw_headers if k.lower() == "set-cookie"]
    for c in cookies:
        c_name = c.split("=")[0].strip()
        c_low = c.lower()
        missing_flags = []
        if final_url.startswith("https://") and "secure" not in c_low:
            missing_flags.append("Secure")
        if "httponly" not in c_low:
            missing_flags.append("HttpOnly")
        if "samesite" not in c_low:
            missing_flags.append("SameSite")
        if missing_flags:
            findings.append(Finding(
                ("HIGH" if re.search(r"(sess|auth|token|jwt|sid|login)", c_name, re.I) else "LOW"), "VULN", f"Atribut Keamanan Cookie Lemah ({c_name})",
                f"Cookie '{c_name}' kehilangan flag {', '.join(missing_flags)} (berisiko pencurian sesi via XSS/CSRF).",
                f"Setel atribut lengkap pada cookie '{c_name}': Secure; HttpOnly; SameSite=Lax"
            ))

def audit_cors(url: str, findings: list):
    evil_origin = "https://untrusted-auditor.example"
    req = urllib.request.Request(url, method="GET", headers={"User-Agent": UA, "Origin": evil_origin})
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            acao = resp.headers.get("Access-Control-Allow-Origin", "")
            acac = resp.headers.get("Access-Control-Allow-Credentials", "").lower()
            if acao == evil_origin and acac == "true":
                findings.append(Finding(
                    "CRITICAL", "VULN", "CORS Origin Reflection dengan Credentials Aktif",
                    "Server memantulkan Origin sembarang disertai Access-Control-Allow-Credentials: true (pembacaan data akun lintas situs).",
                    "Ganti wildcard/reflection dengan whitelist domain tepercaya secara eksplisit."
                ))
            elif acao == "*":
                findings.append(Finding(
                    "LOW", "VULN", "CORS Wildcard Terbuka (Access-Control-Allow-Origin: *)",
                    "Endpoint mengizinkan pembacaan respons dari seluruh domain publik.",
                    "Batasi Access-Control-Allow-Origin hanya untuk origin frontend resmi jika endpoint bukan API publik."
                ))
    except Exception:
        pass

def audit_html_and_exposure(final_url: str, body: str, findings: list):
    parsed = urllib.parse.urlparse(final_url)
    base = f"{parsed.scheme}://{parsed.netloc}"
    host = parsed.hostname or ""

    if re.search(r'<input[^>]+type=["\']password["\']', body, re.IGNORECASE) and not final_url.startswith("https://"):
        findings.append(Finding(
            "CRITICAL", "THREAT", "Formulir Login/Password pada Halaman Non-HTTPS",
            "Halaman meminta kata sandi tanpa enkripsi TLS.",
            "Jangan pernah memasukkan kredensial; pindahkan form autentikasi ke HTTPS."
        ))

    for match in re.finditer(r'<form[^>]+action=["\'](https?://[^"\']+)["\']', body, re.IGNORECASE):
        action_host = urllib.parse.urlparse(match.group(1)).hostname
        if action_host and action_host != host:
            findings.append(Finding(
                "HIGH", "THREAT", "Form Mengirim Data ke Domain Eksternal",
                f"Formulir pada halaman mengirimkan input ke domain luar: '{action_host}'.",
                "Verifikasi apakah integrasi pihak ketiga tersebut sah atau merupakan skrip pencuri data."
            ))

    if re.search(r'(eval\(\s*atob\(|document\.write\(\s*unescape\(|fromCharCode\([0-9,\s]{40,}\))', body, re.IGNORECASE):
        findings.append(Finding(
            "HIGH", "THREAT", "Pola JavaScript Terobfuskasi Terdeteksi",
            "Ditemukan fungsi dekoding dinamis (eval/atob/unescape) yang sering dipakai menyembunyikan payload berbahaya.",
            "Audit seluruh berkas JS pihak ketiga dan terapkan Subresource Integrity (SRI)."
        ))

    if re.search(r'<iframe[^>]+(width=["\']0["\']|height=["\']0["\']|display\s*:\s*none)', body, re.IGNORECASE):
        findings.append(Finding(
            "HIGH", "THREAT", "Hidden Zero-Pixel Iframe Terdeteksi",
            "Halaman menyisipkan iframe tersembunyi (umum dipakai untuk drive-by download atau pelacakan ilegal).",
            "Hapus elemen iframe tersembunyi dan periksa integritas template HTML."
        ))

    probes = [
        ("/.git/HEAD", r"^ref:\s+refs/", "CRITICAL", "Direktori .git Terekspos ke Publik",
         "Kode sumber dan riwayat commit repositori dapat diunduh penuh oleh penyerang.",
         "Blokir akses dotfile di Nginx: 'location ~ /\\. { deny all; return 404; }'"),
        ("/.env", r"^(APP_KEY|DB_PASSWORD|AWS_SECRET|SECRET_KEY)=", "CRITICAL", "Berkas Konfigurasi .env Terekspos",
         "Kredensial database dan kunci rahasia aplikasi terbaca secara publik.",
         "Pindahkan .env ke luar webroot dan blokir akses ke berkas berawalan titik.")
    ]
    for path, sig, sev, title, detail, fix in probes:
        try:
            req = urllib.request.Request(base + path, headers={"User-Agent": UA})
            with urllib.request.urlopen(req, timeout=4) as resp:
                sample = resp.read(512).decode("utf-8", errors="ignore").strip()
                if resp.status == 200 and re.search(sig, sample, re.MULTILINE):
                    findings.append(Finding(sev, "VULN", title, detail, fix))
        except Exception:
            pass

def audit_dns_email(host: str, findings: list):
    parts = host.split(".")
    if len(parts) < 2:
        return
    cc_slds = {"ac.id","co.id","go.id","or.id","sch.id","web.id","my.id","co.uk","org.uk","ac.uk","com.au","co.jp","com.sg","com.my"}
    root_domain = ".".join(parts[-3:]) if len(parts) >= 3 and ".".join(parts[-2:]).lower() in cc_slds else ".".join(parts[-2:])
    try:
        ipaddress.ip_address(host)
        return
    except ValueError:
        pass

    def doh_txt(name: str) -> list:
        q_url = f"https://dns.google/resolve?name={urllib.parse.quote(name)}&type=TXT"
        req = urllib.request.Request(q_url, headers={"User-Agent": UA})
        with urllib.request.urlopen(req, timeout=5) as resp:
            data = json.loads(resp.read().decode())
            return [a.get("data", "").strip('"') for a in data.get("Answer", [])]

    try:
        root_txt = doh_txt(root_domain)
        if not any("v=spf1" in t.lower() for t in root_txt):
            findings.append(Finding(
                "LOW", "VULN", f"DNS SPF Record Tidak Ditemukan ({root_domain})",
                "Domain rentan dipalsukan sebagai pengirim email phishing (email spoofing).",
                f"Tambahkan DNS TXT pada {root_domain}: 'v=spf1 -all' (jika tidak mengirim email)."
            ))
        dmarc_txt = doh_txt(f"_dmarc.{root_domain}")
        if not any("v=dmarc1" in t.lower() for t in dmarc_txt):
            findings.append(Finding(
                "LOW", "VULN", f"Kebijakan DMARC Tidak Aktif (_dmarc.{root_domain})",
                "Server penerima email tidak memiliki instruksi penolakan terhadap email palsu mengatasnamakan domain ini.",
                f"Tambahkan DNS TXT pada _dmarc.{root_domain}: 'v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s'"
            ))
    except Exception:
        pass

def render_report(raw_url: str, final_url: str, status: int, tls_info: tuple, findings: list):
    weights = {"CRITICAL": 35, "HIGH": 20, "MEDIUM": 10, "LOW": 5}
    threat_score = min(100, sum(weights[f.severity] for f in findings if f.category == "THREAT"))
    vuln_penalty = min(100, sum(weights[f.severity] for f in findings if f.category == "VULN"))
    hardening_score = max(0, 100 - vuln_penalty)

    verdict_color = GREEN if threat_score < 20 else (YELLOW if threat_score < 50 else RED)
    verdict_text = "AMAN / MINIM INDIKASI BERBAHAYA" if threat_score < 20 else (
        "MENCURIGAKAN — PERLU VERIFIKASI" if threat_score < 50 else "BERBAHAYA / RISIKO TINGGI"
    )

    print(f"\n{BLUE}Target Input {R}: {raw_url}")
    print(f"{BLUE}Final URL    {R}: {final_url} (HTTP {status or 'N/A'})")
    if tls_info[0]:
        print(f"{BLUE}TLS Cipher   {R}: {tls_info[0]} | {tls_info[1]} (Sisa masa berlaku: {tls_info[2]} hari)")
    print(f"{BLUE}Status Tautan{R}: {verdict_color}{verdict_text}{R} (Threat Index: {threat_score}/100)")
    print(f"{BLUE}Skor Pertahanan Web{R}: {GREEN if hardening_score >= 80 else YELLOW}{hardening_score}/100{R}")

    if not findings:
        print(f"\n{GREEN}[+] Tidak ditemukan indikator ancaman maupun celah konfigurasi dasar.{R}")
        return

    print(f"\n{MAUVE}=== RINCIAN TEMUAN & REKOMENDASI PERBAIKAN ({len(findings)}) ==={R}")
    sev_colors = {"CRITICAL": RED, "HIGH": RED, "MEDIUM": YELLOW, "LOW": BLUE}
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}

    for idx, f in enumerate(sorted(findings, key=lambda x: order[x.severity]), 1):
        sc = sev_colors[f.severity]
        print(f"\n{sc}[{idx}] [{f.severity}] [{f.category}] {f.title}{R}")
        print(f"    {DIM}Analisis :{R} {f.detail}")
        print(f"    {GREEN}Perbaikan:{R} {f.fix}")

import os
sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))
import scanner_ext

def audit_one(raw_url: str) -> dict:
    url = normalize_url(raw_url)
    findings = []
    analyze_url_heuristics(url, findings)
    status, final_url, raw_headers, body = fetch_target(url, findings)
    final_host = urllib.parse.urlparse(final_url).hostname or ""
    waf = scanner_ext.detect_waf_cdn(raw_headers) if raw_headers else ["Tidak Terdeteksi"]
    tls_info = audit_tls(final_host, findings) if final_url.startswith("https://") else (None, None, None)
    sec_txt = False
    if raw_headers:
        audit_headers_and_cookies(raw_headers, final_url, findings)
        audit_cors(final_url, findings)
        audit_html_and_exposure(final_url, body, findings)
        sec_txt = scanner_ext.audit_surface(final_url, findings, Finding)
    if final_host:
        audit_dns_email(final_host, findings)
    return {"url": url, "final_url": final_url, "status": status, "waf": waf, "sec_txt": sec_txt, "tls": tls_info, "findings": findings}

def main():
    parser = argparse.ArgumentParser(description="Sentinel-Web v1.2.0: URL Threat & Web Security Auditor")
    parser.add_argument("urls", nargs="*", help="Satu atau beberapa URL website target")
    parser.add_argument("-f", "--file", help="Berkas .txt daftar URL (satu per baris)")
    parser.add_argument("-w", "--workers", type=int, default=5, help="Jumlah worker paralel (default: 5)")
    parser.add_argument("--json", action="store_true", help="Output format JSON")
    args = parser.parse_args()
    targets = list(args.urls)
    if args.file:
        targets.extend(scanner_ext.load_targets(args.file))
    if not targets:
        parser.error("Masukkan minimal satu URL target atau gunakan -f <file_daftar_url.txt>.")
    results = scanner_ext.run_batch(audit_one, targets, args.workers) if len(targets) > 1 else [audit_one(targets[0])]
    if args.json:
        out = [{"target": r["url"], "final_url": r["final_url"], "status": r["status"], "waf_cdn": r["waf"], "security_txt": r["sec_txt"], "findings": [vars(f) for f in r["findings"]]} for r in results]
        print(json.dumps(out[0] if len(out) == 1 and not args.file else out, indent=2))
        return
    banner()
    for i, r in enumerate(results):
        if i > 0:
            print(f"\n{DIM}{"-" * 62}{R}")
        print(f"{BLUE}Edge/WAF/CDN {R}: {", ".join(r["waf"])} | security.txt: {"Ada" if r["sec_txt"] else "Tidak Ada"}")
        render_report(r["url"], r["final_url"], r["status"], r["tls"], r["findings"])

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print(f"\n{RED}[ABORTED] Pemindaian dihentikan.{R}")
        sys.exit(130)
