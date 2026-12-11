import concurrent.futures
import os
import urllib.parse
import urllib.request

UA = "SentinelWeb-Auditor/1.2.0 (Defensive Security Scanner)"

def detect_waf_cdn(raw_headers: list) -> list:
    h = {k.lower(): v.lower() for k, v in raw_headers}
    ck = " ".join(v.lower() for k, v in raw_headers if k.lower() == "set-cookie")
    srv, via = h.get("server", ""), h.get("via", "")
    found = []
    if "cf-ray" in h or "cloudflare" in srv: found.append("Cloudflare")
    if "x-amz-cf-id" in h or "cloudfront" in via: found.append("AWS CloudFront")
    if "x-akamai-transformed" in h or "akamai" in srv: found.append("Akamai")
    if "x-fastly-request-id" in h or "fastly" in via: found.append("Fastly")
    if "x-iinfo" in h or "incap_ses" in ck: found.append("Imperva")
    if "x-sucuri-id" in h or "sucuri" in srv: found.append("Sucuri WAF")
    if "x-vercel-id" in h or "vercel" in srv: found.append("Vercel Edge")
    if "x-nf-request-id" in h or "netlify" in srv: found.append("Netlify Edge")
    return found if found else ["Direct Origin / Tanpa WAF/CDN"]

def audit_surface(final_url: str, findings: list, finding_cls) -> bool:
    parsed = urllib.parse.urlparse(final_url)
    base = f"{parsed.scheme}://{parsed.netloc}"
    try:
        req = urllib.request.Request(final_url, method="OPTIONS", headers={"User-Agent": UA})
        with urllib.request.urlopen(req, timeout=4) as r:
            allow = r.headers.get("Allow", "").upper()
            if "TRACE" in allow or "TRACK" in allow:
                findings.append(finding_cls(
                    "MEDIUM", "VULN", "Metode HTTP TRACE/TRACK Aktif",
                    f"Header Allow mengizinkan metode diagnostik berbahaya ({allow}).",
                    "Nonaktifkan TRACE: 'TraceEnable off' (Apache) atau blokir via limit_except di Nginx."
                ))
    except Exception:
        pass
    sec_txt = False
    try:
        req = urllib.request.Request(base + "/.well-known/security.txt", headers={"User-Agent": UA})
        with urllib.request.urlopen(req, timeout=3) as r:
            if r.status == 200 and "contact:" in r.read(512).decode("utf-8", "ignore").lower():
                sec_txt = True
    except Exception:
        pass
    return sec_txt

def load_targets(filepath: str) -> list:
    if not os.path.isfile(filepath):
        raise FileNotFoundError(f"Berkas tidak ditemukan: {filepath}")
    with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
        urls = [ln.strip() for ln in f if ln.strip() and not ln.strip().startswith("#")]
    if not urls:
        raise ValueError(f"Tidak ada URL valid di dalam {filepath}")
    return urls

def run_batch(worker_fn, urls: list, workers: int = 5) -> list:
    w = max(1, min(workers, 15))
    with concurrent.futures.ThreadPoolExecutor(max_workers=w) as pool:
        return list(pool.map(worker_fn, urls))
