"""
sync.py — серверная часть. Читает секреты H1_* и HI_* (оба префикса).
"""
import os, re, json, base64, random, socket, time, subprocess
import urllib3
from pathlib import Path
from urllib.parse import urlsplit
import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

urllib3.disable_warnings()

def _env(*names):
    for n in names:
        v = os.getenv(n)
        if v: return v
    return ""

VERIFY_TLS = _env("HI_VERIFY_TLS", "H1_VERIFY_TLS") == "1"
API_TOKEN  = _env("H1_API_TOKEN", "HI_API_TOKEN")
URLS_RAW   = _env("H1_API_URLS", "HI_API_URLS", "H1_API_URL", "HI_API_URL")
BOOTSTRAP  = _env("H1_BOOTSTRAP_DOMAIN", "HI_BOOTSTRAP_DOMAIN")
GH_REPO    = os.getenv("GH_REPO") or ""
CF_ACCOUNT = os.getenv("CF_ACCOUNT") or ""
CF_KV      = os.getenv("CF_KV") or ""
CF_TOKEN   = os.getenv("CF_TOKEN") or ""
GL_TOKEN   = os.getenv("GL_TOKEN") or ""
GL_REPO    = os.getenv("GL_REPO") or ""
OUT_DIR    = Path(os.getenv("HI_OUT_DIR", "."))
CACHE_DIR  = Path(os.getenv("HI_CACHE_DIR", ".cache_sync"))
OUT_DIR.mkdir(parents=True, exist_ok=True); CACHE_DIR.mkdir(parents=True, exist_ok=True)

print("[env]", {n: bool(os.getenv(n)) for n in
      ("H1_API_URL", "HI_API_URL", "H1_API_TOKEN", "HI_API_TOKEN")})

UA = ["Happ/1.0 (v2rayNG)",
      "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
      "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Mobile Safari/537.36"]
DOH = ["https://cloudflare-dns.com/dns-query", "https://dns.google/resolve",
       "https://dns.quad9.net/dns-query"]

_doh_cache, _DOH_HOSTS = {}, set()
_orig_gai = socket.getaddrinfo

def doh(host, qt="A"):
    c = _doh_cache.get((host, qt))
    if c and time.time() - c[1] < 600: return c[0]
    want = "1" if qt == "A" else "16"
    for s in DOH:
        try:
            r = requests.get(s, params={"name": host, "type": qt},
                             headers={"accept": "application/dns-json"}, timeout=6)
            d = [a.get("data", "") for a in r.json().get("Answer", []) if str(a.get("type")) == want]
            if d:
                _doh_cache[(host, qt)] = (d, time.time()); return d
        except Exception: continue
    return []

def _gai(host, port, *a, **kw):
    if isinstance(host, str) and host in _DOH_HOSTS:
        ips = doh(host)
        if ips: host = random.choice(ips)
    return _orig_gai(host, port, *a, **kw)
socket.getaddrinfo = _gai

def panel_mirrors():
    ms = [u.strip().rstrip("/") for u in re.split(r"[,\s]+", URLS_RAW) if u.strip()]
    if BOOTSTRAP:
        for t in doh(BOOTSTRAP, "TXT"):
            for u in re.findall(r"https?://[^\s\"']+", t):
                u = u.rstrip("/")
                if u not in ms: ms.append(u)
    return ms

def session():
    s = requests.Session()
    r = Retry(total=3, backoff_factor=1.1, status_forcelist=(429, 500, 502, 503, 504), allowed_methods=False)
    a = HTTPAdapter(max_retries=r, pool_maxsize=10)
    s.mount("https://", a); s.mount("http://", a); return s

def fetch(url, s, headers):
    last = None
    for i in range(3):
        try: return s.get(url, headers=headers, verify=VERIFY_TLS, timeout=(5, 20))
        except Exception as e:
            last = e; time.sleep(random.uniform(1, 2) * (i + 1))
    raise last

def cache_put(n, b):
    t = CACHE_DIR / (n + ".tmp"); t.write_bytes(b); os.replace(t, CACHE_DIR / n)
def cache_get(n):
    try: return (CACHE_DIR / n).read_bytes()
    except OSError: return None
def write_atomic(p, text):
    t = p.with_name(p.name + ".tmp"); t.write_text(text, encoding="utf-8"); os.replace(t, p)

def publish(uuid, data):
    if CF_ACCOUNT and CF_KV and CF_TOKEN:
        try:
            requests.put(
                f"https://api.cloudflare.com/client/v4/accounts/{CF_ACCOUNT}/storage/kv/namespaces/{CF_KV}/values/{uuid}",
                headers={"Authorization": f"Bearer {CF_TOKEN}"}, data=data, timeout=20)
        except Exception as e: print(f"[kv] {uuid}: {e}")
    if GH_REPO:
        try: requests.post(f"https://purge.jsdelivr.net/gh/{GH_REPO}@main/{uuid}.txt", timeout=15)
        except Exception as e: print(f"[purge] {uuid}: {e}")

def main():
    ms = panel_mirrors()
    if not ms:
        print("H1_API_URL / HI_API_URL не заданы — выход"); return
    for m in ms:
        h = urlsplit(m).hostname
        if h: _DOH_HOSTS.add(h)
    s = session()
    hdr = {"Authorization": f"Bearer {API_TOKEN}", "User-Agent": random.choice(UA)}

    raw_clients = None
    for base in ms:
        try:
            r = fetch(f"{base}/clients", s, hdr)
            if r.status_code == 200:
                raw_clients = r.content; cache_put("clients.json", raw_clients); break
        except Exception as e: print(f"[mirror] {base}: {e}")
    if raw_clients is None:
        raw_clients = cache_get("clients.json")
        if raw_clients is None: print("нет зеркал и кэша — выход"); return
        print("[cache] список клиентов из кэша")
    data = json.loads(raw_clients)
    clients = (data.get("clients") or data.get("data") or data.get("items") or list(data.values())) if isinstance(data, dict) else data
    print(f"[list] всего клиентов в /clients: {len(clients)}")

    ok, denied, errored, skipped = [], [], [], []
    for c in clients:
        if not isinstance(c, dict):
            skipped.append("?"); continue
        uuid = c.get("uuid") or c.get("id") or c.get("sub_id")
        sub = c.get("sub_url") or c.get("subscription_url") or c.get("link")
        if not uuid or not isinstance(sub, str) or not sub.startswith("http"):
            skipped.append(str(uuid)); continue
        uuid = re.sub(r"[^\w.-]", "_", str(uuid))
        h = urlsplit(sub).hostname
        if h: _DOH_HOSTS.add(h)
        sh = {"User-Agent": random.choice(UA)}
        try:
            r = fetch(sub, s, sh); text = r.text.strip()
            if text.startswith("aHR0c"):
                dec = base64.b64decode(text + "==").decode("utf-8", errors="ignore").strip()
                if dec.startswith("http"):
                    dh = urlsplit(dec).hostname
                    if dh: _DOH_HOSTS.add(dh)
                    r = fetch(dec, s, sh); text = r.text.strip()
            if r.status_code == 200 and text and not text.startswith("<"):
                write_atomic(OUT_DIR / f"{uuid}.txt", text)
                cache_put(f"sub_{uuid}.txt", text.encode())
                publish(uuid, text.encode()); ok.append(uuid)
            elif r.status_code == 403:
                denied.append(uuid); print(f"[403] {uuid} — панель отказала (неактивен/права/лимит)")
            else:
                errored.append(uuid); print(f"[{r.status_code}] {uuid} — last-known-good")
                out = OUT_DIR / f"{uuid}.txt"
                if not out.exists():
                    cb = cache_get(f"sub_{uuid}.txt")
                    if cb: write_atomic(out, cb.decode("utf-8", errors="ignore"))
        except Exception as e:
            errored.append(uuid); print(f"[err] {uuid}: {e} — last-known-good")
            out = OUT_DIR / f"{uuid}.txt"
            if not out.exists():
                cb = cache_get(f"sub_{uuid}.txt")
                if cb: write_atomic(out, cb.decode("utf-8", errors="ignore"))
        time.sleep(random.uniform(0.3, 1.6))

    if GL_TOKEN and GL_REPO and ok:
        try:
            subprocess.run(["git", "push", "--force",
                            f"https://oauth2:{GL_TOKEN}@gitlab.com/{GL_REPO}.git", "main"],
                           check=False, timeout=120)
        except Exception as e: print(f"[gitlab] {e}")

    print("=" * 50)
    print(f"ИТОГО: всего={len(clients)}  обновлено(200)={len(ok)}  "
          f"403_панель={len(denied)}  ошибки={len(errored)}  пропущено={len(skipped)}")
    print(f"готово: {len(ok)} подписок обновлено и опубликовано")

if __name__ == "__main__":
    main()
