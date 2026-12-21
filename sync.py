"""
sync.py — финальная серверная синхронизация подписок H1Cloud.
- Параллельная обработка клиентов (ThreadPoolExecutor, 4 потока).
- Fallback на альтернативные хосты/пути для sub_url (без cdn., api., /api/sub/).
- Happ/1.0 приоритет, X-HWID, DoH, no-cache.
- Guard: разрешает перенос серверов (смена address/serverName/publicKey/shortId).
- Агрегат tv1n-vpn.txt, jsDelivr, GitLab.
- В конце — одна строка: ✅ / ⚠️ / ❌.
"""
import os, re, json, base64, random, socket, time, subprocess, hashlib, threading
from concurrent.futures import ThreadPoolExecutor, as_completed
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
        if v:
            return v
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
STATE_FILE = CACHE_DIR / "state.json"
OUT_NAME   = os.getenv("HI_OUT_NAME", "tv1n-vpn.txt")
MAX_WORKERS = int(os.getenv("HI_WORKERS", "4"))

OUT_DIR.mkdir(parents=True, exist_ok=True)
CACHE_DIR.mkdir(parents=True, exist_ok=True)

print("[env]", {n: bool(os.getenv(n)) for n in
      ("H1_API_URL", "HI_API_URL", "H1_API_TOKEN", "HI_API_TOKEN",
       "H1_API_URLS", "HI_API_URLS", "H1_BOOTSTRAP_DOMAIN", "HI_BOOTSTRAP_DOMAIN",
       "CF_ACCOUNT", "CF_KV", "CF_TOKEN", "GL_TOKEN", "GL_REPO")})

UA_PRIMARY = "Happ/1.0 (v2rayNG)"
UA_FALLBACK = [
    "Happ/1.0 (v2rayNG)",
    "Happ/1.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Mobile Safari/537.36",
]


def pick_ua(force_happ=False):
    if force_happ:
        return UA_PRIMARY
    if random.random() < 0.85:
        return UA_PRIMARY
    return random.choice(UA_FALLBACK)


ACCEPT_LANG = [
    "ru-RU,ru;q=0.9,en;q=0.8",
    "en-US,en;q=0.9,ru;q=0.8",
    "ru,en;q=0.7",
]

DOH = [
    "https://cloudflare-dns.com/dns-query",
    "https://dns.google/resolve",
    "https://dns.quad9.net/dns-query",
    "https://doh.opendns.com/dns-query",
    "https://dns.adguard-dns.com/dns-query",
    "https://doh.mullvad.net/dns-query",
    "https://dns.nextdns.io/dns-query",
    "https://doh.libredns.gr/dns-query",
]

_doh_cache = {}
_doh_lock = threading.Lock()
_DOH_HOSTS = set()
_orig_gai = socket.getaddrinfo


def doh(host, qt="A"):
    key = (host, qt)
    with _doh_lock:
        c = _doh_cache.get(key)
    if c and time.time() - c[1] < 600:
        return c[0]
    want = "1" if qt == "A" else "16"
    resolvers = list(DOH)
    random.shuffle(resolvers)
    for s_url in resolvers:
        try:
            r = requests.get(
                s_url, params={"name": host, "type": qt},
                headers={"accept": "application/dns-json"}, timeout=6)
            d = [a.get("data", "") for a in r.json().get("Answer", [])
                 if str(a.get("type")) == want]
            if d:
                with _doh_lock:
                    _doh_cache[key] = (d, time.time())
                return d
        except Exception:
            continue
    return []


def _gai(host, port, *a, **kw):
    if isinstance(host, str) and host in _DOH_HOSTS:
        ips = doh(host)
        if ips:
            host = random.choice(ips)
    return _orig_gai(host, port, *a, **kw)


socket.getaddrinfo = _gai


def panel_mirrors():
    ms = [u.strip().rstrip("/") for u in re.split(r"[,\s]+", URLS_RAW) if u.strip()]
    if BOOTSTRAP:
        for t in doh(BOOTSTRAP, "TXT"):
            for u in re.findall(r"https?://[^\s\"']+", t):
                u = u.rstrip("/")
                if u not in ms:
                    ms.append(u)
        for ip in doh(BOOTSTRAP, "A"):
            if ip not in ms:
                ms.append(ip)
        if not ms:
            ms.append(f"https://{BOOTSTRAP}")
    seen = set()
    uniq = []
    for m in ms:
        if m not in seen:
            seen.add(m)
            uniq.append(m)
    random.shuffle(uniq)
    return uniq


def make_session():
    s = requests.Session()
    r = Retry(
        total=3, backoff_factor=0.6,
        status_forcelist=(408, 425, 429, 500, 502, 503, 504),
        allowed_methods=False, raise_on_status=False)
    a = HTTPAdapter(max_retries=r, pool_maxsize=12)
    s.mount("https://", a)
    s.mount("http://", a)
    return s


_thread_local = threading.local()


def get_session():
    s = getattr(_thread_local, "s", None)
    if s is None:
        s = make_session()
        _thread_local.s = s
    return s


def fetch(url, s, headers, tries=2):
    last = None
    for i in range(tries):
        try:
            return s.get(url, headers=headers, verify=VERIFY_TLS, timeout=(4, 20))
        except Exception as e:
            last = e
            time.sleep(random.uniform(0.4, 1.0) * (i + 1))
    raise last if last else RuntimeError("fetch failed")


def fetch_with_happ_retry(url, s, base_headers, tries=1):
    h = dict(base_headers)
    h["User-Agent"] = pick_ua()
    h.setdefault("Cache-Control", "no-cache")
    h.setdefault("Pragma", "no-cache")
    r = fetch(url, s, h, tries=tries)
    if r.status_code == 403:
        h2 = dict(base_headers)
        h2["User-Agent"] = UA_PRIMARY
        h2["Cache-Control"] = "no-cache"
        h2["Pragma"] = "no-cache"
        try:
            r2 = fetch(url, s, h2, tries=tries)
            return r2
        except Exception:
            pass
    return r


def cache_put(n, b):
    t = CACHE_DIR / (n + ".tmp")
    t.write_bytes(b)
    os.replace(t, CACHE_DIR / n)


def cache_get(n):
    try:
        return (CACHE_DIR / n).read_bytes()
    except OSError:
        return None


def write_atomic(p, text):
    t = p.with_name(p.name + ".tmp")
    t.write_text(text, encoding="utf-8")
    os.replace(t, p)


def sha256(text):
    return hashlib.sha256(text.encode("utf-8", errors="ignore")).hexdigest()


def load_state():
    try:
        return json.loads(STATE_FILE.read_text(encoding="utf-8"))
    except Exception:
        return {}


def save_state(st):
    try:
        write_atomic(STATE_FILE, json.dumps(st, ensure_ascii=False))
    except Exception as e:
        print(f"[state] {e}")


def _looks_json(t):
    t = (t or "").strip()
    return t.startswith("{") or t.startswith("[")


def _count_outbounds(obj):
    if isinstance(obj, list) and obj:
        obj = obj[0]
    if isinstance(obj, dict):
        obs = obj.get("outbounds")
        if isinstance(obs, list):
            return len(obs)
    return 0


def _extract_endpoints(obj):
    addrs, srv_names, pubkeys, short_ids = set(), set(), set(), set()

    def walk(x):
        if isinstance(x, dict):
            if isinstance(x.get("address"), str):
                addrs.add(x["address"])
            if isinstance(x.get("serverName"), str):
                srv_names.add(x["serverName"])
            if isinstance(x.get("publicKey"), str):
                pubkeys.add(x["publicKey"])
            if isinstance(x.get("shortId"), str):
                short_ids.add(x["shortId"])
            for v in x.values():
                walk(v)
        elif isinstance(x, list):
            for v in x:
                walk(v)

    walk(obj)
    return addrs, srv_names, pubkeys, short_ids


def is_healthy(old_text, new_text):
    if not old_text:
        return True
    if not new_text or not new_text.strip():
        return False

    old_is_json = _looks_json(old_text)
    new_is_json = _looks_json(new_text)

    if old_is_json and new_is_json:
        try:
            old_j = json.loads(old_text)
            new_j = json.loads(new_text)
        except Exception:
            print("[guard] битый JSON — пропуск")
            return False

        old_ob = _count_outbounds(old_j)
        new_ob = _count_outbounds(new_j)

        oa, os_, op, oi = _extract_endpoints(old_j)
        na, ns, np_, ni = _extract_endpoints(new_j)

        addrs_changed = bool(oa and na and oa != na)
        srv_changed = bool(os_ and ns and os_ != ns)
        pub_changed = bool(op and np_ and op != np_)
        sid_changed = bool(oi and ni and oi != ni)

        print(f"[guard] JSON outbounds: {old_ob} -> {new_ob}, "
              f"addr_changed={addrs_changed}, srv_changed={srv_changed}, "
              f"pub_changed={pub_changed}, sid_changed={sid_changed}")

        if new_ob == 0:
            print("[guard] новый JSON без outbounds — пропуск")
            return False
        if addrs_changed or srv_changed or pub_changed or sid_changed:
            print("[guard] реквизиты серверов изменились — разрешаем (перенос/обновление)")
            return True
        if old_ob > 0 and new_ob < old_ob * 0.5:
            print(f"[guard] outbounds усохли: {old_ob} -> {new_ob} (реквизиты те же) — пропуск")
            return False
        return True

    if old_is_json != new_is_json:
        if new_is_json:
            try:
                new_j = json.loads(new_text)
            except Exception:
                return False
            return _count_outbounds(new_j) > 0
        else:
            return bool([l for l in new_text.splitlines() if l.strip()])

    old_lines = [l for l in old_text.splitlines() if l.strip()]
    new_lines = [l for l in new_text.splitlines() if l.strip()]
    if not old_lines:
        return True
    if not new_lines:
        return False
    ratio = len(new_lines) / len(old_lines)
    if ratio < 0.6:
        print(f"[guard] усохло: {len(old_lines)} -> {len(new_lines)}")
        return False
    old_protos = {l.split("://")[0] for l in old_lines if "://" in l}
    new_protos = {l.split("://")[0] for l in new_lines if "://" in l}
    if old_protos and not (old_protos & new_protos):
        print(f"[guard] протоколы исчезли: {old_protos} -> {new_protos}")
        return False
    return True


def extract_clients(data):
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        for k in ("clients", "data", "items", "results", "users"):
            v = data.get(k)
            if isinstance(v, list):
                return v
        vals = [v for v in data.values() if isinstance(v, dict)]
        if vals:
            return vals
        return list(data.values())
    return []


def has_spain(text):
    return bool(re.search(r"(?i)spain|испани|es\d|es-|\bES\b", text))


PROTOCOL_RE = re.compile(
    r"(?i)\b(vless|vmess|trojan|shadowsocks|ss|hysteria2?|hy2|tuic|wireguard|wg|socks|http)\b"
)
TRANSPORT_RE = re.compile(
    r"(?i)\b(grpc|xhttp|splithttp|tcp|ws|websocket|kcp|mkcp|h2|httpupgrade|reality|tls|xtls)\b"
)


def protocol_summary(text):
    protos = sorted(set(m.group(1).lower() for m in PROTOCOL_RE.finditer(text)))
    transports = sorted(set(m.group(1).lower() for m in TRANSPORT_RE.finditer(text)))
    return protos, transports


def sub_url_candidates(sub):
    """До 4 альтернативных URL: оригинал, без cdn., api/sub поддомены, /api/sub/."""
    cands = [sub]
    try:
        parsed = urlsplit(sub)
        host = parsed.hostname or ""
        path = parsed.path or ""
        query = parsed.query or ""
        scheme = parsed.scheme or "https"
        port = parsed.port

        alt_hosts = []
        if host.startswith("cdn."):
            base = host[4:]
            alt_hosts.extend([base, f"api.{base}", f"sub.{base}"])
        elif host.startswith("api.") or host.startswith("sub.") or host.startswith("app."):
            base = host.split(".", 1)[1]
            alt_hosts.extend([f"cdn.{base}", base])
        elif host.startswith("www."):
            alt_hosts.append(host[4:])
        else:
            alt_hosts.extend([f"cdn.{host}", f"api.{host}"])

        for h in alt_hosts:
            if port:
                u = f"{scheme}://{h}:{port}{path}"
            else:
                u = f"{scheme}://{h}{path}"
            if query:
                u += f"?{query}"
            cands.append(u)

        if "/sub/" in path:
            uuid_part = path.split("/sub/", 1)[-1].rstrip("/")
            cands.append(f"{scheme}://{host}/api/sub/{uuid_part}")
    except Exception:
        pass

    seen = set()
    out = []
    for c in cands:
        if c not in seen:
            seen.add(c)
            out.append(c)
    return out[:4]


def publish(uuid, data):
    if CF_ACCOUNT and CF_KV and CF_TOKEN:
        try:
            r = requests.put(
                f"https://api.cloudflare.com/client/v4/accounts/{CF_ACCOUNT}"
                f"/storage/kv/namespaces/{CF_KV}/values/{uuid}",
                headers={"Authorization": f"Bearer {CF_TOKEN}"},
                data=data, timeout=25)
            if r.status_code >= 400:
                print(f"[kv] {uuid}: HTTP {r.status_code}")
        except Exception as e:
            print(f"[kv] {uuid}: {e}")
    if GH_REPO:
        try:
            requests.post(
                f"https://purge.jsdelivr.net/gh/{GH_REPO}@main/{uuid}.txt",
                timeout=15)
        except Exception as e:
            print(f"[purge] {uuid}: {e}")


def process_client(c, base_hdr):
    res = {
        "uuid": None, "status": "skip",
        "sub": None, "used_sub": None,
        "has_spain": False, "lines": 0,
        "protos": [], "transports": [],
        "state_entry": None, "msg": "",
    }

    if not isinstance(c, dict):
        res["uuid"] = "?"
        return res

    uuid_raw = c.get("uuid") or c.get("id") or c.get("sub_id")
    sub = c.get("sub_url") or c.get("subscription_url") or c.get("link")
    if not uuid_raw or not isinstance(sub, str) or not sub.startswith("http"):
        res["uuid"] = str(uuid_raw)
        res["sub"] = sub
        return res

    uuid = re.sub(r"[^\w.-]", "_", str(uuid_raw))
    res["uuid"] = uuid
    res["sub"] = sub

    h = urlsplit(sub).hostname
    if h:
        _DOH_HOSTS.add(h)

    s = get_session()
    sh = {
        "User-Agent": pick_ua(),
        "Accept": "*/*",
        "Accept-Language": random.choice(ACCEPT_LANG),
        "Cache-Control": "no-cache",
        "Pragma": "no-cache",
        "X-HWID": "tv1n-sync-bot-0001",
        "x-device-os": "Linux",
        "x-device-model": "SyncBot",
    }

    out_path = OUT_DIR / f"{uuid}.txt"
    old_text = None
    if out_path.exists():
        try:
            old_text = out_path.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            old_text = None

    text = ""
    r_code = 0
    used_sub = sub
    last_err = None
    for cand in sub_url_candidates(sub):
        ch = urlsplit(cand).hostname
        if ch:
            _DOH_HOSTS.add(ch)
        try:
            r = fetch_with_happ_retry(cand, s, sh, tries=1)
            r_code = r.status_code
            t = (r.text or "").strip()
            if r_code == 200 and t and not t.startswith("<"):
                text = t
                used_sub = cand
                break
        except Exception as e:
            last_err = e
            continue

    res["used_sub"] = used_sub

    if text:
        if text.startswith("aHR0c"):
            try:
                dec = base64.b64decode(text + "==").decode("utf-8", errors="ignore").strip()
                if dec.startswith("http"):
                    dh = urlsplit(dec).hostname
                    if dh:
                        _DOH_HOSTS.add(dh)
                    r = fetch_with_happ_retry(dec, s, sh, tries=1)
                    t2 = (r.text or "").strip()
                    if r.status_code == 200 and t2:
                        text = t2
            except Exception:
                pass

        protos, transports = protocol_summary(text)
        res["protos"] = protos
        res["transports"] = transports
        res["has_spain"] = has_spain(text)
        res["lines"] = len([l for l in text.splitlines() if l.strip()])

        if not is_healthy(old_text, text):
            res["status"] = "guard"
            return res

        write_atomic(out_path, text)
        cache_put(f"sub_{uuid}.txt", text.encode("utf-8"))
        res["state_entry"] = {
            "sha256": sha256(text),
            "lines": res["lines"],
            "ts": int(time.time()),
            "has_spain": res["has_spain"],
            "sub_url": used_sub,
            "protos": protos,
            "transports": transports,
        }
        publish(uuid, text.encode("utf-8"))
        res["status"] = "ok"
        return res

    if r_code == 403:
        res["status"] = "denied"
    elif last_err is not None:
        res["status"] = "error"
        res["msg"] = str(last_err)
    else:
        res["status"] = "error"

    if not out_path.exists():
        cb = cache_get(f"sub_{uuid}.txt")
        if cb:
            write_atomic(out_path, cb.decode("utf-8", errors="ignore"))
    return res


def main():
    ms = panel_mirrors()
    if not ms:
        print("❌ H1_API_URL / HI_API_URL не заданы — выход")
        return
    for m in ms:
        h = urlsplit(m).hostname if "://" in m else m
        if h:
            _DOH_HOSTS.add(h)

    s = get_session()
    base_hdr = {
        "Authorization": f"Bearer {API_TOKEN}",
        "User-Agent": UA_PRIMARY,
        "Accept": "application/json, text/plain, */*",
        "Accept-Language": random.choice(ACCEPT_LANG),
        "Cache-Control": "no-cache",
        "Pragma": "no-cache",
        "X-HWID": "tv1n-sync-bot-0001",
        "x-device-os": "Linux",
        "x-device-model": "SyncBot",
    }

    raw_clients = None
    for base in ms:
        try:
            r = fetch_with_happ_retry(f"{base}/clients", s, base_hdr, tries=2)
            if r.status_code == 200 and r.content:
                raw_clients = r.content
                cache_put("clients.json", raw_clients)
                break
            else:
                print(f"[mirror] {base}: HTTP {r.status_code}")
        except Exception as e:
            print(f"[mirror] {base}: {e}")
    if raw_clients is None:
        raw_clients = cache_get("clients.json")
        if raw_clients is None:
            print("❌ нет зеркал и кэша — выход")
            return
        print("[cache] список клиентов из кэша")

    try:
        data = json.loads(raw_clients)
    except Exception as e:
        print(f"[json] {e}")
        cb = cache_get("clients.json")
        if cb:
            try:
                data = json.loads(cb)
            except Exception:
                print("❌ кэш тоже битый — выход")
                return
        else:
            return

    clients = extract_clients(data)
    print(f"[list] всего клиентов в /clients: {len(clients)}")

    for i, c in enumerate(clients):
        if isinstance(c, dict):
            u = c.get("uuid") or c.get("id") or c.get("sub_id")
            su = c.get("sub_url") or c.get("subscription_url") or c.get("link")
            st = c.get("status")
            ex = c.get("expires") or c.get("expire") or c.get("expiry")
            print(f"[diag-list {i}] uuid={u} status={st} expires={ex} sub={su}")
        else:
            print(f"[diag-list {i}] non-dict: {type(c).__name__}")

    state = load_state()
    ok, denied, errored, skipped, guarded = [], [], [], [], []
    refreshed = []

    t_start = time.time()
    results = []
    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as ex:
        futs = {ex.submit(process_client, c, base_hdr): c for c in clients}
        for fut in as_completed(futs):
            try:
                res = fut.result()
            except Exception as e:
                print(f"[thread-err] {e}")
                continue
            results.append(res)

    for res in results:
        u = res.get("uuid")
        st = res.get("status")
        used = res.get("used_sub")
        orig_sub = res.get("sub")
        if used and orig_sub and used != orig_sub:
            refreshed.append(u)
            print(f"[refresh] {u}: sub_url заменён на {used}")
        if st == "ok":
            ok.append(u)
            if res.get("state_entry"):
                state[u] = res["state_entry"]
            print(f"[ok] {u} записан, lines={res.get('lines')} "
                  f"has_spain={res.get('has_spain')} "
                  f"protos={res.get('protos')} transports={res.get('transports')}")
        elif st == "denied":
            denied.append(u)
            print(f"[403] {u} — панель отказала (все кандидаты)")
        elif st == "guard":
            guarded.append(u)
            print(f"[guard] {u} — пропуск перезаписи")
        elif st == "skip":
            skipped.append(u)
        else:
            errored.append(u)
            print(f"[err] {u}: {res.get('msg','')} — last-known-good")

    elapsed = time.time() - t_start
    print(f"[timing] обработка клиентов: {elapsed:.1f}s (workers={MAX_WORKERS})")

    save_state(state)

    agg_written = False
    if ok:
        parts = []
        for u in ok:
            p = OUT_DIR / f"{u}.txt"
            if p.exists():
                parts.append(p.read_text(encoding="utf-8", errors="ignore").strip())
        if parts:
            agg = "\n".join(parts) + "\n"
            agg_path = OUT_DIR / OUT_NAME
            old_agg = agg_path.read_text(encoding="utf-8", errors="ignore") if agg_path.exists() else None
            agg_ok = True
            if old_agg and len(agg) < len(old_agg) * 0.5:
                agg_ok = False
                print(f"[agg] усохло: {len(old_agg)} -> {len(agg)} — пропуск")
            if agg_ok:
                write_atomic(agg_path, agg)
                agg_written = True
                print(f"[agg] {OUT_NAME}: {len(parts)} подписок, "
                      f"{len([l for l in agg.splitlines() if l.strip()])} строк, "
                      f"has_spain={has_spain(agg)}")
    else:
        print("[agg] нечего агрегировать (ok пуст)")

    if GH_REPO:
        try:
            base_jsd = f"https://cdn.jsdelivr.net/gh/{GH_REPO}@main/"
            print(f"[mirror-jsdelivr] base={base_jsd}")
            for u in ok:
                try:
                    rj = requests.get(f"{base_jsd}{u}.txt", timeout=10)
                    print(f"[mirror-jsdelivr] {u}: HTTP {rj.status_code} len={len(rj.text)}")
                except Exception as e:
                    print(f"[mirror-jsdelivr] {u}: {e}")
        except Exception as e:
            print(f"[mirror-jsdelivr] {e}")

    if GL_TOKEN and GL_REPO and ok:
        try:
            subprocess.run(
                ["git", "push", "--force",
                 f"https://oauth2:{GL_TOKEN}@gitlab.com/{GL_REPO}.git", "main"],
                check=False, timeout=120)
        except Exception as e:
            print(f"[gitlab] {e}")

    print("=" * 50)
    print(f"ИТОГО: всего={len(clients)}  обновлено(200)={len(ok)}  "
          f"403_панель={len(denied)}  ошибки={len(errored)}  "
          f"пропущено={len(skipped)}  защита={len(guarded)}  "
          f"замен_url={len(refreshed)}  время={elapsed:.1f}s")
    print(f"готово: {len(ok)} подписок обновлено и опубликовано")

    print("=" * 50)
    if not API_TOKEN or not ms:
        print("❌ КРИТИЧНО: нет токена или URL")
    elif len(ok) == 0 and len(errored) == 0:
        print("⚠️  ВНИМАНИЕ: ok=0, все подписки 403/пропущены")
    elif len(errored) > 0:
        print(f"⚠️  ВНИМАНИЕ: ошибок={len(errored)}, но {len(ok)} обновлено")
    elif len(guarded) > 0:
        print(f"⚠️  ВНИМАНИЕ: guard сработал на {len(guarded)}, {len(ok)} обновлено")
    elif len(ok) > 0:
        print(f"✅ ВСЁ ОК: {len(ok)} подписок обновлено, {len(denied)}×403, "
              f"агрегат={'да' if agg_written else 'нет'}, "
              f"замен_url={len(refreshed)}, время={elapsed:.1f}s")
    else:
        print("⚠️  ВНИМАНИЕ: нет обновлений")
    print("=" * 50)


if __name__ == "__main__":
    main()
