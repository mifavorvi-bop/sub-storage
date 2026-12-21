"""
sync.py — финальная серверная синхронизация подписок H1Cloud.
- Перепроверяет актуальный sub_url в кабинете по UUID.
- Тянет только свежее (no-cache, Happ/1.0, X-HWID, DoH).
- Guard разрешает перенос серверов (смена address/serverName/publicKey/shortId),
  даже если outbounds стало меньше.
- Поддержка всех протоколов/транспортов в проверках и логах.
- Агрегат tv1n-vpn.txt, jsDelivr, GitLab (опционально).
- В конце — один итог: ✅ / ⚠️ / ❌.
"""
import os, re, json, base64, random, socket, time, subprocess, hashlib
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
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1",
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
_DOH_HOSTS = set()
_orig_gai = socket.getaddrinfo


def doh(host, qt="A"):
    c = _doh_cache.get((host, qt))
    if c and time.time() - c[1] < 600:
        return c[0]
    want = "1" if qt == "A" else "16"
    resolvers = list(DOH)
    random.shuffle(resolvers)
    for s in resolvers:
        try:
            r = requests.get(
                s, params={"name": host, "type": qt},
                headers={"accept": "application/dns-json"}, timeout=6)
            d = [a.get("data", "") for a in r.json().get("Answer", [])
                 if str(a.get("type")) == want]
            if d:
                _doh_cache[(host, qt)] = (d, time.time())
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


def session():
    s = requests.Session()
    r = Retry(
        total=5, backoff_factor=1.2,
        status_forcelist=(408, 425, 429, 500, 502, 503, 504),
        allowed_methods=False, raise_on_status=False)
    a = HTTPAdapter(max_retries=r, pool_maxsize=12)
    s.mount("https://", a)
    s.mount("http://", a)
    return s


def fetch(url, s, headers, tries=4):
    last = None
    for i in range(tries):
        try:
            return s.get(url, headers=headers, verify=VERIFY_TLS, timeout=(5, 25))
        except Exception as e:
            last = e
            time.sleep(random.uniform(1, 2) * (i + 1))
    raise last if last else RuntimeError("fetch failed")


def fetch_with_happ_retry(url, s, base_headers, tries=4):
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
            print(f"[retry-happ] {urlsplit(url).hostname}: HTTP {r2.status_code}")
            return r2
        except Exception as e:
            print(f"[retry-happ] {urlsplit(url).hostname}: {e}")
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
    """
    Собирает все address + serverName + publicKey + shortId из JSON
    (поддержка vless/vmess/trojan/ss/hysteria/tuic/wireguard и транспортов
    tcp/ws/grpc/xhttp/kcp/h2/reality/tls/xtls).
    """
    addrs = set()
    srv_names = set()
    pubkeys = set()
    short_ids = set()

    def walk(x):
        if isinstance(x, dict):
            if "address" in x and isinstance(x["address"], str):
                addrs.add(x["address"])
            if "serverName" in x and isinstance(x["serverName"], str):
                srv_names.add(x["serverName"])
            if "publicKey" in x and isinstance(x["publicKey"], str):
                pubkeys.add(x["publicKey"])
            if "shortId" in x and isinstance(x["shortId"], str):
                short_ids.add(x["shortId"])
            for v in x.values():
                walk(v)
        elif isinstance(x, list):
            for v in x:
                walk(v)

    walk(obj)
    return addrs, srv_names, pubkeys, short_ids


PROTOCOL_RE = re.compile(
    r"(?i)\b(vless|vmess|trojan|shadowsocks|ss|hysteria2?|hy2|tuic|wireguard|wg|socks|http)\b"
)
TRANSPORT_RE = re.compile(
    r"(?i)\b(grpc|xhttp|splithttp|tcp|ws|websocket|kcp|mkcp|h2|httpupgrade|reality|tls|xtls)\b"
)


def _protocols_and_transports(text):
    return set(m.group(1).lower() for m in PROTOCOL_RE.finditer(text)), \
           set(m.group(1).lower() for m in TRANSPORT_RE.finditer(text))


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

        # Если что-то из реквизитов серверов изменилось — это перенос/обновление.
        # Разрешаем, даже если outbounds стало меньше.
        if addrs_changed or srv_changed or pub_changed or sid_changed:
            print("[guard] реквизиты серверов изменились — разрешаем (перенос/обновление)")
            return True

        # Реквизиты те же, но outbounds резко усохли — блокируем.
        if old_ob > 0 and new_ob < old_ob * 0.5:
            print(f"[guard] outbounds усохли: {old_ob} -> {new_ob} (реквизиты те же) — пропуск")
            return False
        return True

    if old_is_json != new_is_json:
        if new_is_json:
            try:
                new_j = json.loads(new_text)
            except Exception:
                print("[guard] новый JSON битый — пропуск")
                return False
            new_ob = _count_outbounds(new_j)
            if new_ob > 0:
                print(f"[guard] смена формата на JSON (outbounds={new_ob}) — разрешаем")
                return True
            print("[guard] смена формата на JSON без outbounds — пропуск")
            return False
        else:
            new_lines = [l for l in new_text.splitlines() if l.strip()]
            if new_lines:
                print(f"[guard] смена формата на не-JSON (lines={len(new_lines)}) — разрешаем")
                return True
            return False

    # не-JSON vs не-JSON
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


def protocol_summary(text):
    protos, transports = _protocols_and_transports(text)
    return sorted(protos), sorted(transports)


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


def refresh_sub_url(base, uuid_raw, s, hdr):
    """
    Перепроверяет актуальный sub_url в кабинете по UUID.
    Пробует несколько эндпоинтов. Возвращает (new_sub, source) или (None, None).
    """
    candidates = [
        f"{base}/clients/{uuid_raw}",
        f"{base}/client/{uuid_raw}",
        f"{base}/clients?id={uuid_raw}",
        f"{base}/clients?uuid={uuid_raw}",
    ]
    for url in candidates:
        try:
            r = fetch_with_happ_retry(url, s, hdr)
            if r.status_code != 200 or not r.content:
                continue
            try:
                j = r.json()
            except Exception:
                continue
            obj = j
            if isinstance(obj, dict):
                for k in ("client", "data", "item", "result"):
                    if isinstance(obj.get(k), dict):
                        obj = obj[k]
                        break
            if isinstance(obj, dict):
                new_sub = (obj.get("sub_url") or obj.get("subscription_url")
                           or obj.get("link"))
                if isinstance(new_sub, str) and new_sub.startswith("http"):
                    return new_sub, url
        except Exception:
            continue
    return None, None


def main():
    ms = panel_mirrors()
    if not ms:
        print("❌ H1_API_URL / HI_API_URL не заданы — выход")
        return
    for m in ms:
        h = urlsplit(m).hostname if "://" in m else m
        if h:
            _DOH_HOSTS.add(h)
    s = session()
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
    base_used = None
    for base in ms:
        try:
            r = fetch_with_happ_retry(f"{base}/clients", s, base_hdr)
            if r.status_code == 200 and r.content:
                raw_clients = r.content
                base_used = base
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

    for c in clients:
        if not isinstance(c, dict):
            skipped.append("?")
            continue
        uuid_raw = c.get("uuid") or c.get("id") or c.get("sub_id")
        sub = c.get("sub_url") or c.get("subscription_url") or c.get("link")
        if not uuid_raw or not isinstance(sub, str) or not sub.startswith("http"):
            skipped.append(str(uuid_raw))
            print(f"[skip] uuid={uuid_raw} sub={sub!r} — нет валидного sub_url")
            continue
        uuid = re.sub(r"[^\w.-]", "_", str(uuid_raw))

        # === Перепроверка sub_url в кабинете ===
        if base_used:
            new_sub, src = refresh_sub_url(base_used, uuid_raw, s, base_hdr)
            if new_sub:
                if new_sub != sub:
                    print(f"[refresh] {uuid}: sub_url изменился")
                    print(f"[refresh]   было:  {sub}")
                    print(f"[refresh]   стало: {new_sub}")
                    print(f"[refresh]   источник: {src}")
                    refreshed.append(uuid)
                    sub = new_sub
                else:
                    print(f"[refresh] {uuid}: sub_url актуален ({src})")
            else:
                print(f"[refresh] {uuid}: не удалось перепроверить, используем старый")

        h = urlsplit(sub).hostname
        if h:
            _DOH_HOSTS.add(h)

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

        print(f"[diag] === {uuid} ===")
        print(f"[diag] sub_url={sub}")
        if old_text is not None:
            op, ot = protocol_summary(old_text)
            print(f"[diag] old: len={len(old_text)} "
                  f"lines={len([l for l in old_text.splitlines() if l.strip()])} "
                  f"has_spain={has_spain(old_text)} protos={op} transports={ot}")
        else:
            print("[diag] old: файла нет")

        try:
            r = fetch_with_happ_retry(sub, s, sh)
            text = r.text.strip()
            np_, nt = protocol_summary(text)
            print(f"[diag] fetch: status={r.status_code} len={len(text)} "
                  f"has_spain={has_spain(text)} protos={np_} transports={nt}")

            if text.startswith("aHR0c"):
                try:
                    dec = base64.b64decode(text + "==").decode("utf-8", errors="ignore").strip()
                    if dec.startswith("http"):
                        dh = urlsplit(dec).hostname
                        if dh:
                            _DOH_HOSTS.add(dh)
                        print(f"[diag] base64 -> {dec}")
                        r = fetch_with_happ_retry(dec, s, sh)
                        text = r.text.strip()
                        np_, nt = protocol_summary(text)
                        print(f"[diag] base64 fetch: status={r.status_code} len={len(text)} "
                              f"has_spain={has_spain(text)} protos={np_} transports={nt}")
                except Exception as e:
                    print(f"[diag] base64 err: {e}")

            if r.status_code == 200 and text and not text.startswith("<"):
                if not is_healthy(old_text, text):
                    guarded.append(uuid)
                    print(f"[guard] {uuid} — пропуск перезаписи")
                    continue
                write_atomic(out_path, text)
                cache_put(f"sub_{uuid}.txt", text.encode("utf-8"))
                state[uuid] = {
                    "sha256": sha256(text),
                    "lines": len([l for l in text.splitlines() if l.strip()]),
                    "ts": int(time.time()),
                    "has_spain": has_spain(text),
                    "sub_url": sub,
                    "protos": np_,
                    "transports": nt,
                }
                publish(uuid, text.encode("utf-8"))
                ok.append(uuid)
                print(f"[ok] {uuid} записан, lines={state[uuid]['lines']} "
                      f"has_spain={state[uuid]['has_spain']}")
            elif r.status_code == 403:
                denied.append(uuid)
                print(f"[403] {uuid} — панель отказала")
            else:
                errored.append(uuid)
                print(f"[{r.status_code}] {uuid} — last-known-good")
                if not out_path.exists():
                    cb = cache_get(f"sub_{uuid}.txt")
                    if cb:
                        write_atomic(out_path, cb.decode("utf-8", errors="ignore"))
                        print(f"[last-known] {uuid} восстановлен из кэша")
        except Exception as e:
            errored.append(uuid)
            print(f"[err] {uuid}: {e} — last-known-good")
            if not out_path.exists():
                cb = cache_get(f"sub_{uuid}.txt")
                if cb:
                    write_atomic(out_path, cb.decode("utf-8", errors="ignore"))
                    print(f"[last-known] {uuid} восстановлен из кэша")

        time.sleep(random.uniform(0.25, 1.4))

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
          f"обновлено_ссылок={len(refreshed)}")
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
              f"ссылок обновлено={len(refreshed)}")
    else:
        print("⚠️  ВНИМАНИЕ: нет обновлений")
    print("=" * 50)


if __name__ == "__main__":
    main()
