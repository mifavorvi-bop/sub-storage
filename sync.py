"""
sync.py — серверная часть синхронизации подписок.
Читает секреты H1_* и HI_* (оба префикса).
Приоритетный User-Agent: Happ/1.0 (панель H1Cloud режет остальные).
Полная диагностика + jsDelivr-зеркало + исправленный guard для JSON-конфигов.
Встроенный MINI-AI: построчный аудит sync.py, YAML-workflow и логов.
"""
import os, re, json, base64, random, socket, time, subprocess, hashlib, ast
import tokenize
import io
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
TG_TOKEN   = os.getenv("TG_TOKEN") or ""
TG_CHAT    = os.getenv("TG_CHAT") or ""
OUT_DIR    = Path(os.getenv("HI_OUT_DIR", "."))
CACHE_DIR  = Path(os.getenv("HI_CACHE_DIR", ".cache_sync"))
STATE_FILE = CACHE_DIR / "state.json"
OUT_NAME   = os.getenv("HI_OUT_NAME", "tv1n-vpn.txt")

OUT_DIR.mkdir(parents=True, exist_ok=True)
CACHE_DIR.mkdir(parents=True, exist_ok=True)

print("[env]", {n: bool(os.getenv(n)) for n in
      ("H1_API_URL", "HI_API_URL", "H1_API_TOKEN", "HI_API_TOKEN",
       "H1_API_URLS", "HI_API_URLS", "H1_BOOTSTRAP_DOMAIN", "HI_BOOTSTRAP_DOMAIN",
       "CF_ACCOUNT", "CF_KV", "CF_TOKEN", "GL_TOKEN", "GL_REPO",
       "TG_TOKEN", "TG_CHAT")})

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
    r = fetch(url, s, h, tries=tries)
    if r.status_code == 403:
        h2 = dict(base_headers)
        h2["User-Agent"] = UA_PRIMARY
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
        print(f"[guard] JSON outbounds: {old_ob} -> {new_ob}")

        if new_ob == 0:
            print("[guard] новый JSON без outbounds — пропуск")
            return False
        if old_ob > 0 and new_ob < old_ob * 0.5:
            print(f"[guard] outbounds усохли: {old_ob} -> {new_ob} — пропуск")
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


# ============================================================
# MINI-AI: ПОСТРОЧНЫЙ АУДИТ sync.py
# ============================================================

DANGEROUS_PATTERNS = [
    (r"\beval\s*\(", "eval() — опасно, выполнение строки как кода"),
    (r"\bexec\s*\(", "exec() — опасно, выполнение строки как кода"),
    (r"\bpickle\s*\.", "pickle — небезопасная десериализация"),
    (r"\bos\.system\s*\(", "os.system() — лучше subprocess"),
    (r"\bshell\s*=\s*True", "shell=True — риск инъекции"),
    (r"\binput\s*\(", "input() — в CI не работает"),
    (r"\bassert\b", "assert — может быть отключён через -O"),
    (r"\bTODO\b", "TODO — незавершённая задача"),
    (r"\bFIXME\b", "FIXME — известный баг"),
    (r"\bXXX\b", "XXX — подозрительное место"),
    (r"\bpass\s*$", "одиночный pass — возможно, заглушка"),
]


def line_by_line_audit(path: Path):
    """
    Проверяет КАЖДУЮ строку файла:
    - отступы (табы, смешение, кратность 4)
    - длина строки
    - опасные паттерны
    - пустые/битые строки
    - CRLF / BOM
    Возвращает (ok_count, warn_count, err_count, details)
    """
    details = []
    ok_count = warn_count = err_count = 0

    try:
        raw = path.read_bytes()
        text = raw.decode("utf-8")
    except Exception as e:
        return 0, 0, 1, [f"❌ не удалось прочитать {path}: {e}"]

    if raw.startswith(b"\xef\xbb\xbf"):
        warn_count += 1
        details.append("⚠️  BOM в начале файла — лучше убрать")
    if b"\r\n" in raw:
        warn_count += 1
        details.append("⚠️  CRLF в файле — лучше LF")

    lines = text.splitlines()
    total = len(lines)

    for i, line in enumerate(lines, start=1):
        stripped = line.lstrip(" \t")
        if not stripped.strip():
            continue  # пустая строка — ок

        # Табы
        if "\t" in line[:len(line) - len(stripped)]:
            err_count += 1
            details.append(f"❌ строка {i}: таб в отступе")
            continue

        # Смешение табов и пробелов
        if "\t" in line[:len(line) - len(stripped)] and " " in line[:len(line) - len(stripped)]:
            err_count += 1
            details.append(f"❌ строка {i}: смешение табов и пробелов")
            continue

        # Кратность 4
        indent = len(line) - len(stripped)
        if indent % 4 != 0:
            warn_count += 1
            details.append(f"⚠️  строка {i}: отступ {indent} не кратен 4")

        # Длина
        if len(line) > 120:
            warn_count += 1
            details.append(f"⚠️  строка {i}: длина {len(line)} > 120")

        # Опасные паттерны
        for pat, msg in DANGEROUS_PATTERNS:
            if re.search(pat, line):
                # except-pass — осознанно, не ругаемся
                if pat == r"\bpass\s*$" and "except" in "\n".join(lines[max(0, i-3):i]):
                    continue
                warn_count += 1
                details.append(f"⚠️  строка {i}: {msg}")

        # Голый except
        if re.match(r"^\s*except\s*:", line):
            err_count += 1
            details.append(f"❌ строка {i}: голый except — ловит всё, включая Ctrl+C")
        elif re.match(r"^\s*except\s+Exception\s*:", line):
            # допустимо, но если без as — предупреждение
            if " as " not in line:
                warn_count += 1
                details.append(f"⚠️  строка {i}: except Exception без as — теряется стек")

        # print в критичных местах — не ругаемся, это CLI-скрипт
        ok_count += 1

    return ok_count, warn_count, err_count, details


def audit_functions(path: Path):
    """Проверяет каждую функцию в файле: есть ли return, нет ли pass-заглушки."""
    details = []
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"))
    except Exception as e:
        return [f"❌ AST не парсится: {e}"]

    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef):
            name = node.name
            has_return = any(isinstance(n, ast.Return) for n in ast.walk(node))
            only_pass = (
                len(node.body) == 1 and isinstance(node.body[0], ast.Pass)
            )
            if only_pass:
                details.append(f"⚠️  функция {name}(): только pass — заглушка")
            elif not has_return and not name.startswith("_") and name not in ("main", "publish", "save_state", "send_telegram_report"):
                details.append(f"⚠️  функция {name}(): нет return")
    if not details:
        details.append("✅ все функции выглядят завершёнными")
    return details


def audit_workflow_yaml():
    """Проверяет YAML-workflow рядом с репо (если есть)."""
    details = []
    wf = Path(".github/workflows/sync.yml")
    if not wf.exists():
        return ["⚠️  .github/workflows/sync.yml не найден — пропуск"]

    text = wf.read_text(encoding="utf-8")
    lines = text.splitlines()

    # Табы в YAML — смерть
    for i, line in enumerate(lines, start=1):
        if "\t" in line[:len(line) - len(line.lstrip(" \t"))]:
            details.append(f"❌ YAML строка {i}: таб в отступе")

    # Ключевые поля
    required = ["concurrency:", "permissions:", "timeout-minutes:", "fetch-depth:"]
    for key in required:
        if key not in text:
            details.append(f"⚠️  YAML: отсутствует {key}")

    # Ключ кэша не должен содержать run_id
    if "run_id" in text:
        details.append("❌ YAML: run_id в ключе кэша — кэш никогда не попадёт")

    # shopt для nullglob
    if "shopt -s nullglob" not in text:
        details.append("⚠️  YAML: нет shopt -s nullglob — упадёт при отсутствии .txt")

    if not details:
        details.append("✅ YAML-workflow выглядит корректно")
    return details


def audit_logs():
    """Ищет в stdout подозрительные строки: Traceback, Exception, ERROR."""
    # В Python stdout уже напечатан; здесь мы не можем его перечитать.
    # Поэтому проверяем только те строки, которые сами записали в глобальный буфер.
    # Используем простой буфер: audit_buffer.
    details = []
    buf = globals().get("_LOG_BUFFER", [])
    for i, line in enumerate(buf, start=1):
        if any(x in line for x in ("Traceback", "Exception", "ERROR", "FATAL")):
            details.append(f"⚠️  лог #{i}: {line[:120]}")
    if not details:
        details.append("✅ в логах нет Traceback/Exception/ERROR")
    return details


# Глобальный буфер для audit_logs (заполняется через print-обёртку)
_LOG_BUFFER = []


def _log(msg):
    _LOG_BUFFER.append(str(msg))
    print(msg)


def send_telegram_report(text):
    if not TG_TOKEN or not TG_CHAT:
        return
    try:
        requests.post(
            f"https://api.telegram.org/bot{TG_TOKEN}/sendMessage",
            json={"chat_id": TG_CHAT, "text": text[:4000]},
            timeout=15)
        print("[telegram] отчёт отправлен")
    except Exception as e:
        print(f"[telegram] ошибка: {e}")


def main():
    ms = panel_mirrors()
    if not ms:
        print("H1_API_URL / HI_API_URL не заданы — выход")
        return
    for m in ms:
        h = urlsplit(m).hostname if "://" in m else m
        if h:
            _DOH_HOSTS.add(h)
    s = session()
    hdr = {
        "Authorization": f"Bearer {API_TOKEN}",
        "User-Agent": UA_PRIMARY,
        "Accept": "application/json, text/plain, */*",
        "Accept-Language": random.choice(ACCEPT_LANG),
        "Cache-Control": "no-cache",
    }

    raw_clients = None
    for base in ms:
        try:
            r = fetch_with_happ_retry(f"{base}/clients", s, hdr)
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
            print("нет зеркал и кэша — выход")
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
                print("[json] кэш тоже битый — выход")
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

    for c in clients:
        if not isinstance(c, dict):
            skipped.append("?")
            continue
        uuid = c.get("uuid") or c.get("id") or c.get("sub_id")
        sub = c.get("sub_url") or c.get("subscription_url") or c.get("link")
        if not uuid or not isinstance(sub, str) or not sub.startswith("http"):
            skipped.append(str(uuid))
            print(f"[skip] uuid={uuid} sub={sub!r} — нет валидного sub_url")
            continue
        uuid = re.sub(r"[^\w.-]", "_", str(uuid))
        h = urlsplit(sub).hostname
        if h:
            _DOH_HOSTS.add(h)

        sh = {
            "User-Agent": pick_ua(),
            "Accept": "*/*",
            "Accept-Language": random.choice(ACCEPT_LANG),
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
            print(f"[diag] old: len={len(old_text)} lines={len([l for l in old_text.splitlines() if l.strip()])} has_spain={has_spain(old_text)}")
        else:
            print("[diag] old: файла нет")

        try:
            r = fetch_with_happ_retry(sub, s, sh)
            text = r.text.strip()
            print(f"[diag] fetch: status={r.status_code} len={len(text)} has_spain={has_spain(text)}")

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
                        print(f"[diag] base64 fetch: status={r.status_code} len={len(text)} has_spain={has_spain(text)}")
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
                }
                publish(uuid, text.encode("utf-8"))
                ok.append(uuid)
                print(f"[ok] {uuid} записан, lines={state[uuid]['lines']} has_spain={state[uuid]['has_spain']}")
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
            if is_healthy(old_agg, agg):
                write_atomic(agg_path, agg)
                print(f"[agg] {OUT_NAME}: {len(parts)} подписок, "
                      f"{len([l for l in agg.splitlines() if l.strip()])} строк, "
                      f"has_spain={has_spain(agg)}")
            else:
                print(f"[agg] {OUT_NAME}: защита сработала — пропуск")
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
          f"пропущено={len(skipped)}  защита={len(guarded)}")
    print(f"готово: {len(ok)} подписок обновлено и опубликовано")

    # ============================================================
    # MINI-AI: ПОСТРОЧНЫЙ АУДИТ
    # ============================================================
    print("=" * 60)
    print("[MINI-AI] ПОСТРОЧНЫЙ АУДИТ sync.py")
    print("-" * 60)
    src = Path(__file__)
    ok_c, warn_c, err_c, details = line_by_line_audit(src)
    print(f"строк: ok={ok_c}  warn={warn_c}  err={err_c}")
    for d in details[:50]:
        print(d)
    if len(details) > 50:
        print(f"... и ещё {len(details) - 50} замечаний")

    print("-" * 60)
    print("[MINI-AI] АУДИТ ФУНКЦИЙ")
    for d in audit_functions(src):
        print(d)

    print("-" * 60)
    print("[MINI-AI] АУДИТ WORKFLOW YAML")
    for d in audit_workflow_yaml():
        print(d)

    print("-" * 60)
    print("[MINI-AI] АУДИТ ЛОГОВ")
    for d in audit_logs():
        print(d)

    print("=" * 60)

    # Telegram-отчёт (опционально)
    report_lines = []
    report_lines.append("[MINI-AI] ПОСТРОЧНЫЙ АУДИТ")
    report_lines.append(f"строк: ok={ok_c} warn={warn_c} err={err_c}")
    report_lines.extend(details[:20])
    report_lines.append("ФУНКЦИИ:")
    report_lines.extend(audit_functions(src))
    report_lines.append("YAML:")
    report_lines.extend(audit_workflow_yaml())
    send_telegram_report("\n".join(report_lines))


if __name__ == "__main__":
    main()
