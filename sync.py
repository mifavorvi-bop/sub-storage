import os, base64, requests, urllib3
urllib3.disable_warnings()

VPN_NAME = "Мой VPN"  # <-- Впишите сюда название вашего сервиса

api_url = os.environ["H1_API_URL"].rstrip("/")
api_token = os.environ["H1_API_TOKEN"]
headers = {"Authorization": f"Bearer {api_token}"}
sub_headers = {"User-Agent": "Happ/1.0 (v2rayNG)"}

resp = requests.get(f"{api_url}/clients", headers=headers, verify=False, timeout=15)
data = resp.json() if resp.status_code == 200 else []

if isinstance(data, dict):
    clients = data.get("clients") or data.get("data") or data.get("items") or list(data.values())
else:
    clients = data

title_b64 = base64.b64encode(VPN_NAME.encode("utf-8")).decode("utf-8")

for client in clients:
    if not isinstance(client, dict):
        continue
    uuid = client.get("uuid") or client.get("id") or client.get("sub_id")
    sub_url = client.get("sub_url") or client.get("subscription_url") or client.get("link")
    
    if uuid and isinstance(sub_url, str) and sub_url.startswith("http"):
        sub_resp = requests.get(sub_url, headers=sub_headers, verify=False, timeout=15)
        text = sub_resp.text.strip()
        if sub_resp.status_code == 200 and text and not text.startswith("<"):
            # Если панель отдала сплошной Base64 без заголовков — расшифровываем в обычные строки
            if not text.startswith("#") and "://" not in text:
                try:
                    padded = text + "=" * ((4 - len(text) % 4) % 4)
                    text = base64.b64decode(padded).decode("utf-8").strip()
                except Exception:
                    pass
            
            meta_lines = [f"#profile-title: base64:{title_b64}"]
            userinfo = sub_resp.headers.get("subscription-userinfo") or sub_resp.headers.get("Subscription-Userinfo")
            if userinfo:
                meta_lines.append(f"#subscription-userinfo: {userinfo}")
            
            # Убираем старые заголовки панели, если они были, чтобы не дублировать
            clean_body = "\n".join(line for line in text.splitlines() if not line.startswith("#profile-title"))
            full_content = "\n".join(meta_lines) + "\n" + clean_body
            
            with open(f"{uuid}.txt", "w", encoding="utf-8") as f:
                f.write(full_content)
