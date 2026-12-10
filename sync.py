import os
import base64
import requests
import urllib3

urllib3.disable_warnings()

api_url = (os.getenv("HI_API_URL") or "").rstrip("/")
api_token = os.getenv("HI_API_TOKEN") or ""

if not api_url or not api_token:
    print("Ошибка: не найдены секреты. Доступные переменные:", [k for k in os.environ if "API" in k or "HI" in k])
    exit(1)

headers = {"Authorization": f"Bearer {api_token}"}
sub_headers = {"User-Agent": "Happ/1.0 (v2rayNG)"}

resp = requests.get(f"{api_url}/clients", headers=headers, verify=False, timeout=15)
data = resp.json() if resp.status_code == 200 else []

if isinstance(data, dict):
    clients = data.get("clients") or data.get("data") or data.get("items") or list(data.values())
else:
    clients = data

for client in clients:
    if not isinstance(client, dict):
        continue
    uuid = client.get("uuid") or client.get("id") or client.get("sub_id")
    sub_url = client.get("sub_url") or client.get("subscription_url") or client.get("link")

    if uuid and isinstance(sub_url, str) and sub_url.startswith("http"):
        try:
            sub_resp = requests.get(sub_url, headers=sub_headers, verify=False, timeout=15)
            text = sub_resp.text.strip()
            if text.startswith("aHR0c"):
                decoded = base64.b64decode(text + "==").decode("utf-8", errors="ignore").strip()
                if decoded.startswith("http"):
                    sub_resp = requests.get(decoded, headers=sub_headers, verify=False, timeout=15)
                    text = sub_resp.text.strip()
            if sub_resp.status_code == 200 and text and not text.startswith("<"):
                with open(f"{uuid}.txt", "w", encoding="utf-8") as f:
                    f.write(text)
        except Exception as e:
            print(f"Error for {uuid}: {e}")
