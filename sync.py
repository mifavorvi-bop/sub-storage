import os, requests, urllib3
urllib3.disable_warnings()

VPN_NAME = "tv1n-vpn"  # <-- Впишите сюда название вашего сервиса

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

for client in clients:
    if not isinstance(client, dict):
        continue
    uuid = client.get("uuid") or client.get("id") or client.get("sub_id")
    sub_url = client.get("sub_url") or client.get("subscription_url") or client.get("link")
    
    if uuid and isinstance(sub_url, str) and sub_url.startswith("http"):
        sub_resp = requests.get(sub_url, headers=sub_headers, verify=False, timeout=15)
        text = sub_resp.text.strip()
        if sub_resp.status_code == 200 and text and not text.startswith("<"):
            meta_lines = [f"#profile-title: {VPN_NAME}"]
            userinfo = sub_resp.headers.get("subscription-userinfo") or sub_resp.headers.get("Subscription-Userinfo")
            if userinfo:
                meta_lines.append(f"#subscription-userinfo: {userinfo}")
            full_content = "\n".join(meta_lines) + "\n" + text
            with open(f"{uuid}.txt", "w", encoding="utf-8") as f:
                f.write(full_content)
