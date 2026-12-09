import os, base64, requests, urllib3
urllib3.disable_warnings()

api_url = os.environ["H1_API_URL"].rstrip("/")
api_token = os.environ["H1_API_TOKEN"]
headers = {"Authorization": f"Bearer {api_token}"}

resp = requests.get(f"{api_url}/clients", headers=headers, verify=False, timeout=15)
clients = resp.json() if resp.status_code == 200 else []

for client in clients:
    uuid = client.get("uuid") or client.get("id")
    links = client.get("links") or [client.get("link", "")]
    raw_text = "\n".join(filter(None, links))
    if uuid and raw_text:
        b64_content = base64.b64encode(raw_text.encode("utf-8")).decode("utf-8")
        with open(f"{uuid}.txt", "w", encoding="utf-8") as f:
            f.write(b64_content)
