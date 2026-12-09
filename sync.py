import os, base64, requests, urllib3
urllib3.disable_warnings()

api_url = os.environ["H1_API_URL"].rstrip("/")
api_token = os.environ["H1_API_TOKEN"]
headers = {"Authorization": f"Bearer {api_token}"}

resp = requests.get(f"{api_url}/clients", headers=headers, verify=False, timeout=15)
data = resp.json() if resp.status_code == 200 else []

if isinstance(data, dict):
    clients = data.get("clients") or data.get("data") or data.get("items") or list(data.values())
else:
    clients = data

print(f"Found {len(clients)} items")

for client in clients:
    if not isinstance(client, dict):
        print("Unexpected item format:", type(client), str(client)[:100])
        continue
    uuid = client.get("uuid") or client.get("id") or client.get("sub_id")
    links = client.get("links") or [client.get("link") or client.get("sub_url") or ""]
    raw_text = "\n".join(filter(None, links))
    if uuid and raw_text:
        b64_content = base64.b64encode(raw_text.encode("utf-8")).decode("utf-8")
        with open(f"{uuid}.txt", "w", encoding="utf-8") as f:
            f.write(b64_content)
        print(f"Saved {uuid}.txt")
