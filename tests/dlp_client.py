"""DLP PoC test client. Usage: python dlp_client.py <server> <label> [customer ids]
Calls tools/call crm_lookup_customer through the AI Gateway with a delegated Entra token and prints a safe summary
(never prints the sensitive values: reports whether known sensitive markers reached the caller)."""
import sys, json, time, subprocess, requests
import os
GW = os.environ.get("GATEWAY_BASE", "https://<your-gateway>.ai.gateway.azure.com") + "/default/toolservers/{}/mcp"
H = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
MARKERS = {"NINO": "JA 48 29 13 C", "CARD": "5555 5555 5555 4444", "IBAN": "GB82 WEST", "RESTRICTED": "ZAV-INT-4471", "APPROVED": "ZAV-INT-0001"}

def token():
    import os
    if os.environ.get("DEMO_TOK"): return os.environ["DEMO_TOK"]
    return subprocess.run("az account get-access-token --resource https://ai.gateway.azure.com --query accessToken -o tsv",
                          shell=True, capture_output=True, text=True).stdout.strip()

def rpc(url, hdr, method, params=None, sid=None, i=1):
    h = dict(H, **hdr)
    if sid: h["mcp-session-id"] = sid
    b = {"jsonrpc": "2.0", "method": method, "id": i}
    if params is not None: b["params"] = params
    t = time.perf_counter(); r = requests.post(url, headers=h, json=b, timeout=90); ms = int((time.perf_counter() - t) * 1000)
    data = None
    for line in r.text.splitlines():
        if line.startswith("data:"): data = json.loads(line[5:])
    if data is None:
        try: data = r.json()
        except Exception: data = {"raw": r.text[:200]}
    return r.status_code, data, r.headers.get("mcp-session-id"), ms, r.headers

def run(server, label, ids, tool="crm_lookup_customer"):
    url = GW.format(server); hdr = {"Authorization": "Bearer " + token()}
    c, d, sid, _, _ = rpc(url, hdr, "initialize", {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "dlp-poc", "version": "1"}})
    if c != 200: print("init failed", c, str(d)[:200]); return []
    rpc(url, hdr, "notifications/initialized", None, sid, 2)
    out = []
    for cid in ids:
        c, d, _, ms, rh = rpc(url, hdr, "tools/call", {"name": tool, "arguments": {"customer_id": cid}}, sid, 3)
        res = d.get("result", {}); blob = json.dumps(res)
        leaked = [k for k, v in MARKERS.items() if v in blob]
        meta = res.get("_meta", {})
        row = {"label": label, "customer": cid, "http": c, "isError": res.get("isError"), "ms": ms, "markers_reaching_caller": leaked,
               "dlp": meta.get("com.zava.dlp"), "gw_denial": meta.get("com.microsoft.azure.ai.gateway/denial"),
               "first_text": (res.get("content") or [{}])[0].get("text", "")[:110].replace("\n", " ")}
        print(json.dumps(row)); out.append(row)
    return out

if __name__ == "__main__":
    run(sys.argv[1], sys.argv[2], sys.argv[3:] or ["CUST-001", "CUST-002", "CUST-003"])
