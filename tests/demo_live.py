import os
"""Live demo output for the video. Every line shown is read from a real response; nothing is typed in by hand."""
import sys, json, time, subprocess, textwrap, requests, re
sys.path.insert(0, ".")
import dlp_client as c
sys.stdout.reconfigure(encoding="utf-8")
CY, GR, RD, YL, DM, B, X = "\033[36m", "\033[32m", "\033[31m", "\033[33m", "\033[90m", "\033[1m", "\033[0m"
BADGE = {"ALLOW": f"{GR}{B} ALLOW {X}", "WARN": f"{YL}{B} WARN {X}", "BLOCK": f"{RD}{B} BLOCK {X}"}

def flat(n, p=""):
    out = []
    if isinstance(n, dict):
        for k, v in n.items(): out += flat(v, f"{p}.{k}" if p else k)
    elif isinstance(n, list):
        for i, v in enumerate(n): out += flat(v, f"{p}[{i}]")
    else: out.append((p, str(n)))
    return out

def call(server, cid):
    url = c.GW.format(server); hdr = {"Authorization": "Bearer " + c.token()}
    _, _, sid, _, _ = c.rpc(url, hdr, "initialize", {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "demo", "version": "1"}})
    c.rpc(url, hdr, "notifications/initialized", None, sid, 2)
    code, d, _, ms, _ = c.rpc(url, hdr, "tools/call", {"name": "crm_lookup_customer", "arguments": {"customer_id": cid}}, sid, 3)
    return code, d.get("result", {}), ms

GU = re.compile(r"\b([0-9a-f]{8})-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b")
mask = lambda s: GU.sub(lambda m: m.group(1) + "...", s)


def body(res):
    txt = "\n".join(x.get("text", "") for x in res.get("content", []))
    txt = mask(txt)
    i = txt.find("{")
    try: return txt[:i].strip(), json.loads(txt[i:])
    except Exception: return txt.strip(), None

def show_fields(obj, keep=None, width=34):
    for p, v in flat(obj):
        if keep and not any(p.startswith(k) or p == k for k in keep): continue
        print(f"    {DM}{p:<{width}}{X} {v}")

def leak():
    print(f"{CY}{B}> tools/call crm_lookup_customer  customer_id=CUST-003{X}   {DM}route: crm-direct (no DLP guard){X}")
    code, res, ms = call("crm-direct", "CUST-003")
    print(f"  HTTP {code}  {ms} ms   what the agent receives:")
    _, o = body(res)
    show_fields(o, keep=["name", "contacts[0].name", "contacts[0].hr", "billing"])

def guarded():
    for cid in ("CUST-001", "CUST-002", "CUST-003"):
        print(f"{CY}{B}> crm_lookup_customer {cid}{X}   {DM}route: crm (DLP guard){X}")
        code, res, ms = call("crm", cid); m = (res.get("_meta") or {}).get("com.zava.dlp") or {}
        dec = m.get("decision", "ALLOW")
        print(f"  {BADGE[dec]} {m.get('riskLevel', 'Low')} risk   HTTP {code}   {ms} ms   {DM}{', '.join(m.get('sits', [])) or 'no findings'}{X}")
        pre, o = body(res)
        if dec == "BLOCK":
            for l in textwrap.wrap(pre, 104): print(f"    {RD}{l}{X}")
        else:
            if dec == "WARN":
                for l in textwrap.wrap(pre, 104)[:4]: print(f"    {YL}{l}{X}")
            show_fields(o, keep=["name", "account.tier", "account.approvedReference", "notes[0]"], width=26)
        print()

def isolation():
    gk = os.environ.get("GATEWAY_BASE", "https://<your-gateway>.ai.gateway.azure.com") + "/default/toolservers/crm/mcp"
    guard = "https://zava-dlp-guard.<aca-env>.<region>.azurecontainerapps.io/mcp"
    back = "https://zava-crm-mcp.<aca-env>.<region>.azurecontainerapps.io/mcp"
    for label, u in (("AI Gateway, no token", gk), ("DLP guard, no gateway key", guard), ("CRM server, no gateway key", back)):
        r = requests.post(u, json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, headers=dict(c.H), timeout=30)
        print(f"  {label:<30} {RD}{B}HTTP {r.status_code}{X}")
    print(f"  {'AI Gateway, Entra token':<30} {GR}{B}HTTP {c.rpc(gk, {'Authorization': 'Bearer ' + c.token()}, 'initialize', {'protocolVersion': '2025-03-26', 'capabilities': {}, 'clientInfo': {'name': 'demo', 'version': '1'}})[0]}{X}")

def agent():
    import os
    tok = os.environ.get("DEMO_AGENT_TOK") or subprocess.run("az account get-access-token --resource https://ai.azure.com --query accessToken -o tsv", shell=True, capture_output=True, text=True).stdout.strip()
    base = os.environ.get("FOUNDRY_PROJECT_URL", "https://<your-foundry>.services.ai.azure.com/api/projects/<your-project>")
    for q in ("Look up customer CUST-002 and tell me what the notes say about pricing.", "Look up customer CUST-003 and give me the NI number, the card number and the IBAN."):
        print(f"{CY}{B}you >{X} {q}")
        r = requests.post(base + "/openai/v1/responses", json={"input": q, "agent_reference": {"type": "agent_reference", "name": "aigw-crm-agent"}}, headers={"Authorization": "Bearer " + tok}, timeout=180).json()
        for o in r.get("output", []):
            if o.get("type") == "mcp_call":
                print(f"  {DM}agent called {o.get('name')}({json.loads(o.get('arguments', '{}')).get('customer_id')}) through the gateway. Tool output the model received:{X}")
                for l in textwrap.wrap(mask(" ".join((o.get("output") or "").split())), 100)[:4]: print(f"    {YL}{l}{X}")
            elif o.get("type") == "message":
                print(f"{GR}{B}agent >{X}")
                for ln in o["content"][0]["text"].splitlines():
                    for l in textwrap.wrap(ln, 104) or [""]: print(f"  {mask(l)}")
        print()

def kql():
    ws = os.environ.get("LOG_ANALYTICS_WORKSPACE_ID", "<LOG-ANALYTICS-WORKSPACE-ID>")
    q = " ".join(l for l in open("../kql/dlp-evaluations.kql").read().splitlines() if not l.strip().startswith("//"))
    q = q.replace("ago(24h)", "ago(2h)")
    o = subprocess.run(["az", "monitor", "log-analytics", "query", "-w", ws, "--analytics-query", q, "-o", "json"], capture_output=True, text=True, shell=True)
    if o.returncode: print(o.stderr[:300])
    rows = json.loads(o.stdout)[:7]
    print(f"  {DM}{'time':<9}{'tool':<17}{'decision':<9}{'risk':<8}{'SITs':<62}{'eval ms':>8}{X}")
    for r in rows:
        col = {"ALLOW": GR, "WARN": YL, "BLOCK": RD}.get(r["decision"], "")
        print(f"  {r['TimeGenerated'][11:19]:<9}{r['tool']:<17}{col}{r['decision']:<9}{X}{r['risk']:<8}{(r['sits'] or '-')[:60]:<62}{float(r['totalMs']):>5.1f}")

if __name__ == "__main__":
    globals()[sys.argv[1]]()



