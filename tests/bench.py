import sys, json, statistics as st
import dlp_client as c
n = int(sys.argv[1]) if len(sys.argv) > 1 else 10
res = {}
for server in ("crm-direct", "crm"):
    url = c.GW.format(server); hdr = {"Authorization": "Bearer " + c.token()}
    _, _, sid, _, _ = c.rpc(url, hdr, "initialize", {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "bench", "version": "1"}})
    c.rpc(url, hdr, "notifications/initialized", None, sid, 2)
    for cid in ("CUST-001", "CUST-002", "CUST-003"):
        ms, decs = [], set()
        for _ in range(n):
            code, d, _, t, _ = c.rpc(url, hdr, "tools/call", {"name": "crm_lookup_customer", "arguments": {"customer_id": cid}}, sid, 3)
            ms.append(t); r = d.get("result", {}); decs.add((r.get("_meta") or {}).get("com.zava.dlp", {}).get("decision", "n/a"))
        ms.sort(); res[f"{server}/{cid}"] = {"n": n, "p50": int(st.median(ms)), "p95": ms[int(len(ms) * .95) - 1], "max": ms[-1], "decisions": sorted(decs)}
        print(server, cid, res[f"{server}/{cid}"])
json.dump(res, open("../evidence/latency.json", "w"), indent=1)
