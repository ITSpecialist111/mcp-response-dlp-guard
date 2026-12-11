import sys, json
sys.path.insert(0, "../dlp-guard")
import engine
pol = engine.Policy(json.load(open("../dlp-guard/policy.json")))
sys.path.insert(0, "../crm-mcp")
import importlib.util
spec = importlib.util.spec_from_file_location("crm", "../crm-mcp/server.py")
src = open("../crm-mcp/server.py").read().split("CUSTOMERS = ")[1].split("\n\n\n@mcp")[0]
CUST = eval(src)
exp = {"CUST-001": ("ALLOW", "Low"), "CUST-002": ("WARN", "Medium"), "CUST-003": ("BLOCK", "High")}
ok = True
for cid, (d, r) in exp.items():
    wrapped = {"content": [{"type": "text", "text": json.dumps(CUST[cid], indent=2)}], "isError": False}
    v = engine.evaluate(pol, "lookup_customer", {}, wrapped)
    good = (v["decision"], v["riskLevel"]) == (d, r); ok &= good
    print(cid, v["decision"], v["riskLevel"], [m["sit"] for m in v["matches"]], v["suppressedByAllowList"], v["latencyMs"], "ms", "PASS" if good else "FAIL")
# edge cases
cases = {
 "luhn-fail card": ("4111 1111 1111 1112", "ALLOW"), "bad NINO prefix": ("BG 123456 A", "ALLOW"), "iban bad checksum": ("GB82 WEST 1234 5698 7654 33", "ALLOW"),
 "card as number": (5555555555554444, "BLOCK"), "nested array": ({"a": [{"b": {"c": "NI JA482913C"}}]}, "BLOCK"), "5 emails": (["a@b.co","c@d.co","e@f.co","g@h.co","i@j.co"], "WARN"),
 "lower-case IBAN": ("iban gb82west12345698765432", "BLOCK"), "lower-case NINO": ("ni ja 48 29 13 c", "BLOCK"), "compact IBAN": ("GB82WEST12345698765432", "BLOCK"), "lower-case bad checksum": ("gb82west12345698765433", "ALLOW"),
 "allow-listed token only": ("ZAV-INT-0002", "ALLOW"), "non-listed ref": ("ZAV-RES-1234", "WARN"), "mixed allow+high": ("ZAV-INT-0001 and JA 482913 C", "BLOCK")}
for n, (p, d) in cases.items():
    v = engine.evaluate(pol, "t", {}, p); good = v["decision"] == d; ok &= good
    print(f"edge {n:26s}", v["decision"], "PASS" if good else f"FAIL (want {d})")
print("ALL PASS" if ok else "FAILURES"); sys.exit(0 if ok else 1)
