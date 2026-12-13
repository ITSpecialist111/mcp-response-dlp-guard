import ast, json, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "dlp-guard"))
import engine

pol = engine.Policy(json.loads((ROOT / "dlp-guard" / "policy.json").read_text(encoding="utf-8")))
src = (ROOT / "crm-mcp" / "server.py").read_text(encoding="utf-8").split("CUSTOMERS = ")[1].split("\n\n\n@mcp")[0]
CUST = ast.literal_eval(src)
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
 "ctx lower NINO": ("national insurance number: ja 48 29 13 c", "BLOCK"), "fullwidth IBAN": ("\uff27\uff22\uff18\uff12 WEST 1234 5698 7654 32", "BLOCK"),
 "IBAN + trailing word": ("BE68 5390 0754 7034 paid", "BLOCK"), "double-space NINO": ("NI JA  48 29  13  C", "BLOCK"),
 "expanded IBAN (SE)": ("SE45 5000 0000 0583 9825 7466", "BLOCK"), "sensitive JSON key": ({"JA 48 29 13 C": "ok"}, "BLOCK"),
 "fp: time text": ("Meet at 10 30 15 a.m. sharp", "ALLOW"), "fp: lower ref": ("Your ref is st 12 34 56 b", "ALLOW"), "fp: lower ticket": ("Ticket: ab123456a", "ALLOW"),
 "fp: json id": ({"id": "ab123456c"}, "ALLOW"), "fp: http": ("HTTP/1.1 200 re 22 33 44 d", "ALLOW"), "fp: uuid": ("3f2504e0-4f89-11d3-9a0c-0305e82c3301", "ALLOW"),
 "fp: iso date + phone": ("2026-12-11T15:00:00Z call +44 20 7946 0958", "ALLOW"), "fp: english": ("The quick brown fox jumps over the lazy dog 12 times.", "ALLOW"),
 "allow-listed token only": ("ZAV-INT-0002", "ALLOW"), "non-listed ref": ("ZAV-RES-1234", "WARN"), "mixed allow+high": ("ZAV-INT-0001 and JA 482913 C", "BLOCK")}
for n, (p, d) in cases.items():
    v = engine.evaluate(pol, "t", {}, p); good = v["decision"] == d; ok &= good
    if n == "sensitive JSON key":
        leaked_in_path = any("JA 48 29 13 C" in pth for m in v["matches"] for pth in m["paths"])
        good &= not leaked_in_path; ok &= good
    print(f"edge {n:26s}", v["decision"], "PASS" if good else f"FAIL (want {d})")

# In-place structured JSON redaction & per-SIT allow-list checks
red_payload = {"content": [{"type": "text", "text": json.dumps({"note": "NI JA 48 29 13 C, ref ZAV-INT-0001"})}]}
red_out, red_cnt = engine.redact(pol, red_payload)
red_text = red_out["content"][0]["text"]
red_ok = red_cnt == 1 and "JA 48 29 13 C" not in red_text and "[REDACTED:UK_NATIONAL_INSURANCE_NUMBER]" in red_text and "ZAV-INT-0001" in red_text
ok &= red_ok
print(f"edge {'redact json-in-string':26s}", f"count={red_cnt}", "PASS" if red_ok else "FAIL")

scoped_cfg = json.loads(json.dumps(pol.cfg))
scoped_cfg["allowList"]["bySit"] = {"ZAVA_RESTRICTED_INTERNAL_REFERENCE": {"values": ["ZAV-RES-9999"]}}
scoped_pol = engine.Policy(scoped_cfg)
v_scoped = engine.evaluate(scoped_pol, "t", {}, "ZAV-RES-9999")
scoped_ok = v_scoped["decision"] == "ALLOW" and len(v_scoped["suppressedByAllowList"]) == 1
ok &= scoped_ok
print(f"edge {'per-SIT allowList':26s}", v_scoped["decision"], "PASS" if scoped_ok else "FAIL")

print("ALL PASS" if ok else "FAILURES"); sys.exit(0 if ok else 1)
