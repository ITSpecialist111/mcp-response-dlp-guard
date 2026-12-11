"""Deterministic DLP engine for structured JSON: flatten -> detect -> allow-list precedence -> tier -> verdict.
Matched values are never returned or logged; only SIT names, counts and field paths."""
import json, re, time, unicodedata, uuid

TIERS = {"Low": 0, "Medium": 1, "High": 2}


def luhn_ok(digits):
    s, alt = 0, False
    for ch in reversed(digits):
        n = int(ch)
        if alt:
            n *= 2
            if n > 9:
                n -= 9
        s += n
        alt = not alt
    return s % 10 == 0


_CARD_BIN = re.compile(r"^(?:4\d{12}(?:\d{3}(?:\d{3})?)?|5[1-5]\d{14}|2(?:2[2-9]\d|[3-6]\d\d|7[01]\d|720)\d{12}|3[47]\d{13}|6(?:011|5\d\d)\d{12}|3(?:0[0-5]|[68]\d)\d{11})$")
_CARD = re.compile(r"(?<![\d])(?:\d[ -]?){12,18}\d(?![\d])")
_NINO = re.compile(r"\b[A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z][ \t]{0,2}\d{2}[ \t]{0,2}\d{2}[ \t]{0,2}\d{2}[ \t]{0,2}[A-D]\b")
_NINO_CTX = re.compile(r"(?i:\b(?:ni|nino|n\.i\.|national\s+insurance(?:\s+(?:number|no\.?))?)\b[^A-Za-z0-9]{0,12})([A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z][ \t]{0,2}\d{2}[ \t]{0,2}\d{2}[ \t]{0,2}\d{2}[ \t]{0,2}[A-D])\b", re.I)
_NINO_BAD = {"BG", "GB", "NK", "KN", "TN", "NT", "ZZ"}
_IBAN = re.compile(r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,4})?\b", re.I)
_IBAN_LEN = {"GB": 22, "DE": 22, "FR": 27, "IE": 22, "NL": 18, "ES": 24, "IT": 27, "BE": 16, "CH": 21}
_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})*\.[A-Za-z]{2,24}\b")


def norm(v):
    return re.sub(r"[\s-]", "", v).upper()


def d_uk_nino(s, cfg):
    """Upper-case anywhere; any case only when a NI context word precedes it (avoids matching ordinary lower-case text)."""
    out = [m.group(0) for m in _NINO.finditer(s) if m.group(0)[:2] not in _NINO_BAD]
    out += [m.group(1) for m in _NINO_CTX.finditer(s) if m.group(1)[:2].upper() not in _NINO_BAD and m.group(1) not in out]
    return out


def d_credit_card(s, cfg):
    out = []
    for m in _CARD.finditer(s):
        digits = re.sub(r"[ -]", "", m.group(0))
        if 13 <= len(digits) <= 19 and _CARD_BIN.match(digits) and luhn_ok(digits):
            out.append(m.group(0))
    return out


def d_iban(s, cfg):
    out = []
    for m in _IBAN.finditer(s):
        v = re.sub(r"\s", "", m.group(0)).upper()
        n = _IBAN_LEN.get(v[:2], 0)
        if not n or len(v) < n:
            continue
        v = v[:n]
        r = v[4:] + v[:4]
        if int("".join(str(int(c, 36)) for c in r)) % 97 == 1:
            out.append(m.group(0))
    return out


def d_regex(s, cfg):
    return [m.group(0) for m in re.finditer(cfg["pattern"], s)]


def d_email(s, cfg):
    return _EMAIL.findall(s)


DETECTORS = {"uk_nino": d_uk_nino, "credit_card": d_credit_card, "iban": d_iban, "regex": d_regex, "email": d_email}


def flatten(node, path="$", depth=0, out=None):
    """Yield (path, string) for every scalar, including numbers, and JSON embedded in strings (MCP text content)."""
    if out is None:
        out = []
    if depth > 40:
        return out
    if isinstance(node, dict):
        for k, v in node.items():
            flatten(v, f"{path}.{k}", depth + 1, out)
    elif isinstance(node, list):
        for i, v in enumerate(node):
            flatten(v, f"{path}[{i}]", depth + 1, out)
    elif isinstance(node, bool) or node is None:
        pass
    elif isinstance(node, (int, float)):
        out.append((path, str(node)))
    elif isinstance(node, str):
        t = node.strip()
        if t[:1] in "{[" and t[-1:] in "}]":
            try:
                flatten(json.loads(t), path + "<json>", depth + 1, out)
                return out
            except Exception:
                pass
        out.append((path, node))
    return out


class Policy:
    def __init__(self, cfg):
        self.cfg = cfg
        self.version = cfg["version"]
        self.allow_vals = {norm(v) for v in cfg["allowList"].get("values", [])}
        self.allow_pat = [re.compile(p) for p in cfg["allowList"].get("patterns", [])]

    def allowed(self, value):
        n = norm(value)
        return n in self.allow_vals or any(p.search(value) or p.search(n) for p in self.allow_pat)


def evaluate(policy, tool, caller, payload, correlation_id=None):
    t0 = time.perf_counter()
    cid = correlation_id or str(uuid.uuid4())
    raw = json.dumps(payload, default=str)
    if len(raw) > policy.cfg.get("maxPayloadBytes", 1_000_000):
        raise ValueError("payload_too_large")
    items = [(pth, unicodedata.normalize("NFKC", s)) for pth, s in flatten(payload)]
    found, suppressed = {}, {}
    for sit in policy.cfg["sits"]:
        fn = DETECTORS[sit["detector"]]
        for path, s in items:
            for val in fn(s, sit):
                bucket = suppressed if policy.allowed(val) else found
                e = bucket.setdefault(sit["name"], {"count": 0, "paths": []})
                e["count"] += 1
                if len(e["paths"]) < 5 and path not in e["paths"]:
                    e["paths"].append(path)
    matches, risk = [], "Low"
    for sit in policy.cfg["sits"]:
        e = found.get(sit["name"])
        if e and e["count"] >= sit.get("minCount", 1):
            matches.append({"sit": sit["name"], "purviewSit": sit.get("purviewSit"), "tier": sit["tier"], "count": e["count"], "paths": e["paths"]})
            if TIERS[sit["tier"]] > TIERS[risk]:
                risk = sit["tier"]
    decision = policy.cfg["decisions"][risk]
    sup = [{"sit": k, "count": v["count"]} for k, v in suppressed.items()]
    if matches:
        reason = f"{risk} risk: " + ", ".join(f"{m['sit']} x{m['count']}" for m in matches)
    elif sup:
        reason = "Low risk: only allow-listed identifiers found (" + ", ".join(f"{s['sit']} x{s['count']}" for s in sup) + ")"
    else:
        reason = "Low risk: no sensitive information types detected"
    return {"decision": decision, "riskLevel": risk, "matches": matches, "suppressedByAllowList": sup, "reason": reason,
            "correlationId": cid, "policyVersion": policy.version, "tool": tool, "fieldsInspected": len(items),
            "latencyMs": round((time.perf_counter() - t0) * 1000, 2)}
