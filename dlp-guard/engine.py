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
_IBAN_LEN = {
    "AD": 24, "AE": 23, "AT": 20, "BE": 16, "BG": 22, "CH": 21, "CY": 28, "CZ": 24,
    "DE": 22, "DK": 18, "EE": 20, "ES": 24, "FI": 18, "FR": 27, "GB": 22, "GI": 23,
    "GR": 27, "HR": 21, "HU": 28, "IE": 22, "IS": 26, "IT": 27, "LI": 21, "LT": 20,
    "LU": 20, "LV": 21, "MC": 27, "MT": 31, "NL": 18, "NO": 15, "PL": 28, "PT": 25,
    "RO": 24, "SA": 24, "SE": 24, "SI": 19, "SK": 24, "SM": 27,
}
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
    """Yield (path, string) for every scalar, dict key, number, and JSON embedded in strings (MCP text content)."""
    if out is None:
        out = []
    if depth > 40:
        return out
    if isinstance(node, dict):
        for idx, (k, v) in enumerate(node.items()):
            if isinstance(k, str) and k:
                # Use an indexed placeholder path so a sensitive dict key is never echoed into telemetry.
                out.append((f"{path}.<key[{idx}]>", k))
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
        al = cfg.get("allowList") or {}
        self.allow_vals = {norm(v) for v in al.get("values", [])}
        self.allow_pat = [re.compile(p) for p in al.get("patterns", [])]
        self.allow_by_sit = {
            sit_name: (
                {norm(v) for v in sc.get("values", [])},
                [re.compile(p) for p in sc.get("patterns", [])],
            )
            for sit_name, sc in (al.get("bySit") or {}).items()
        }
        self.agent_overrides = cfg.get("agentOverrides") or {}
        self.tool_overrides = cfg.get("toolOverrides") or {}

    def decision_for(self, risk, tool=None, caller=None):
        """Resolve decision with precedence: toolOverrides > agentOverrides (agent_id/appid) > global decisions."""
        if tool and tool in self.tool_overrides:
            d = (self.tool_overrides[tool].get("decisions") or {}).get(risk)
            if d:
                return d, f"tool:{tool}"
        if isinstance(caller, dict):
            for key in (caller.get("agent_id"), caller.get("appid")):
                if key and key in self.agent_overrides:
                    d = (self.agent_overrides[key].get("decisions") or {}).get(risk)
                    if d:
                        return d, f"agent:{key}"
        return self.cfg["decisions"][risk], ""

    def allowed(self, value, sit_name=None):
        n = norm(value)
        if n in self.allow_vals or any(p.search(value) or p.search(n) for p in self.allow_pat):
            return True
        if sit_name and sit_name in self.allow_by_sit:
            vals, pats = self.allow_by_sit[sit_name]
            return n in vals or any(p.search(value) or p.search(n) for p in pats)
        return False


def _redact_string(policy, s, matched_sits):
    norm_s = unicodedata.normalize("NFKC", s)
    replacements = []
    for sit in policy.cfg["sits"]:
        if matched_sits is not None and sit["name"] not in matched_sits:
            continue
        fn = DETECTORS[sit["detector"]]
        for val in fn(norm_s, sit):
            if not policy.allowed(val, sit["name"]):
                replacements.append((val, f"[REDACTED:{sit['name']}]"))
    if not replacements:
        return s, 0
    out = norm_s
    count = 0
    for val, token in sorted(set(replacements), key=lambda x: len(x[0]), reverse=True):
        if val in out:
            count += out.count(val)
            out = out.replace(val, token)
    return out, count


def redact(policy, node, matched_sits=None, depth=0):
    """Return (redacted_node, count) replacing non-allow-listed sensitive values in-place across JSON & JSON-in-string."""
    if depth > 40:
        return node, 0
    if isinstance(node, dict):
        out, total = {}, 0
        for k, v in node.items():
            rk, ck = _redact_string(policy, k, matched_sits) if isinstance(k, str) else (k, 0)
            rv, cv = redact(policy, v, matched_sits, depth + 1)
            out[rk] = rv
            total += ck + cv
        return out, total
    if isinstance(node, list):
        out, total = [], 0
        for v in node:
            rv, cv = redact(policy, v, matched_sits, depth + 1)
            out.append(rv)
            total += cv
        return out, total
    if isinstance(node, bool) or node is None:
        return node, 0
    if isinstance(node, (int, float)):
        rs, c = _redact_string(policy, str(node), matched_sits)
        return (rs if c else node), c
    if isinstance(node, str):
        t = node.strip()
        if t[:1] in "{[" and t[-1:] in "}]":
            try:
                parsed = json.loads(t)
                rp, c = redact(policy, parsed, matched_sits, depth + 1)
                return (json.dumps(rp, indent=2) if c else node), c
            except Exception:
                pass
        return _redact_string(policy, node, matched_sits)
    return node, 0


def evaluate(policy, tool, caller, payload, correlation_id=None, direction="inbound"):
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
                bucket = suppressed if policy.allowed(val, sit["name"]) else found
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
    decision, override_src = policy.decision_for(risk, tool=tool, caller=caller)
    sup = [{"sit": k, "count": v["count"]} for k, v in suppressed.items()]
    if matches:
        reason = f"{risk} risk: " + ", ".join(f"{m['sit']} x{m['count']}" for m in matches)
    elif sup:
        reason = "Low risk: only allow-listed identifiers found (" + ", ".join(f"{s['sit']} x{s['count']}" for s in sup) + ")"
    else:
        reason = "Low risk: no sensitive information types detected"
    return {"decision": decision, "riskLevel": risk, "direction": direction, "policyOverride": override_src,
            "matches": matches, "suppressedByAllowList": sup, "reason": reason,
            "correlationId": cid, "policyVersion": policy.version, "tool": tool, "fieldsInspected": len(items),
            "latencyMs": round((time.perf_counter() - t0) * 1000, 2)}
