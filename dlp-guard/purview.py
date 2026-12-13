"""Optional Microsoft Purview leg: Graph dataSecurityAndGovernance/protectionScopes/compute, processContent & contentActivities.
Sends outbound MCP arguments as uploadText and inbound MCP responses as downloadText so tenant DLP policies
for this Entra-registered app (SIT rules) can return structured policyActions, with contentActivities audit fallback."""
import asyncio, datetime, json, os, time
import httpx

TENANT = os.environ.get("PURVIEW_TENANT_ID", "")
APPID = os.environ.get("PURVIEW_CLIENT_ID", "")
SECRET = os.environ.get("PURVIEW_CLIENT_SECRET", "")
USER = os.environ.get("PURVIEW_USER_ID", "")
MAXCH = int(os.environ.get("PURVIEW_MAX_CHARS", "20000"))
USE_SCOPES = os.environ.get("PURVIEW_USE_SCOPES", "1") != "0"
SCOPE_TTL_S = float(os.environ.get("PURVIEW_SCOPE_TTL_S", "300"))

_tok = {"v": None, "exp": 0.0}
_tok_lock = None
_scope_cache = {}
_c = httpx.AsyncClient(timeout=10)


def validate_config():
    """Fail fast at startup if Purview mode is enabled without required credentials."""
    missing = [k for k, v in (
        ("PURVIEW_TENANT_ID", TENANT),
        ("PURVIEW_CLIENT_ID", APPID),
        ("PURVIEW_CLIENT_SECRET", SECRET),
        ("PURVIEW_USER_ID", USER),
    ) if not v]
    if missing:
        raise RuntimeError("Purview mode enabled but missing env vars: " + ", ".join(missing))


def _get_lock():
    global _tok_lock
    if _tok_lock is None:
        _tok_lock = asyncio.Lock()
    return _tok_lock


async def token():
    if _tok["v"] and time.time() < _tok["exp"] - 60:
        return _tok["v"]
    async with _get_lock():
        if _tok["v"] and time.time() < _tok["exp"] - 60:
            return _tok["v"]
        r = await _c.post(
            f"https://login.microsoftonline.com/{TENANT}/oauth2/v2.0/token",
            data={
                "client_id": APPID,
                "client_secret": SECRET,
                "scope": "https://graph.microsoft.com/.default",
                "grant_type": "client_credentials",
            },
        )
        if r.status_code != 200:
            raise RuntimeError(f"entra_token_{r.status_code}")
        j = r.json()
        if "access_token" not in j:
            raise RuntimeError("entra_token_missing")
        _tok["v"] = j["access_token"]
        _tok["exp"] = time.time() + int(j.get("expires_in", 3000))
        return _tok["v"]


def is_block_action(act):
    """Structurally detect blocking Purview policyActions (e.g. restrictAccessAction with restrictionAction=block)."""
    if not isinstance(act, dict):
        return False
    action = str(act.get("action") or "").lower()
    otype = str(act.get("@odata.type") or "").lower()
    restriction = str(act.get("restrictionAction") or "").lower()
    if restriction in ("block", "blockaccess"):
        return True
    if action in ("block", "blockaccess"):
        return True
    if action == "restrictaccess" or "restrictaccess" in otype:
        return restriction in ("", "block", "blockaccess")
    return False


def to_text(payload):
    """Flatten an MCP result or request params to readable text Purview classifiers expect (escaped JSON hides SITs)."""
    if isinstance(payload, str):
        return payload
    if isinstance(payload, dict):
        parts = []
        if "content" in payload or "structuredContent" in payload:
            for item in payload.get("content", []) or []:
                if isinstance(item, dict) and isinstance(item.get("text"), str):
                    parts.append(item["text"])
            if payload.get("structuredContent") is not None:
                parts.append(json.dumps(payload["structuredContent"], indent=2, default=str))
            if parts:
                return "\n".join(parts)
        return json.dumps(payload, indent=2, default=str)
    return json.dumps(payload, indent=2, default=str)


def _build_content_request(text, cid, activity, item_name=None):
    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    trunc = len(text) > MAXCH
    name = item_name or ("MCP tool request" if activity == "uploadText" else "MCP tool response")
    return {
        "contentEntries": [{
            "@odata.type": "microsoft.graph.processConversationMetadata",
            "identifier": cid,
            "content": {"@odata.type": "microsoft.graph.textContent", "data": text[:MAXCH]},
            "name": name,
            "correlationId": cid,
            "sequenceNumber": 0,
            "isTruncated": trunc,
            "createdDateTime": now,
            "modifiedDateTime": now,
        }],
        "activityMetadata": {"activity": activity},
        "deviceMetadata": {
            "deviceType": "Unmanaged",
            "operatingSystemSpecifications": {"operatingSystemPlatform": "Linux", "operatingSystemVersion": "6"},
        },
        "protectedAppMetadata": {
            "name": "zava-dlp-guard",
            "version": "1.0",
            "applicationLocation": {"@odata.type": "microsoft.graph.policyLocationApplication", "value": APPID},
        },
        "integratedAppMetadata": {"name": "zava-dlp-guard", "version": "1.0"},
    }


async def compute_protection_scopes(user_id=None, force=False):
    """Call protectionScopes/compute and cache ETag + scopes for the target user."""
    uid = user_id or USER
    cached = _scope_cache.get(uid)
    if not force and cached and (time.time() - cached["checkedAt"] < SCOPE_TTL_S):
        return cached
    tk = await token()
    headers = {"Authorization": "Bearer " + tk}
    if cached and cached.get("etag"):
        headers["If-None-Match"] = cached["etag"]
    r = await _c.post(
        f"https://graph.microsoft.com/v1.0/users/{uid}/dataSecurityAndGovernance/protectionScopes/compute",
        json={
            "activities": "uploadText,downloadText",
            "locations": [{"@odata.type": "microsoft.graph.policyLocationApplication", "value": APPID}],
        },
        headers=headers,
    )
    if r.status_code == 304 and cached:
        cached["checkedAt"] = time.time()
        return cached
    if r.status_code != 200:
        raise RuntimeError(f"graph_scope_{r.status_code}")
    j = r.json()
    entry = {"etag": r.headers.get("ETag", ""), "scopes": j.get("value", []) or [], "checkedAt": time.time()}
    _scope_cache[uid] = entry
    return entry


def resolve_execution_mode(scopes, activity):
    """Return 'inline', 'offline', or 'none' for the requested activity from computed protection scopes."""
    mode = "none"
    act_l = activity.lower()
    for sc in scopes or []:
        acts = [a.strip().lower() for a in str(sc.get("activities") or "").split(",") if a.strip()]
        if act_l in acts:
            em = str(sc.get("executionMode") or "").lower()
            if em == "evaluateinline":
                return "inline"
            if em == "evaluateoffline":
                mode = "offline"
    return mode


async def log_content_activity(text, cid, activity="downloadText", user_id=None, item_name=None, scope_id=None):
    """POST contentActivities for DSPM for AI Activity Explorer / Audit when no inline protection scope applies."""
    t0 = time.perf_counter()
    uid = user_id or USER
    body = {"contentMetadata": _build_content_request(text, cid, activity, item_name=item_name)}
    if scope_id:
        body["scopeIdentifier"] = scope_id
    tk = await token()
    r = await _c.post(
        f"https://graph.microsoft.com/v1.0/users/{uid}/dataSecurityAndGovernance/activities/contentActivities",
        json=body,
        headers={"Authorization": "Bearer " + tk, "Client-Request-Id": cid},
    )
    ms = round((time.perf_counter() - t0) * 1000, 1)
    if r.status_code not in (200, 201, 202, 204):
        raise RuntimeError(f"graph_activity_{r.status_code}")
    return {
        "blocked": False,
        "actions": ["contentActivity"],
        "latencyMs": ms,
        "state": "notInScope",
        "errors": 0,
        "activity": activity,
        "scopeExecutionMode": "none",
        "userIdSource": "caller_oid" if user_id else "configured_default",
    }


async def process(text, cid, activity="downloadText", user_id=None, item_name=None):
    """Evaluate text with Purview processContent. activity: 'uploadText' (outbound) or 'downloadText' (inbound)."""
    t0 = time.perf_counter()
    uid = user_id or USER
    body = {"contentToProcess": _build_content_request(text, cid, activity, item_name=item_name)}
    tk = await token()
    r = await _c.post(
        f"https://graph.microsoft.com/v1.0/users/{uid}/dataSecurityAndGovernance/processContent",
        json=body,
        headers={"Authorization": "Bearer " + tk, "Client-Request-Id": cid},
    )
    ms = round((time.perf_counter() - t0) * 1000, 1)
    if r.status_code not in (200, 202, 204):
        raise RuntimeError(f"graph_{r.status_code}")
    j = r.json() if r.content else {}
    acts = j.get("policyActions", []) or []
    blocked = any(is_block_action(a) for a in acts)
    state = j.get("protectionScopeState", "")
    if USE_SCOPES and str(state).lower() == "modified":
        # Recompute protection scopes asynchronously so future calls reflect updated Purview policies.
        try:
            asyncio.create_task(compute_protection_scopes(user_id=user_id, force=True))
        except RuntimeError:
            pass
    return {
        "blocked": blocked,
        "actions": [a.get("action") or a.get("@odata.type", "") for a in acts if isinstance(a, dict)],
        "latencyMs": ms,
        "state": state,
        "errors": len(j.get("processingErrors", []) or []),
        "activity": activity,
        "userIdSource": "caller_oid" if user_id else "configured_default",
    }


async def evaluate(text, cid, activity="downloadText", user_id=None, item_name=None):
    """Official Purview scope-first flow: protectionScopes/compute -> processContent (in-scope) or contentActivities (out-of-scope)."""
    if not USE_SCOPES:
        res = await process(text, cid, activity=activity, user_id=user_id, item_name=item_name)
        res["scopeExecutionMode"] = "bypassed"
        return res
    entry = await compute_protection_scopes(user_id=user_id)
    exec_mode = resolve_execution_mode(entry["scopes"], activity)
    if exec_mode == "none":
        return await log_content_activity(
            text, cid, activity=activity, user_id=user_id, item_name=item_name, scope_id=entry.get("etag") or None
        )
    res = await process(text, cid, activity=activity, user_id=user_id, item_name=item_name)
    res["scopeExecutionMode"] = exec_mode
    return res
