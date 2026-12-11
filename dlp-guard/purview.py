"""Optional Microsoft Purview leg: Graph dataSecurityAndGovernance/processContent (app-only, Content.Process.User).
Sends the tool response as a downloadText activity so tenant DLP policies for this Entra-registered app (SIT rules) can return policyActions."""
import json, os, time, datetime, uuid
import httpx

TENANT = os.environ.get("PURVIEW_TENANT_ID", ""); APPID = os.environ.get("PURVIEW_CLIENT_ID", ""); SECRET = os.environ.get("PURVIEW_CLIENT_SECRET", "")
USER = os.environ.get("PURVIEW_USER_ID", ""); MAXCH = int(os.environ.get("PURVIEW_MAX_CHARS", "20000"))
_tok = {"v": None, "exp": 0}
_c = httpx.AsyncClient(timeout=10)


async def token():
    if _tok["v"] and time.time() < _tok["exp"] - 60:
        return _tok["v"]
    r = await _c.post(f"https://login.microsoftonline.com/{TENANT}/oauth2/v2.0/token", data={"client_id": APPID, "client_secret": SECRET, "scope": "https://graph.microsoft.com/.default", "grant_type": "client_credentials"})
    j = r.json(); _tok["v"] = j["access_token"]; _tok["exp"] = time.time() + int(j.get("expires_in", 3000)); return _tok["v"]


def to_text(result):
    """Flatten an MCP result to the readable text Purview classifiers expect (escaped JSON hides SIT patterns)."""
    parts = []
    for item in (result or {}).get("content", []) or []:
        if isinstance(item, dict) and isinstance(item.get("text"), str):
            parts.append(item["text"])
    if (result or {}).get("structuredContent") is not None:
        parts.append(json.dumps(result["structuredContent"], indent=2, default=str))
    return "\n".join(parts) if parts else json.dumps(result, indent=2, default=str)


async def process(text, cid):
    """Returns {'blocked': bool, 'actions': [...], 'latencyMs': float, 'state': str}"""
    t0 = time.perf_counter(); now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    trunc = len(text) > MAXCH
    body = {"contentToProcess": {"contentEntries": [{"@odata.type": "microsoft.graph.processConversationMetadata", "identifier": cid, "content": {"@odata.type": "microsoft.graph.textContent", "data": text[:MAXCH]},
            "name": "MCP tool response", "correlationId": cid, "sequenceNumber": 0, "isTruncated": trunc, "createdDateTime": now, "modifiedDateTime": now}],
            "activityMetadata": {"activity": "downloadText"}, "deviceMetadata": {"deviceType": "Unmanaged", "operatingSystemSpecifications": {"operatingSystemPlatform": "Linux", "operatingSystemVersion": "6"}},
            "protectedAppMetadata": {"name": "zava-dlp-guard", "version": "1.0", "applicationLocation": {"@odata.type": "microsoft.graph.policyLocationApplication", "value": APPID}},
            "integratedAppMetadata": {"name": "zava-dlp-guard", "version": "1.0"}}}
    tk = await token()
    r = await _c.post(f"https://graph.microsoft.com/v1.0/users/{USER}/dataSecurityAndGovernance/processContent", json=body, headers={"Authorization": "Bearer " + tk, "Client-Request-Id": cid})
    ms = round((time.perf_counter() - t0) * 1000, 1)
    if r.status_code not in (200, 202, 204):
        raise RuntimeError(f"graph_{r.status_code}")
    j = r.json() if r.content else {}
    acts = j.get("policyActions", []) or []
    blocked = any(("block" in json.dumps(a).lower()) for a in acts)
    return {"blocked": blocked, "actions": [a.get("action") or a.get("@odata.type", "") for a in acts], "latencyMs": ms, "state": j.get("protectionScopeState", ""), "errors": len(j.get("processingErrors", []) or [])}
