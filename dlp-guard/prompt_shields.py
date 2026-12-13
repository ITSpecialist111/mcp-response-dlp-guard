"""Optional Azure AI Content Safety Prompt Shields leg: detects indirect prompt injection (XPIA)
in untrusted third-party MCP tool responses and tools/list tool descriptions.
Supports keyless Azure Managed Identity (Container Apps IDENTITY_ENDPOINT) or API key."""
import asyncio, json, os, time
import httpx

ENDPOINT = os.environ.get("CONTENT_SAFETY_ENDPOINT", "").rstrip("/")
API_KEY = os.environ.get("CONTENT_SAFETY_KEY", "")
API_VERSION = os.environ.get("CONTENT_SAFETY_API_VERSION", "2024-09-01")
MAXCH = int(os.environ.get("PROMPT_SHIELDS_MAX_CHARS", "10000"))

_c = httpx.AsyncClient(timeout=10)
_mi_tok = {"v": None, "exp": 0.0}
_mi_lock = None


def validate_config():
    """Fail fast at startup if Prompt Shields mode is enabled without an endpoint (and key or Managed Identity)."""
    if not ENDPOINT:
        raise RuntimeError("Prompt Shields enabled but missing env var: CONTENT_SAFETY_ENDPOINT")
    if not API_KEY and not os.environ.get("IDENTITY_ENDPOINT"):
        raise RuntimeError("Prompt Shields enabled: set CONTENT_SAFETY_KEY or enable Managed Identity (IDENTITY_ENDPOINT)")


def _get_lock():
    global _mi_lock
    if _mi_lock is None:
        _mi_lock = asyncio.Lock()
    return _mi_lock


async def _mi_bearer():
    """Acquire and cache an Entra Managed Identity token for Azure AI Content Safety (disableLocalAuth=true)."""
    if _mi_tok["v"] and time.time() < _mi_tok["exp"] - 60:
        return _mi_tok["v"]
    async with _get_lock():
        if _mi_tok["v"] and time.time() < _mi_tok["exp"] - 60:
            return _mi_tok["v"]
        id_ep = os.environ.get("IDENTITY_ENDPOINT", "")
        id_hdr = os.environ.get("IDENTITY_HEADER", "")
        if not id_ep:
            raise RuntimeError("managed_identity_unavailable")
        r = await _c.get(
            id_ep,
            params={"api-version": "2019-08-01", "resource": "https://cognitiveservices.azure.com"},
            headers={"X-IDENTITY-HEADER": id_hdr},
        )
        if r.status_code != 200:
            raise RuntimeError(f"mi_token_{r.status_code}")
        j = r.json()
        _mi_tok["v"] = j["access_token"]
        _mi_tok["exp"] = float(j.get("expires_on") or (time.time() + 1800))
        return _mi_tok["v"]


def extract_tools_list_documents(result):
    """Extract readable documents from an MCP tools/list result to scan for tool-description prompt injection."""
    tools = (result or {}).get("tools") or []
    docs = []
    for t in tools:
        if not isinstance(t, dict):
            continue
        name = str(t.get("name") or "")
        desc = str(t.get("description") or "")
        schema = json.dumps(t.get("inputSchema"), default=str) if t.get("inputSchema") else ""
        text = f"Tool {name}: {desc}\n{schema}".strip()
        if text:
            docs.append((name, text[:MAXCH]))
    return docs


async def shield_documents(documents, cid):
    """Call Azure AI Content Safety text:shieldPrompt on untrusted documents (tool outputs or tool descriptions)."""
    clean_docs = [str(d)[:MAXCH] for d in documents if d and str(d).strip()]
    if not clean_docs:
        return {"attackDetected": False, "flaggedIndices": [], "latencyMs": 0.0}
    t0 = time.perf_counter()
    url = f"{ENDPOINT}/contentsafety/text:shieldPrompt?api-version={API_VERSION}"
    headers = {
        "Content-Type": "application/json",
        "x-ms-client-request-id": cid,
    }
    if API_KEY:
        headers["Ocp-Apim-Subscription-Key"] = API_KEY
    else:
        headers["Authorization"] = "Bearer " + await _mi_bearer()
    r = await _c.post(url, json={"userPrompt": "", "documents": clean_docs}, headers=headers)
    ms = round((time.perf_counter() - t0) * 1000, 1)
    if r.status_code != 200:
        raise RuntimeError(f"content_safety_{r.status_code}")
    j = r.json() if r.content else {}
    analyses = j.get("documentsAnalysis") or []
    flagged = [i for i, a in enumerate(analyses) if isinstance(a, dict) and a.get("attackDetected") is True]
    return {"attackDetected": bool(flagged), "flaggedIndices": flagged, "latencyMs": ms}
