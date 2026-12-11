"""Zava DLP guard: an MCP-aware reverse proxy that sits between Azure AI Gateway and a third-party MCP server.
Every tools/call response is evaluated before it is returned to the gateway (and so before it can reach the model).
Also exposes /v1/evaluate (the engine contract) for direct testing."""
import asyncio, base64, hmac, json, os, time, uuid
import httpx
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route
import engine, telemetry, purview

BACKEND = os.environ["BACKEND_URL"]
BACKEND_KEY = os.environ.get("BACKEND_KEY", "")
GUARD_KEY = os.environ.get("GUARD_KEY", "")
if not GUARD_KEY and os.environ.get("ALLOW_NO_GUARD_KEY") != "1":
    raise RuntimeError("GUARD_KEY is required (set ALLOW_NO_GUARD_KEY=1 only for local tests)")
PURVIEW_ON_ERROR = os.environ.get("PURVIEW_ON_ERROR", "allow")  # allow | block: what enforce mode does when the Purview call fails
PURVIEW_TIMEOUT = float(os.environ.get("PURVIEW_TIMEOUT_S", "3"))
GUARDED_METHODS = ("tools/call", "resources/read", "prompts/get")
PURVIEW_MODE = os.environ.get("PURVIEW_MODE", "off")  # off | shadow | enforce
EVAL_TIMEOUT = float(os.environ.get("EVAL_TIMEOUT_MS", "1500")) / 1000
POLICY = engine.Policy(json.load(open(os.path.join(os.path.dirname(__file__), "policy.json"))))
client = httpx.AsyncClient(timeout=60)
SAFE_FWD = ("content-type", "accept", "mcp-session-id", "mcp-protocol-version")
CTX_HDRS = ("x-ms-client-request-id", "x-request-id", "traceparent", "x-forwarded-for", "user-agent", "x-ms-correlation-id", "x-correlation-id")


def caller_context(req: Request):
    c = {"client": req.headers.get("user-agent", "")[:60]}; c["hdrNames"] = ",".join(sorted(req.headers.keys()))[:300]
    for h in CTX_HDRS:
        if h in req.headers and h not in ("user-agent", "x-forwarded-for"):
            c[h] = req.headers[h][:80]
    a = req.headers.get("authorization", "")
    if a.lower().startswith("bearer ") and a.count(".") == 2:
        try:
            p = a.split(".")[1]
            claims = json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))
            c["oid"] = claims.get("oid"); c["upn"] = claims.get("upn") or claims.get("preferred_username"); c["appid"] = claims.get("appid") or claims.get("azp")
        except Exception:
            pass
    return c


def authed(req: Request):
    return not GUARD_KEY or hmac.compare_digest(req.headers.get("x-gateway-key", ""), GUARD_KEY)


async def run_eval(tool, caller, payload, cid):
    return await asyncio.wait_for(asyncio.to_thread(engine.evaluate, POLICY, tool, caller, payload, cid), EVAL_TIMEOUT)


def meta(v):
    return {"decision": v["decision"], "riskLevel": v["riskLevel"], "sits": [m["sit"] for m in v["matches"]],
            "correlationId": v["correlationId"], "policyVersion": v["policyVersion"]}


def enforce(result, v):
    m = meta(v)
    if v["decision"] == "BLOCK":
        names = ", ".join(m["sits"]) or v["reason"]
        return {"isError": True, "content": [{"type": "text", "text":
                f"Response withheld by Zava DLP policy ({v['riskLevel']} risk). Sensitive information detected: {names}. "
                f"The data was not returned. Do not retry this request. Reference: {v['correlationId']}"}],
                "_meta": {"com.zava.dlp": m}}
    if v["decision"] == "WARN":
        notice = {"type": "text", "text":
                  f"DLP NOTICE (reference {v['correlationId']}): this response contains restricted Zava internal information "
                  f"({', '.join(m['sits'])}). Use it only to answer the current user. Do not copy it into external messages, "
                  f"documents or summaries shared outside Zava, and tell the user it is restricted."}
        out = dict(result); out["content"] = [notice] + list(result.get("content", []))
        out["_meta"] = {**(result.get("_meta") or {}), "com.zava.dlp": m}
        return out
    return result


def fail_closed(code, cid, why):
    return {"isError": True, "content": [{"type": "text", "text": f"Response withheld: DLP evaluation unavailable ({code}). Do not retry. Reference: {cid}"}],
            "_meta": {"com.zava.dlp": {"decision": "BLOCK", "riskLevel": "Unknown", "sits": [], "correlationId": cid, "error": code}}}, why


async def shadow_purview(text, cid, local_decision):
    """Non-blocking: evaluate with Purview processContent and log next to the local verdict (adds no gateway latency)."""
    try:
        pv = await asyncio.wait_for(purview.process(text, cid), 8.0)
        telemetry.track("PurviewShadow", {"correlationId": cid, "localDecision": local_decision, "purviewBlocked": str(pv["blocked"]), "purviewActions": ",".join(pv["actions"]), "scopeState": pv["state"], "errors": str(pv["errors"])}, {"purviewLatencyMs": pv["latencyMs"]})
    except Exception as e:
        telemetry.track("PurviewShadow", {"correlationId": cid, "localDecision": local_decision, "error": type(e).__name__}, {})


async def guard_message(msg, caller, req_tool, gw_id):
    """msg is a JSON-RPC response object; returns (msg, verdict-summary)."""
    if "result" not in msg:
        return msg, None
    cid = str(uuid.uuid4()); t0 = time.perf_counter(); err = None; v = None; pv = None; pv_err = ""
    try:
        v = await run_eval(req_tool, caller, msg["result"], cid)
        if PURVIEW_MODE == "shadow":
            asyncio.create_task(shadow_purview(purview.to_text(msg["result"]), cid, v["decision"]))
        elif PURVIEW_MODE == "enforce":
            try:
                pv = await asyncio.wait_for(purview.process(purview.to_text(msg["result"]), cid), PURVIEW_TIMEOUT)
                if PURVIEW_MODE == "enforce" and pv["blocked"] and v["decision"] != "BLOCK":
                    v = {**v, "decision": "BLOCK", "riskLevel": "High", "matches": v["matches"] + [{"sit": "PURVIEW_DLP_POLICY", "tier": "High", "count": 1, "paths": []}], "reason": v["reason"] + "; Purview DLP block"}
            except Exception as pe:
                pv_err = type(pe).__name__
                if PURVIEW_ON_ERROR == "block":
                    raise RuntimeError("purview_unavailable:" + pv_err)
        msg = dict(msg); msg["result"] = enforce(msg["result"], v)
    except asyncio.TimeoutError:
        msg = dict(msg); msg["result"], err = fail_closed("timeout", cid, "timeout")
    except Exception as e:
        msg = dict(msg); msg["result"], err = fail_closed(type(e).__name__, cid, type(e).__name__)
    total = round((time.perf_counter() - t0) * 1000, 2)
    props = {"tool": req_tool, "decision": "BLOCK" if (err or not v) else v["decision"], "riskLevel": v["riskLevel"] if v else "Unknown",
             "sits": ",".join(m["sit"] for m in v["matches"]) if v else "", "suppressedByAllowList": json.dumps(v["suppressedByAllowList"]) if v else "",
             "correlationId": cid, "policyVersion": POLICY.version, "caller_oid": caller.get("oid", ""), "caller_upn": caller.get("upn", ""),
             "caller_appid": caller.get("appid", ""), "client": caller.get("client", ""), "hdrNames": caller.get("hdrNames", ""), "gatewayRequestId": gw_id, "error": err or "", "purviewMode": PURVIEW_MODE, "purviewBlocked": str(pv["blocked"]) if pv else "", "purviewActions": ",".join(pv["actions"]) if pv else "", "purviewError": pv_err}
    telemetry.track("DlpEvaluation", props, {"engineLatencyMs": v["latencyMs"] if v else 0, "totalLatencyMs": total, "fieldsInspected": v["fieldsInspected"] if v else 0, "purviewLatencyMs": pv["latencyMs"] if pv else 0})
    return msg, props["decision"]


async def mcp(req: Request):
    if not authed(req):
        return JSONResponse({"error": "direct access denied - call via the AI Gateway"}, status_code=401)
    body = await req.body()
    fwd = {k: v for k, v in req.headers.items() if k in SAFE_FWD}
    if BACKEND_KEY:
        fwd["x-gateway-key"] = BACKEND_KEY
    tool = None; is_call = False
    if req.method == "POST":
        try:
            j = json.loads(body)
            if isinstance(j, list) and any(isinstance(x, dict) and x.get("method") in GUARDED_METHODS for x in j):
                return JSONResponse({"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "JSON-RPC batches of guarded methods are not supported"}}, status_code=400)
            if isinstance(j, dict) and j.get("method") in GUARDED_METHODS:
                is_call = True; pr = j.get("params") or {}; tool = pr.get("name") or pr.get("uri")
        except Exception:
            pass
    r = await client.request(req.method, BACKEND, content=body, headers=fwd)
    ctype = r.headers.get("content-type", "")
    out_h = {k: v for k, v in r.headers.items() if k.lower() in ("mcp-session-id", "content-type")}
    if not is_call or r.status_code != 200:
        return Response(r.content, status_code=r.status_code, headers=out_h)
    caller = caller_context(req); gw_id = req.headers.get("x-ms-client-request-id", "")
    if "text/event-stream" in ctype:
        events = []
        for blk in r.text.split("\n\n"):
            line = next((l for l in blk.splitlines() if l.startswith("data:")), None)
            if line:
                m, dec = await guard_message(json.loads(line[5:]), caller, tool, gw_id); events.append(f"event: message\ndata: {json.dumps(m)}\n\n")
        return Response("".join(events), headers=out_h)
    msg, dec = await guard_message(r.json(), caller, tool, gw_id)
    out_h["x-zava-dlp-decision"] = dec or ""
    return Response(json.dumps(msg), status_code=200, headers={**out_h, "content-type": "application/json"})


async def evaluate_api(req: Request):
    if not authed(req):
        return JSONResponse({"error": "unauthorized"}, status_code=401)
    b = await req.json()
    try:
        v = await run_eval(b.get("tool", ""), b.get("caller") or {}, b.get("payload"), b.get("correlationId"))
        return JSONResponse(v)
    except Exception as e:
        return JSONResponse({"decision": "BLOCK", "riskLevel": "Unknown", "reason": f"evaluation_unavailable:{type(e).__name__}"}, status_code=503)


async def health(_):
    return JSONResponse({"ok": True, "policyVersion": POLICY.version})


async def policy(req: Request):
    return JSONResponse(POLICY.cfg) if authed(req) else JSONResponse({"error": "unauthorized"}, status_code=401)


app = Starlette(routes=[Route("/mcp", mcp, methods=["POST", "GET", "DELETE"]), Route("/v1/evaluate", evaluate_api, methods=["POST"]),
                        Route("/v1/policy", policy), Route("/healthz", health)])




