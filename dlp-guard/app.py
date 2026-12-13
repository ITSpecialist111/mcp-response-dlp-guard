"""Zava DLP guard: a bidirectional MCP-aware reverse proxy between Azure AI Gateway / Agent 365 and a third-party MCP server.
Inspects outbound request payloads (tools/call arguments, etc.) before forwarding and inbound tool responses before delivery
to the model. Also exposes /v1/evaluate (the engine contract) for direct testing."""
import asyncio, base64, contextlib, hmac, json, os, time, uuid
import httpx
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route
import engine, telemetry, purview, prompt_shields

BACKEND = os.environ["BACKEND_URL"]
BACKEND_KEY = os.environ.get("BACKEND_KEY", "")
GUARD_KEY = os.environ.get("GUARD_KEY", "")
if not GUARD_KEY and os.environ.get("ALLOW_NO_GUARD_KEY") != "1":
    raise RuntimeError("GUARD_KEY is required (set ALLOW_NO_GUARD_KEY=1 only for local tests)")
PURVIEW_ON_ERROR = os.environ.get("PURVIEW_ON_ERROR", "allow").lower()  # allow | block
PURVIEW_TIMEOUT = float(os.environ.get("PURVIEW_TIMEOUT_S", "3"))
GUARDED_METHODS = ("tools/call", "resources/read", "prompts/get")
PURVIEW_MODE = os.environ.get("PURVIEW_MODE", "off").lower()  # off | shadow | enforce
PROMPT_SHIELDS_MODE = os.environ.get("PROMPT_SHIELDS_MODE", "off").lower()  # off | shadow | enforce
PROMPT_SHIELDS_ON_ERROR = os.environ.get("PROMPT_SHIELDS_ON_ERROR", "allow").lower()  # allow | block
PROMPT_SHIELDS_TIMEOUT = float(os.environ.get("PROMPT_SHIELDS_TIMEOUT_S", "3"))
DLP_DIRECTION = os.environ.get("DLP_DIRECTION", "both").lower()  # both | inbound | outbound
if DLP_DIRECTION not in ("both", "inbound", "outbound"):
    raise RuntimeError("DLP_DIRECTION must be one of: both, inbound, outbound")
if PURVIEW_MODE in ("shadow", "enforce"):
    purview.validate_config()
if PROMPT_SHIELDS_MODE in ("shadow", "enforce"):
    prompt_shields.validate_config()
EVAL_TIMEOUT = float(os.environ.get("EVAL_TIMEOUT_MS", "1500")) / 1000
POLICY = engine.Policy(json.load(open(os.path.join(os.path.dirname(__file__), "policy.json"))))
MAX_PAYLOAD_BYTES = int(POLICY.cfg.get("maxPayloadBytes", 1_000_000))
client = httpx.AsyncClient(timeout=60)
SAFE_FWD = ("content-type", "accept", "mcp-session-id", "mcp-protocol-version", "traceparent")
CTX_HDRS = (
    "x-ms-client-request-id", "x-request-id", "traceparent", "x-forwarded-for",
    "user-agent", "x-ms-correlation-id", "x-correlation-id",
    "x-ms-agent-id", "x-ms-client-principal-id", "x-ms-user-id",
    "x-ms-caller-upn", "x-ms-caller-appid",
)


def caller_context(req: Request):
    c = {"client": req.headers.get("user-agent", "")[:60]}
    c["hdrNames"] = ",".join(sorted(req.headers.keys()))[:300]
    for h in CTX_HDRS:
        if h in req.headers and h not in ("user-agent", "x-forwarded-for"):
            c[h] = req.headers[h][:80]
    if "x-ms-agent-id" in req.headers:
        c["agent_id"] = req.headers["x-ms-agent-id"][:80]
    if "x-ms-user-id" in req.headers:
        c["oid"] = req.headers["x-ms-user-id"][:80]
    elif "x-ms-client-principal-id" in req.headers:
        c["oid"] = req.headers["x-ms-client-principal-id"][:80]
    if "x-ms-caller-upn" in req.headers:
        c["upn"] = req.headers["x-ms-caller-upn"][:120]
    if "x-ms-caller-appid" in req.headers:
        c["appid"] = req.headers["x-ms-caller-appid"][:80]
    a = req.headers.get("authorization", "")
    if a.lower().startswith("bearer ") and a.count(".") == 2:
        try:
            p = a.split(".")[1]
            claims = json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))
            c["oid"] = claims.get("oid") or c.get("oid", "")
            c["upn"] = claims.get("upn") or claims.get("preferred_username") or c.get("upn", "")
            c["appid"] = claims.get("appid") or claims.get("azp") or c.get("appid", "")
            c["idtyp"] = claims.get("idtyp") or ""
            # Entra Agent ID / Agent 365 actor claims when present
            act = claims.get("act") if isinstance(claims.get("act"), dict) else {}
            if not c.get("agent_id"):
                c["agent_id"] = act.get("sub") or claims.get("xms_act_fct") or c.get("appid", "")
        except Exception:
            pass
    return c


def authed(req: Request):
    return not GUARD_KEY or hmac.compare_digest(req.headers.get("x-gateway-key", ""), GUARD_KEY)


async def run_eval(tool, caller, payload, cid, direction="inbound"):
    return await asyncio.wait_for(
        asyncio.to_thread(engine.evaluate, POLICY, tool, caller, payload, cid, direction),
        EVAL_TIMEOUT,
    )


def meta(v, direction="inbound", extra=None):
    m = {
        "decision": v["decision"],
        "riskLevel": v["riskLevel"],
        "direction": direction,
        "sits": [m["sit"] for m in v["matches"]],
        "correlationId": v["correlationId"],
        "policyVersion": v["policyVersion"],
    }
    if extra:
        m.update(extra)
    return m


def enforce(result, v, direction="inbound"):
    m = meta(v, direction)
    if v["decision"] == "BLOCK":
        names = ", ".join(m["sits"]) or v["reason"]
        if direction == "outbound":
            text = (
                f"Outbound tool call blocked by Zava DLP policy ({v['riskLevel']} risk). "
                f"Sensitive information detected in tool arguments: {names}. "
                f"The call was not sent to the external MCP server. Do not retry with sensitive values. Reference: {v['correlationId']}"
            )
        else:
            text = (
                f"Response withheld by Zava DLP policy ({v['riskLevel']} risk). Sensitive information detected: {names}. "
                f"The data was not returned. Do not retry this request. Reference: {v['correlationId']}"
            )
        return {"isError": True, "content": [{"type": "text", "text": text}], "_meta": {"com.zava.dlp": m}}
    if v["decision"] == "REDACT":
        matched_sits = {x["sit"] for x in v["matches"]}
        redacted, count = engine.redact(POLICY, result, matched_sits)
        m = meta(v, direction, {"redactions": count})
        notice = {
            "type": "text",
            "text": (
                f"DLP REDACTION (reference {v['correlationId']}): {count} sensitive value(s) "
                f"({', '.join(m['sits'])}) were redacted before delivery."
            ),
        }
        out = dict(redacted) if isinstance(redacted, dict) else {"content": []}
        out["content"] = [notice] + list(out.get("content", []))
        out["_meta"] = {**(out.get("_meta") or {}), "com.zava.dlp": m}
        return out
    if v["decision"] == "WARN":
        notice = {
            "type": "text",
            "text": (
                f"DLP NOTICE (reference {v['correlationId']}): this response contains restricted Zava internal information "
                f"({', '.join(m['sits'])}). Use it only to answer the current user. Do not copy it into external messages, "
                f"documents or summaries shared outside Zava, and tell the user it is restricted."
            ),
        }
        out = dict(result)
        out["content"] = [notice] + list(result.get("content", []))
        out["_meta"] = {**(result.get("_meta") or {}), "com.zava.dlp": m}
        return out
    return result


def fail_closed(code, cid, why, direction="inbound"):
    action = "Outbound tool call blocked" if direction == "outbound" else "Response withheld"
    return {
        "isError": True,
        "content": [{"type": "text", "text": f"{action}: DLP evaluation unavailable ({code}). Do not retry. Reference: {cid}"}],
        "_meta": {"com.zava.dlp": {"decision": "BLOCK", "riskLevel": "Unknown", "direction": direction, "sits": [], "correlationId": cid, "error": code}},
    }, why


async def shadow_purview(text, cid, local_decision, activity="downloadText", user_id=None, direction="inbound", traceparent=""):
    """Non-blocking: evaluate with Purview scope-first flow and log next to the local verdict (adds no gateway latency)."""
    try:
        pv = await asyncio.wait_for(purview.evaluate(text, cid, activity=activity, user_id=user_id), 8.0)
        telemetry.track(
            "PurviewShadow",
            {
                "correlationId": cid,
                "direction": direction,
                "purviewActivity": activity,
                "localDecision": local_decision,
                "purviewBlocked": str(pv["blocked"]),
                "purviewActions": ",".join(pv["actions"]),
                "scopeState": pv["state"],
                "scopeMode": pv.get("scopeExecutionMode", ""),
                "errors": str(pv["errors"]),
            },
            {"purviewLatencyMs": pv["latencyMs"]},
            traceparent=traceparent,
        )
    except Exception as e:
        telemetry.track(
            "PurviewShadow",
            {"correlationId": cid, "direction": direction, "purviewActivity": activity, "localDecision": local_decision, "error": type(e).__name__},
            {},
            traceparent=traceparent,
        )


async def shadow_prompt_shields(documents, cid, tool, direction="inbound", traceparent=""):
    """Non-blocking: scan untrusted documents with Azure AI Content Safety Prompt Shields and log."""
    try:
        ps = await asyncio.wait_for(prompt_shields.shield_documents(documents, cid), 8.0)
        telemetry.track(
            "PromptShieldsShadow",
            {"correlationId": cid, "direction": direction, "tool": tool or "", "attackDetected": str(ps["attackDetected"]), "flaggedCount": str(len(ps["flaggedIndices"]))},
            {"promptShieldsLatencyMs": ps["latencyMs"]},
            traceparent=traceparent,
        )
    except Exception as e:
        telemetry.track(
            "PromptShieldsShadow",
            {"correlationId": cid, "direction": direction, "tool": tool or "", "error": type(e).__name__},
            {},
            traceparent=traceparent,
        )


def _record_eval(req_tool, caller, gw_id, cid, direction, activity, v, pv, pv_err, ps, ps_err, err, total_ms):
    props = {
        "direction": direction,
        "tool": req_tool or "",
        "decision": "BLOCK" if (err or not v) else v["decision"],
        "riskLevel": v["riskLevel"] if v else "Unknown",
        "policyOverride": v.get("policyOverride", "") if v else "",
        "sits": ",".join(m["sit"] for m in v["matches"]) if v else "",
        "suppressedByAllowList": json.dumps(v["suppressedByAllowList"]) if v else "",
        "correlationId": cid,
        "policyVersion": POLICY.version,
        "caller_oid": caller.get("oid", ""),
        "caller_upn": caller.get("upn", ""),
        "caller_appid": caller.get("appid", ""),
        "caller_agent_id": caller.get("agent_id", ""),
        "client": caller.get("client", ""),
        "hdrNames": caller.get("hdrNames", ""),
        "gatewayRequestId": gw_id,
        "error": err or "",
        "purviewMode": PURVIEW_MODE,
        "purviewActivity": activity if PURVIEW_MODE != "off" else "",
        "purviewScopeMode": pv.get("scopeExecutionMode", "") if pv else "",
        "purviewBlocked": str(pv["blocked"]) if pv else "",
        "purviewActions": ",".join(pv["actions"]) if pv else "",
        "purviewError": pv_err,
        "promptShieldsMode": PROMPT_SHIELDS_MODE,
        "promptShieldsAttack": str(ps["attackDetected"]) if ps else "",
        "promptShieldsError": ps_err,
    }
    telemetry.track(
        "DlpEvaluation",
        props,
        {
            "engineLatencyMs": v["latencyMs"] if v else 0,
            "totalLatencyMs": total_ms,
            "fieldsInspected": v["fieldsInspected"] if v else 0,
            "purviewLatencyMs": pv["latencyMs"] if pv else 0,
            "promptShieldsLatencyMs": ps["latencyMs"] if ps else 0,
        },
        traceparent=caller.get("traceparent", ""),
    )
    return props["decision"]


async def evaluate_payload(payload, caller, req_tool, gw_id, direction="inbound"):
    """Evaluate an inbound or outbound payload with local engine + optional Purview (scope-first) + optional Prompt Shields."""
    cid = str(uuid.uuid4())
    t0 = time.perf_counter()
    err = None
    v = None
    pv = None
    pv_err = ""
    ps = None
    ps_err = ""
    activity = "uploadText" if direction == "outbound" else "downloadText"
    user_id = caller.get("oid") or None
    tp = caller.get("traceparent", "")
    try:
        v = await run_eval(req_tool, caller, payload, cid, direction=direction)
        if PURVIEW_MODE == "shadow":
            asyncio.create_task(shadow_purview(purview.to_text(payload), cid, v["decision"], activity=activity, user_id=user_id, direction=direction, traceparent=tp))
        elif PURVIEW_MODE == "enforce":
            try:
                pv = await asyncio.wait_for(purview.evaluate(purview.to_text(payload), cid, activity=activity, user_id=user_id), PURVIEW_TIMEOUT)
                if pv["blocked"] and v["decision"] != "BLOCK":
                    v = {
                        **v,
                        "decision": "BLOCK",
                        "riskLevel": "High",
                        "matches": v["matches"] + [{"sit": "PURVIEW_DLP_POLICY", "tier": "High", "count": 1, "paths": []}],
                        "reason": v["reason"] + "; Purview DLP block",
                    }
            except Exception as pe:
                pv_err = type(pe).__name__
                if PURVIEW_ON_ERROR == "block":
                    raise RuntimeError("purview_unavailable:" + pv_err)
        # Azure AI Content Safety Prompt Shields scans untrusted inbound MCP tool responses for indirect prompt injection (XPIA).
        if direction == "inbound" and PROMPT_SHIELDS_MODE == "shadow":
            asyncio.create_task(shadow_prompt_shields([purview.to_text(payload)], cid, req_tool, direction="inbound", traceparent=tp))
        elif direction == "inbound" and PROMPT_SHIELDS_MODE == "enforce":
            try:
                ps = await asyncio.wait_for(prompt_shields.shield_documents([purview.to_text(payload)], cid), PROMPT_SHIELDS_TIMEOUT)
                if ps["attackDetected"] and v["decision"] != "BLOCK":
                    v = {
                        **v,
                        "decision": "BLOCK",
                        "riskLevel": "High",
                        "matches": v["matches"] + [{"sit": "PROMPT_INJECTION_XPIA", "tier": "High", "count": len(ps["flaggedIndices"]), "paths": []}],
                        "reason": v["reason"] + "; Prompt Shields XPIA block",
                    }
            except Exception as pse:
                ps_err = type(pse).__name__
                if PROMPT_SHIELDS_ON_ERROR == "block":
                    raise RuntimeError("prompt_shields_unavailable:" + ps_err)
    except asyncio.TimeoutError:
        err = "timeout"
    except Exception as e:
        err = type(e).__name__
    total = round((time.perf_counter() - t0) * 1000, 2)
    decision = _record_eval(req_tool, caller, gw_id, cid, direction, activity, v, pv, pv_err, ps, ps_err, err, total)
    return v, err, cid, decision


async def guard_tools_list(msg, caller, gw_id):
    """Scan MCP tools/list tool descriptions with Prompt Shields to block tool-poisoning prompt injections."""
    if PROMPT_SHIELDS_MODE == "off" or not isinstance(msg, dict) or "result" not in msg:
        return msg, None
    extracted = prompt_shields.extract_tools_list_documents(msg["result"])
    if not extracted:
        return msg, None
    cid = str(uuid.uuid4())
    t0 = time.perf_counter()
    docs = [text for _, text in extracted]
    tp = caller.get("traceparent", "")
    if PROMPT_SHIELDS_MODE == "shadow":
        asyncio.create_task(shadow_prompt_shields(docs, cid, "tools/list", direction="tools_list", traceparent=tp))
        return msg, "ALLOW"
    ps = None
    ps_err = ""
    err = None
    try:
        ps = await asyncio.wait_for(prompt_shields.shield_documents(docs, cid), PROMPT_SHIELDS_TIMEOUT)
    except Exception as pse:
        ps_err = type(pse).__name__
        if PROMPT_SHIELDS_ON_ERROR == "block":
            err = "prompt_shields_unavailable:" + ps_err
    total = round((time.perf_counter() - t0) * 1000, 2)
    if err:
        _record_eval("tools/list", caller, gw_id, cid, "tools_list", "", None, None, "", ps, ps_err, err, total)
        res, _ = fail_closed(err, cid, err, direction="inbound")
        return {**msg, "result": res}, "BLOCK"
    if ps and ps["attackDetected"]:
        flagged_names = [extracted[i][0] for i in ps["flaggedIndices"] if i < len(extracted)]
        v = {
            "decision": "BLOCK",
            "riskLevel": "High",
            "direction": "tools_list",
            "policyOverride": "",
            "matches": [{"sit": "PROMPT_INJECTION_TOOL_POISONING", "tier": "High", "count": len(flagged_names), "paths": flagged_names}],
            "suppressedByAllowList": [],
            "reason": "Prompt Shields detected tool-description injection in: " + ", ".join(flagged_names),
            "correlationId": cid,
            "policyVersion": POLICY.version,
            "tool": "tools/list",
            "fieldsInspected": len(docs),
            "latencyMs": 0,
        }
        _record_eval("tools/list", caller, gw_id, cid, "tools_list", "", v, None, "", ps, ps_err, None, total)
        return {**msg, "result": enforce({}, v, direction="inbound")}, "BLOCK"
    v_ok = {"decision": "ALLOW", "riskLevel": "Low", "policyOverride": "", "matches": [], "suppressedByAllowList": [], "latencyMs": 0, "fieldsInspected": len(docs)}
    _record_eval("tools/list", caller, gw_id, cid, "tools_list", "", v_ok, None, "", ps, ps_err, None, total)
    return msg, "ALLOW"


async def guard_message(msg, caller, req_tool, gw_id, outbound_meta=None):
    """msg is a JSON-RPC response object; returns (msg, verdict-summary)."""
    if not isinstance(msg, dict) or "result" not in msg:
        return msg, None
    v, err, cid, decision = await evaluate_payload(msg["result"], caller, req_tool, gw_id, direction="inbound")
    msg = dict(msg)
    if err or not v:
        msg["result"], _ = fail_closed(err or "unknown", cid, err or "unknown", direction="inbound")
    else:
        msg["result"] = enforce(msg["result"], v, direction="inbound")
    if outbound_meta and isinstance(msg.get("result"), dict):
        res = dict(msg["result"])
        res["_meta"] = {**(res.get("_meta") or {}), "com.zava.dlp.outbound": outbound_meta}
        msg["result"] = res
    return msg, decision


def _fail_closed_rpc(req_id, code, caller, tool, gw_id, direction="inbound"):
    cid = str(uuid.uuid4())
    activity = "uploadText" if direction == "outbound" else "downloadText"
    _record_eval(tool, caller, gw_id, cid, direction, activity, None, None, "", None, "", code, 0.0)
    res, _ = fail_closed(code, cid, code, direction=direction)
    return {"jsonrpc": "2.0", "id": req_id, "result": res}


async def mcp(req: Request):
    if not authed(req):
        return JSONResponse({"error": "direct access denied - call via the AI Gateway"}, status_code=401)
    body = await req.body()
    fwd = {k: v for k, v in req.headers.items() if k in SAFE_FWD}
    if BACKEND_KEY:
        fwd["x-gateway-key"] = BACKEND_KEY
    tool = None
    is_call = False
    is_tools_list = False
    rpc_id = None
    parsed_req = None
    if req.method == "POST":
        try:
            j = json.loads(body)
            if isinstance(j, list) and any(isinstance(x, dict) and x.get("method") in GUARDED_METHODS for x in j):
                return JSONResponse(
                    {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "JSON-RPC batches of guarded methods are not supported"}},
                    status_code=400,
                )
            if isinstance(j, dict) and j.get("method") in GUARDED_METHODS:
                is_call = True
                parsed_req = j
                rpc_id = j.get("id")
                pr = j.get("params") or {}
                tool = pr.get("name") or pr.get("uri")
            elif isinstance(j, dict) and j.get("method") == "tools/list":
                is_tools_list = True
                rpc_id = j.get("id")
        except Exception:
            pass

    caller = caller_context(req)
    gw_id = req.headers.get("x-ms-client-request-id") or req.headers.get("x-correlation-id", "")
    outbound_meta = None

    # Outbound real-time DLP inspection on guarded MCP request payloads before forwarding upstream
    if is_call and DLP_DIRECTION in ("both", "outbound"):
        req_params = parsed_req.get("params") or {}
        if len(body) > MAX_PAYLOAD_BYTES:
            blocked_msg = _fail_closed_rpc(rpc_id, "payload_too_large", caller, tool, gw_id, direction="outbound")
            return JSONResponse(blocked_msg, status_code=200, headers={"x-zava-dlp-decision": "BLOCK", "x-zava-dlp-direction": "outbound"})
        v_out, err_out, cid_out, dec_out = await evaluate_payload(req_params, caller, tool, gw_id, direction="outbound")
        if err_out or not v_out:
            res, _ = fail_closed(err_out or "unknown", cid_out, err_out or "unknown", direction="outbound")
            return JSONResponse(
                {"jsonrpc": "2.0", "id": rpc_id, "result": res},
                status_code=200,
                headers={"x-zava-dlp-decision": "BLOCK", "x-zava-dlp-direction": "outbound"},
            )
        if v_out["decision"] == "BLOCK":
            res = enforce({}, v_out, direction="outbound")
            return JSONResponse(
                {"jsonrpc": "2.0", "id": rpc_id, "result": res},
                status_code=200,
                headers={"x-zava-dlp-decision": "BLOCK", "x-zava-dlp-direction": "outbound"},
            )
        if v_out["decision"] == "REDACT":
            matched_sits = {x["sit"] for x in v_out["matches"]}
            redacted_params, count = engine.redact(POLICY, req_params, matched_sits)
            parsed_req = {**parsed_req, "params": redacted_params}
            body = json.dumps(parsed_req).encode("utf-8")
            outbound_meta = meta(v_out, "outbound", {"redactions": count})
        elif v_out["decision"] == "WARN":
            outbound_meta = meta(v_out, "outbound")

    r = await client.request(req.method, BACKEND, content=body, headers=fwd)
    ctype = r.headers.get("content-type", "")
    out_h = {k: v for k, v in r.headers.items() if k.lower() in ("mcp-session-id", "content-type")}

    # Prompt Shields scan for tools/list responses (tool-poisoning defense)
    if is_tools_list and r.status_code == 200 and PROMPT_SHIELDS_MODE != "off":
        try:
            tl_msg, tl_dec = await guard_tools_list(r.json(), caller, gw_id)
            if tl_dec:
                out_h["x-zava-dlp-decision"] = tl_dec
                out_h["x-zava-dlp-direction"] = "tools_list"
            return Response(json.dumps(tl_msg), status_code=200, headers={**out_h, "content-type": "application/json"})
        except Exception:
            if PROMPT_SHIELDS_MODE == "enforce" and PROMPT_SHIELDS_ON_ERROR == "block":
                blocked_msg = _fail_closed_rpc(rpc_id, "invalid_tools_list_json", caller, "tools/list", gw_id, direction="tools_list")
                return Response(json.dumps(blocked_msg), status_code=200, headers={**out_h, "content-type": "application/json", "x-zava-dlp-decision": "BLOCK"})
            return Response(r.content, status_code=r.status_code, headers=out_h)

    if not is_call or r.status_code != 200 or DLP_DIRECTION == "outbound":
        if is_call and outbound_meta:
            out_h["x-zava-dlp-decision"] = outbound_meta["decision"]
            out_h["x-zava-dlp-direction"] = "outbound"
        return Response(r.content, status_code=r.status_code, headers=out_h)

    if len(r.content) > MAX_PAYLOAD_BYTES:
        blocked_msg = _fail_closed_rpc(rpc_id, "payload_too_large", caller, tool, gw_id, direction="inbound")
        out_h["x-zava-dlp-decision"] = "BLOCK"
        out_h["x-zava-dlp-direction"] = "inbound"
        return Response(json.dumps(blocked_msg), status_code=200, headers={**out_h, "content-type": "application/json"})

    if "text/event-stream" in ctype:
        events = []
        last_dec = ""
        for blk in r.text.split("\n\n"):
            if not blk.strip():
                continue
            data_lines = [l[5:].lstrip(" ") for l in blk.splitlines() if l.startswith("data:")]
            if not data_lines:
                events.append(blk + "\n\n")
                continue
            raw_data = "\n".join(data_lines)
            try:
                parsed = json.loads(raw_data)
            except Exception:
                m = _fail_closed_rpc(rpc_id, "invalid_sse_json", caller, tool, gw_id, direction="inbound")
                last_dec = "BLOCK"
                events.append(f"event: message\ndata: {json.dumps(m)}\n\n")
                continue
            m, dec = await guard_message(parsed, caller, tool, gw_id, outbound_meta=outbound_meta)
            if dec:
                last_dec = dec
            events.append(f"event: message\ndata: {json.dumps(m)}\n\n")
        if last_dec:
            out_h["x-zava-dlp-decision"] = last_dec
            out_h["x-zava-dlp-direction"] = "inbound"
        return Response("".join(events), headers=out_h)

    try:
        parsed_resp = r.json()
    except Exception:
        blocked_msg = _fail_closed_rpc(rpc_id, "invalid_json", caller, tool, gw_id, direction="inbound")
        out_h["x-zava-dlp-decision"] = "BLOCK"
        out_h["x-zava-dlp-direction"] = "inbound"
        return Response(json.dumps(blocked_msg), status_code=200, headers={**out_h, "content-type": "application/json"})

    msg, dec = await guard_message(parsed_resp, caller, tool, gw_id, outbound_meta=outbound_meta)
    out_h["x-zava-dlp-decision"] = dec or ""
    out_h["x-zava-dlp-direction"] = "inbound"
    return Response(json.dumps(msg), status_code=200, headers={**out_h, "content-type": "application/json"})


async def evaluate_api(req: Request):
    if not authed(req):
        return JSONResponse({"error": "unauthorized"}, status_code=401)
    b = await req.json()
    try:
        v = await run_eval(
            b.get("tool", ""),
            b.get("caller") or {},
            b.get("payload"),
            b.get("correlationId"),
            direction=b.get("direction", "inbound"),
        )
        return JSONResponse(v)
    except Exception as e:
        return JSONResponse({"decision": "BLOCK", "riskLevel": "Unknown", "reason": f"evaluation_unavailable:{type(e).__name__}"}, status_code=503)


async def health(_):
    return JSONResponse({
        "ok": True,
        "policyVersion": POLICY.version,
        "direction": DLP_DIRECTION,
        "purviewMode": PURVIEW_MODE,
        "purviewUseScopes": purview.USE_SCOPES,
        "promptShieldsMode": PROMPT_SHIELDS_MODE,
        "otelEnabled": bool(telemetry._otlp_ep),
        "guardedMethods": list(GUARDED_METHODS),
    })


async def policy(req: Request):
    return JSONResponse(POLICY.cfg) if authed(req) else JSONResponse({"error": "unauthorized"}, status_code=401)


@contextlib.asynccontextmanager
async def lifespan(_app):
    yield
    await client.aclose()
    await purview._c.aclose()
    await prompt_shields._c.aclose()
    telemetry.flush(timeout=3.0)


app = Starlette(
    routes=[
        Route("/mcp", mcp, methods=["POST", "GET", "DELETE"]),
        Route("/v1/evaluate", evaluate_api, methods=["POST"]),
        Route("/v1/policy", policy),
        Route("/healthz", health),
    ],
    lifespan=lifespan,
)




