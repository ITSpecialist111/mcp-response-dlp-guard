"""Fire-and-forget Application Insights custom events (REST v2/track), optional OTLP/HTTP GenAI spans,
and stdout JSON lines with W3C traceparent correlation. No sensitive values are ever passed in."""
import datetime, json, os, queue, re, secrets, threading, time, urllib.request

_cs = dict(p.split("=", 1) for p in os.environ.get("APPLICATIONINSIGHTS_CONNECTION_STRING", "").split(";") if "=" in p)
_ik = _cs.get("InstrumentationKey")
_ep = (_cs.get("IngestionEndpoint") or "https://dc.services.visualstudio.com/").rstrip("/") + "/v2/track"
_otlp_ep = os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT", "").rstrip("/")
_q = queue.Queue(maxsize=1000)
_TRACEPARENT_RE = re.compile(r"^[0-9a-f]{2}-([0-9a-f]{32})-([0-9a-f]{16})-[0-9a-f]{2}$", re.I)


def parse_traceparent(hdr):
    """Extract (trace_id, parent_span_id) from a W3C traceparent header, or ('', '')."""
    m = _TRACEPARENT_RE.match((hdr or "").strip())
    return (m.group(1).lower(), m.group(2).lower()) if m else ("", "")


def _worker():
    while True:
        kind, url, payload = _q.get()
        try:
            req = urllib.request.Request(url, data=json.dumps(payload).encode(), headers={"Content-Type": "application/json"})
            urllib.request.urlopen(req, timeout=10).read()
        except Exception as e:
            print(json.dumps({"telemetryError": str(e)[:120], "sink": kind}), flush=True)
        finally:
            _q.task_done()


threading.Thread(target=_worker, daemon=True).start()


def flush(timeout=5.0):
    """Best-effort drain of queued App Insights / OTLP events during graceful container shutdown."""
    deadline = time.monotonic() + timeout
    while not _q.empty() and time.monotonic() < deadline:
        time.sleep(0.05)


def track(name, props, measurements=None, traceparent=""):
    trace_id, parent_span_id = parse_traceparent(traceparent)
    out_props = dict(props)
    if trace_id:
        out_props["traceId"] = trace_id
    if parent_span_id:
        out_props["parentSpanId"] = parent_span_id
    print(json.dumps({"event": name, **out_props, **(measurements or {})}), flush=True)
    if _ik:
        ts = datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z")
        tags = {"ai.cloud.role": "zava-dlp-guard", "ai.operation.id": trace_id or out_props.get("correlationId", "")}
        if parent_span_id:
            tags["ai.operation.parentId"] = parent_span_id
        env = {"name": f"Microsoft.ApplicationInsights.{_ik.replace('-', '')}.Event", "time": ts, "iKey": _ik,
               "tags": tags,
               "data": {"baseType": "EventData", "baseData": {"ver": 2, "name": name, "properties": out_props, "measurements": measurements or {}}}}
        try:
            _q.put_nowait(("appinsights", _ep, [env]))
        except queue.Full:
            pass
    if _otlp_ep:
        now_ns = time.time_ns()
        dur_ns = int(float((measurements or {}).get("totalLatencyMs", 0)) * 1_000_000)
        span = {
            "traceId": trace_id or secrets.token_hex(16),
            "spanId": secrets.token_hex(8),
            "parentSpanId": parent_span_id,
            "name": f"mcp.dlp.{out_props.get('direction', 'inbound')}",
            "kind": 2,
            "startTimeUnixNano": str(max(0, now_ns - dur_ns)),
            "endTimeUnixNano": str(now_ns),
            "attributes": [
                {"key": "gen_ai.tool.name", "value": {"stringValue": str(out_props.get("tool", ""))}},
                {"key": "dlp.direction", "value": {"stringValue": str(out_props.get("direction", ""))}},
                {"key": "dlp.decision", "value": {"stringValue": str(out_props.get("decision", ""))}},
                {"key": "dlp.risk_level", "value": {"stringValue": str(out_props.get("riskLevel", ""))}},
                {"key": "dlp.sits", "value": {"stringValue": str(out_props.get("sits", ""))}},
                {"key": "agent.id", "value": {"stringValue": str(out_props.get("caller_agent_id", ""))}},
                {"key": "enduser.id", "value": {"stringValue": str(out_props.get("caller_oid", ""))}},
            ],
        }
        otlp_body = {
            "resourceSpans": [{
                "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "zava-dlp-guard"}}]},
                "scopeSpans": [{"scope": {"name": "zava.dlp.guard"}, "spans": [span]}],
            }]
        }
        try:
            _q.put_nowait(("otlp", _otlp_ep + "/v1/traces", otlp_body))
        except queue.Full:
            pass
