"""Fire-and-forget Application Insights custom events (REST v2/track) plus a stdout JSON line. No sensitive values are ever passed in."""
import json, os, queue, threading, time, datetime, urllib.request

_cs = dict(p.split("=", 1) for p in os.environ.get("APPLICATIONINSIGHTS_CONNECTION_STRING", "").split(";") if "=" in p)
_ik = _cs.get("InstrumentationKey"); _ep = (_cs.get("IngestionEndpoint") or "https://dc.services.visualstudio.com/").rstrip("/") + "/v2/track"
_q = queue.Queue(maxsize=1000)


def _worker():
    while True:
        env = _q.get()
        try:
            req = urllib.request.Request(_ep, data=json.dumps([env]).encode(), headers={"Content-Type": "application/json"})
            urllib.request.urlopen(req, timeout=10).read()
        except Exception as e:
            print(json.dumps({"telemetryError": str(e)[:120]}), flush=True)


threading.Thread(target=_worker, daemon=True).start()


def track(name, props, measurements=None):
    print(json.dumps({"event": name, **props, **(measurements or {})}), flush=True)
    if not _ik:
        return
    env = {"name": f"Microsoft.ApplicationInsights.{_ik.replace('-', '')}.Event", "time": datetime.datetime.utcnow().isoformat() + "Z", "iKey": _ik,
           "tags": {"ai.cloud.role": "zava-dlp-guard", "ai.operation.id": props.get("correlationId", "")},
           "data": {"baseType": "EventData", "baseData": {"ver": 2, "name": name, "properties": props, "measurements": measurements or {}}}}
    try:
        _q.put_nowait(env)
    except queue.Full:
        pass
