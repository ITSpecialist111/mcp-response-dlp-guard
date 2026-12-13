import json, os, subprocess, sys
ws = os.environ.get("LOG_ANALYTICS_WORKSPACE_ID", "<LOG-ANALYTICS-WORKSPACE-ID>")
q = " ".join(l for l in open(sys.argv[1]).read().splitlines() if not l.strip().startswith("//"))
o = subprocess.run(["az","monitor","log-analytics","query","-w",ws,"--analytics-query",q,"-o","json"],capture_output=True,text=True,shell=True)
if o.returncode: print(o.stderr[:500]); sys.exit(1)
rows = json.loads(o.stdout); lim = int(sys.argv[2]) if len(sys.argv) > 2 else 8
print(len(rows), "rows")
for r in rows[:lim]:
    print({k: (v[11:19] if k == "TimeGenerated" else v) for k, v in r.items() if v not in ("", None)})

