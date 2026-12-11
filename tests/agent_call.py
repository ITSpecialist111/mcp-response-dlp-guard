import json,sys,subprocess,urllib.request
tok=subprocess.check_output("az account get-access-token --resource https://ai.azure.com --query accessToken -o tsv",shell=True,text=True).strip()
import os
base=os.environ.get("FOUNDRY_PROJECT_URL","https://<your-foundry>.services.ai.azure.com/api/projects/<your-project>")
prompt=sys.argv[1]
body={"input":prompt,"agent_reference":{"type":"agent_reference","name":"aigw-crm-agent"}}
r=urllib.request.Request(base+"/openai/v1/responses",data=json.dumps(body).encode(),headers={"Authorization":"Bearer "+tok,"Content-Type":"application/json"})
try:
    d=json.load(urllib.request.urlopen(r,timeout=180))
    for o in d.get("output",[]):
        t=o.get("type"); 
        if t=="message": print("MSG:",o["content"][0].get("text"))
        else: print(t, json.dumps({k:v for k,v in o.items() if k in("name","arguments","output","error","server_label")})[:700])
    print("status",d.get("status"),d.get("error"))
except urllib.error.HTTPError as e: print(e.code,e.read().decode()[:1500])

