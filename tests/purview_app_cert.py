import json, subprocess, requests, os
def az(*a): return subprocess.run(["az",*a],capture_output=True,text=True,shell=True).stdout.strip()
G="https://graph.microsoft.com/v1.0"
H={"Authorization":"Bearer "+az("account","get-access-token","--resource","https://graph.microsoft.com","--query","accessToken","-o","tsv"),"Content-Type":"application/json"}
c=json.load(open(r"purview_poc.json"))
app=requests.get(G+f"/applications?$filter=appId eq '{c['appId']}'",headers=H).json()["value"][0]
b64=open(os.environ["TEMP"]+r"\cert.b64").read().strip()
r=requests.patch(G+f"/applications/{app['id']}",headers=H,json={"keyCredentials":[{"type":"AsymmetricX509Cert","usage":"Verify","key":b64,"displayName":"poc-cert"}]}); print(r.status_code,r.text[:200])
