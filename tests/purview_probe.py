import json, subprocess, requests, sys, time
def az(*a): return subprocess.run(["az",*a],capture_output=True,text=True,shell=True).stdout.strip()
c=json.load(open(r"purview_poc.json")); tid=az("account","show","--query","tenantId","-o","tsv")
import os; uid=os.environ.get("PURVIEW_USER_ID") or az("ad","signed-in-user","show","--query","id","-o","tsv")
for i in range(6):
    t=requests.post(f"https://login.microsoftonline.com/{tid}/oauth2/v2.0/token",data={"client_id":c["appId"],"client_secret":c["secret"],"scope":"https://graph.microsoft.com/.default","grant_type":"client_credentials"}).json()
    if "access_token" in t: break
    time.sleep(15)
tok=t["access_token"]; H={"Authorization":"Bearer "+tok,"Content-Type":"application/json"}
import base64; cl=json.loads(base64.urlsafe_b64decode(tok.split(".")[1]+"==")); print("roles in token:",cl.get("roles"))
G=f"https://graph.microsoft.com/v1.0/users/{uid}/dataSecurityAndGovernance"
r=requests.post(G+"/protectionScopes/compute",headers=H,json={"activities":"downloadText,uploadText","locations":[{"@odata.type":"microsoft.graph.policyLocationApplication","value":c["appId"]}]})
print("protectionScopes/compute",r.status_code,r.text[:3000])
body={"contentToProcess":{"contentEntries":[{"@odata.type":"microsoft.graph.processConversationMetadata","identifier":"t1","content":{"@odata.type":"microsoft.graph.textContent","data":sys.argv[1] if len(sys.argv)>1 else "Card 5555 5555 5555 4444, NI JA 48 29 13 C"},"name":"mcp tool result","correlationId":"c1","sequenceNumber":0,"isTruncated":False,"createdDateTime":"2026-12-10T10:00:00Z","modifiedDateTime":"2026-12-10T10:00:00Z"}],
 "activityMetadata":{"activity":"downloadText"},"deviceMetadata":{"deviceType":"Unmanaged","operatingSystemSpecifications":{"operatingSystemPlatform":"Linux","operatingSystemVersion":"6"}},
 "protectedAppMetadata":{"name":"zava-dlp-guard","version":"1.0","applicationLocation":{"@odata.type":"microsoft.graph.policyLocationApplication","value":c["appId"]}},"integratedAppMetadata":{"name":"zava-dlp-guard","version":"1.0"}}}
r=requests.post(G+"/processContent",headers=H,json=body); print("processContent",r.status_code,r.text[:600])
