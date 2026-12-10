import json, subprocess, requests, sys
def az(*a):
    return subprocess.run(["az",*a],capture_output=True,text=True,shell=True).stdout.strip()
G="https://graph.microsoft.com/v1.0"
H={"Authorization":"Bearer "+az("account","get-access-token","--resource","https://graph.microsoft.com","--query","accessToken","-o","tsv"),"Content-Type":"application/json"}
gsp=requests.get(G+"/servicePrincipals(appId='00000003-0000-0000-c000-000000000000')?$select=id,appRoles",headers=H).json()
want={r["value"]:r["id"] for r in gsp["appRoles"] if r["value"] in ("Content.Process.User","ProtectionScopes.Compute.User")}
print("roles",list(want))
ex=requests.get(G+"/applications?$filter=displayName eq 'zava-dlp-purview-poc'",headers=H).json()["value"]
app=ex[0] if ex else requests.post(G+"/applications",headers=H,json={"displayName":"zava-dlp-purview-poc","signInAudience":"AzureADMyOrg"}).json()
sp=requests.get(G+f"/servicePrincipals?$filter=appId eq '{app['appId']}'",headers=H).json()["value"]
sp=sp[0] if sp else requests.post(G+"/servicePrincipals",headers=H,json={"appId":app["appId"]}).json()
for n,i in want.items():
    r=requests.post(G+f"/servicePrincipals/{sp['id']}/appRoleAssignments",headers=H,json={"principalId":sp["id"],"resourceId":gsp["id"],"appRoleId":i}); print(n,r.status_code)
sec=requests.post(G+f"/applications/{app['id']}/addPassword",headers=H,json={"passwordCredential":{"displayName":"poc"}}).json()["secretText"]
json.dump({"appId":app["appId"],"secret":sec},open(r"purview_poc.json","w"))
print("appId",app["appId"][:8]+"...")
