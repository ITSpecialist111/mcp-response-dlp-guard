import json, subprocess, requests
def az(*a): return subprocess.run(["az",*a],capture_output=True,text=True,shell=True).stdout.strip()
G="https://graph.microsoft.com/v1.0"
H={"Authorization":"Bearer "+az("account","get-access-token","--resource","https://graph.microsoft.com","--query","accessToken","-o","tsv"),"Content-Type":"application/json"}
c=json.load(open(r"purview_poc.json"))
app=requests.get(G+f"/applications?$filter=appId eq '{c['appId']}'",headers=H).json()["value"][0]
sp=requests.get(G+f"/servicePrincipals?$filter=appId eq '{c['appId']}'",headers=H).json()["value"][0]
b64=open(__import__('os').environ["TEMP"]+r"\cert.b64").read().strip()
r=requests.patch(G+f"/applications/{app['id']}",headers=H,json={"keyCredentials":[{"type":"AsymmetricX509Cert","usage":"Verify","key":b64,"displayName":"poc-cert"}],
  "requiredResourceAccess":[{"resourceAppId":"00000003-0000-0000-c000-000000000000","resourceAccess":[]},{"resourceAppId":"00000002-0000-0ff1-ce00-000000000000","resourceAccess":[{"id":"dc50a0fb-09a3-484d-be87-e023b12c6440","type":"Role"}]}]})
print("patch app",r.status_code,r.text[:200])
ex=requests.get(G+"/servicePrincipals(appId='00000002-0000-0ff1-ce00-000000000000')?$select=id",headers=H).json()["id"]
r=requests.post(G+f"/servicePrincipals/{sp['id']}/appRoleAssignments",headers=H,json={"principalId":sp["id"],"resourceId":ex,"appRoleId":"dc50a0fb-09a3-484d-be87-e023b12c6440"}); print("ManageAsApp",r.status_code,r.text[:150])
rid="17315797-102d-40b4-93e0-432062caca18"
roles=requests.get(G+"/directoryRoles",headers=H).json()["value"]; role=next((x for x in roles if x["roleTemplateId"]==rid),None)
if not role: role=requests.post(G+"/directoryRoles",headers=H,json={"roleTemplateId":rid}).json()
r=requests.post(G+f"/directoryRoles/{role['id']}/members/$ref",headers=H,json={"@odata.id":G+f"/directoryObjects/{sp['id']}"}); print("role",r.status_code,r.text[:150])
