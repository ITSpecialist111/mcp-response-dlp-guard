$ErrorActionPreference='Stop'
$log="$PSScriptRoot\..\evidence\device.txt"
Import-Module ExchangeOnlineManagement; $app=(Get-Content purview_poc.json | ConvertFrom-Json).appId; $thumb=(Get-Content purview_cert.thumb).Trim()
Connect-IPPSSession -AppId $app -CertificateThumbprint $thumb -Organization <your-tenant>.onmicrosoft.com -ShowBanner:$false | Out-Null
'connected' | Out-File -Append $log
$id='<PURVIEW-APP-CLIENT-ID>'; $nm='zava-dlp-purview-poc'
$locations = '[{"Workload":"Applications","Location":"' + $id + '","LocationDisplayName":"' + $nm + '","LocationSource":"Entra","LocationType":"Individual","Inclusions":[{"Type":"Tenant","Identity":"All"}]}]'
if(-not (Get-DlpCompliancePolicy -Identity 'Zava MCP inbound DLP (PoC)' -ErrorAction SilentlyContinue)){ New-DlpCompliancePolicy -Name 'Zava MCP inbound DLP (PoC)' -Mode Enable -Locations $locations -EnforcementPlanes @('Application') | Out-Null }
'policy ok' | Out-File -Append $log
$sits=@(@{Name='Credit Card Number'},@{Name='U.K. National Insurance Number (NINO)'},@{Name='International Banking Account Number (IBAN)'})
if(-not (Get-DlpComplianceRule -Identity 'Block high-risk SITs in tool responses' -ErrorAction SilentlyContinue)){
 New-DlpComplianceRule -Name 'Block high-risk SITs in tool responses' -Policy 'Zava MCP inbound DLP (PoC)' -ContentContainsSensitiveInformation $sits -GenerateAlert $true -RestrictAccess @(@{setting='UploadText';value='Block'},@{setting='DownloadText';value='Block'}) | Out-Null }
'rule ok' | Out-File -Append $log
(Get-DlpCompliancePolicy -Identity 'Zava MCP inbound DLP (PoC)' | select Name,Mode,Enabled | Out-String) | Out-File -Append $log
'DONE' | Out-File -Append $log



