$app=(Get-Content purview_poc.json | ConvertFrom-Json).appId; $thumb=(Get-Content purview_cert.thumb).Trim()
Import-Module ExchangeOnlineManagement
Connect-IPPSSession -AppId $app -CertificateThumbprint $thumb -Organization <your-tenant>.onmicrosoft.com -ShowBanner:$false | Out-Null
Get-DlpCompliancePolicy -Identity 'Zava MCP inbound DLP (PoC)' -DistributionDetail | select Name,Mode,Enabled,DistributionStatus,Workload,WhenChangedUTC | fl | Out-String
Get-DlpComplianceRule -Identity 'Block high-risk SITs in tool responses' | select Name,Disabled,Mode,RestrictAccess,GenerateAlert | fl | Out-String
