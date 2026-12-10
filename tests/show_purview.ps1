$app=(Get-Content purview_poc.json | ConvertFrom-Json).appId; $thumb=(Get-Content purview_cert.thumb).Trim()
Import-Module ExchangeOnlineManagement
Connect-IPPSSession -AppId $app -CertificateThumbprint $thumb -Organization <your-tenant>.onmicrosoft.com -ShowBanner:$false | Out-Null
$p = Get-DlpCompliancePolicy -Identity 'Zava MCP inbound DLP (PoC)'
$r = Get-DlpComplianceRule -Identity 'Block high-risk SITs in tool responses'
Write-Host ''
Write-Host ('Policy : ' + $p.Name + '   mode: ' + $p.Mode + '   enabled: ' + $p.Enabled) -ForegroundColor Cyan
Write-Host ('Rule   : ' + $r.Name + '   mode: ' + $r.Mode)
$r.ContentContainsSensitiveInformation | ConvertTo-Json -Depth 8 -Compress | Out-String | % { [regex]::Matches($_,'"name":"([^"]+)"') } | % { Write-Host ('  SIT  : ' + $_.Groups[1].Value) -ForegroundColor Yellow }
$r.RestrictAccess | ForEach-Object { Write-Host ('  Action: ' + ($_ | ConvertTo-Json -Compress)) -ForegroundColor Green }
