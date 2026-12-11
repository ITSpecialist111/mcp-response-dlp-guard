$app=(Get-Content purview_poc.json | ConvertFrom-Json).appId; $thumb=(Get-Content purview_cert.thumb).Trim()
Import-Module ExchangeOnlineManagement
Connect-IPPSSession -AppId $app -CertificateThumbprint $thumb -Organization $env:PURVIEW_ORG -ShowBanner:$false | Out-Null
Get-DlpSensitiveInformationType | ? { $_.Name -match 'Insurance|Credit Card|Banking|IBAN' } | select -ExpandProperty Name
