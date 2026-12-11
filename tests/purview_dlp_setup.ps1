<#
.SYNOPSIS
  Idempotently creates/updates the Purview DLP policy and rule for the Zava MCP guard (Application enforcement plane).
.PARAMETER AppId        Entra app (client) ID used for app-only Connect-IPPSSession.
.PARAMETER AppName      Display name of the Entra app (shown in the policy location).
.PARAMETER Organization Tenant primary domain, e.g. contoso.onmicrosoft.com.
.PARAMETER CertificateThumbprint Thumbprint of the cert (in CurrentUser\My) registered on the app.
#>
param(
  [Parameter(Mandatory)][string]$AppId,
  [Parameter(Mandatory)][string]$AppName,
  [Parameter(Mandatory)][string]$Organization,
  [Parameter(Mandatory)][string]$CertificateThumbprint,
  [string]$PolicyName = 'Zava MCP inbound DLP (PoC)',
  [string]$RuleName   = 'Block high-risk SITs in tool responses'
)
$ErrorActionPreference = 'Stop'
Import-Module ExchangeOnlineManagement
Connect-IPPSSession -AppId $AppId -CertificateThumbprint $CertificateThumbprint -Organization $Organization -ShowBanner:$false | Out-Null

$locations = ConvertTo-Json -Depth 6 -Compress -InputObject @(@{
  Workload='Applications'; Location=$AppId; LocationDisplayName=$AppName
  LocationSource='Entra'; LocationType='Individual'
  Inclusions=@(@{Type='Tenant'; Identity='All'})
})

if (Get-DlpCompliancePolicy -Identity $PolicyName -ErrorAction SilentlyContinue) {
  $p = Get-DlpCompliancePolicy -Identity $PolicyName
  if ($p.Mode -ne 'Enable') { Set-DlpCompliancePolicy -Identity $PolicyName -Mode Enable | Out-Null; Write-Host 'Policy exists - mode updated' } else { Write-Host 'Policy exists - no change needed' }
} else {
  New-DlpCompliancePolicy -Name $PolicyName -Mode Enable -Locations $locations -EnforcementPlanes @('Application') | Out-Null
  Write-Host "Policy created"
}

$sits = @(
  @{Name='Credit Card Number'},
  @{Name='U.K. National Insurance Number (NINO)'},
  @{Name='International Banking Account Number (IBAN)'}
)
$restrict = @(@{setting='UploadText';value='Block'}, @{setting='DownloadText';value='Block'})
if (Get-DlpComplianceRule -Identity $RuleName -ErrorAction SilentlyContinue) {
  $r = Get-DlpComplianceRule -Identity $RuleName
  if ($r.Disabled) { Set-DlpComplianceRule -Identity $RuleName -Disabled $false | Out-Null; Write-Host 'Rule exists - re-enabled' } else { Write-Host 'Rule exists - no change needed' }
} else {
  New-DlpComplianceRule -Name $RuleName -Policy $PolicyName -ContentContainsSensitiveInformation $sits -GenerateAlert $true -RestrictAccess $restrict | Out-Null
  Write-Host "Rule created"
}

Get-DlpCompliancePolicy -Identity $PolicyName -DistributionDetail | Select-Object Name,Mode,Enabled,DistributionStatus | Format-List | Out-String | Write-Host
Get-DlpComplianceRule -Identity $RuleName | Select-Object Name,Disabled,Mode,GenerateAlert | Format-List | Out-String | Write-Host

