# 1. Entra app registration with Content.Process.User + ProtectionScopes.Compute.User (admin consented)
# 2. DLP policy scoped to that Entra-registered app (portal can't do this yet, PowerShell can)
New-DlpCompliancePolicy -Name 'Zava MCP inbound DLP (PoC)' -Mode Enable `
   -Locations $locations -EnforcementPlanes @('Application')
# 3. Rule: high-risk SITs on content downloaded by the app are blocked
New-DlpComplianceRule -Name 'Block high-risk SITs in tool responses' -Policy 'Zava MCP inbound DLP (PoC)' `
   -ContentContainsSensitiveInformation @(@{Name='Credit Card Number'},
        @{Name='U.K. National Insurance Number (NINO)'},
        @{Name='International Banking Account Number (IBAN)'}) `
   -RestrictAccess @(@{setting='UploadText';value='Block'},@{setting='DownloadText';value='Block'})
