# Setup guide

All names are examples. Replace `<...>` placeholders. Secrets belong in Key Vault or Container App secrets, never in the repo.

## 1. Deploy the backend and the guard (Azure Container Apps)

```powershell
az group create -n <resource-group> -l uksouth
az containerapp env create -n <aca-env> -g <resource-group> -l uksouth
az containerapp up -n zava-crm-mcp -g <resource-group> --environment <aca-env> --source crm-mcp --ingress external --target-port 8080 --env-vars BACKEND_KEY=secretref:backend-key
az containerapp up -n zava-dlp-guard -g <resource-group> --environment <aca-env> --source dlp-guard --ingress external --target-port 8080
```

Guard environment variables:

| Variable | Purpose |
|---|---|
| `BACKEND_URL` | MCP endpoint of `zava-crm-mcp` (`https://.../mcp`) |
| `BACKEND_KEY` | Shared key the backend requires |
| `PURVIEW_ON_ERROR` | `allow` (default) or `block`: what enforce mode does when the Purview call fails |
| `PURVIEW_TIMEOUT_S` | Purview call timeout in enforce mode (default 3) |
| `GUARD_KEY` | Required; the guard refuses to start without it (`ALLOW_NO_GUARD_KEY=1` for local tests only) |
| `EVAL_TIMEOUT_MS` | Evaluation timeout; exceeded means fail closed (default 1500) |
| `APPLICATIONINSIGHTS_CONNECTION_STRING` | Telemetry target |
| `PURVIEW_MODE` | `off`, `shadow` or `enforce` |
| `PURVIEW_TENANT_ID`, `PURVIEW_CLIENT_ID`, `PURVIEW_CLIENT_SECRET`, `PURVIEW_USER_ID` | Purview leg only |

Store keys as Container App secrets and reference them with `secretref:`.

## 2. Register the guard in Azure AI Gateway

1. Azure AI Gateway > **MCP servers** > Add. Resource name `crm`, display name *Zava CRM (DLP-guarded)*.
2. Backend: the guard's `/mcp` URL, type MCP, authentication **Header** (`X-Gateway-Key`), namespace `crm`.
3. Allowed tools: `crm_lookup_customer`, `crm_list_customers`.
4. The server then appears in the **Agent 365 > Tools** view. Optionally keep an unguarded control server for comparison, and delete it afterwards - it exposes unguarded data.
5. Optional: enable the Agent 365 tool threat protection policy (before tool execution / before returning the result) on the server. It is audit-oriented and cannot enforce SIT rules.

## 3. Purview processContent (optional)

1. Create an Entra app registration (`zava-dlp-purview-poc`) with application permissions `Content.Process.User` and `ProtectionScopes.Compute.User`, and grant admin consent (`docs/screenshots/04-entra-app-permissions.png`).
2. For the DLP policy create a second app credential with `Exchange.ManageAsApp` and a certificate, then connect to Security & Compliance PowerShell app-only (`tests/purview_app_cert.py`, `tests/purview_app_exo.py`).
3. Run `tests/purview_dlp_setup.ps1` to create the policy `Zava MCP inbound DLP (PoC)` (location type `Applications`, Entra-registered app) and the rule that restricts access on the three high-risk SITs. This must be done in PowerShell; the portal cannot target an Entra app today.
4. Check distribution with `tests/check_policy.ps1`. Probe the API with `tests/purview_probe.py` (`protectionScopes/compute`, `processContent`).
5. Set `PURVIEW_MODE=shadow` first, then `enforce` once `policyActions` are returned. Test with realistic text: Purview's classifiers need valid, recognisable values (for example a real-format IBAN).

## 4. Telemetry

`kql/dlp-evaluations.kql` and `kql/dlp-summary.kql` query the `DlpEvaluation` custom events (tool, decision, risk, SIT names, allow-listed counts, correlation id, latency). Run them with `kql/run.py` (needs `az login` and the workspace id).

## 5. Run the tests

```powershell
python tests/test_engine.py        # engine unit tests (no Azure needed)
python tests/demo_live.py          # live demo against the deployed guard/gateway
python tests/bench.py              # latency benchmark
```

## Production hardening

### Key Vault reference for the Purview client secret
Move the Entra app client secret out of a plain Container App secret into Azure Key Vault:

1. Create a vault with RBAC authorization (`az keyvault create -n <vault-name> -g <resource-group> --enable-rbac-authorization true`).
2. Grant yourself `Key Vault Secrets Officer`, store the secret (e.g. `purview-client-secret`), and grant the guard's system-assigned managed identity `Key Vault Secrets User`.
3. Point the Container App secret at it:
   `az containerapp secret set -g <resource-group> -n zava-dlp-guard --secrets "pvsec=keyvaultref:<secret-uri>,identityref:system"`
4. Verify the new revision is healthy and `python tests\dlp_client.py crm kv-check` still gives ALLOW / WARN / BLOCK.

Note: the vault must be reachable by the Container Apps platform. In the demo tenant, vaults are created with public network access forced to Disabled and the environment has no VNet, so the reference could not be used there; use a VNet-integrated environment with a private endpoint, or a tenant that permits public access/firewall exceptions.

### Purview DLP policy setup script
`tests\purview_dlp_setup.ps1` is idempotent (create-or-update) and contains no tenant values:

```powershell
pwsh -NoProfile -File tests\purview_dlp_setup.ps1 -AppId <app-id> -AppName <app-display-name> `
  -Organization <tenant>.onmicrosoft.com -CertificateThumbprint <thumbprint>
```
It creates policy `Zava MCP inbound DLP (PoC)` (Application enforcement plane) and rule `Block high-risk SITs in tool responses` (Credit Card, UK NINO, IBAN; Upload/DownloadText Block) and prints status. `DistributionStatus` can show Pending after a change; in our runs `processContent` kept returning the block while it was Pending (`evidence/purview-policy-status-11dec.txt`). The `Workload` column in the status output lists every workload, but the policy's only location is the Entra app. `tests\run_purview_setup.local.ps1` is a local-only wrapper and must not be published.

### Environment for the test scripts
The scripts in 	ests/ read GATEWAY_BASE (for example https://<your-gateway>.ai.gateway.azure.com), FOUNDRY_PROJECT_URL, PURVIEW_USER_ID and PURVIEW_ORG (tenant domain) from the environment, and purview_poc.json / purview_cert.thumb from the current directory (both gitignored). purview_setup.py, purview_app_cert.py and purview_app_exo.py are demo-only helpers that create an Entra app and secret locally; do not use them as-is in production.
