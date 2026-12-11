# Setup guide

All names are examples. Replace `<...>` placeholders. Secrets belong in Key Vault or Container App secrets, never in the repo.

## 1. Deploy the backend and the guard (Azure Container Apps)

```powershell
az group create -n rg-dlp-poc -l uksouth
az containerapp env create -n <aca-env> -g rg-dlp-poc -l uksouth
az containerapp up -n zava-crm-mcp -g rg-dlp-poc --environment <aca-env> --source crm-mcp --ingress external --target-port 8080 --env-vars BACKEND_KEY=secretref:backend-key
az containerapp up -n zava-dlp-guard -g rg-dlp-poc --environment <aca-env> --source dlp-guard --ingress external --target-port 8080
```

Guard environment variables:

| Variable | Purpose |
|---|---|
| `BACKEND_URL` | MCP endpoint of `zava-crm-mcp` (`https://.../mcp`) |
| `BACKEND_KEY` | Shared key the backend requires |
| `GUARD_KEY` | Key the gateway must send (`X-Gateway-Key`); calls without it return 401 |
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
