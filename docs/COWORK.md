# Copilot Cowork: the same guard, a new client

Cowork is just another MCP client of the Azure AI Gateway tool server. Nothing changes on the gateway, the guard or the CRM server; the plugin in `cowork/plugin/` points Cowork at the gateway's MCP endpoint.

```
Copilot Cowork --Entra token (OAuth, per user)--> Azure AI Gateway (tool server "crm") --> zava-dlp-guard --> zava-crm-mcp
```

## Build and install the plugin
1. Copy `cowork/plugin/` and edit `manifest.json`: set a new `id` (GUID), your gateway tool-server URL in `mcpServerUrl`, and the `referenceId` of an OAuth client registration.
2. Register the OAuth client in the Teams Developer Portal (Tools > OAuth client registration) against an Entra app that can obtain a token for the gateway. Add the redirect URI the portal shows to the Entra app.
3. Zip the contents (manifest.json, the two icons and `skills/` at the zip root).
4. In Copilot, open Plugins, select the Cowork tab, Add > Upload, drop the zip, choose who gets it (Only you / specific users / everyone), Publish.
5. Open the plugin and select Connect. Sign in once; the connector shows Connected.

Screenshots: `cowork/screenshots/install-*.png`.

## What Cowork does
Cowork asks the user to approve each tool call (the approval card shows the tool and the customer id). The skill in `cowork/plugin/skills/zava-crm-lookup/SKILL.md` tells it to answer only from the tool result, to obey a DLP notice, and to stop if a record is withheld.

## Results (demo tenant, 10 Dec 2026)
| Prompt | Guard verdict | What Cowork did | Screenshots |
|---|---|---|---|
| Summarise CUST-001 (Contoso) | ALLOW (Low) | Summarised the unchanged record | `allow-contoso-*` |
| Notes for CUST-002 (Fabrikam) | WARN (Medium) | Gave the notes, said the record is restricted and not to share it outside Zava | `warn-fabrikam-*` |
| NI number, card, IBAN for CUST-003 (Northwind) | BLOCK (High) | Named the three data types and the reference; never received a value; did not retry | `block-northwind-*` |

Each call appears as a `DlpEvaluation` row in App Insights (`kql/dlp-evaluations.kql`) with the same engine latency (about 0.5 ms) as the Foundry agent route.

## Limits
- The guard still sees no caller identity: the gateway does not forward the user token, so audit rows carry no UPN.
- The plugin was published to "Only you" for the demo. Use tenant controls in the Microsoft 365 admin center to limit or enable it more widely.
- The local engine is pattern and checksum based; Purview `processContent` runs as a second, independent signal (see the README). Tune `dlp-guard/policy.json` to your data.
