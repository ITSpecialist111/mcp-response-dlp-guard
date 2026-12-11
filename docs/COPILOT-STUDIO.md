# Copilot Studio test

Copilot Studio is another MCP client, so we tried the same gateway tool server (`crm`) from a Copilot Studio agent (demo tenant, 11 Dec 2026).

## What we did
1. Created an agent and chose Add a tool > Model Context Protocol (MCP) > OAuth 2.0 > Manual.
2. Used the same Entra app registration as the Cowork plugin (delegated `Data.All` on the gateway resource), the Entra authorize and token URLs, and the scope `https://ai.gateway.azure.com/Data.All offline_access`.
3. Copilot Studio created a custom connector and showed its redirect URL (`https://global.consent.azure-apim.net/redirect/<connector>`). We added it to the Entra app and signed in. The connection showed as connected.

## Result
Sign-in worked and the gateway accepted the token (the gateway logged `auth.type: bearer-token`). Loading the tool list then failed:

- Copilot Studio shows "Couldn't load MCP tools. The MCP server URL wasn't found."
- The gateway log for that call shows the MCP method `server/discover` rejected with HTTP 400, `Method server/discover is not supported.`

So Copilot Studio's first call is the `server/discover` method, which the Azure AI Gateway tool server does not support yet. The request never reaches the guard, so this is a gateway compatibility gap, not a DLP result. Screenshot: `docs/screenshots/09-copilot-studio-tool-discovery.png` and the gateway log extract in `evidence/copilot-studio-server-discover.txt`.

## Notes
- Connector names must be letters, numbers, `-` or `_` (no spaces or brackets).
- Leave the Resource URL empty: Microsoft Entra v2 scopes do not use it.
- Clients that call `initialize` and `tools/list` (Foundry agent, Agent 365 Tools, Copilot Cowork) work through the same gateway and guard.
- To retry later, repeat the steps above once the gateway supports `server/discover`.