# MCP Response DLP Guard

Inbound data-loss prevention for **third-party MCP tool responses**, built on Azure AI Gateway, Agent 365 Tools, Microsoft Purview and a thin custom in-path engine.

> Video walkthrough: **[YouTube link - add once published]**

Agents that call MCP tools receive whatever structured JSON the tool returns. This project stops sensitive values (UK National Insurance numbers, card numbers, IBANs, restricted internal references) in that JSON from ever reaching the agent's context window, and records every decision.

## Why a custom engine?

| Layer | Checks | Inbound MCP tool response? |
|---|---|---|
| Purview DLP for Microsoft 365 Copilot | Prompts, labelled files/emails, web search | No |
| Copilot Studio external threat detection | The proposed tool call and its inputs, before it runs | No (not the response) |
| AI Gateway / Agent 365 tool threat protection | Pre- and post-invocation evaluation | Evaluated, but allowed every payload in our tests; no SIT/DLP rule can be attached |
| Purview `processContent` Graph API | Arbitrary app content against tenant DLP | Yes, but needs a DLP policy for the app (PowerShell-only today) |
| **This guard** | Structured JSON in the tool response, in-path | **Yes - ALLOW / WARN / BLOCK before delivery** |

Native Purview watches the conversation (prompts in, answers out). The guard watches the data feed between the MCP server and the agent. They are complementary.

## Architecture

```mermaid
flowchart LR
  A[Agent<br/>Foundry / Copilot] -- Entra token --> G[Azure AI Gateway<br/>tool server 'crm']
  G -- gateway key --> D[zava-dlp-guard<br/>MCP-aware reverse proxy]
  D -- backend key --> B[zava-crm-mcp<br/>MCP backend]
  D -. evaluate response .-> E[Local SIT engine<br/>patterns + checksums + allow-list]
  D -. optional shadow/enforce .-> P[Purview processContent<br/>Graph API]
  D -- custom events --> T[(App Insights / Log Analytics)]
  G --- AG[Agent 365 Tools view<br/>registry and access]
```

1. The agent authenticates to the gateway with an Entra token and calls the `crm` tool server.
2. The gateway has no custom response hook, so the **guard is registered as the backend**. It forwards the call to the real MCP server.
3. The response JSON is flattened (nested objects and arrays) and run through the detectors. The allow-list is applied first.
4. The verdict is returned: ALLOW (unchanged), WARN (notice prepended), BLOCK (MCP `isError` result with no values). Engine errors, timeouts and oversize payloads fail **closed**. In enforce mode a Purview error or timeout keeps the local verdict by default (`PURVIEW_ON_ERROR=allow`, logged as `purviewError`); set `PURVIEW_ON_ERROR=block` to fail closed on Purview too.
5. Optionally the content is also sent to Purview `processContent` as a second signal (`PURVIEW_MODE=off|shadow|enforce`).
6. Each evaluation is logged to App Insights without sensitive values.

## Components

| Path | What it is |
|---|---|
| `crm-mcp/` | Mock CRM MCP server with three scenarios (low / medium / high risk) |
| `dlp-guard/engine.py` | Detectors (UK NINO, Luhn card, IBAN mod-97, regex, bulk email), JSON flattening, allow-list, decision logic |
| `dlp-guard/app.py` | MCP-aware reverse proxy, auth, fail-closed handling |
| `dlp-guard/purview.py` | Purview `processContent` adapter (app-only) |
| `dlp-guard/telemetry.py` | App Insights custom events |
| `dlp-guard/policy.json` | SIT list, tiers, decisions, allow-list |
| `tests/` | Unit tests, gateway client, benchmark, live demo, Purview setup/probe scripts |
| `kql/` | Queries for the telemetry |
| `evidence/` | Raw outputs from the runs |
| `docs/` | Setup guide, test report, screenshots |

## Policy

`dlp-guard/policy.json` maps each sensitive-information type to a tier (High / Medium / Low) and each tier to a decision (BLOCK / WARN / ALLOW). Allow-listed values (for example approved internal tokens `ZAV-INT-0001`) are suppressed before scoring, so they never cause false blocks.

## What we tested (summary)

| Scenario | Payload | Verdict | Caller received |
|---|---|---|---|
| CUST-001 | Business fields, approved token, 2 emails | ALLOW (Low) | Original JSON, unchanged |
| CUST-002 | Restricted internal reference | WARN (Medium) | DLP notice + data; agent repeated the restriction |
| CUST-003 | NI number + card (Luhn) + IBAN (mod-97) | BLOCK (High) | Error result, no values; agent never saw the data |

Latency through the gateway (p50, 12 calls): direct 145-159 ms, guarded 150-157 ms - the engine itself takes 0.2-0.6 ms. Full detail in [docs/TEST-REPORT.md](docs/TEST-REPORT.md).

## Screenshots

| | |
|---|---|
| ![MCP servers](docs/screenshots/01-gateway-mcp-servers.png) | ![CRM server](docs/screenshots/02-gateway-crm-server-detail.png) |
| ![Policies](docs/screenshots/03-gateway-policies.png) | ![Entra permissions](docs/screenshots/04-entra-app-permissions.png) |
| ![Native Purview](docs/screenshots/05-purview-native-copilot-dlp.png) | ![Agent 365 Tools](docs/screenshots/06-agent365-tools-crm-servers.png) |

## Copilot Cowork
The same gateway tool server and guard also protect Copilot Cowork through a small plugin (manifest, skill, MCP connector). Allow, warn and block were verified in Cowork. See [docs/COWORK.md](docs/COWORK.md), the sanitised plugin in [cowork/plugin](cowork/plugin) and screenshots in [cowork/screenshots](cowork/screenshots). Add-on video: **[YouTube link - add once published]**
## Known gaps

Closed:
- **Purview coverage:** the synthetic record uses values Purview recognises (NINO written as `JA 48 29 13 C`, card `5555 5555 5555 4444`, IBAN). Purview blocks on each of the three on its own, verified in `PURVIEW_MODE=enforce` (`evidence/purview-enforce-*.txt`, `evidence/purview-independence.txt`, `docs/screenshots/07-*`, `08-*`).
- **Purview input:** send plain text, not escaped JSON, or its classifiers miss the values (`purview.to_text`).
- **Local engine:** IBAN and NINO detection is case-insensitive and handles compact IBANs (`tests/test_engine.py`: 3 scenarios and 25 edge cases, including false-positive checks such as times, references, UUIDs and ISO dates). The guard blocks if either signal says block.
- **Secrets:** the guard key, Application Insights connection string and Purview client secret are Container App secrets, not plain environment variables.
- **Policy creation:** `tests/purview_dlp_setup.ps1` creates or updates the Purview policy and rule idempotently (see `docs/SETUP.md`). It is still PowerShell-only: there is no portal UI for app-scoped policies today.

Open (platform limits we cannot fix from the guard):
1. **Caller identity:** the gateway forwards no user token or user headers to the backend (`hdrNames` in telemetry shows only gateway and platform headers), so audit rows have no UPN and Purview evaluates as a fixed user.
2. **Block shape:** the block is returned as an MCP `isError` over HTTP 200 (the gateway's own convention), not HTTP 403. This is deliberate: the agent sees the reason and does not retry.
3. **Copilot Studio:** sign-in works but the agent cannot load tools through the gateway, because the gateway rejects the `server/discover` method (`docs/COPILOT-STUDIO.md`). Foundry agent, Agent 365 Tools and Copilot Cowork are tested; Copilot Chat is not.
4. **Purview scope limits:** Purview sees at most the first 20,000 characters of a response (`PURVIEW_MAX_CHARS`); the local engine inspects the whole payload. Batched JSON-RPC requests for guarded methods are rejected, and `tools/call`, `resources/read` and `prompts/get` results are all inspected.
5. **Purview credential:** the Purview call uses a client secret held as a Container App secret. A Key Vault reference is the production route, but the demo tenant forces vault public access off and the environment has no VNet, so it could not be used (`evidence/keyvault-secret-ref.txt`, `docs/SETUP.md`). The guard now refuses to start without `GUARD_KEY`.
6. **Purview classifier formats:** Purview's classifiers need realistic values and formats (for example, it did not match `5500 0000 0000 0004`). The local engine is the backstop.
See [docs/SETUP.md](docs/SETUP.md) to reproduce it, and [docs/FAQ.md](docs/FAQ.md) for latency and false-positive questions.


