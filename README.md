# MCP Response DLP Guard

Real-time **inbound and outbound** data-loss prevention for **third-party MCP tool calls**, built on Azure AI Gateway, Agent 365 Tools, Microsoft Purview (`processContent` `uploadText` / `downloadText`) and a thin custom in-path engine.

> Video walkthrough: **[YouTube link - add once published]**

Agents that call MCP tools send structured JSON arguments **outbound** and receive structured JSON responses **inbound**. This project stops sensitive values (UK National Insurance numbers, card numbers, IBANs, restricted internal references) in either direction from crossing the boundary unprotected, and records every decision.

## Why a custom engine?

| Layer | Checks | Inbound/Outbound MCP JSON payload? |
|---|---|---|
| Purview DLP for Microsoft 365 Copilot | Prompts, labelled files/emails, web search | No |
| Copilot Studio external threat detection | The proposed tool call and its inputs, before it runs | Outbound intent only (no inbound response or JSON redaction) |
| AI Gateway / Agent 365 tool threat protection | Pre- and post-invocation evaluation + server/tool inventory & block | Evaluated, but allowed every payload in our tests; no custom SIT/DLP rule or in-place redaction can be attached |
| Purview `processContent` Graph API | Arbitrary app content (`uploadText` / `downloadText`) against tenant DLP | Yes, but needs a PowerShell-configured app DLP policy, plain-text flattening, and binary allow/block only |
| **This guard** | Structured JSON in MCP requests & responses, in-path | **Yes - ALLOW / WARN / REDACT / BLOCK before delivery or upstream dispatch** |

Native Purview watches the conversation (prompts in, answers out); Agent 365 + AI Gateway govern server inventory, Entra auth, and tool-level access. The guard fills the payload-level DLP gap between the gateway and third-party MCP servers—and pairs with Purview `processContent` (`uploadText` outbound, `downloadText` inbound) as a second signal.

## Architecture

```mermaid
flowchart LR
  A[Agent<br/>Foundry / Copilot / Agent 365] -- Entra token + traceparent --> G[Azure AI Gateway / APIM<br/>tool server 'crm']
  G -- gateway key + verified identity headers --> D[zava-dlp-guard<br/>Bidirectional MCP DLP + XPIA proxy]
  D -- outbound inspect + backend key --> B[zava-crm-mcp<br/>MCP backend]
  D -. evaluate outbound/inbound .-> E[Local SIT engine<br/>patterns + checksums + allow-list + overrides + redaction]
  D -. scope-first shadow/enforce .-> P[Purview Graph API<br/>protectionScopes + processContent + contentActivities]
  D -. inbound + tools/list XPIA .-> CS[Azure AI Content Safety<br/>Prompt Shields]
  D -- custom events + OTel spans --> T[(App Insights / Log Analytics / OTLP)]
  G --- AG[Agent 365 Tools view<br/>registry and access]
```

1. The agent authenticates to Azure AI Gateway (or APIM AI Gateway using [infra/apim-mcp-identity-policy.xml](infra/apim-mcp-identity-policy.xml)) with an Entra token and calls the `crm` tool server.
2. The gateway has no custom payload-inspection hook, so the **guard is registered as the backend**.
3. **Outbound (`DLP_DIRECTION=both|outbound`):** guarded request payloads (`tools/call`, `resources/read`, `prompts/get`) are flattened (nested objects, arrays, and JSON object keys) and inspected **before** forwarding upstream. `BLOCK` stops sensitive values from leaving the boundary; `REDACT` sanitizes arguments in-place; Purview evaluates outbound payloads as `uploadText`.
4. **Inbound (`DLP_DIRECTION=both|inbound`):** responses (JSON or multi-line SSE) are inspected before reaching the model, returning `ALLOW` (unchanged), `WARN` (notice prepended), `REDACT` (in-place JSON redaction), or `BLOCK` (MCP `isError` result with no sensitive values). Engine errors, timeouts, malformed JSON/SSE, and oversize payloads fail **closed**.
5. **Purview scope-first leg (`PURVIEW_MODE=off|shadow|enforce`):** calls `protectionScopes/compute` (with `ETag` caching), routes in-scope activities to `processContent` (`uploadText`/`downloadText`), logs out-of-scope activities via `contentActivities` for DSPM for AI Activity Explorer, and automatically refreshes cached scopes when `protectionScopeState == "modified"`. In enforce mode a Purview error or timeout keeps the local verdict by default (`PURVIEW_ON_ERROR=allow`, logged as `purviewError`); set `PURVIEW_ON_ERROR=block` to fail closed on Purview too.
6. **Prompt Shields XPIA leg (`PROMPT_SHIELDS_MODE=off|shadow|enforce`):** scans untrusted inbound MCP tool responses and `tools/list` tool descriptions with Azure AI Content Safety Prompt Shields to block indirect prompt injection (`PROMPT_INJECTION_XPIA`) and tool poisoning (`PROMPT_INJECTION_TOOL_POISONING`).
7. **Observability & Agent 365 alignment:** every evaluation is logged to App Insights without sensitive values, propagates W3C `traceparent` (`ai.operation.id` / `ai.operation.parentId`), optionally exports OTLP/HTTP GenAI spans (`OTEL_EXPORTER_OTLP_ENDPOINT`), and supports per-agent (`agentOverrides`) and per-tool (`toolOverrides`) policy decisions.

## Components

| Path | What it is |
|---|---|
| `crm-mcp/` | Mock CRM MCP server with inbound scenarios (`lookup_customer`: low / medium / high risk) and outbound test tool (`add_customer_note`) |
| `dlp-guard/engine.py` | Detectors (UK NINO, Luhn card, 34-country IBAN mod-97, regex, bulk email), JSON value + key flattening, allow-list (global & per-SIT), per-agent/per-tool overrides, in-place `redact()`, decision logic |
| `dlp-guard/app.py` | Bidirectional MCP-aware reverse proxy, auth, Agent 365 / APIM identity extraction, Prompt Shields (`tools/call` + `tools/list`), fail-closed SSE/JSON handling |
| `dlp-guard/purview.py` | Purview Graph adapter: `protectionScopes/compute` (`ETag` cache), `processContent` (`uploadText`/`downloadText`, structured `policyActions`), `contentActivities` audit fallback |
| `dlp-guard/prompt_shields.py` | Azure AI Content Safety Prompt Shields (`text:shieldPrompt`) adapter for inbound tool outputs and `tools/list` descriptions |
| `dlp-guard/telemetry.py` | App Insights custom events with W3C `traceparent` correlation, optional OTLP/HTTP GenAI spans, graceful shutdown flush |
| `dlp-guard/policy.json` | SIT list, tiers, decisions (`ALLOW`/`WARN`/`REDACT`/`BLOCK`), allow-list, optional `agentOverrides` / `toolOverrides` |
| `infra/apim-mcp-identity-policy.xml` | Azure API Management AI Gateway inbound policy to validate Entra JWTs, strip spoofed headers, and forward verified `x-ms-user-id` / `x-ms-agent-id` claims |
| `tests/` | Unit tests (`test_engine.py`), ASGI integration tests (`test_guard_app.py`), gateway client, benchmark, live demo, Purview setup/probe scripts |
| `kql/` | Queries for bidirectional DLP, Purview, Prompt Shields, and trace telemetry |
| `evidence/` | Raw outputs from the runs |
| `docs/` | Setup guide, test report, screenshots |

## Policy

`dlp-guard/policy.json` maps each sensitive-information type to a tier (High / Medium / Low) and each tier to a decision (BLOCK / WARN / ALLOW). Allow-listed values (for example approved internal tokens `ZAV-INT-0001`) are suppressed before scoring, so they never cause false blocks.

## What we tested (summary)

| Scenario | Direction | Payload | Verdict | Caller received |
|---|---|---|---|---|
| CUST-001 | Inbound | Business fields, approved token, 2 emails | ALLOW (Low) | Original JSON, unchanged |
| CUST-002 | Inbound | Restricted internal reference (`ZAV-INT-4471`) | WARN (Medium) | DLP notice + data; agent repeated the restriction |
| CUST-003 | Inbound | NI number + card (Luhn) + IBAN (mod-97) | BLOCK (High) | Error result, no values; blocked by both local engine and Purview `downloadText` |
| Outbound NINO | **Outbound** | NI number (`JA 48 29 13 C`) inside tool arguments | **BLOCK (High)** | Stopped before reaching CRM; blocked by both local engine (`0.12 ms`) and Purview `uploadText` (`restrictAccess`) |
| Indirect prompt injection | **Inbound** | Prompt-injection text echoed in tool output | **BLOCK (High)** | `PROMPT_INJECTION_XPIA` via keyless Managed Identity → Azure AI Content Safety Prompt Shields (`103–159 ms`) |
| `tools/list` discovery | `tools_list` | MCP tool descriptions | **ALLOW / BLOCK** | Clean tools allowed (`281 ms`); poisoned tool descriptions blocked with `PROMPT_INJECTION_TOOL_POISONING` |

Latency through the gateway (p50, 12 calls): direct 145-159 ms, guarded 150-157 ms - the engine itself takes 0.2-0.6 ms. Full detail in [docs/TEST-REPORT.md](docs/TEST-REPORT.md) and live v11 telemetry in [evidence/live-v11-bidirectional-xpia-kql.txt](evidence/live-v11-bidirectional-xpia-kql.txt).

## Screenshots

| | |
|---|---|
| ![MCP servers](docs/screenshots/01-gateway-mcp-servers.png) | ![CRM server](docs/screenshots/02-gateway-crm-server-detail.png) |
| ![Policies](docs/screenshots/03-gateway-policies.png) | ![Entra permissions](docs/screenshots/04-entra-app-permissions.png) |
| ![Native Purview](docs/screenshots/05-purview-native-copilot-dlp.png) | ![Agent 365 Tools](docs/screenshots/06-agent365-tools-crm-servers.png) |

### Live Bidirectional DLP + Prompt Shields Evidence (Guard v11, 13 Dec 2026)

**Frontend (Copilot Cowork — Outbound DLP BLOCK & Inbound Prompt Shields XPIA BLOCK):**

![Copilot Cowork live outbound DLP and Prompt Shields XPIA blocks](cowork/screenshots/outbound-and-xpia-blocks.png)

**Backend (Application Insights / Log Analytics `DlpEvaluation` telemetry — `evidence/live-v11-bidirectional-xpia-kql.txt`):**

![Backend live bidirectional DLP, Purview, and Prompt Shields telemetry](docs/screenshots/10-live-bidirectional-xpia-telemetry.png)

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
1. **Caller identity on standalone AI Gateway:** standalone Azure AI Gateway forwards no user token or user headers to the backend (`hdrNames` in telemetry shows only gateway and platform headers), so audit rows have no UPN and Purview evaluates as `PURVIEW_USER_ID`. Using **APIM-backed AI Gateway** with [infra/apim-mcp-identity-policy.xml](infra/apim-mcp-identity-policy.xml) resolves this by forwarding verified `x-ms-user-id` / `x-ms-agent-id` headers.
2. **Block shape:** the block is returned as an MCP `isError` over HTTP 200 (the gateway's own convention), not HTTP 403. This is deliberate: the agent sees the reason and does not retry.
3. **Copilot Studio:** sign-in works but the agent cannot load tools through the gateway, because the gateway rejects the `server/discover` method (`docs/COPILOT-STUDIO.md`). Foundry agent, Agent 365 Tools and Copilot Cowork are tested; Copilot Chat is not.
4. **Purview scope limits:** Purview sees at most the first 20,000 characters of a response (`PURVIEW_MAX_CHARS`); the local engine inspects the whole payload. Batched JSON-RPC requests for guarded methods are rejected, and `tools/call`, `resources/read` and `prompts/get` are all inspected (both outbound arguments and inbound results).
5. **Purview credential:** the Purview call uses a client secret held as a Container App secret. A Key Vault reference is the production route, but the demo tenant forces vault public access off and the environment has no VNet, so it could not be used (`evidence/keyvault-secret-ref.txt`, `docs/SETUP.md`). The guard refuses to start without `GUARD_KEY`.
6. **Purview classifier formats:** Purview's classifiers need realistic values and formats (for example, it did not match `5500 0000 0000 0004`). The local engine is the backstop.

## Design notes: why this lives as a thin proxy today

Microsoft already ships the underlying security primitives used here — Purview `protectionScopes/compute` + `processContent` + `contentActivities`, Azure AI Content Safety Prompt Shields, Azure AI Gateway, Agent 365 Tools, and Defender XDR alert correlation. A thin MCP-aware proxy bridges four practical trade-offs that are hard to solve generically in a multi-tenant gateway today:

1. **Latency vs. inline enforcement:** In our live Diamond tenant runs ([evidence/live-v11-bidirectional-xpia-kql.txt](evidence/live-v11-bidirectional-xpia-kql.txt)), Purview `processContent` adds ~500–900 ms per leg (`uploadText` and `downloadText`) and Prompt Shields adds ~65–170 ms (281 ms on `tools/list`), while the local deterministic engine runs in **0.1–0.8 ms**. Pairing a sub-millisecond local check with scope-first Purview and Prompt Shields lets teams tune the latency/assurance trade-off per tool or agent.
2. **MCP schema safety & false-positive control:** Generic HTTP proxies risk breaking strict MCP client schemas or triggering agent retry loops. Enforcing MCP `isError: true` over HTTP 200 with "do not retry", flattening JSON-in-string payloads (because Purview classifiers miss SITs inside escaped JSON), validating checksums (Luhn / mod-97), and applying allow-list precedence (`ZAV-INT-0001`) require MCP-protocol awareness.
3. **Graded actions beyond binary allow/block:** Native Purview and Agent 365 controls are binary (allow or block). Real enterprise workflows often need `WARN` (handling notice injected into tool context) or in-place `REDACT` (masking sensitive fields while letting safe fields flow).
4. **Zero-trust identity across hops:** Evaluating Purview per user without leaking the caller's Entra bearer token to an untrusted third-party MCP server requires stripping raw tokens and forwarding verified identity claims (`x-ms-user-id` / `x-ms-agent-id`), as shown in [infra/apim-mcp-identity-policy.xml](infra/apim-mcp-identity-policy.xml).

As Azure AI Gateway and Agent 365 Tool Threat Protection mature, parts of this layer will likely converge natively into the gateway; until then, this proxy provides real-time bidirectional enforcement today on top of Microsoft's own APIs.

## Roadmap

Planned next enhancements to deepen alignment with Microsoft Purview, Agent 365, and Azure AI Gateway:

- **Purview Sensitivity Label awareness (`sensitivityLabelId`):** extract label IDs/metadata from enterprise MCP payloads (SharePoint, Dataverse, custom APIs), pass them to `processContent`, and enforce label-based rules (e.g. blocking `Highly Confidential` records from lower-trust agents).
- **Keyless Entra Workload Identity / Managed Identity:** replace static `X-Gateway-Key` (gateway → guard) with validated Entra Managed Identity JWT auth on `/mcp`, and move Purview Graph auth from client secret to certificate or Federated Identity Credential + Key Vault Private Endpoint.
- **Static Tool Catalog sync with Agent 365 Registry:** enforce an explicit `allowedTools` allow-list in `policy.json` aligned with Agent 365 Tools governance, and add `tools/list` schema/description hashing to detect mid-session MCP "rug-pull" mutations.
- **Dynamic Agent Risk integration:** consume Agent 365 / Purview Dynamic Agent Risk signals to automatically tighten an agent's effective DLP policy tier when risk elevates.

See [docs/SETUP.md](docs/SETUP.md) to reproduce it, and [docs/FAQ.md](docs/FAQ.md) for latency and false-positive questions.


