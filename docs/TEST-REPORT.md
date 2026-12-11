# Test report (10 December 2026, demo tenant)

## 1. Baseline: native controls only

An unguarded control server (`crm-direct`) was called through the gateway. Payload CUST-003 (NI number, card, IBAN) reached the caller in full. With Agent 365 tool threat protection enabled before and after the call, the call took about 1-2 seconds longer and was still allowed. Evidence: `evidence/control-baseline.jsonl`, `evidence/control-ttp-prepost.jsonl`.

## 2. Guarded server through the real gateway (delegated Entra token)

| Scenario | Verdict | Result |
|---|---|---|
| CUST-001 (allow-listed token, 2 emails) | ALLOW | Unchanged; allow-list suppressed 1 match |
| CUST-002 (restricted reference) | WARN | Notice prepended; data returned |
| CUST-003 (NINO, Luhn card, IBAN) | BLOCK | `isError` result, no values |

Evidence: `evidence/guarded-run1.jsonl`.

## 3. Agent end to end

A Foundry agent (`aigw-crm-agent`, Entra Agent ID) used the gateway tool server. For CUST-002 it repeated the restriction to the user; for CUST-003 it reported the block and never held the sensitive values. Evidence: `evidence/foundry-agent-run.txt`.

## 4. Latency

12 calls per scenario, p50: direct 145-159 ms; guarded 150-157 ms; engine 0.2-0.6 ms; Purview `processContent` median 0.47 s per call (0.23-1.02 s over 21 calls) when run in enforce mode, in the call path (`evidence/purview-latency-summary.txt`). Evidence: `evidence/latency.json`.

## 5. Security checks

Backend and guard return 401 without their keys. The engine fails closed on error, timeout or oversize payload. In enforce mode a Purview error or timeout keeps the local verdict unless `PURVIEW_ON_ERROR=block`.

## 6. Engine unit tests

`tests/test_engine.py`: three scenarios plus 25 edge cases (Luhn, IBAN and NINO checks, lower-case, compact and full-width forms, nested arrays, numbers that look like cards, and false-positive checks for times, references, UUIDs, ISO dates and phone numbers).

## 7. Telemetry

Every evaluation is logged to App Insights with verdict, SIT names, correlation id and latency, never the values. The KQL in `kql/` returns the rows.

## 8. Purview processContent

The app-only call works (`evidence/purview-probe-*.txt`: `protectionScopes/compute` 200, `processContent` 200). With plain-text content, `processContent` returns `restrictAccess: block` for the app-scoped DLP policy (`DistributionStatus` showed Pending after a policy update, `evidence/purview-policy-status-11dec.txt`, and blocking continued). Enforce run on the NI number, card and IBAN record (guard v9): Purview blocked in 0.39 s alongside the local engine (`evidence/purview-enforce-client.txt`, `evidence/purview-enforce-kql.txt`). Purview matched a lower-case IBAN that an earlier version of the local engine missed; the engine now blocks it too (`evidence/purview-independence.txt`).

## 9. Copilot Studio

Sign-in works, but the gateway rejects Copilot Studio's `server/discover` call (`docs/COPILOT-STUDIO.md`, `evidence/copilot-studio-server-discover.txt`).