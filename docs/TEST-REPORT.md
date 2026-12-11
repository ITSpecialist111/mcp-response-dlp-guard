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

12 calls per scenario, p50: direct 145-159 ms; guarded 150-157 ms; engine 0.2-0.6 ms; Purview shadow leg 0.4-0.9 s off the hot path. Evidence: `evidence/latency.json`.

## 5. Security checks

Backend and guard return 401 without their keys. Guard fails closed on error, timeout or oversize payload.

## 6. Engine unit tests

`tests/test_engine.py`: three scenarios plus nine edge cases (Luhn, IBAN and NINO false positives, nested arrays, numbers that look like cards).

## 7. Telemetry

Every evaluation is logged to App Insights with verdict, SIT names, correlation id and latency, never the values. The KQL in `kql/` returns the rows.

## 8. Purview processContent

The app-only call works (`evidence/purview-probe-*.txt`: `protectionScopes/compute` 200, `processContent` 200). The app-scoped DLP policy distributed (`evidence/purview-policy-status.txt`) and, with plain-text content, `processContent` returns `restrictAccess: block`. Enforce run on the NI number, card and IBAN record: Purview blocked in about 230 ms alongside the local engine (`evidence/purview-enforce-client.txt`, `evidence/purview-enforce-kql.txt`). Purview alone also blocks a lower-case IBAN the local engine allows (`evidence/purview-independence.txt`).
