# FAQ: questions raised about the PoC

Questions from readers, answered from what this prototype measured (synthetic CRM data; see `README.md` and `evidence/`).

## How do you handle latency and false positives when the guard must allow, warn or block mid-call?

### Latency (12 calls each, p50)
- **Local guard:** direct 145-159 ms vs guarded 150-157 ms. The engine itself takes 0.2-0.6 ms (regex plus checksums, no model call).
- **Gateway / Agent 365 tool threat protection (pre + post invocation):** adds about 1-2 s per call, and allowed all three scenarios, including the NI number, card and IBAN payload.
- **Purview `processContent`:** run as a shadow leg, 0.4-0.9 s, off the hot path. Enforce mode would put this cost in the call path. Enforce mode was run end to end on 11 Dec 2026: Purview returned estrictAccess: block for CUST-003 in about 230 ms (vidence/purview-enforce-kql.txt).
- **Design choice:** a cheap deterministic check decides in-line. Slower, policy-managed signals run alongside and only become blocking once proven.

### False positives
- **Checksum validation:** cards must pass Luhn, IBANs mod-97, NI numbers a format check. `tests/test_engine.py` covers false-positive cases, nested arrays and numbers that merely look like cards.
- **Allow-list:** CUST-001 carries an approved internal token. The allow-list suppressed that match and the original JSON came through unchanged (ALLOW).
- **Graded decisions (ALLOW / WARN / BLOCK) instead of a binary block:**

| Record | Content | Decision | What happened |
|---|---|---|---|
| CUST-001 | Business fields, approved token, 2 emails | ALLOW (Low) | Original JSON unchanged |
| CUST-002 | Restricted internal reference | WARN (Medium) | Notice prepended, data flowed; agent repeated the restriction |
| CUST-003 | NI number, card, IBAN | BLOCK (High) | MCP `isError` over HTTP 200, no values; agent never saw the data |

- **Tuning:** policy is a JSON file (`dlp-guard/policy.json`), so thresholds and allow-lists change without code changes.
- **Review:** every decision is logged to Log Analytics (`kql/dlp-evaluations.kql`) with SIT names, risk, correlation ID and latency.

### Two independent signals
- **Local engine:** deterministic patterns and checksums, sub-millisecond, always in-line.
- **Purview processContent:** Purview's own sensitive information types (Credit Card, UK NINO, IBAN) evaluated against the tenant DLP policy 'Zava MCP inbound DLP (PoC)', which can block on its own. The guard blocks if either signal says block (PURVIEW_MODE=enforce).
- **They disagree usefully:** a lower-case IBAN is allowed by the local engine and blocked by Purview (vidence/purview-independence.txt). On CUST-003 both block, logged side by side in DlpEvaluation telemetry.
- **Lesson:** send Purview plain text, not escaped JSON (guard v5 flattens the MCP result first).