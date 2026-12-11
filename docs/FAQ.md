# FAQ: questions raised about the PoC

Answers come from what this prototype measured (synthetic CRM data; see the [README](../README.md) and [evidence](../evidence)).

## How do you handle latency and false positives when the guard must allow, warn or block mid-call?

### Latency
- **Local engine:** 0.2-0.6 ms per response (patterns and checksums, no model call). Calls through the guard were indistinguishable from direct calls: p50 145-159 ms direct vs 150-157 ms guarded (12 calls each, `evidence/latency.json`).
- **Gateway / Agent 365 tool threat protection (pre and post invocation):** about 1-2 s extra per call, and it allowed all three scenarios, including the NI number, card and IBAN payload (`evidence/control-ttp-prepost.jsonl`).
- **Purview `processContent`:** median 0.47 s per call (0.23-1.02 s over 21 calls) in enforce mode, so it sits in the call path when enforced (`evidence/purview-latency-summary.txt`). It can instead run as a shadow signal that adds no latency to the call (`PURVIEW_MODE=shadow`), though we only measured the enforce path.
- **Design choice:** a cheap deterministic check decides in-line, and Purview adds a second, policy-managed signal. If the Purview call fails or times out, the guard keeps the local verdict by default (`PURVIEW_ON_ERROR=allow`) or blocks (`PURVIEW_ON_ERROR=block`).

### False positives
- **Checksums and structure:** cards must pass Luhn, IBANs mod-97 and the country length, NI numbers a format check. Lower-case NI numbers only match after a context word such as "NI" or "National Insurance", so ordinary lower-case text is not flagged.
- **Allow-list:** CUST-001 carries an approved internal token. The allow-list suppressed that match and the original JSON came through unchanged.
- **Graded decisions (ALLOW / WARN / BLOCK) instead of a binary block:**

| Record | Content | Decision | What happened |
|---|---|---|---|
| CUST-001 | Business fields, approved token, 2 emails | ALLOW (Low) | Original JSON unchanged |
| CUST-002 | Restricted internal reference | WARN (Medium) | Notice prepended, data flowed; the agent repeated the restriction |
| CUST-003 | NI number, card, IBAN | BLOCK (High) | MCP `isError` over HTTP 200, no values; the agent never saw the data |

- **Tests:** `tests/test_engine.py` runs 3 scenarios and 25 edge cases, including false-positive checks (times, references, tickets, UUIDs, ISO dates, phone numbers) and true positives in odd forms (lower-case, compact, full-width, extra spaces).
- **Tuning and review:** policy is a JSON file (`dlp-guard/policy.json`). Every decision is logged to Log Analytics (`kql/dlp-evaluations.kql`) with SIT names, risk, correlation ID and latency, never the values.

### Two independent signals
- **Local engine:** deterministic patterns and checksums, always in-line.
- **Purview `processContent`:** Purview's own sensitive information types (Credit Card, UK NINO, IBAN) evaluated against the tenant DLP policy 'Zava MCP inbound DLP (PoC)'. The guard blocks if either signal says block (`PURVIEW_MODE=enforce`).
- **They catch different things:** Purview matched a lower-case IBAN that an earlier version of the local engine missed (now fixed), and the local engine blocks a test card number that Purview did not match (`evidence/purview-independence.txt`, `docs/screenshots/08-purview-vs-local.png`). On CUST-003 both signals block, logged side by side.
- **Send Purview plain text, not escaped JSON** (the guard flattens the MCP result first), or its classifiers miss the values.

### Limits worth knowing
- Purview sees at most the first 20,000 characters of a response; the local engine inspects the whole payload.
- A synthetic data set shows behaviour, not production false-positive rates; tune the policy on your own data.
