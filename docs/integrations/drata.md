# Drata Integration Guide: From Security Telemetry to Continuous Compliance

Learning guide | Governance, risk, and compliance | API integration | Technical interview preparation

How does a security team demonstrate that a monitoring control is operating, rather than simply documenting that it exists? This guide uses Honeypot Kit as a small, understandable model of an external monitoring system that supplies structured evidence to Drata.

This is an independent educational resource, not an official or installable Drata integration. The offline labs use synthetic data and Python 3 without a Drata account or Raspberry Pi. The optional platform lab requires an authorized Drata workspace. No live Drata tenant or production deployment has been tested.

---

## What You Will Learn

- Distinguish security telemetry, evidence, tests, controls, and compliance frameworks.
- Design a custom evidence schema and evaluate monitoring health, coverage, and freshness.
- Understand Drata Custom Connections, Custom Data Records, and Custom Tests.
- Design secure, repeatable API submissions and handle missing or stale evidence.
- Explain a partner integration to engineering, security, compliance, and audit stakeholders.

## What Is Drata?

[Drata](https://drata.com/) provides security and compliance automation, including control monitoring, evidence management, risk workflows, and audit preparation. Its connections to infrastructure, identity, and other business systems help collect evidence without relying entirely on manual screenshots and spreadsheets.

| Concept | Meaning in this exercise |
| --- | --- |
| Framework | A set of requirements, such as SOC 2 criteria or ISO 27001 requirements. |
| Control | An organization-defined safeguard or process intended to address a requirement or risk. |
| Evidence | An observation or artifact supporting an assessment of a control. |
| Custom Connection | A configurable data source for a system without a suitable native connection. |
| Custom Data Record | A structured observation submitted to that source. |
| Custom Test | A rule evaluating submitted data against expected conditions. |
| Control mapping | Associating test results and other evidence with a relevant control. |
| Exception | A documented deviation requiring an owner, justification, and appropriate review. |

A successful API request establishes delivery, not control effectiveness. A successful control test does not establish compliance with an entire framework. Audit conclusions also depend on scope, design, operating effectiveness, and other evidence.

## The Use Case: Evidence of Monitoring Coverage

Honeypot Kit runs Cowrie on a Raspberry Pi and provides local status and hardware indicators. Its [architecture](../../README.md#architecture) includes a recurring health check. Consider a security team with a small inventory of approved lab sensors. The team wants to establish that every expected sensor is reporting and that a benign, authorized monitoring probe recently reached the expected event-processing path.

Define an illustrative internal control, `LAB-MON-01`: every enrolled lab sensor must report a current service-health observation and recent successful pipeline probe. The owner investigates failures and missing reports.

The thresholds in this guide are educational policy choices, not Drata defaults or mandated SOC 2 requirements. An organization must select thresholds and scope appropriate to its own risk assessment. A honeypot cannot demonstrate the effectiveness of all production monitoring. See the project's [Threat Model](../THREAT_MODEL.md) and [Testing Guide](../TESTING.md).

| Technology | Educational question |
| --- | --- |
| [Grafana](grafana.md) | What activity and trends can operators observe? |
| [OpenAI](openai.md) | How can captured sessions be summarized? |
| [Leena AI](leena-ai.md) | How can an event initiate a governed operational workflow? |
| [Hex](hex.md) | How can telemetry be explored and analyzed? |
| Drata | What evidence supports the operation of a defined security control? |

Raw SSH events belong in a suitably protected telemetry system. The compliance connection should carry narrowly scoped observations of monitoring effectiveness, not attacker credentials or command transcripts.

## Reference Architecture

```mermaid
flowchart TD
    subgraph Lab[Isolated lab]
        C[Cowrie and local monitoring]
        P[Authorized benign probe]
        H[Health observations]
        P --> C
        C --> H
    end
    I[Approved sensor inventory] --> E
    H --> E[Trusted evidence collector and validator]
    E --> A[Restricted evidence archive]
    E --> G[Integration worker and retry queue]
    V[Secret manager] --> G
    G -->|HTTPS and scoped credentials| D[Drata Custom Connection]
    D --> R[Custom Data Records]
    R --> T[Custom Test]
    T --> M[Mapped control and audit evidence]
    T --> O[Control owner review and remediation]
    O --> E
```

The collector, inventory reconciliation, archive, and integration worker are educational architectural components, not existing Honeypot Kit features. The collector should ideally operate outside the exposed sensor's trust boundary. An attacker who compromises a sensor should not gain access to compliance-platform credentials or be able to unilaterally attest to its health.

## Design the Evidence Contract

Use a stable record identifier per enrolled sensor. Keep observation time distinct from submission time. Store the inventory independently so a disconnected sensor cannot disappear from the denominator.

The following is an illustrative custom record, not a built-in Drata resource schema. Save it as `sensor.json` for the offline lab.

```json
{
  "id": "lab-sensor-01",
  "schema_version": 1,
  "observed_at": "2026-01-01T12:00:00Z",
  "service_healthy": true,
  "probe_passed": true,
  "probe_at": "2026-01-01T11:58:00Z"
}
```

| Field | Design rationale |
| --- | --- |
| id | Stable pseudonymous identifier, derived from approved inventory. |
| schema_version | Supports controlled evolution of the data contract. |
| observed_at | Time the collector actually observed the service, in UTC. |
| service_healthy | Result of a documented service check, not an assertion inferred from attack volume. |
| probe_passed | Whether a known benign monitoring probe was observed end to end. |
| probe_at | Time of the verified probe result. |

A quiet sensor can be healthy. Recent attacker activity is neither necessary nor sufficient to establish pipeline health. A running process alone is also insufficient: the event path could be broken.

The collector must not fabricate a successful probe when none is available. Missing, malformed, or stale observations are non-passing and require investigation. Keep historical observations in a protected archive because a current-state upsert may overwrite the previous value.

## Lab 1: Evaluate Evidence Without Drata

Requirements: Python 3.9 or newer and a terminal. Save the following as `evaluate.py` alongside `sensor.json`. This local evaluator models the policy, not Drata's actual test engine or API.

```python
import json
import sys
from datetime import datetime, timezone


def utc(value):
    parsed = datetime.fromisoformat(value.replace('Z', '+00:00'))
    if parsed.tzinfo is None:
        raise ValueError('timezone required')
    return parsed.astimezone(timezone.utc)


def evaluate(record, now):
    try:
        if not isinstance(record, dict):
            return 'UNKNOWN: invalid record'
        if type(record['schema_version']) is not int or record['schema_version'] != 1:
            return 'UNKNOWN: unsupported schema'
        if not isinstance(record['id'], str) or not record['id']:
            return 'UNKNOWN: invalid identifier'
        if any(type(record[k]) is not bool for k in
               ('service_healthy', 'probe_passed')):
            return 'UNKNOWN: invalid boolean'
        observed = utc(record['observed_at'])
        probe = utc(record['probe_at'])
        age = (now - observed).total_seconds()
        probe_age = (now - probe).total_seconds()
        if not 0 <= age <= 900 or not 0 <= probe_age <= 900:
            return 'FAIL: stale or future evidence'
        if probe > observed:
            return 'UNKNOWN: inconsistent timestamps'
        if not record['service_healthy']:
            return 'FAIL: service unhealthy'
        if not record['probe_passed']:
            return 'FAIL: probe failed'
        return 'PASS'
    except (KeyError, TypeError, ValueError, AttributeError, OverflowError):
        return 'UNKNOWN: missing or malformed evidence'


if __name__ == '__main__':
    with open(sys.argv[1], encoding='utf-8') as f:
        record = json.load(f)
    now = utc(sys.argv[2]) if len(sys.argv) > 2 else datetime.now(timezone.utc)
    result = evaluate(record, now)
    print(result)
    sys.exit(0 if result == 'PASS' else 1)
```

Run with a fixed clock for reproducibility:

```bash
python3 evaluate.py sensor.json 2026-01-01T12:05:00Z
```

Expected result: `PASS`.

Change `service_healthy` to `false`, then restore it and change `probe_passed` to `false`. Each case should fail. Restore the original record and evaluate it at `2026-01-01T12:20:00Z`; it should fail on freshness. Replace a boolean with the string `"true"`; the result should be `UNKNOWN`, never a pass.

| Scenario | Expected result |
| --- | --- |
| Healthy sensor and fresh successful probe | PASS |
| Service stopped | FAIL |
| Probe unsuccessful | FAIL |
| Observation or probe older than 15 minutes | FAIL |
| Future timestamp | FAIL |
| Missing timestamp or invalid field type | UNKNOWN, non-passing |
| No attacker events but valid healthy probe | PASS |

The exercise separates an observed failure from an inability to establish the state. Both must prevent an unconditional pass.

## Lab 2: Reconcile Expected Inventory

A fleet test must detect missing sensors, not merely evaluate records that happen to arrive. Save the following as `fleet.py` beside `evaluate.py` and `sensor.json`.

```python
import json
from evaluate import evaluate, utc

expected = {'lab-sensor-01', 'lab-sensor-02'}
with open('sensor.json', encoding='utf-8') as f:
    first = json.load(f)

records = {first['id']: first}
now = utc('2026-01-01T12:05:00Z')

for sensor in sorted(expected):
    result = (evaluate(records[sensor], now) if sensor in records
              else 'UNKNOWN: missing sensor')
    print(sensor, result)

passed = sum(sensor in records and evaluate(records[sensor], now) == 'PASS'
             for sensor in expected)
print(f'Coverage: {passed}/{len(expected)}')
print('Overall:', 'PASS' if passed == len(expected) else 'NON-PASS')
```

Expected with the original fixture: sensor 01 passes, sensor 02 is missing, coverage is `1/2`, and the overall result is `NON-PASS`.

Add a second valid record with its own ID; both should pass. Introduce a record for an unexpected sensor and explain why it should not improve coverage. In a production collector, validate records and reject duplicate IDs before constructing the dictionary; an empty expected inventory must also trigger an explicit configuration review rather than a vacuous pass.

## Lab 3: Understand the Drata API Contract

Drata publishes a REST API and OpenAPI documentation. The [V2 Custom Data Records reference](https://developers.drata.com/openapi/reference/v2/tag/Custom-Data-Records/) documents the following operations. The examples use connection and resource identifiers assigned by the workspace.

| Method | V2 resource path | Purpose |
| --- | --- | --- |
| POST | `/custom-connections/{connectionId}/resources/{resourceId}/records` | Create or update observations. |
| GET | `/custom-connections/{connectionId}/resources/{resourceId}/records` | Inspect submitted records. |
| POST | `/custom-connections/{connectionId}/resources/{resourceId}/sessions/{sessionId}` | Submit a batch associated with an upload session. |
| POST | `/custom-connections/{connectionId}/resources/{resourceId}/sessions/{sessionId}/actions` | Complete or cancel a session. |

For a single current-state observation, the V2 write body wraps the custom record in `data`. This offline command creates the request body without transmitting anything:

```bash
python3 -c 'import json; print(json.dumps({"data": json.load(open("sensor.json"))}, indent=2))' > request.json
```

Inspect `request.json`. Its top-level `data` property contains the custom record. The record schema is defined by the connection configuration, while the wrapper belongs to the API contract.

Stable IDs allow repeated submissions to update an observation instead of continually adding duplicates. They do not prevent an old retry from overwriting a newer observation. A worker should preserve ordering per sensor and discard superseded queued observations. Batch session completion can remove records outside the submitted snapshot; use it only with an authoritative, complete inventory in a dedicated resource and after reviewing the documented semantics. Do not use snapshot replacement for a partial batch.

## Lab 4: Optional Authorized Drata Workspace

Requirements: an authorized test workspace with Custom Connections and Tests enabled, suitable permissions, and credentials. Use synthetic data exclusively. Read the [Custom Connections workflow](https://help.drata.com/en/articles/11995676-part-1-custom-connections-and-tests) before beginning.

1. In Connections, create a custom connection for lab monitoring and select the appropriate workspace.
2. Define a data source from a representative sample record or JSON Schema. Use the stable ID as the display identifier. Confirm the schema and configured identifiers before submitting.
3. Create a scoped OAuth application or API key using the official instructions. Grant only the required custom-data write permission, and separate read permission if verification requires it.
4. Generate an access token using the tenant-specific OAuth token request supplied by Drata. Set `DRATA_TOKEN` securely in the worker environment. Do not paste secrets into repository files or shell history.
5. Set `DRATA_API_BASE` to the tenant's documented V2 base URL (the public US documentation illustrates `https://public-api.drata.com/public/v2`). Set `DRATA_CONNECTION_ID` and `DRATA_RESOURCE_ID` to numeric IDs from the test workspace. Confirm the host independently before sending credentials.
6. Replace the fixed fixture times with the times of actual synthetic lab observations, then regenerate `request.json` using Lab 3. Do not relabel historical observations as current.
7. Submit the record using the example below. This request modifies the authorized test workspace; it is not an offline exercise.

```bash
curl --fail-with-body --silent --show-error --max-time 30 \
  -X POST \
  -H "Authorization: Bearer ${DRATA_TOKEN:?set token}" \
  -H 'Content-Type: application/json' \
  --data-binary @request.json \
  "${DRATA_API_BASE:?set base}/custom-connections/${DRATA_CONNECTION_ID:?set id}/resources/${DRATA_RESOURCE_ID:?set id}/records"
```

Inspect the returned status and verify the record through the workspace's data-management view or the documented GET operation. Do not include response data or credentials in public logs. A local curl version supporting `--fail-with-body` is required.

8. In the Custom Test builder, select the custom resource and define conditions for healthy service and a successful probe. Inspect the available field types and supported operators. Require all relevant conditions to pass. Preview with both passing and failing synthetic records.
9. For freshness and inventory coverage, use supported time comparisons if available and verified in your tenant. Otherwise, use a separately scheduled collector that computes and submits coverage and freshness results against an independent expected inventory. A static `fresh=true` field cannot detect an integration that stops sending updates: independently alert on missing deliveries and require a current evidence window before trusting a pass. If a reliable stale-data check is unavailable, do not claim continuous control assurance.
10. Publish and run the test in the authorized workspace, map it to a lab control, and review its evidence and exceptions. Follow [Create and Publish Custom Tests](https://help.drata.com/en/articles/13401776-create-and-publish-custom-tests) and [Create, Run, and Map a Custom Test](https://help.drata.com/en/articles/11825614-part-3-create-run-and-map-a-custom-test).

This is a guided platform exercise, not a validated tenant configuration. Exact test-builder options and entitlement may differ. Verify freshness, missing-data behavior, test cadence, and record replacement semantics before treating the result as operational evidence.

## Authentication, Security, and Governance

Drata recommends OAuth 2.0 Client Credentials for machine-to-machine access. Use the authorization domain, audience, and scopes from the workspace's OAuth application configuration rather than guessing them. See [OAuth setup](https://help.drata.com/en/articles/13521519-set-up-oauth-for-the-drata-api). API keys are another documented option; restrict and rotate them.

- Keep secrets outside the internet-exposed honeypot and use a trusted integration worker with restricted egress.
- Use TLS verification, scoped identities per environment, protected secret storage, and rotation. Avoid passing bearer tokens through process arguments on shared systems; the curl example is for a controlled lab.
- Treat attacker-supplied strings as untrusted. Never execute them or forward passwords, raw commands, IP addresses, or personal information unnecessarily.
- Validate an allowlisted schema at the trust boundary. Derive identifiers from inventory, not from attacker input.
- Use independent probes and synchronized clocks; document the source of each observation. A compromised producer can otherwise report false health.
- Keep evidence history, policy versions, test outcomes, and submission receipts under suitable access and retention controls. A hash alone does not establish provenance or trustworthiness.
- Establish control ownership, exception expiry, remediation procedures, and review cadence. Obtain approval for any production data transfer.

## Error Handling and Validation

| Result | Recommended handling |
| --- | --- |
| 200 or 201 | Verify the expected record and test result separately. |
| 400 | Reject malformed data; quarantine sanitized diagnostics and correct the schema. |
| 401 | Refresh expired OAuth credentials once; investigate persistent failure. |
| 402 | Review feature entitlement. Do not retry blindly. |
| 403 | Review permissions and workspace scope. |
| 404 or 422 | Verify identifiers and resource selection; use numeric IDs to avoid ambiguous names. |
| 412 | Review API terms and account prerequisites. |
| 429 | Respect server retry guidance where provided; back off with jitter. |
| Timeout or 5xx | Retry boundedly with stable IDs, preserving observation ordering; alert on exhaustion. |

Rate limits and maximum payload sizes should be checked against current documentation. Monitor queue age, last successful delivery, and last successful test independently. Never silently drop failures or substitute stale successful records.

Acceptance criteria for an authorized proof of concept:

| Test | Acceptance criterion |
| --- | --- |
| Valid observation | Record is visible and test produces the expected result. |
| Repeated record | Same ID updates the expected record without duplicate growth. |
| Failed probe | Mapped test becomes non-passing after evaluation. |
| Missing sensor | Coverage falls and control owner receives an actionable signal. |
| Stopped collector | Independent freshness alarm triggers within the agreed window; stale pass is not trusted. |
| Malformed record | Rejected without exposing raw sensitive payloads. |
| Unauthorized request | No record mutation occurs. |
| Recovery | New valid evidence is evaluated; prior failure remains available in appropriate history. |

## Enterprise Architecture and Partner Enablement

A production partner integration needs more than a successful HTTP request. Begin with discovery: identify the control owner, source of truth, evidence scope, expected fleet, update cadence, workspace boundaries, and audit expectations. Determine whether a native connection already satisfies the need before proposing a custom one.

For multiple customers, isolate credentials and records per tenant. Use bounded queues, backpressure, schema compatibility tests, monitoring, and a documented ownership model. Design onboarding around repeatable connection configuration, permission validation, and an end-to-end smoke test. Capture partner feedback and distinguish customer-specific requests from reusable product requirements.

A partner enablement package could include a schema template, configuration checklist, synthetic pass/fail fixtures, troubleshooting matrix, and a short technical workshop. Agree on support boundaries between the source-system owner, integration provider, and compliance platform. Review the official [Partner Connections overview](https://help.drata.com/en/articles/12151473-partner-connections-expanding-compliance-with-external-tools) to understand how externally supplied evidence fits into the ecosystem.

## Technical Interview Preparation

| Question | Suggested discussion points |
| --- | --- |
| Why not send every attack event to Drata? | Separate operational telemetry from control evidence; minimize data and preserve purpose. |
| How do connections, tests, and controls relate? | Ingest observations, evaluate policy, associate results with safeguards; readiness needs more than one signal. |
| How do you detect a silent integration failure? | Independent inventory, freshness deadlines, delivery monitoring, explicit non-passing unknowns. |
| How do you handle repeat or out-of-order submissions? | Stable IDs, ordered per-resource updates, bounded retries, historical archive. |
| Why prefer OAuth client credentials? | Scoped expiring tokens, isolated identities, controlled rotation and revocation. |
| How would you enable a new technology partner? | Discovery, supported API contracts, least privilege, test fixtures, ownership and launch criteria, reusable training. |
| How would you map evidence to SOC 2 or ISO 27001? | Start with the actual organizational control and scope, involve the control owner and auditor, avoid blanket compliance claims. |
| How would you prioritize an integration enhancement? | Customer demand, repeatability, evidence quality, security risk, maintenance and product roadmap fit. |

## Five-Minute Customer-Facing Demonstration

This outline works with the offline labs; an authorized workspace can optionally show the actual record and test views. Clearly identify which environment is being shown.

| Time | Narrative |
| --- | --- |
| 0:00–0:45 | Establish the business problem: evidence gathered manually is expensive and can become stale. |
| 0:45–1:30 | Show the sensor observation and explain why it is evidence rather than raw attack traffic. |
| 1:30–2:30 | Run the passing local test and show the API envelope. |
| 2:30–3:30 | Demonstrate a missing sensor or stale observation and explain owner escalation. |
| 3:30–4:30 | Walk through Drata's documented custom connection, test, and control mapping; show actual workspace screens only if authorized. |
| 4:30–5:00 | Summarize expected coverage, freshness, and reduced manual evidence work; propose a measurable validation exercise. |

## Proof of Value

Run the offline cases first, then, with authorization, evaluate a small test fleet over an agreed period. Establish a manual baseline before making efficiency claims.

| Metric | Illustrative success target |
| --- | --- |
| Coverage | 100% of enrolled test sensors accounted for, including missing sensors. |
| Freshness | Every passing observation and probe within the agreed 15-minute lab window. |
| Detection | Every injected failure or missing report identified within the agreed monitoring window. |
| Evidence quality | Every accepted record traceable to a sensor, observation time, and defined policy. |
| Manual effort | Measure operator minutes per evidence review before and after automation. |
| Data minimization | No raw credentials, commands, or unnecessary personal data in submissions. |

For example, if manual review takes 10 minutes per sensor per week for 20 sensors, that is 200 minutes weekly. If automated review takes 30 minutes in total, the modeled saving is 170 minutes per week before integration and maintenance costs. These are hypothetical inputs, not measured Drata results. Include operating costs, exception handling, and licensing in any business case.

## Platform Access and Costs

The offline exercises require only Python and synthetic fixtures. The optional platform lab requires an authorized Drata environment. Drata's help documentation identifies Advanced and Enterprise as the plans offering Custom Connections and Tests. Confirm entitlements and pricing with Drata; no public self-service sandbox availability or numeric price is assumed here. Technology partner sandbox access may be subject to program eligibility and agreement. A general product demo is not equivalent to API access.

The guide does not require installing an integration through `honeypot-kit`. A production implementation would incur development, hosting, monitoring, security review, and maintenance costs beyond the educational exercises.

## Further Reading

- [Drata Developer Portal](https://developers.drata.com/)
- [API documentation](https://developers.drata.com/api-docs/)
- [V2 API overview](https://developers.drata.com/openapi/reference/v2/overview/)
- [Custom Connections API](https://developers.drata.com/openapi/reference/v2/tag/Custom-Connections/)
- [Custom Data Records API](https://developers.drata.com/openapi/reference/v2/tag/Custom-Data-Records/)
- [Monitoring Tests API](https://developers.drata.com/openapi/reference/v2/tag/Monitoring-Tests/)
- [Custom Connections and Tests](https://help.drata.com/en/articles/11995676-part-1-custom-connections-and-tests)
- [OAuth authentication](https://help.drata.com/en/articles/13521519-set-up-oauth-for-the-drata-api)
- [Custom Test evidence](https://help.drata.com/en/articles/13414137-download-audit-evidence-for-a-custom-test-new-experience)
- [Drata plans](https://drata.com/plans)
- [Honeypot Kit architecture](../../README.md#architecture) and [Threat Model](../THREAT_MODEL.md)

Product references reviewed December 6, 2026. Recheck API contracts, plan entitlements, and test behavior before using a live workspace.
