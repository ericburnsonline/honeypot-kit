# Cohesity Integration Guide: From Honeypot Telemetry to Recoverable Data

Learning guide | Data protection | Recovery engineering | REST APIs | Cyber resilience | Technical interview preparation

How does an organization decide what data must survive loss or corruption, how often it should be protected, and how to prove that it can actually be recovered? This guide uses Honeypot Kit as a small, reproducible source of sanitized lab telemetry to explore Cohesity Data Cloud concepts including DataProtect, protection policies, protection groups, protection runs, recovery workflows, Helios and cluster APIs, and cyber resilience.

This independent educational resource is intended for developers, infrastructure and security professionals, home-lab enthusiasts, Solutions Engineers, and Solutions Architects. It is not an installed Honeypot Kit module or an official Cohesity integration. The offline exercises require no Cohesity account. The optional platform lab requires an authorized Cohesity environment and a supported protection source. The API examples are documentation-based and have not been tested against a live Cohesity tenant or cluster.

Honeypot Kit remains an educational SSH honeypot. It is not a production security control, legal evidence system, or enterprise forensic platform. The goal here is to learn data protection and recovery architecture using sanitized lab data.

---

## What You Will Learn

- Distinguish backup, recovery, retention, replication, cyber vaulting, RPO, and RTO.
- Model a small but defensible protected dataset from Honeypot Kit telemetry.
- Define recovery objectives before choosing a protection schedule.
- Understand how Cohesity protection policies, protection groups, protection runs, and recoveries relate.
- Use Cohesity REST API concepts to start and observe an on-demand protection run.
- Design recovery validation that proves restored data is complete and byte-for-byte consistent with an expected snapshot.
- Explain why a successful backup is not the same as a successful recovery program.
- Separate untrusted honeypot content from trusted control data and credentials.
- Design a customer-facing demonstration and proof-of-value exercise around measurable recovery outcomes.
- Discuss Cohesity architecture and data protection concepts in a technical interview.

## What Is Cohesity?

[Cohesity](https://www.cohesity.com/) provides data security, backup and recovery, cyber resilience, and data management capabilities through Cohesity Data Cloud.

For this guide, the most relevant products and services are:

| Cohesity capability | Role in this guide |
| --- | --- |
| [Cohesity DataProtect](https://www.cohesity.com/platform/dataprotect/) | Protects supported workloads and provides recovery workflows. |
| [Helios](https://docs.cohesity.com/) | SaaS management layer used for centralized visibility and management of Cohesity environments. |
| [Cohesity REST APIs](https://developers.cohesity.com/) | Automation surface for protection, run status, recovery, and other data management operations. |
| [Cohesity FortKnox](https://www.cohesity.com/platform/fortknox/) | Optional advanced topic for isolated, immutable cyber vaulting and recovery resilience. |
| [Cohesity Cloud Services](https://www.cohesity.com/platform/cloud-protection-services/) | Hosted data protection and related cloud services. |

Cohesity currently documents both Helios APIs and self-managed cluster APIs. This guide uses the self-managed DataProtect v2 endpoints when showing concrete endpoint examples because their behavior is clearly documented in the public API reference. Equivalent or related Helios operations may be available depending on the tenant, service, permissions, and workload.

### Core terminology

| Term | Meaning in this guide |
| --- | --- |
| Protection source | A supported system or workload whose data can be protected. |
| Protection policy | Defines scheduling, retention, and related protection behavior. |
| Protection group | Associates protected objects with a policy and protection configuration. |
| Protection run | One execution of protection for a protection group. |
| Recovery point | A protected snapshot or state from which data can be restored. |
| Recovery | The process of restoring or downloading protected data from an appropriate recovery point. |
| RPO | Recovery Point Objective. The maximum acceptable amount of data loss measured in time. |
| RTO | Recovery Time Objective. The target time to restore required service or data. |
| Retention | How long protected recovery points are retained. |
| Cyber vault | An isolated protection copy intended to improve resilience when the normal backup environment is compromised. |

A critical lesson is that protection policy follows business requirements. Start with the data, failure scenario, RPO, RTO, and retention need. Then map those requirements to platform configuration.

## The Use Case: Recoverable Security Lab Telemetry

Honeypot Kit runs Cowrie on a Raspberry Pi and records SSH activity. It also provides local hardware and terminal monitoring. The raw data is useful for education, but raw honeypot output may contain attacker-controlled commands, attempted credentials, source addresses, URLs, uploaded files, or other untrusted content.

This guide therefore does not treat raw Cowrie logs as legal evidence or automatically ship every captured field into a backup platform.

Instead, imagine an IT or security engineering team operating a small fleet of educational sensors. Once per hour, a trusted export process produces a sanitized telemetry snapshot containing:

- A sensor identifier.
- A UTC capture window.
- Event counts by approved event type.
- Pseudonymous source identifiers when correlation is needed.
- Non-secret Honeypot Kit configuration needed to interpret the snapshot.
- A manifest containing file sizes and SHA-256 hashes.

The protected object is the sanitized lab snapshot, not the hostile Cowrie execution environment.

The learning goal is to answer four questions:

1. What data must be recoverable?
2. How much data loss is acceptable?
3. How quickly must a selected snapshot be restored?
4. How do we prove that the recovered data is the expected data?

### How this complements other Honeypot Kit guides

| Technology | Educational focus | Question |
| --- | --- | --- |
| Grafana | Operational monitoring and visualization | What is happening? |
| OpenAI | AI-assisted session interpretation | What does this session mean? |
| Hex | Analytics, metrics, and reproducible investigation | What patterns emerge across events? |
| Leena AI | Governed workflow automation | What business process should happen next? |
| Cohesity | Data protection, recovery, and cyber resilience | What can we recover, from when, and how quickly? |

These examples are complementary, not dependencies. No other integration needs to be installed for this guide.

## Reference Architecture

```mermaid
flowchart LR
    subgraph LAB[Isolated educational lab]
        A[Cowrie SSH honeypot] --> B[Raw Cowrie logs]
        B --> C[Honeypot Kit TUI and hardware monitor]
        B --> D[Trusted sanitizer and snapshot exporter]
    end

    D --> E[Sanitized telemetry snapshot]
    E --> F[Manifest with hashes and capture metadata]

    subgraph STAGING[Approved staging boundary]
        E --> G[Supported file or workload source]
        F --> G
    end

    subgraph COHESITY[Cohesity data protection]
        G --> H[Protection Group]
        I[Protection Policy] --> H
        H --> J[Protection Run]
        J --> K[Recovery Point]
        K --> L[Recovery workflow]
        K -. optional .-> M[FortKnox cyber vault]
    end

    L --> N[Recovery validation]
    F --> N
    N --> O{Acceptance criteria met?}
    O -->|Yes| P[Recovery objective demonstrated]
    O -->|No| Q[Investigate and retry]
```

The architecture deliberately separates the Raspberry Pi from the protected enterprise source. Do not assume that the Raspberry Pi operating system or a particular Debian release is a directly supported Cohesity source. In a real environment, place sanitized exports on a protection source supported by the customer's Cohesity product and entitlement, such as an approved file, NAS, physical-server, cloud, or other documented workload.

No inbound Cohesity management connection to the Cowrie session environment is required for this educational pattern.

---

## Exercise 1: Define the Protected Dataset

No Cohesity account is required.

Create a working directory on a normal development machine rather than inside the Cowrie session environment:

```bash
mkdir -p cohesity-lab/snapshot
cd cohesity-lab
```

Create `snapshot/events.jsonl` with synthetic data:

```json
{"event_id":"e001","timestamp_utc":"2026-12-01T10:00:00Z","sensor_id":"pi-01","event_type":"login_failed","source_id":"src-a"}
{"event_id":"e002","timestamp_utc":"2026-12-01T10:02:00Z","sensor_id":"pi-01","event_type":"login_failed","source_id":"src-a"}
{"event_id":"e003","timestamp_utc":"2026-12-01T10:07:00Z","sensor_id":"pi-01","event_type":"session_connect","source_id":"src-b"}
{"event_id":"e004","timestamp_utc":"2026-12-01T10:08:00Z","sensor_id":"pi-01","event_type":"login_success","source_id":"src-b"}
```

Create `snapshot/config.json`:

```json
{
  "schema_version": 1,
  "sensor_id": "pi-01",
  "environment": "educational-lab",
  "capture_window_start_utc": "2026-12-01T10:00:00Z",
  "capture_window_end_utc": "2026-12-01T10:59:59Z",
  "source_format": "synthetic-honeypot-kit-summary",
  "contains_raw_credentials": false,
  "contains_attacker_commands": false,
  "contains_source_ip_addresses": false
}
```

These examples are custom educational schemas. They are not official Cowrie or Cohesity schemas.

### Create a trusted manifest

Save as `make_manifest.py`:

```python
import hashlib
import json
from pathlib import Path

SNAPSHOT = Path("snapshot")
OUTPUT = Path("manifest.json")

records = []

for path in sorted(p for p in SNAPSHOT.rglob("*") if p.is_file()):
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    records.append(
        {
            "path": path.relative_to(SNAPSHOT).as_posix(),
            "bytes": path.stat().st_size,
            "sha256": digest,
        }
    )

manifest = {
    "schema_version": 1,
    "snapshot_id": "lab-pi-01-20261201T100000Z",
    "sensor_id": "pi-01",
    "capture_window_start_utc": "2026-12-01T10:00:00Z",
    "capture_window_end_utc": "2026-12-01T10:59:59Z",
    "files": records,
}

OUTPUT.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
print(f"Wrote {OUTPUT} with {len(records)} files")
```

Run:

```bash
python3 make_manifest.py
cat manifest.json
```

The manifest is trusted control metadata created by the exporter. Do not allow attacker-controlled content to choose output paths, overwrite the manifest, or influence the destination directory.

### Why the manifest matters

A backup platform can tell you that a protection job succeeded. The application or data owner still needs a way to decide whether the correct data was restored.

For this lab, the manifest provides:

- The expected file list.
- The expected file size.
- The expected SHA-256 digest.
- The snapshot identity and capture window.

A checksum demonstrates byte-for-byte consistency. It does not prove that content is safe, non-malicious, or historically truthful.

---

## Exercise 2: Define Recovery Objectives Before Backup Policy

No Cohesity account is required.

Assume this fictional lab requirement:

| Requirement | Example target |
| --- | --- |
| Snapshot frequency | Every 60 minutes |
| RPO | 60 minutes |
| RTO for one telemetry snapshot | 15 minutes |
| Daily retention | 7 days |
| Weekly retention | 4 weeks |
| Recovery integrity | 100 percent of expected files match manifest hashes |
| Sensitive-data rule | No raw passwords, attempted usernames, attacker commands, or source IP addresses in the protected lab export |

These targets are instructional examples, not Cohesity performance claims or production recommendations.

### Failure scenarios

Evaluate the policy against several failures:

| Failure | Question |
| --- | --- |
| Accidental deletion | Can the most recent valid snapshot be restored within the RTO? |
| Local disk corruption | Is there a recovery point outside the failed storage location? |
| Bad exporter code | Can the team choose an older known-good recovery point? |
| Compromised backup administration | Would an isolated or separately governed copy be required? |
| Malicious content in telemetry | Can recovery occur without executing or trusting restored content? |

The fourth scenario introduces the architectural motivation for isolated protection such as Cohesity FortKnox. It does not mean every lab requires a cyber vault.

### Discovery questions

Before designing a real customer solution, ask:

- Which datasets are business-critical?
- What is the cost of losing one hour, four hours, or one day of data?
- Which applications have different RPO or RTO requirements?
- How long must each class of data be retained?
- What recovery scenarios matter most: file deletion, infrastructure loss, ransomware, regional outage, or application corruption?
- Who is authorized to initiate backups and recoveries?
- Which recovery actions require additional approval?
- Where should restored data land if the original environment is untrusted?
- How will recovery be validated at the application or data level?

This is the difference between selling backup capacity and designing a recoverability strategy.

---

## Exercise 3: Learn the Cohesity API Model

No Cohesity account is required for reading the documentation and constructing requests.

Cohesity publishes a REST API developer portal at:

- <https://developers.cohesity.com/>
- <https://developers.cohesity.com/reference/api-reference>
- <https://developers.cohesity.com/docs/getting-started>

### Authentication patterns

Cohesity documents different authorization approaches for Helios and self-managed clusters.

For Helios, API keys are available for programmatic access. The developer portal shows an `apiKey` request header pattern:

```text
apiKey: <API_KEY>
```

For self-managed clusters, Cohesity documents access tokens, session IDs, and API keys. The v2 access-token endpoint is:

```text
POST /v2/access-tokens
```

Subsequent token-authenticated requests use the returned token type and access token in the `Authorization` header.

Never hard-code a real token or API key in source control. Use environment variables, a secrets manager, or another approved credential mechanism.

### Protection-group API concepts

Current public self-managed DataProtect v2 documentation includes:

| Operation | Endpoint |
| --- | --- |
| List protection groups | `GET /v2/data-protect/protection-groups` |
| Create a protection group | `POST /v2/data-protect/protection-groups` |
| Start an on-demand protection run | `POST /v2/data-protect/protection-groups/{id}/runs` |
| List runs for a protection group | `GET /v2/data-protect/protection-groups/{id}/runs` |
| Get one protection run | `GET /v2/data-protect/protection-groups/{id}/runs/{runId}` |
| Perform a recovery | `POST /v2/data-protect/recoveries` |

The exact request body for creating a protection group or performing a recovery depends on the protected environment and desired action. Do not copy a VMware, NAS, physical-server, database, or cloud workload body into a different environment without checking the current API reference.

### Construct an on-demand protection request

The protection-run API documents `kRegular` as a supported run type.

Create `protection-run.json`:

```json
{
  "runType": "kRegular",
  "targetsConfig": {
    "usePolicyDefaults": false
  }
}
```

This is based on the public Cohesity API example. Before using it in a real environment, compare it with the current API documentation and the protection group's policy and target requirements.

A self-managed cluster request would conceptually look like:

```bash
curl --request POST \
  "https://cluster.example/v2/data-protect/protection-groups/${PROTECTION_GROUP_ID}/runs" \
  --header "Authorization: ${COHESITY_TOKEN_TYPE} ${COHESITY_ACCESS_TOKEN}" \
  --header "accept: application/json" \
  --header "content-type: application/json" \
  --data @protection-run.json
```

Do not run this against an environment you do not administer or have explicit authorization to use.

The API returns acceptance of the request, not proof that the protection run has completed successfully. The documentation states that the actual run may start later and that the caller must query the protection group or run status.

### Poll run status

Conceptually:

```bash
curl --request GET \
  "https://cluster.example/v2/data-protect/protection-groups/${PROTECTION_GROUP_ID}/runs" \
  --header "Authorization: ${COHESITY_TOKEN_TYPE} ${COHESITY_ACCESS_TOKEN}" \
  --header "accept: application/json"
```

The public API reference documents run states including `Running`, `Failed`, `Succeeded`, and `SucceededWithWarning`.

The automation lesson is important:

```text
HTTP request accepted != protection completed
protection completed != recovery validated
```

A robust integration records the requested operation, polls for terminal status, captures the resulting recovery-point identity where available, and reports failure rather than assuming success.

---

## Exercise 4: Build a Local Recovery Simulator

No Cohesity account is required.

This exercise separates recovery validation from any particular backup product.

Create a simulated protected copy:

```bash
cp -a snapshot protected-copy
cp manifest.json protected-manifest.json
```

Now simulate loss:

```bash
rm -rf snapshot
```

Recover the data:

```bash
cp -a protected-copy snapshot
```

Save as `validate_recovery.py`:

```python
import hashlib
import json
from pathlib import Path

ROOT = Path("snapshot")
manifest = json.loads(Path("protected-manifest.json").read_text(encoding="utf-8"))

errors = []

expected_paths = {entry["path"] for entry in manifest["files"]}
actual_paths = {
    path.relative_to(ROOT).as_posix()
    for path in ROOT.rglob("*")
    if path.is_file()
}

missing = expected_paths - actual_paths
unexpected = actual_paths - expected_paths

for rel in sorted(missing):
    errors.append(f"missing: {rel}")

for rel in sorted(unexpected):
    errors.append(f"unexpected: {rel}")

for entry in manifest["files"]:
    path = ROOT / entry["path"]
    if not path.exists():
        continue

    data = path.read_bytes()
    digest = hashlib.sha256(data).hexdigest()

    if len(data) != entry["bytes"]:
        errors.append(f"size mismatch: {entry['path']}")

    if digest != entry["sha256"]:
        errors.append(f"hash mismatch: {entry['path']}")

if errors:
    print("RECOVERY VALIDATION FAILED")
    for error in errors:
        print(f"- {error}")
    raise SystemExit(1)

print("RECOVERY VALIDATION PASSED")
print(f"snapshot_id={manifest['snapshot_id']}")
print(f"files={len(manifest['files'])}")
```

Run:

```bash
python3 validate_recovery.py
```

Then corrupt one file:

```bash
printf '\ncorruption\n' >> snapshot/events.jsonl
python3 validate_recovery.py
```

The second validation should fail.

### Acceptance criteria

For the offline exercise:

- All expected files are present.
- No unexpected files are present.
- Every expected file size matches.
- Every expected SHA-256 digest matches.
- The restored snapshot ID is known.
- No restored file is executed as part of validation.

In an enterprise proof-of-value exercise, add timing, platform status, authorization, audit, and recovery-location requirements.

---

## Exercise 5: Optional Cohesity Platform Lab

A Cohesity account or environment is required.

Cohesity advertises a 30-day trial of Cohesity Cloud Services. Trial workload availability, capacity, regions, APIs, and entitlements may vary. Some detailed product documentation also requires authentication.

Do not assume that a Raspberry Pi is a directly supported workload.

### Lab objective

Protect a sanitized Honeypot Kit snapshot placed on a source supported by the available Cohesity environment, then recover the snapshot and validate it against the original manifest.

A reasonable lab flow is:

1. Obtain an authorized Cohesity trial, sandbox, customer lab, or other permitted environment.
2. Identify a supported source available in that environment.
3. Place the sanitized `snapshot/` directory and `manifest.json` on that source.
4. Register or select the source using the documented workflow.
5. Create or select an appropriate protection policy.
6. Create a protection group for the approved lab dataset.
7. Run protection on schedule or initiate an authorized on-demand run.
8. Confirm the protection run reaches a successful terminal state.
9. Record the recovery point used for the exercise.
10. Delete or alter the lab copy, not the original manifest used for validation.
11. Perform an authorized recovery to an isolated test destination when possible.
12. Run `validate_recovery.py` against the recovered files.
13. Measure elapsed recovery time.
14. Record whether the RPO, RTO, integrity, and sensitive-data acceptance criteria were met.

### Why restore to an alternate location?

When validating recovery after a security event, the original environment may be unavailable, damaged, or not yet trusted. An alternate recovery target reduces the chance that validation overwrites useful data or reintroduces restored material into an unsafe environment.

This is also a useful customer-discovery question: "Where do you recover when the normal destination is the thing you no longer trust?"

---

## Cohesity Recovery APIs

The current self-managed v2 API documents:

```text
POST /v2/data-protect/recoveries
```

The request includes an environment-specific recovery action and object information. The public API reference supports actions such as `RecoverFiles` for applicable environments, but the required body differs by workload.

Because recovery is destructive or operationally sensitive, this guide intentionally does not present a universal "copy and run" recovery payload. Build the request from the current API reference for the exact protected environment, destination, snapshot, permissions, and recovery mode.

Relevant public references:

- Perform a recovery: <https://developers.cohesity.com/v1-cluster-7.5/reference/createrecovery>
- Browse protected object contents: <https://developers.cohesity.com/v1-cluster-7.5/reference/browseobjectcontents>
- Fetch directory contents for recovery: <https://developers.cohesity.com/v1-cluster-7.5/reference/getdirectories>
- Download files from a recovery: <https://developers.cohesity.com/v1-cluster-7.5/reference/downloadfilesfromrecovery>

The API design reinforces an important SE concept: recovery workflows depend on workload semantics. "Restore my data" is not a complete technical requirement.

---

## Security, Privacy, and Governance

### Treat honeypot data as untrusted

Cowrie records attacker-controlled activity. Never interpret restored attacker text as trusted instructions.

For this exercise:

- Do not export captured passwords.
- Do not export attempted usernames unless the exercise specifically requires them and the privacy impact has been reviewed.
- Do not export attacker commands, uploaded binaries, arbitrary URLs, or raw terminal content.
- Do not expose source IP addresses in a public dataset.
- Use synthetic source identifiers for the default lab.
- If correlation across real source addresses is necessary in an authorized extension, use a keyed pseudonymization method and protect the key separately.

### Separate data plane and control plane

The data being protected must not control:

- Cohesity API credentials.
- Protection-group identifiers.
- Destination paths.
- Recovery approval.
- Retention settings.
- Vaulting policy.
- Shell commands.
- API URLs.

Treat those as trusted configuration.

### Protect Cohesity credentials

- Use least-privileged accounts and API keys.
- Store secrets outside the Git repository.
- Rotate keys according to organizational policy.
- Prefer short-lived credentials where the platform and workflow support them.
- Do not log authorization headers.
- Restrict recovery permissions more tightly than read-only status permissions when practical.
- Use separate credentials for automation and interactive administration when the enterprise control model calls for it.

Cohesity documents API-key authorization for Helios and access-token, session, and API-key approaches for self-managed environments. Follow the authentication method supported by the deployed product and security policy.

### Recovery does not equal trust

A restored file can be:

- Correctly restored but malicious.
- Correctly restored but already corrupted before backup.
- Byte-for-byte identical but semantically invalid.
- Valid data from the wrong recovery point.

Recovery validation should therefore check identity, time, content integrity, expected schema, and business-level correctness as appropriate.

---

## Error Handling and Operational Design

A production-oriented integration should explicitly handle:

| Failure | Expected behavior |
| --- | --- |
| Authentication rejected | Stop, report credential failure, do not retry indefinitely. |
| Protection request accepted but run never starts | Poll with timeout, record incomplete state, escalate. |
| Protection run fails | Preserve failure details, do not mark snapshot protected. |
| Protection succeeds with warning | Surface warning and apply customer-defined acceptance policy. |
| API rate limit or temporary service error | Use bounded retry with backoff and idempotent behavior where supported. |
| Recovery point not found | Stop and require operator review. |
| Recovery fails | Preserve original test data and logs, do not claim RTO success. |
| Restored file hash mismatch | Fail validation even if the platform reports restore success. |
| Unexpected restored files | Quarantine and investigate rather than ignoring them. |
| Credential appears in logs | Treat as a security incident and rotate the credential. |

### Correlation data

For an automated workflow, record identifiers such as:

- Snapshot ID.
- Export timestamp.
- Protection group ID.
- Protection run ID.
- Recovery point or snapshot ID when available.
- Recovery operation ID.
- Validation result.
- Measured elapsed time.

Do not include secrets or attacker-controlled text in correlation fields.

---

## Enterprise Architecture and Scalability

The Raspberry Pi is intentionally small. The architectural questions scale beyond it.

### Fleet aggregation

With many sensors, avoid creating a separate enterprise backup workflow for every tiny event. Aggregate sanitized snapshots into an approved staging tier with stable sensor identities and retention rules.

### RPO and change rate

A one-hour RPO means the protection architecture must reliably capture changes at least often enough to meet that objective. The right schedule depends on change volume, backup duration, network bandwidth, source capabilities, policy windows, and business requirements.

### Recovery concurrency

A design that can restore one 10 MB lab snapshot may not meet an enterprise requirement to recover hundreds of workloads simultaneously. Ask about:

- Parallel recoveries.
- Network throughput.
- Destination capacity.
- Dependency order.
- Identity and DNS dependencies.
- Database consistency.
- Clean-room capacity.
- Recovery orchestration.
- Validation ownership.

### Retention and cost

Longer retention can increase protected capacity and operational cost. Different data classes may need different retention policies. Compliance requirements should be validated rather than assumed.

### Immutability and cyber vaulting

For high-impact ransomware scenarios, organizations may require a separately governed, immutable or isolated recovery copy. Cohesity positions FortKnox as a cyber-vaulting service for this purpose.

The lab can model the decision without a FortKnox account:

```text
Normal backup question:
Can I recover from accidental deletion?

Cyber-resilience question:
Can I still recover if the normal backup environment or its administrators are compromised?
```

Those are different threat models and may require different controls.

### Automation boundaries

An API-first platform makes automation possible, but not every action should be autonomous. Protection status queries are low risk. Starting backups, changing retention, applying legal holds, deleting snapshots, or performing recovery can have larger operational consequences.

Design authorization and approval around impact.

---

## Preparing for a Cohesity Technical Interview

Use this scenario as practice for Solutions Engineering, Solutions Architecture, infrastructure, or data-protection interviews. These are not claimed to be actual Cohesity interview questions.

| Discussion question | Points to cover |
| --- | --- |
| What is the difference between backup and recovery? | Backup creates protected copies; recovery demonstrates that required data or services can be restored when needed. |
| What are RPO and RTO? | RPO describes acceptable data-loss window; RTO describes target recovery time. Tie both to business impact. |
| Why not back up every raw Cowrie field? | Data minimization, privacy, untrusted attacker content, cost, and lack of business need. |
| What is a protection group? | A grouping of protected objects associated with a protection policy and configuration. |
| Why would you trigger a protection run by API? | Operational event, workflow automation, pre-change protection, test orchestration, or integration into a governed process. |
| Why must the client poll after starting a protection run? | API acceptance does not mean the asynchronous protection operation has completed. |
| How would you prove recovery works? | Restore to an approved test location, verify expected recovery point, validate files and hashes, measure elapsed time, and document exceptions. |
| Why recover to an alternate location? | Original environment may be damaged, unavailable, or untrusted; alternate recovery supports safer validation. |
| When would cyber vaulting matter? | When the threat model includes compromise of normal backup infrastructure or administrative controls. |
| How would you design for a fleet of edge sensors? | Trusted aggregation, stable identities, policy grouping, scalable staging, centralized protection, and clear recovery ownership. |
| What would you show an executive versus an architect? | Executive: downtime, data-loss exposure, resilience, compliance, recovery confidence. Architect: sources, policies, APIs, permissions, run states, recovery paths, limits, and validation. |
| What discovery questions come before a backup architecture? | Critical datasets, failure scenarios, RPO, RTO, retention, dependencies, recovery location, security model, scale, and proof criteria. |
| How would you handle a successful backup followed by a failed restore test? | Treat recoverability objective as failed, isolate cause, fix process or architecture, rerun test, and do not hide behind backup success rate. |

---

## Design a Five-Minute Customer Demonstration

### Minute 0 to 1: Discovery context

Explain the fictional customer problem:

> "This team has small security-lab sensors generating useful telemetry. Losing one sensor is acceptable, but losing the last several hours of training data disrupts analysis. They want a one-hour RPO and a 15-minute recovery target for the sanitized snapshot."

Confirm the success criteria before showing technology.

### Minute 1 to 2: Protected dataset

Show:

- `events.jsonl`
- `config.json`
- `manifest.json`

Explain why the export excludes raw credentials, attacker commands, and direct source identifiers.

### Minute 2 to 3: Protection workflow

Show the architecture and the Cohesity protection-group model:

```text
Supported source
    -> protection policy
    -> protection group
    -> protection run
    -> recovery point
```

If authorized platform access is available, show the actual protection group and run status. Otherwise, use the documented API request and clearly label it as a design walkthrough.

### Minute 3 to 4: Failure and recovery

Delete or corrupt the lab copy.

Recover the protected snapshot to a test destination, or use the local recovery simulator if no Cohesity environment is available.

Run:

```bash
python3 validate_recovery.py
```

### Minute 4 to 5: Business value

Close with measurable outcomes:

- Was the requested recovery point available?
- How old was the recovered data?
- How long did recovery take?
- Did every file pass integrity validation?
- Were any sensitive or unauthorized fields present?
- What changes are required before production use?

The demonstration should end on recoverability, not on a green "backup completed" status.

---

## Proof-of-Value Exercise

Suppose an enterprise team manages 200 edge or lab systems that produce small telemetry snapshots. The business decides that the aggregated data is recoverable if:

- No more than 60 minutes of accepted telemetry can be lost.
- A selected hourly snapshot can be restored within 15 minutes.
- 100 percent of expected files match the trusted manifest.
- No raw captured credentials are present in the protected export.
- Protection and recovery operations are auditable.
- Failed operations produce visible exceptions rather than silent success.

These are fictional acceptance criteria for learning, not Cohesity performance claims.

### Pilot test set

Use at least these cases:

1. Normal scheduled protection.
2. Authorized on-demand protection.
3. Accidental deletion of the latest snapshot.
4. Corruption of one file.
5. Restore of an older known-good recovery point.
6. API authentication failure.
7. Failed or timed-out protection run.
8. Recovery to an alternate test location.
9. Manifest mismatch after recovery.
10. Attempt to include a prohibited sensitive field in the export.

### Measures

| Measure | Why it matters |
| --- | --- |
| Protection success rate | Operational reliability of scheduled protection. |
| RPO achieved | Whether available recovery points meet the data-loss objective. |
| Recovery elapsed time | Whether the RTO is met. |
| Integrity pass rate | Whether recovered data matches the trusted manifest. |
| Sensitive-field violations | Whether data-minimization controls work. |
| Failed-operation visibility | Whether automation reports exceptions correctly. |
| Operator steps | Whether the workflow is practical under pressure. |

A successful proof of value demonstrates agreed recovery outcomes on representative data. It does not prove that every production workload, dependency, security event, or disaster scenario will behave the same way.

---

## Access, Licensing, and Cost

### What is available without a Cohesity account?

You can complete the following with public documentation and local tools:

- Product and architecture study.
- RPO and RTO design.
- Sanitized event-contract design.
- Manifest creation.
- Recovery validation.
- API request construction.
- Error-handling design.
- Interview questions.
- Customer demonstration walkthrough.
- Proof-of-value design.

### What requires platform access?

A live exercise may require:

- An authorized Cohesity tenant or self-managed cluster.
- A supported protection source.
- Permission to register or use that source.
- Permission to create or use a protection policy and protection group.
- Permission to start protection runs.
- Permission to browse recovery points and perform a recovery.
- Sufficient licensed or trial capacity.

Cohesity currently advertises a 30-day trial of Cohesity Cloud Services:

<https://www.cohesity.com/dm/free-trial/>

Trial availability does not guarantee that every workload, API, recovery type, or FortKnox capability described in product documentation is enabled for a particular trial tenant.

The public developer portal can be used without a platform account for architecture and API study:

<https://developers.cohesity.com/>

Some detailed product documentation may require authentication.

### Cost considerations

Before estimating production cost, confirm:

- Protected capacity or workload licensing.
- Retention requirements.
- Cloud storage or egress implications.
- Cyber vaulting requirements.
- Number and type of protected workloads.
- Data growth.
- Regional requirements.
- Recovery testing frequency.
- Required support or professional services.

Do not extrapolate enterprise pricing from this educational lab.

---

## Further Reading

### Cohesity product and architecture

- Cohesity Data Cloud: <https://www.cohesity.com/platform/>
- Cohesity DataProtect: <https://www.cohesity.com/platform/dataprotect/>
- Cohesity FortKnox: <https://www.cohesity.com/platform/fortknox/>
- Cohesity Cloud Services: <https://www.cohesity.com/platform/cloud-protection-services/>
- Cohesity Documentation: <https://docs.cohesity.com/>

### Cohesity APIs

- Developer portal: <https://developers.cohesity.com/>
- API reference: <https://developers.cohesity.com/reference/api-reference>
- Getting started: <https://developers.cohesity.com/docs/getting-started>
- Create a protection group: <https://developers.cohesity.com/v1-cluster-7.5/reference/createprotectiongroup>
- Start a protection run: <https://developers.cohesity.com/v1-cluster-7.5/reference/createprotectiongrouprun>
- List protection-group runs: <https://developers.cohesity.com/v1-cluster-7.5/reference/getprotectiongroupruns>
- Get one protection run: <https://developers.cohesity.com/v1-cluster-7.5/reference/getprotectiongrouprun>
- Perform a recovery: <https://developers.cohesity.com/v1-cluster-7.5/reference/createrecovery>
- Browse protected content: <https://developers.cohesity.com/v1-cluster-7.5/reference/browseobjectcontents>
- Self-managed access token: <https://developers.cohesity.com/v1-cluster-7.5/reference/createaccesstoken>
- Cohesity Cloud Services API getting started: <https://api.cohesity.com/>

### Related Honeypot Kit resources

- Honeypot Kit: <https://github.com/ericburnsonline/honeypot-kit>
- Threat model: <https://github.com/ericburnsonline/honeypot-kit/blob/main/docs/THREAT_MODEL.md>
- Grafana integration: <https://github.com/ericburnsonline/honeypot-kit/blob/main/docs/integrations/grafana.md>
- OpenAI integration: <https://github.com/ericburnsonline/honeypot-kit/blob/main/docs/integrations/openai.md>
- Hex educational integration guide: <https://github.com/ericburnsonline/honeypot-kit/blob/main/docs/integrations/hex.md>
- Leena AI educational integration guide: <https://github.com/ericburnsonline/honeypot-kit/blob/main/docs/integrations/leena-ai.md>

---

Independent educational resource. Cohesity is not affiliated with or endorsing this guide. Product interfaces, supported workloads, authentication methods, licensing, and access requirements can change. Refer to the current official Cohesity documentation before implementing a live integration.
