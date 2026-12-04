# Hex Integration Guide: From Honeypot Telemetry to Trusted Analytics

**Learning guide | Enterprise data analytics | Python and SQL | AI-assisted exploration | Technical interview preparation**

How can a data team turn a stream of security events into trustworthy answers that technical practitioners and business stakeholders can use? This guide uses Honeypot Kit as a small, reproducible example of the workflows supported by [Hex](https://hex.tech/), an AI analytics platform combining notebooks, data applications, business intelligence, and natural-language exploration.

This independent educational resource is intended for developers, data and security professionals, home-lab enthusiasts, Solutions Engineers, and Solutions Architects. It is not an installed Honeypot Kit module or an official Hex integration. The local exercises use synthetic data; the optional platform labs require an authorized Hex workspace. The Hex-specific instructions and API examples are documentation-based and have not been tested against a live Hex workspace.

---

## What You Will Learn

- Translate Cowrie-style events into an explicit analytical data contract.
- Clean and validate data using Python and Pandas; query it using analytical SQL and DuckDB.
- Distinguish events, sessions, sources, metrics, and dimensions, and avoid incorrect aggregations.
- Develop a reproducible notebook and publish an interactive data app in Hex.
- Ground AI-assisted analysis in documented metrics and verify answers against deterministic queries.
- Compare local compute with warehouse-backed execution and semantic modeling.
- Design a controlled API-triggered refresh workflow, including run status, caching, and failure handling.
- Define discovery questions, a customer demonstration, and measurable proof-of-value criteria.

## What Is Hex?

[Hex's documentation](https://learn.hex.tech/docs) describes an analytics workspace where data teams and other users can explore data together, combine code with interactive analysis, and share results. The following capabilities are particularly relevant to this guide.

| Concept | Role in this exercise |
| --- | --- |
| Project and Notebook view | Reproducible analysis containing cells, code, intermediate results, and explanatory text. |
| Python cell | Validate and transform events with Pandas. |
| SQL cell | Query a warehouse or a dataframe; dataframe SQL uses DuckDB in the project kernel. |
| Data connection | A configured connection to a supported external data platform. |
| App builder and published app | Present selected notebook outputs and controls to an audience without requiring them to edit code. |
| Input parameter | A named value used to control the analysis, such as a selected sensor. |
| Notebook Agent | Assist with analysis and code generation within a project. |
| Threads | Explore analytical questions conversationally; inspect the reasoning artifacts and underlying analysis where available. |
| Semantic model | Define business entities, dimensions, measures, and relationships consistently for reuse. |
| Workspace context | Supply approved definitions, documentation, and other relevant knowledge to AI workflows. |
| Public API | Trigger published project runs and inspect their status; also supports workspace operations subject to permissions. |

Hex is not a SIEM, an SSH honeypot, or an event collector in this example. It is the analytical consumption layer. There is no requirement to run Hex on the Raspberry Pi.

### Classic projects and Hex 4.0

Hex currently documents both classic workflows and the [Hex 4.0 public beta](https://learn.hex.tech/docs/hex-4-0/what-is-hex-4-0). The classic Notebook view, input cells, App builder, and publishing workflow form the basis of the platform lab below. Hex 4.0 introduces agent-centric experiences, generative apps, and YAML-based semantic queries. Its [beta roadmap](https://learn.hex.tech/docs/hex-4-0/beta-roadmap) identifies differences in feature availability. Do not assume that a classic project feature or API behavior applies unchanged to a 4.0 project.

The [Knowledge Engine](https://learn.hex.tech/docs/hex-4-0/knowledge-engine) is documented as a beta capability in selected 4.0 workspaces. It uses shared workspace context and eligible prior analytical discoveries to inform future agent work. Treat it as an advanced architecture discussion, not a prerequisite for the labs. Verified definitions and conflicting or provisional knowledge require different treatment; learned context should not automatically become authoritative business policy.

## The Use Case: Security Activity Intelligence

Honeypot Kit runs Cowrie on a Raspberry Pi, records SSH activity, and provides local hardware and terminal monitoring. Consider a security engineering team reviewing activity across a lab fleet. The team has many events but needs to know whether a change in volume reflects more sessions, more observed sources, or repeated attempts from a small number of sources. Managers need a concise summary; analysts need reproducible evidence.

The exercise focuses on three questions:

1. Did failed authentication events increase between two UTC days?
2. Was the increase associated with more distinct observed sources or with more events per source?
3. Can a second analyst or an AI assistant reproduce the answer using the same definitions and data?

A successful login here means authentication succeeded within the decoy. It does not establish compromise of a production system. A source identifier is not a verified person or attacker identity. Honeypot Kit remains an educational lab, not a production defense or forensic evidence platform. See the [threat model](../THREAT_MODEL.md).

| Technology | Educational focus | Question |
| --- | --- | --- |
| [Grafana](grafana.md) | Operational monitoring and visualization | What is happening? |
| [OpenAI](openai.md) | AI-assisted session interpretation | What does this session tell us? |
| Hex | Collaborative analytics and governed metrics | What patterns emerge across events and sessions? |
| [Leena AI](leena-ai.md) | Governed workflow automation | What business process should follow? |

These are complementary examples, not dependencies. No other integration needs to be installed for this guide.

## Reference Architecture

```mermaid
flowchart TD
    subgraph LAB[Isolated educational lab]
        A[Cowrie SSH honeypot] --> B[Local JSON event log]
        B --> C[Honeypot Kit hardware monitor and TUI]
    end
    B --> D[Trusted export and validation boundary]
    S[Synthetic lab dataset] --> D
    D --> E[Minimized CSV snapshot]
    D -.-> F[Approved object storage or warehouse]
    subgraph HEX[Authorized Hex workspace]
        E --> G[Notebook Python and SQL cells]
        F -.-> G
        G --> H[Published analytical app]
        I[Approved metric definitions] --> G
        I --> J[AI assisted exploration]
        G --> J
        J --> K[Human validation]
        H --> K
    end
    L[Trusted external scheduler] -.->|HTTPS run request| G
```

Solid arrows show the learning workflow; dashed arrows show alternative enterprise extensions. The scheduler triggers execution of an already published project; it does not upload event rows through the run endpoint. No inbound connection to the Raspberry Pi is needed. The trusted exporter, storage layer, and external scheduler are illustrative architectural components rather than installed Honeypot Kit services.

## Exercise 1 - Define the Event Contract (No Account Required)

Create a working directory on your normal development computer, not inside the Cowrie session environment. All examples below are synthetic. No active honeypot, cloud account, or attack generation is required.

Save this as `events.csv`:

```csv
event_id,timestamp_utc,sensor_id,session_id,source_id,event_type
e01,2026-01-01T08:00:00Z,pi-01,s01,src-a,session_connect
e02,2026-01-01T08:01:00Z,pi-01,s01,src-a,login_failed
e03,2026-01-01T08:02:00Z,pi-01,s01,src-a,login_failed
e04,2026-01-01T09:01:00Z,pi-01,s02,src-b,login_failed
e05,2026-01-01T09:02:00Z,pi-01,s02,src-b,login_success
e06,2026-01-01T10:01:00Z,pi-02,s03,src-c,login_failed
e07,2026-01-02T08:01:00Z,pi-01,s04,src-a,login_failed
e08,2026-01-02T08:02:00Z,pi-01,s04,src-a,login_failed
e09,2026-01-02T08:03:00Z,pi-01,s04,src-a,login_failed
e10,2026-01-02T09:01:00Z,pi-01,s05,src-a,login_failed
e11,2026-01-02T09:02:00Z,pi-01,s05,src-a,login_failed
e12,2026-01-02T09:03:00Z,pi-01,s05,src-a,login_failed
e13,2026-01-02T10:01:00Z,pi-02,s06,src-b,login_failed
e14,2026-01-02T11:00:00Z,pi-02,s07,src-c,session_connect
e15,2026-01-02T11:01:00Z,pi-02,s07,src-c,login_failed
e16,2026-01-02T11:02:00Z,pi-02,s07,src-c,login_success
```

This custom analytical schema is not an official Cowrie or Hex API schema. `event_id` is assigned by the illustrative export process, not assumed to be present in Cowrie logs. The CSV represents selected events, not complete sessions; the fixture intentionally omits some connect and close events.

| Field | Meaning and validation |
| --- | --- |
| `event_id` | Stable unique ID for one event, used for deduplication. |
| `timestamp_utc` | UTC event timestamp, distinct from ingestion time. |
| `sensor_id` | Approved lab sensor identifier. |
| `session_id` | Session identifier within a sensor; use a composite key across sensors. |
| `source_id` | Synthetic identifier representing an observed source; not a person. |
| `event_type` | Restricted vocabulary for the selected event types. |

### From Cowrie to the analytical contract

Cowrie's JSON output uses fields such as `eventid`, `timestamp`, `session`, and `src_ip` where present. The following are examples of event names in the [Cowrie output documentation](https://docs.cowrie.org/en/latest/OUTPUT.html); inspect your installed version before mapping any real data.

| Cowrie event | Lab event type |
| --- | --- |
| `cowrie.session.connect` | `session_connect` |
| `cowrie.login.failed` | `login_failed` |
| `cowrie.login.success` | `login_success` |

For an authorized real-data extension, select only supported event types, normalize time to UTC, add a trusted sensor identity, and assign stable event identifiers at ingestion. Persist source offsets or batch manifests so a replay does not create new IDs for the same record. Do not assume a source IP is available on every event; resolve it only through a validated sensor/session mapping when necessary. Quarantine unresolved records rather than guessing. Generate pseudonymous source identifiers in a trusted exporter using a keyed HMAC with a protected secret if correlation is required. A plain hash of an IP address offers weak protection because the address space is enumerable. Pseudonyms are not necessarily anonymous data.

Never export raw passwords, attempted usernames, attacker commands, uploaded files, URLs supplied by an attacker, or other arbitrary attacker text for these exercises. There is no need for them to answer the analytical questions.

## Exercise 2 - Validate and Transform Data with Python (No Account Required)

### Prepare a local environment

Install Python 3 and create a virtual environment. On macOS or Linux:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install pandas duckdb
```

On Windows PowerShell use `py -m venv .venv` and `.\.venv\Scripts\Activate.ps1` (or call `.\.venv\Scripts\python.exe` directly if activation is restricted). Install the same packages. Jupyter is optional: install `jupyterlab` and run `jupyter lab` to execute the Python examples interactively. Record package versions for repeatable work.

Save the following as `prepare.py`, or run it in a Python notebook cell. The script validates this exercise's restricted contract, not arbitrary Cowrie logs.

```python
import csv
import pandas as pd

COLUMNS = [
    "event_id", "timestamp_utc", "sensor_id", "session_id",
    "source_id", "event_type",
]
ALLOWED = {"session_connect", "login_failed", "login_success"}


def prepare(path="events.csv"):
    # Check record width before Pandas can infer an unintended index.
    with open(path, encoding="utf-8", newline="") as handle:
        reader = csv.reader(handle, strict=True)
        if next(reader, None) != COLUMNS:
            raise ValueError("Unexpected CSV header")
        if any(len(row) != len(COLUMNS) for row in reader):
            raise ValueError("Unexpected CSV record width")
    df = pd.read_csv(path, dtype="string", keep_default_na=False)
    if list(df.columns) != COLUMNS or df.empty:
        raise ValueError("Unexpected columns or empty dataset")
    if df.eq("").any().any():
        raise ValueError("Required field is empty")
    patterns = {
        "event_id": r"e[0-9]{2,12}",
        "sensor_id": r"pi-[0-9]{2,8}",
        "session_id": r"s[0-9]{2,12}",
        "source_id": r"src-[a-z0-9]{1,32}",
        "timestamp_utc": r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z",
    }
    for field, pattern in patterns.items():
        if not df[field].str.fullmatch(pattern).all():
            raise ValueError(f"Invalid {field}")
    if not df["event_type"].isin(ALLOWED).all():
        raise ValueError("Unexpected event type")
    # Drop identical replays, but reject conflicting IDs.
    df = df.drop_duplicates().copy()
    if df["event_id"].duplicated().any():
        raise ValueError("Conflicting records share an event_id")
    df["timestamp_utc"] = pd.to_datetime(
        df["timestamp_utc"], format="%Y-%m-%dT%H:%M:%SZ",
        utc=True, errors="raise"
    )
    df["day_utc"] = df["timestamp_utc"].dt.strftime("%Y-%m-%d")
    # The allowed ID formats exclude the separator, preventing ambiguity.
    df["session_key"] = df["sensor_id"] + ":" + df["session_id"]
    # A selected session must resolve to exactly one source in this lab.
    if df.groupby("session_key")["source_id"].nunique().gt(1).any():
        raise ValueError("Inconsistent session-to-source mapping")
    return df.sort_values(["timestamp_utc", "event_id"]).reset_index(drop=True)


events = prepare()
print(events.groupby(["day_utc", "event_type"]).size())
```

Run `python prepare.py`. The original fixture should contain 16 unique events, 7 distinct sensor/session keys, 3 observed sources, and 2 sensors. For a production-oriented exporter, use schema versioning, file-size limits, ingestion metadata, quarantine, and durable checkpoints. This small function deliberately fails the batch when it finds invalid data; it does not silently discard malformed rows.

### Define the analytical grain

The grain of `events` is one selected event per row. Multiple rows can belong to one session. A dimension describes or groups records; a measure is a defined calculation over them.

| Metric | Definition |
| --- | --- |
| Failed login events | Count distinct accepted event IDs where `event_type = 'login_failed'`. Since the validated table is unique by event ID, counting its matching rows is equivalent. |
| Affected sessions | Count distinct `session_key` among failed login events. This is not total SSH sessions. |
| Observed sources with failures | Count distinct `source_id` among failed login events in the requested window. |
| Failures per observed source | Failed login events divided by distinct observed sources with failures in that same window. Undefined when the denominator is zero. |
| Decoy login success events | Count accepted rows with `event_type = 'login_success'`. Not production compromise. |

UTC day and sensor are dimensions. Distinct counts are non-additive across overlapping groups: summing daily unique sources double-counts sources appearing on multiple days. Compute them at the requested reporting grain.

## Exercise 3 - Explore the Data with SQL (No Account Required)

Save the following as `daily.sql`. It works over the validated `events` dataframe registered as a DuckDB relation.

```sql
SELECT
    day_utc,
    COUNT(*) AS failed_logins,
    COUNT(DISTINCT session_key) AS affected_sessions,
    COUNT(DISTINCT source_id) AS unique_sources,
    ROUND(1.0 * COUNT(*) / NULLIF(COUNT(DISTINCT source_id), 0), 2)
        AS failures_per_source
FROM events
WHERE event_type = 'login_failed'
GROUP BY day_utc
ORDER BY day_utc;
```

Save as `analyze.py`:

```python
from pathlib import Path
import duckdb
from prepare import events

with duckdb.connect(":memory:") as con:
    con.register("events", events)
    daily = con.execute(Path("daily.sql").read_text()).df()
    print(daily.to_string(index=False))
```

Run `python analyze.py`. Expected results:

| UTC day | Failed logins | Affected sessions | Unique sources | Failures per source |
| --- | ---: | ---: | ---: | ---: |
| 2026-01-01 | 4 | 3 | 3 | 1.33 |
| 2026-01-02 | 8 | 4 | 3 | 2.67 |

The raw event count doubled, but the number of distinct observed sources with failures remained unchanged. This query returns days with at least one failure; a missing day is not automatically zero. For a complete reporting series, join against a calendar and verified sensor coverage, and distinguish zero observations from missing telemetry.

### Investigate source concentration

Save as `sources.sql`:

```sql
WITH source_daily AS (
    SELECT day_utc, source_id, COUNT(*) AS failed_logins
    FROM events
    WHERE event_type = 'login_failed'
    GROUP BY day_utc, source_id
)
SELECT day_utc, source_id, failed_logins,
       ROUND(100.0 * failed_logins /
           NULLIF(SUM(failed_logins) OVER (PARTITION BY day_utc), 0), 2)
           AS pct_of_day
FROM source_daily
ORDER BY day_utc, failed_logins DESC, source_id;
```

Execute the query in the same way as `daily.sql`, or add another `con.execute(...)` call inside the context manager. On January 2, `src-a` accounts for 6 of 8 failures (75%), compared with 2 of 4 (50%) the previous day. The net increase of four failed login events comes entirely from `src-a` in the fixture. This is an observed association, not proof of intent, attribution, or a production incident.

### Validate the results independently

Add this after calculating `daily` in `analyze.py`:

```python
assert len(events) == 16
assert events["session_key"].nunique() == 7
assert events["source_id"].nunique() == 3
failed = events[events["event_type"].eq("login_failed")]
assert len(failed) == 12
assert failed["session_key"].nunique() == 7
assert failed["source_id"].nunique() == 3
assert daily["failed_logins"].tolist() == [4, 8]
assert daily["affected_sessions"].tolist() == [3, 4]
assert daily["unique_sources"].tolist() == [3, 3]
assert int(events["event_type"].eq("login_success").sum()) == 2
check = failed.groupby("day_utc").size().tolist()
assert check == daily["failed_logins"].tolist()
print("Synthetic fixture checks passed")
```

Try calculating the distinct source count for both days together. The correct answer is 3, not 6. Also compare event count with session count and explain why the choice matters to a stakeholder.

## Exercise 4 - Build a Hex Notebook and Publish an App (Hex Account Required)

Use an authorized workspace with project creation and publishing permissions. Follow [Hex 101](https://learn.hex.tech/tutorials/quickstart/hex-basics) for account and interface orientation. These steps target a classic project, where those controls are available. Do not paste actual attacker logs into a hosted notebook.

### Create the analytical notebook

1. Create a project named **Honeypot Activity Explorer**.
2. Upload the synthetic `events.csv` using the Files sidebar. See [Upload files](https://learn.hex.tech/docs/connect-to-data/upload-files).
3. Add a Python cell and paste the contents of `prepare.py` to create the `events` dataframe. Uploaded files can be referenced by filename in the project. If Pandas is not available, use the project's package configuration.
4. Add a SQL cell, select the dataframe SQL data source, and paste `daily.sql`. Name the result dataframe `daily`. This is local kernel SQL, not a query against Snowflake or another warehouse.
5. Add a second dataframe SQL cell with `sources.sql`. Name its output `source_daily`.
6. Run the cells and compare the results with the expected tables in Exercise 3. Add a Markdown cell documenting metric definitions, UTC reporting, and synthetic-data limitations.
7. Add a Chart cell using `daily`: UTC day on the horizontal axis, failed logins on the vertical axis. Add a table or chart using `source_daily` to show source concentration. See [Chart cells](https://learn.hex.tech/docs/explore-data/cells/visualization-cells/chart-cells).

### Add interactivity

Create a static single-select [Dropdown input](https://learn.hex.tech/docs/explore-data/cells/input-cells/dropdown-inputs) named `sensor_filter` with values `all`, `pi-01`, and `pi-02`, defaulting to `all`. Add a Python cell before the two SQL cells in dependency order:

```python
if sensor_filter not in {"all", "pi-01", "pi-02"}:
    raise ValueError("Invalid sensor selection")
filtered_events = (
    events.copy() if sensor_filter == "all"
    else events.loc[events["sensor_id"].eq(sensor_filter)].copy()
)
```

In both SQL cells, change `FROM events` to `FROM filtered_events`. Keep the result dataframe names and the original unfiltered `events` dataframe. Verify that `pi-01` returns 3 and 6 failed logins by day, and `pi-02` returns 1 and 2. The `all` selection must restore 4 and 8. Do not interpolate untrusted user input into raw SQL strings. This filter is a presentation control, not a security boundary or row-level access policy.

### Publish an analytical app

Open the [App builder](https://learn.hex.tech/docs/share-insights/apps/app-builder) and arrange the sensor control, failed-login chart, daily metrics table, source concentration table, and explanatory text. Hide implementation cells from the presentation where appropriate; hiding a cell is not a substitute for permissions. Preview and run the app with each sensor selection, then publish it privately in the authorized workspace using [Publish and share Apps](https://learn.hex.tech/docs/share-insights/apps/publish-and-share-apps).

Suggested narrative: **Activity doubled, but the observed source population did not expand. One recurring source accounts for the increase.** Label the data as synthetic and show the reporting window (minimum and maximum UTC event timestamps) and the actual snapshot or successful run time, if recorded. Event time is not the refresh time; do not label the time at which the app is opened as a data refresh. Keep the app private unless the dataset, outputs, and sharing settings have been reviewed explicitly for public release.

Publishing a project and refreshing its data are different operations. Uploaded snapshots do not automatically follow changes on a local Raspberry Pi. To rerun the lab with another approved snapshot, replace the input file and validate the results before publishing or refreshing the app.

## Exercise 5 - Ground and Validate AI-assisted Analysis (Offline or Hex Account)

The [Notebook Agent](https://learn.hex.tech/docs/explore-data/notebook-view/notebook-agent) is useful for code-assisted exploration inside a project. [Threads](https://learn.hex.tech/docs/explore-data/threads) provide a conversational analytical experience. Access depends on workspace configuration, role, plan, and available credits. A file-backed notebook is sufficient for the Notebook Agent lab; do not assume standalone Threads automatically discover local files in unrelated projects. For the Threads variant, use an authorized queryable dataset or other supported context configured for the workspace.

### Create a small metric guide

Add the following approved definitions to a Markdown cell in the lab notebook. In an enterprise workspace, the data team can curate equivalent definitions in supported workspace context and semantic models.

```text
Dataset: Honeypot Activity Explorer (synthetic)
Grain: one unique selected security event per row
Time zone: UTC
Failed logins: accepted events with event_type = login_failed
Affected sessions: distinct sensor/session keys among failed logins
Unique sources: distinct source IDs among failed logins in the selected window
A source ID is not a person; a decoy login is not a production compromise.
Do not infer intent or attribution from counts alone.
```

### Ask progressively harder questions

| Question | Expected answer or evidence |
| --- | --- |
| How many failed login events occurred on each day? | 4 and 8. |
| What was the percentage increase? | 100%, using 4 as the denominator. |
| Did distinct observed sources with failures increase? | No; 3 on both days. |
| How many distinct sources had failures over the entire window? | 3, not the sum of daily counts. |
| Which source accounts for the increase? | `src-a`, from 2 to 6 failures. |
| How many production systems were compromised? | Cannot determine from this dataset. |
| Did the number of affected sessions change? | Yes, from 3 to 4; not a doubling. |

If using Hex, ask the Notebook Agent to explain its calculations, inspect the generated SQL or Python, and compare the output with Exercise 3. Reset the app to `all` before comparisons or explicitly state the selected sensor. Run the deterministic query first so the agent cannot become the ground truth. If the agent produces a wrong answer, refine the metric context and repeat the same question. Record the incorrect output, its cause, and the corrected result.

**Offline variant:** answer the same questions using SQL, then review this intentionally flawed analyst statement: “There were six unique attackers over two days, and eight systems were compromised on the second day.” Identify the grain, identity, and evidence errors. This tests the reasoning discipline without claiming to reproduce Hex's agent behavior.

### Semantic models and governance

The Markdown definitions above are an instructional metric contract, not a deployed Hex semantic model or vendor-specific YAML. For an advanced enterprise design, model an event fact table with sensor and date dimensions, and measures implementing the definitions above. Verify join cardinality (many events to one sensor) so joins cannot multiply events. Preserve source and session identifiers for distinct counts at query time. Avoid averaging daily ratios to produce a period-wide ratio; calculate numerator and denominator over the requested period.

Hex supports [semantic modeling](https://learn.hex.tech/docs/connect-to-data/semantic-models/intro-to-semantic-models) and importing compatible existing models through Semantic Model Sync. The [semantic project documentation](https://learn.hex.tech/docs/connect-to-data/semantic-models/viewing-and-using-semantic-models) describes using those definitions in analysis. In a workspace with the necessary features, compare a semantic query with the equivalent SQL and test both across sensor and time dimensions. No warehouse or semantic authoring license is needed for the offline contract exercise. Do not label a plain notebook Markdown cell as an actual semantic layer.

## Exercise 6 - Orchestrate a Published Project Run (Optional API Lab)

This exercise explores integration with external schedulers. The [Hex public API overview](https://learn.hex.tech/docs/api-integrations/api/overview) and [API reference](https://learn.hex.tech/docs/api-integrations/api/reference) are authoritative for endpoint schemas, access, and rate limits.

| Method | Path relative to the API base | Purpose |
| --- | --- | --- |
| POST | `/projects/{projectId}/runs` | Start execution of the latest published version. |
| GET | `/projects/{projectId}/runs/{runId}` | Retrieve the status of a specific run. |
| GET | `/projects/{projectId}/runs` | List project runs for reconciliation or monitoring. |

The usual API base is `https://app.hex.tech/api/v1`. Use your approved tenant URL if different. Authenticate with `Authorization: Bearer <token>` over HTTPS. Personal access tokens reflect the user's permissions and expire; workspace tokens are administered separately. Use an approved identity with only the access required, rotate credentials, and confirm plan and endpoint availability. The API is not a telemetry ingestion endpoint: upload the synthetic file manually or deliver the data to an authorized source separately, then trigger the project that reads it.

### Make one run request and poll its status

Prerequisites: a published classic project from Exercise 4, permission to run it through the API, a token provisioned under workspace policy, and the project's UUID (available through the project menu). Install `requests` with `python -m pip install requests`. Inject `HEX_API_TOKEN` and `HEX_PROJECT_ID` into the process environment using a secret manager or other secure local mechanism; never commit a token or paste it into shared code. Use a disposable synthetic-data project and check possible compute charges.

Save as `run_hex.py`. This example uses the documented request fields and run identifiers. It is a bounded demonstration, not a production retry library.

```python
import os
import time
import uuid
import requests

BASE = "https://app.hex.tech/api/v1"  # Change only to your approved tenant URL.
project_id = str(uuid.UUID(os.environ["HEX_PROJECT_ID"]))
endpoint = f"{BASE}/projects/{project_id}/runs"
headers = {"Authorization": f"Bearer {os.environ['HEX_API_TOKEN']}"}


def main():
    body = {
        "inputParams": {"sensor_filter": "pi-01"},
        "updatePublishedResults": False,
        "useCachedSqlResults": False,
    }
    # Do not blindly retry a POST after a timeout: it may have created a run.
    with requests.Session() as client:
        try:
            response = client.post(
                endpoint, json=body, headers=headers,
                timeout=(5, 30), allow_redirects=False
            )
            if response.status_code != 201:
                raise SystemExit(
                    f"Run request HTTP {response.status_code}; "
                    "inspect the status and reconcile run history before resubmitting"
                )
            run_id = str(uuid.UUID(response.json()["runId"]))
        except (requests.RequestException, ValueError, KeyError) as exc:
            raise SystemExit(
                f"Run submission uncertain or rejected ({type(exc).__name__}). "
                "Check run history and HTTP status before submitting again."
            ) from None

        print(f"Run ID: {run_id}")  # Record ID securely for reconciliation.
        deadline = time.monotonic() + 120
        while time.monotonic() < deadline:
            try:
                status_response = client.get(
                    f"{endpoint}/{run_id}", headers=headers,
                    timeout=(5, 10), allow_redirects=False
                )
                if status_response.status_code in {429, 500, 502, 503, 504}:
                    delay = status_response.headers.get("Retry-After", "10")
                    wait = int(delay) if delay.isdigit() else 10
                    if time.monotonic() + max(10, wait) >= deadline:
                        break
                    time.sleep(max(10, wait))
                    continue
                if status_response.status_code != 200:
                    raise SystemExit(f"Status request HTTP {status_response.status_code}")
                state = status_response.json()["status"]
            except requests.RequestException:
                # Read-only status checks may be retried within the polling budget.
                time.sleep(10)
                continue
            except (ValueError, KeyError):
                raise SystemExit("Unexpected status payload; inspect the API reference")
            print(f"State: {state}")
            if state == "COMPLETED":
                return
            if state in {"ERRORED", "KILLED", "UNABLE_TO_ALLOCATE_KERNEL"}:
                raise SystemExit(f"Run terminated: {state}")
            if state not in {"PENDING", "RUNNING"}:
                raise SystemExit("Unknown run status; inspect before continuing")
            time.sleep(5)
        raise SystemExit("Polling budget reached; reconcile the saved run ID later")


if __name__ == "__main__":
    main()
```

Run `python run_hex.py` only after verifying the prerequisites. Inspect the run's results through the project run history or returned snapshot link (the API response includes `runUrl`). A completed status confirms execution, not correctness: verify the expected `pi-01` counts of 3 and 6 in the run output. The polling budget is approximate because a final network request can take additional time. The script intentionally stops polling rather than canceling an active run automatically.

### Caching and run semantics

- `inputParams` uses the names of published input variables. A run can use specific input values without changing the default app experience.
- `updatePublishedResults: false` leaves the published app's cached state unchanged. For an approved refresh, enabling it uses the default inputs and requires the appropriate published-app run setting; custom input values are ignored in that mode.
- `useCachedSqlResults: false` requests fresh SQL execution rather than reuse of cached SQL results where applicable. This does not replace the uploaded CSV or guarantee upstream source freshness.
- The API documents a `dryRun` option for request validation. It is not a substitute for exercising a real project run and checking its outputs.

### Other integration methods

| Method | When to use |
| --- | --- |
| Uploaded CSV or JSON | Small, reproducible, manually controlled lab snapshots. |
| [Warehouse data connections](https://learn.hex.tech/docs/connect-to-data/data-connections/data-connections-introduction) | Large datasets, shared data models, warehouse compute and access policies. |
| [Cloud storage integration](https://learn.hex.tech/docs/connect-to-data/cloud-storage-integrations) | Approved batch files in supported Amazon S3 storage; prefer narrowly scoped read access for this exercise. |
| [Import data via API](https://learn.hex.tech/docs/connect-to-data/import-data-via-api) | A Python cell pulls data from an approved external HTTPS service using a Hex Secret. |
| [Public REST API and hextoolkit](https://learn.hex.tech/docs/api-integrations/api/overview) | External applications trigger runs, inspect results metadata, or perform authorized workspace operations; the Python toolkit wraps API methods. |
| [Hex CLI](https://learn.hex.tech/docs/api-integrations/cli) | Programmatic project and agent workflows through authenticated command-line tooling. Distinct from the Honeypot Kit CLI. |
| [Hex MCP Server](https://learn.hex.tech/docs/api-integrations/mcp-server) | Authorized external AI clients interact with Hex projects and analytical workflows; the documented standard endpoint is `https://app.hex.tech/mcp`. Its authentication and access controls differ from REST personal tokens. |

There is no benefit to introducing MCP or a custom API merely to load a small static CSV. Choose the interface based on the user workflow and operational requirements. MCP authentication should follow the client's supported flow and workspace policy; disabling personal API tokens does not necessarily disable MCP access. External app tools can expand an agent's access surface and are unnecessary for this lab.

## Security, Privacy, and Governance

The trust boundary is the exporter and the approved data platform, not the honeypot process. An attacker must never be able to make a notebook execute commands or initiate downstream actions by writing text into telemetry.

| Risk | Control |
| --- | --- |
| Attacker-controlled input and prompt injection | Accept only approved typed fields; exclude commands, credentials, and arbitrary strings. Treat data as evidence, never instructions. Do not grant write-capable agent tools for this lab. |
| Sensitive telemetry | Prefer synthetic data; minimize real data locally and assess authorization, retention, purpose, and applicable privacy requirements. Keep mapping secrets and raw identifiers outside Hex. |
| Credential exposure | Use dedicated secret storage and least-privilege tokens; do not print authorization headers, secret values, or full exception payloads. Restrict notebook edit permissions. |
| Unauthorized access | Review project roles, data connection credentials, warehouse roles, and row-level policies. Test access as a restricted user, including downloadable outputs and snapshots. |
| AI data handling | Review which inputs, outputs, metadata, and prompts may be processed by model providers, approved residency, and retention before enabling AI on real telemetry. |
| False conclusions | Validate generated queries, metric definitions, date ranges, coverage and assumptions. Require human review for consequential decisions. |
| Excess data or compute | Limit file sizes, row counts, query scope, run concurrency, and agent use. Monitor credits and warehouse spending. |

Hex [Secrets](https://learn.hex.tech/docs/explore-data/projects/environment-configuration/environment-views) can protect sensitive values needed by notebook code, but a user allowed to edit and execute code may be able to obtain a secret. A masked display is not a sandbox boundary. For the external REST example, keep the token outside the notebook in the trusted caller.

Review [sharing and permissions](https://learn.hex.tech/docs/collaborate/sharing-and-permissions/sharing-permissions), [workspace security](https://learn.hex.tech/docs/administration/workspace_settings/workspace-security), [AI data privacy](https://learn.hex.tech/docs/trust/ai-data-privacy), and the [data privacy and usage FAQ](https://learn.hex.tech/docs/trust/data-privacy-and-usage-faq). Do not assume that AI processing, embeddings, snapshots, sharing, or exports have the same policy as the original warehouse. For enterprise evaluations, discuss SSO, identity lifecycle, auditability, network connectivity, and supported security features with the customer's administrators.

## Testing, Failure Handling, and Acceptance Criteria

Exercise these failure cases using copies of the synthetic dataset. Do not modify a real honeypot or send malicious payloads to a hosted service.

| Test | Expected result |
| --- | --- |
| Append an identical copy of row `e02` | Deduplicate; still 16 events and 12 failures. |
| Append `e02` with a changed valid timestamp | Reject conflicting event IDs. |
| Remove a required column or set an ID to empty | Reject the dataset. |
| Set a timestamp to an impossible date | Reject during timestamp parsing. |
| Insert an unrecognized event type or free-text source value | Reject through the allowlist. |
| Change the source of one event in session `s01` | Reject conflicting session/source mapping. |
| Select `pi-01` and `pi-02` separately | Correct daily counts (3/6 and 1/2), then restore `all`. |
| Ask for unique sources across both days | 3; reject the incorrect sum of 6. |
| Compare a generated answer with the SQL baseline | Investigate discrepancies rather than accepting plausible prose. |
| Simulate API HTTP 403 or 422 | Stop and inspect authorization or request parameters. |
| Simulate API HTTP 429 or transient GET 5xx | Respect rate limits and use bounded status retries. |
| Simulate a POST timeout | Reconcile existing runs; do not automatically resubmit. |
| Simulate stale or missing input data | Show age/coverage, distinguish missing data from zero, retain the last known good report if policy permits. |

An operational implementation should classify 401/403 as credential/access issues, 400/422 as request validation errors, and 429 as rate limiting. Use bounded exponential backoff with jitter and honor `Retry-After` (including date format if provided) for safe retries. Limit retries on transient server failures. Maintain a durable batch/run ledger to avoid overlapping or duplicate work; do not assume the run endpoint offers an idempotency guarantee. Monitor terminal run states and verify output totals independently. The local fixture does not simulate actual API responses; those rows define test scenarios for a mocked client or authorized sandbox. The reference fixture, Pandas checks, sensor filters, and SQL results were validated locally using Pandas and SQLite-compatible SQL. DuckDB execution and the live Hex workflow were not validated as part of the guide review.

Acceptance for the core lab: all 16 valid events are represented once, 12 failures and 2 successful decoy logins reconcile, daily and source results match the fixture, invalid inputs are rejected, and the reader can explain event/session/source distinctions. For the platform lab, also require a privately published app, validated filter behavior, and independently checked AI answers if the agent exercise is enabled. For the API lab, require a recorded run ID, a successful terminal state, and correct output for the selected input.

## Enterprise Architecture and Scalability

The uploaded file is intentionally simple. An enterprise data platform has different concerns: sustained ingestion, data quality, retention, multiple users, access policies, query costs, and predictable delivery.

| Design decision | Lab approach | Enterprise discussion |
| --- | --- | --- |
| Ingestion | Manual, immutable CSV snapshot | Buffered batch or stream ingestion with checkpoints and schema versioning. |
| Storage | Project files | Approved warehouse or object storage; partition by time, manage retention and late events. |
| Execution | Pandas and DuckDB in kernel | Push large filters, joins, and aggregations to warehouse SQL; bring bounded results into Python. |
| Modeling | Explicit metric contract | Fact/dimension models, shared semantic measures, tests and documented ownership. |
| Freshness | Static snapshot | Track ingestion watermark, data completeness, run time and published result age separately. |
| Orchestration | One manual or API run | Dependency-aware scheduler, durable run ledger, concurrency limits and alerts. |
| Authorization | Private synthetic project | Least-privilege identities, warehouse access policies, validated app permissions and audit logs. |
| Cost | Small local or Community workspace | Benchmark warehouse compute, Hex kernels, storage, seats, and AI credits. |

A warehouse-backed path might use Snowflake, BigQuery, or Databricks, with dbt or another transformation layer to curate data. These are architectural alternatives, not prerequisites. Warehouse SQL uses the target engine's dialect and compute; dataframe SQL runs in the Hex kernel. Test dialect differences, timezone handling, and null behavior before moving queries between them. For high cardinality metrics, consider exact versus approximate distinct counts and document any approximation. Compare data pulled into the kernel with queries executed near storage.

A production-oriented event key should remain stable across replay and rotation; a collector ID plus immutable source offset or batch ID can help. Preserve both event time and ingestion time, identify late data, monitor missing sensor intervals, and reconcile by batch. The fixture does not cover network loss, distributed delivery, adversarial payload execution, or real incident response. Keep the educational decoy isolated and do not extend it into a production security control.

## Technical Interview Preparation

Use these prompts to practice explaining decisions, not memorizing product terminology.

| Question | Suggested discussion points |
| --- | --- |
| How does Hex fit into a modern data stack? | Sources and ingestion, storage/warehouse, transformations, semantic context, notebooks, apps, and agents. Hex consumes data; it need not replace the warehouse or ingestion platform. |
| When would you use Python rather than SQL? | Python for custom parsing, libraries, modeling; SQL for relational transformations and aggregation, preferably near large warehouse data. Both can coexist in one project. |
| What makes a notebook reproducible? | Versioned inputs and metric contracts, dependency ordering, recorded environment, deterministic checks and clear ownership. |
| Why did the failed login metric double while source count did not? | Event versus entity grain, repeated observations, source concentration, non-additive distinct counts. |
| What does a semantic layer solve? | Consistency across tools and users, reusable measures and dimensions, documented join grain and governance. It cannot repair incorrect source data by itself. |
| How do you evaluate AI-generated analytics? | Compare to known queries and fixtures, inspect assumptions and generated logic, test ambiguity and restricted access, measure accuracy and abstention. |
| How do you automate a data app refresh? | Deliver data separately; run the published project after readiness; poll status; distinguish snapshot results from published cache; handle ambiguous submission and failure. |
| How would you scope a POC with an AE and a data team? | Agree on a business decision, stakeholders, data availability, success criteria, timeline, permissions, and ownership; avoid an unbounded feature tour. |
| How would you handle security review? | Clarify data flows, identities, residency, model processing, role boundaries, auditability, and who owns approval; document unresolved constraints. |
| How would you respond if a CIO wanted a different metric from the analyst? | Clarify the underlying decision, define grain and scope, show both calculations with labels, and agree on governed definitions. |
| How would you address product feedback? | Reproduce the issue, document impact and evidence, separate defect from feature request, propose a workaround if appropriate, and communicate without promising a roadmap. |

## Five-minute Customer-facing Demonstration

| Time | Demonstration | Customer value |
| --- | --- | --- |
| 0:00-0:45 | Establish the scenario: a security manager sees more failed login events. Ask what decision they need to make. | Discovery and agreed outcome. |
| 0:45-1:30 | Show the private app's daily trend and sensor control. | Self-service exploration without writing code. |
| 1:30-2:30 | Open the analytical notebook, compare unique sources and affected sessions, and inspect source concentration. | Transparent evidence rather than a misleading headline. |
| 2:30-3:30 | Ask the Notebook Agent why failures increased, if enabled. Compare with the known SQL output. | Natural-language exploration with validation. |
| 3:30-4:15 | Show the metric definitions and explain the distinct-count trap. | Shared analytical context and consistent metrics. |
| 4:15-5:00 | Discuss how the customer's warehouse and security controls could support the same workflow; agree on a measurable POC outcome. | Enterprise relevance and next decision. |

Without Hex access, use the local query results and explain the proposed notebook/app experience explicitly as a conceptual walkthrough. Do not present local output as a screenshot or live Hex run. Keep the demo to the customer problem, not every product feature.

## Proof of Value: Faster, More Consistent Analytical Decisions

### Discovery

Before configuring a customer evaluation, ask:

- Which recurring analytical questions are difficult to answer today, and who asks them?
- How long does an analyst spend preparing data and explaining results? How many handoffs are involved?
- Which source systems, metric definitions, permissions, and data freshness requirements are authoritative?
- Which users should be able to explore, publish, or administer data? What is the required review process for AI-assisted answers?
- What evidence would the business sponsor and technical owner accept as a successful evaluation?

### Evaluation design

Use the same approved dataset, question set, and metric contract in the existing workflow and the proposed workflow. Separate initial setup time from repeat execution time. Use the same participants where practical and alternate task order to reduce learning bias. Include questions with insufficient evidence as well as straightforward aggregations. Measure human-corrected results separately from first-pass AI results.

| Metric | Example target for a scoped POC |
| --- | --- |
| Numerical correctness | 100% on the deterministic fixture checks. |
| Metric consistency | Two independent users reproduce the same governed counts for identical filters. |
| Time to validated answer | At least 30% reduction in median task time versus the measured baseline, including validation. |
| Self-service completion | At least 4 of 5 defined questions answered correctly without analyst intervention by a representative authorized user. |
| Evidence quality | Every final answer cites or links its supporting query/data and notes the time window. |
| Insufficient evidence | No fabricated production compromise or attacker attribution in the evaluation question set. |
| Access and data minimization | Zero unauthorized records or raw sensitive fields exposed in the agreed test cases. |
| Data freshness | Within an agreed SLA for complete batches; stale or missing data clearly indicated. |

These are proposed acceptance targets, not measured Hex or Honeypot Kit results. A small synthetic dataset is useful for correctness tests, but cannot establish enterprise scale or general AI accuracy. A customer evaluation should include representative authorized data, agreed sample sizes, concurrency and load tests where relevant, and a review with the customer sponsor.

An illustrative economic model: if 10 analysts each spend two hours a week answering recurring questions and the validated workflow reduces that time by 30%, the potential capacity returned is six analyst-hours per week. Multiply by the customer's agreed loaded hourly cost and subtract platform, warehouse, administration, and implementation costs. Do not treat time saved as realized cash savings without a business case.

## Platform Access, Licensing, and Costs

| Learning activity | Required access | Cost considerations |
| --- | --- | --- |
| Exercises 1-3 and offline reasoning | Python, Pandas, DuckDB; optional Jupyter | Open-source tools; no Hex subscription, cloud warehouse, or Raspberry Pi required. |
| Exercise 4 | Authorized Hex workspace with editor/publish permissions | Hex advertises a free Community plan with up to five published apps; suitable for exploring the core classic workflow subject to current entitlements. |
| Exercise 5 | Offline variant, or authorized AI-enabled workspace | Agent usage consumes credits; plan, permissions, and settings affect access. |
| Exercise 6 | Authorized API-capable workspace and published project | Verify API access and run entitlement; compute and upstream query charges may apply. |
| Enterprise extensions | Appropriate warehouse, semantic, governance, and storage permissions | Separate cloud costs, seats, compute, and feature entitlements may apply. |

Hex advertises a 14-day Team trial without a payment card, with downgrade to Community if no paid plan is selected. The [pricing page](https://hex.tech/pricing/) and [credits documentation](https://learn.hex.tech/docs/administration/credits) are the authoritative sources for current access, limits, and prices. The API overview identifies Team and Enterprise access for Admin APIs, with certain endpoints reserved for Enterprise; check the specific project-run capability rather than assuming Community API availability. Do not start a trial solely to complete the offline exercises. No separate unrestricted developer sandbox is required by this guide or assumed available.

Honeypot Kit is distributed under the repository's [AGPL v3 license](../../LICENSE). Hex is an external commercial service with its own terms and access conditions; using this guide does not grant a Hex license. Consult its applicable terms and your organization's policies before connecting actual data.

## Further Reading

### Official Hex resources

- [Platform documentation](https://learn.hex.tech/docs) and [Hex 101](https://learn.hex.tech/tutorials/quickstart/hex-basics)
- [Develop your notebook](https://learn.hex.tech/docs/explore-data/notebook-view/develop-your-notebook) and [SQL cells](https://learn.hex.tech/docs/explore-data/cells/sql-cells/sql-cells-introduction)
- [Connect your data](https://learn.hex.tech/docs/getting-started/connect-your-data) and [Upload files](https://learn.hex.tech/docs/connect-to-data/upload-files)
- [App builder](https://learn.hex.tech/docs/share-insights/apps/app-builder) and [Publishing](https://learn.hex.tech/docs/share-insights/apps/publish-and-share-apps)
- [Notebook Agent](https://learn.hex.tech/docs/explore-data/notebook-view/notebook-agent), [Threads](https://learn.hex.tech/docs/explore-data/threads), and [AI overview](https://learn.hex.tech/docs/getting-started/ai-overview)
- [Semantic modeling](https://learn.hex.tech/docs/connect-to-data/semantic-models/intro-to-semantic-models)
- [Hex 4.0](https://learn.hex.tech/docs/hex-4-0/what-is-hex-4-0) and [Knowledge Engine](https://learn.hex.tech/docs/hex-4-0/knowledge-engine)
- [Public API overview](https://learn.hex.tech/docs/api-integrations/api/overview) and [API reference](https://learn.hex.tech/docs/api-integrations/api/reference)
- [Hex CLI](https://learn.hex.tech/docs/api-integrations/cli) and [Hex MCP Server](https://learn.hex.tech/docs/api-integrations/mcp-server)
- [AI data privacy](https://learn.hex.tech/docs/trust/ai-data-privacy) and [Pricing](https://hex.tech/pricing/)

### Open-source learning resources and related guides

- [Cowrie documentation](https://docs.cowrie.org/)
- [Pandas introductory tutorials](https://pandas.pydata.org/docs/getting_started/intro_tutorials/)
- [DuckDB Python API](https://duckdb.org/docs/stable/clients/python/overview)
- [Jupyter documentation](https://docs.jupyter.org/en/latest/)
- [Honeypot Kit](../../README.md), [Threat Model](../THREAT_MODEL.md), and [SE Guide](../SE_GUIDE.md)
- [Grafana](grafana.md), [OpenAI](openai.md), and [Leena AI](leena-ai.md)

---

*Independent educational resource. Hex is not affiliated with or endorsing this guide. Product interfaces and access requirements may change. Official Hex documentation and public Honeypot Kit documentation reviewed December 4, 2026.*
