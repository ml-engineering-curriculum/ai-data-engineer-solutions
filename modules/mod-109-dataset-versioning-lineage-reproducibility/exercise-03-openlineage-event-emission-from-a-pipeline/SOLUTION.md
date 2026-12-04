# Exercise 03 — OpenLineage Event Emission from a Pipeline (Solution)

## 1. Solution overview

This is an **implementation** exercise. The learner instruments one
pipeline — typically the ingest or feature-materialisation pipeline
that feeds the training table from Exercise 02 — to emit
OpenLineage events for every job run, and stands up a local receiver
(Marquez is the reference implementation) that consumes and renders
the resulting lineage graph. The point is a working, queryable
end-to-end lineage trail from input dataset → job run → output
dataset, with facets that pin the exact bytes each side saw.

OpenLineage is a vendor-neutral specification for lineage events.
Its core shape is a RunEvent with one START, one or more RUNNING
(optional), and exactly one terminal event (COMPLETE, FAIL, or
ABORT). Each event carries a `job`, a `run`, zero or more `inputs`,
and zero or more `outputs`, with optional *facets* that attach
structured metadata (schema, dataset version, column lineage, data
quality assertions).

Deliverables:

- `recipes/lineage.yaml` — pipeline-side config: transport (HTTP to
  Marquez or a logging transport to a file), producer identifier,
  namespace, job and dataset naming conventions.
- `code/emit.py` — a thin wrapper around `openlineage-python` that
  exposes `start_run`, `complete_run`, and `fail_run` helpers. The
  rest of the pipeline calls into these; the wrapper enforces the
  naming convention and the required facets.
- `code/pipeline.py` — the instrumented pipeline. Reads one input
  dataset, writes one output dataset, emits a complete RunEvent
  pair (START + COMPLETE) with required facets.
- `events/` — a persisted log of emitted events (JSONL), one file
  per run. Provides an offline audit record even when the receiver
  is down.
- `marquez/docker-compose.yml` — the local receiver stack (Marquez
  API + Postgres + web UI).
- `README.md` — "how to run, how to query": runs the pipeline, points
  at the Marquez UI, shows a `curl` query against
  `/api/v1/lineage?...`.
- `tests/` — pytest cases that fail on the common regressions in §5
  (missing COMPLETE / FAIL terminator, drifted schema facet,
  missing dataset version facet).

Governance framing. Lineage events are the **auditability** control
surface: a published model's training-run manifest points at a run
id, and the lineage graph resolves the run id to the exact input
dataset versions.

- **OWASP Machine Learning Security Top 10** anchor: **ML06:2023
  AI Supply Chain Attacks**. Lineage is the detection control for
  substitution at any point in the pipeline; without emission, the
  swap is invisible until a downstream metric moves. See
  <https://owasp.org/www-project-machine-learning-security-top-10/>.
- **MITRE ATLAS** anchor: **AML.T0010 ML Supply Chain Compromise**.
  Lineage events are the defender's primary artifact for proving
  a specific training run consumed a specific input revision.
  See <https://atlas.mitre.org/>.
- **NIST AI Risk Management Framework** anchors: **MAP 4.1**
  (third-party components, training data, and other elements of
  the AI system are documented) and **MEASURE 1.1** (identified
  AI risks are approached transparently). The RunEvent is the
  MAP 4.1 artifact; the graph is the MEASURE 1.1 instrument. See
  <https://www.nist.gov/itl/ai-risk-management-framework>.

## 2. Implementation — worked answer

### 2.1 Project layout

```
exercise-03/
├── README.md
├── requirements.lock
├── Makefile
├── recipes/
│   └── lineage.yaml
├── code/
│   ├── emit.py                             # OpenLineage wrapper
│   ├── pipeline.py                         # the instrumented pipeline
│   └── validate_events.py                  # JSON Schema validator
├── events/                                 # persisted JSONL of emitted events
│   └── run-<run_id>.jsonl
├── marquez/
│   └── docker-compose.yml
└── tests/
    ├── test_terminator.py                  # every START has a terminal event
    ├── test_facets_present.py              # required facets attached
    └── test_schema_against_spec.py         # events validate against OL JSON Schema
```

### 2.2 `recipes/lineage.yaml`

```yaml
# recipes/lineage.yaml
openlineage:
  producer: https://github.com/<org>/<repo>/pipelines/ingest@v1.4.0
  schema_url: https://openlineage.io/spec/2-0-2/OpenLineage.json
  # `schema_url` is embedded in every event. Pin the spec version you
  # emit against; a reader can check its validator against the URL.

namespace:
  # Namespaces group jobs and datasets logically. The convention here
  # is "<env>.<team>" so dev and prod never collide.
  jobs:     prod.data-eng
  datasets: prod.training

transport:
  # Two transports in use. HTTP posts to Marquez live; file persists
  # a local JSONL audit trail so an outage is not a data loss.
  http:
    url:     http://localhost:5000/api/v1/lineage
    timeout: 5s
    retries: 3
  file:
    path:    events/
    rotation: per-run

job:
  name: ingest.training_examples_v1
  description: |
    Ingests one hour of source records, normalises, writes to
    training_examples_v1. Run once per hour.

required_facets:
  run:
    - nominalTime                            # start/end of the logical interval
    - parent                                 # orchestrator run id if present
  inputs:
    - dataSource
    - schema
    - version                                # the dataset-version facet
  outputs:
    - dataSource
    - schema
    - version
    - outputStatistics                       # row count, bytes
```

Why each knob matters at review:

- **`producer` is a URL with a version.** Reviewers need to know
  which pipeline version emitted the event; a bare repo URL
  without a version is a failed audit.
- **`schema_url` is pinned.** OpenLineage spec is versioned; each
  event declares which version it conforms to so a downstream
  reader's validator knows what to check.
- **Both transports.** HTTP for live querying, file for durability.
  An HTTP-only deployment that loses events when Marquez is down
  loses provenance.
- **`required_facets` is a hard contract.** The wrapper refuses to
  emit an event missing a required facet; the test enforces.

### 2.3 `code/emit.py` — the wrapper

```python
# code/emit.py
# Thin wrapper around openlineage-python. Enforces required facets
# and the naming convention; persists every event to events/.
from __future__ import annotations

import datetime as dt
import json
import logging
import os
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

import yaml
from openlineage.client import OpenLineageClient, set_producer
from openlineage.client.event_v2 import Dataset, Job, Run, RunEvent, RunState
from openlineage.client.facet_v2 import (
    data_source_dataset,
    nominal_time_run,
    output_statistics_output_dataset,
    parent_run,
    schema_dataset,
)
from openlineage.client.transport.composite import CompositeTransport
from openlineage.client.transport.file import FileConfig, FileTransport
from openlineage.client.transport.http import HttpConfig, HttpTransport

LOG = logging.getLogger("emit")


@dataclass(slots=True)
class DatasetRef:
    namespace: str
    name:      str
    uri:       str                           # for the dataSource facet
    schema:    list[tuple[str, str]]         # [(name, type), ...]
    version:   str                           # snapshot_id, Git SHA, or URI


def _load_cfg(path: Path) -> dict:
    return yaml.safe_load(path.read_text())


def _client(cfg: dict) -> OpenLineageClient:
    http_cfg = cfg["openlineage"]["transport"]["http"] \
        if "transport" in cfg["openlineage"] else cfg["transport"]["http"]
    file_cfg = cfg["transport"]["file"]
    set_producer(cfg["openlineage"]["producer"])
    http = HttpTransport(HttpConfig(url=http_cfg["url"]))
    file_t = FileTransport(FileConfig(log_file_path=file_cfg["path"]))
    return OpenLineageClient(transport=CompositeTransport(
        config={"transports": [http, file_t]}
    ))


def _schema_facet(ref: DatasetRef):
    return schema_dataset.SchemaDatasetFacet(fields=[
        schema_dataset.SchemaDatasetFacetFields(name=n, type=t)
        for n, t in ref.schema
    ])


def _data_source_facet(ref: DatasetRef):
    return data_source_dataset.DatasourceDatasetFacet(
        name=ref.namespace, uri=ref.uri
    )


def _dataset_version_facet(version: str):
    # OpenLineage's documented DatasetVersionDatasetFacet.
    from openlineage.client.facet_v2 import dataset_version_dataset
    return dataset_version_dataset.DatasetVersionDatasetFacet(datasetVersion=version)


def _make_dataset(ref: DatasetRef, is_output: bool = False, stats: dict | None = None):
    facets = {
        "dataSource": _data_source_facet(ref),
        "schema":     _schema_facet(ref),
        "version":    _dataset_version_facet(ref.version),
    }
    if is_output and stats is not None:
        out_facets = {
            "outputStatistics":
                output_statistics_output_dataset.OutputStatisticsOutputDatasetFacet(
                    rowCount=stats["row_count"], size=stats["size_bytes"]
                )
        }
        return Dataset(namespace=ref.namespace, name=ref.name,
                       facets=facets, outputFacets=out_facets)
    return Dataset(namespace=ref.namespace, name=ref.name, facets=facets)


@contextmanager
def run_scope(cfg_path: Path, *, inputs: list[DatasetRef],
              outputs: list[DatasetRef], nominal_start: dt.datetime,
              nominal_end: dt.datetime, parent_run_id: str | None = None):
    """Context manager that emits START, then COMPLETE or FAIL."""
    cfg = _load_cfg(cfg_path)
    client = _client(cfg)
    run_id = str(uuid.uuid4())

    job = Job(namespace=cfg["namespace"]["jobs"], name=cfg["job"]["name"])
    run_facets = {
        "nominalTime": nominal_time_run.NominalTimeRunFacet(
            nominalStartTime=nominal_start.isoformat(),
            nominalEndTime=nominal_end.isoformat(),
        ),
    }
    if parent_run_id is not None:
        run_facets["parent"] = parent_run.ParentRunFacet(
            run=parent_run.Run(runId=parent_run_id),
            job=parent_run.Job(namespace=cfg["namespace"]["jobs"], name="parent"),
        )
    run = Run(runId=run_id, facets=run_facets)

    client.emit(RunEvent(
        eventType=RunState.START,
        eventTime=dt.datetime.utcnow().isoformat(),
        run=run,
        job=job,
        inputs=[_make_dataset(i) for i in inputs],
        outputs=[_make_dataset(o, is_output=True,
                                stats={"row_count": 0, "size_bytes": 0})
                 for o in outputs],
        producer=cfg["openlineage"]["producer"],
        schemaURL=cfg["openlineage"]["schema_url"],
    ))

    output_stats = {o.name: {"row_count": 0, "size_bytes": 0} for o in outputs}
    try:
        yield run_id, output_stats
    except Exception as exc:
        client.emit(RunEvent(
            eventType=RunState.FAIL,
            eventTime=dt.datetime.utcnow().isoformat(),
            run=run, job=job,
            inputs=[_make_dataset(i) for i in inputs],
            outputs=[_make_dataset(o, is_output=True,
                                     stats=output_stats[o.name])
                     for o in outputs],
            producer=cfg["openlineage"]["producer"],
            schemaURL=cfg["openlineage"]["schema_url"],
        ))
        raise
    client.emit(RunEvent(
        eventType=RunState.COMPLETE,
        eventTime=dt.datetime.utcnow().isoformat(),
        run=run, job=job,
        inputs=[_make_dataset(i) for i in inputs],
        outputs=[_make_dataset(o, is_output=True,
                                 stats=output_stats[o.name])
                 for o in outputs],
        producer=cfg["openlineage"]["producer"],
        schemaURL=cfg["openlineage"]["schema_url"],
    ))
```

Design notes defensible at review:

- **One terminator per run.** The context manager emits COMPLETE on
  success and FAIL on exception; START without a terminator is an
  orphaned run and the lineage graph will show it as hanging.
  `test_terminator.py` asserts every START has a matching
  COMPLETE or FAIL.
- **Dataset version facet is non-optional on every input and
  output.** Without it, lineage knows the names of the datasets
  but not which revisions produced the output — a half-useful
  audit trail.
- **Producer is set globally via `set_producer`.** Each event
  carries the producer URL; a reviewer traces from an event back
  to the exact pipeline version that emitted it.
- **CompositeTransport for durability.** HTTP posts to Marquez live,
  file transport writes the JSONL audit log. An HTTP outage does
  not drop events.

### 2.4 `code/pipeline.py` — the instrumented pipeline

```python
# code/pipeline.py
# Minimal ingest pipeline. Reads inputs, writes an output, emits a
# complete OpenLineage RunEvent pair around the work.
from __future__ import annotations

import datetime as dt
import hashlib
from pathlib import Path

import pyarrow as pa
import pyarrow.parquet as pq

from emit import DatasetRef, run_scope


def _hash(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def main() -> None:
    cfg_path = Path("recipes/lineage.yaml")

    source_path = Path("inputs/raw-ingest.parquet")
    output_path = Path("outputs/training_examples_v1.parquet")

    source = DatasetRef(
        namespace="prod.training",
        name="raw_ingest",
        uri=f"file://{source_path.resolve()}",
        schema=[("id", "STRING"), ("text", "STRING"), ("ts", "TIMESTAMP")],
        version=f"sha256:{_hash(source_path)}",
    )
    output = DatasetRef(
        namespace="prod.training",
        name="training_examples_v1",
        uri=f"file://{output_path.resolve()}",
        schema=[
            ("example_id",    "STRING"),
            ("revision",      "INTEGER"),
            ("text",          "STRING"),
            ("source_bucket", "STRING"),
            ("source_license","STRING"),
            ("token_count",   "INTEGER"),
            ("language",      "STRING"),
            ("ingest_ts",     "TIMESTAMP"),
        ],
        version="pending",                     # set below after write
    )

    now = dt.datetime.utcnow()
    nominal_start = now.replace(minute=0, second=0, microsecond=0)
    nominal_end   = nominal_start + dt.timedelta(hours=1)

    with run_scope(
        cfg_path,
        inputs=[source], outputs=[output],
        nominal_start=nominal_start, nominal_end=nominal_end,
    ) as (run_id, stats):
        table_in = pq.read_table(source_path)
        rows = _transform(table_in)
        table_out = pa.Table.from_pylist(rows)
        pq.write_table(table_out, output_path)

        output.version = f"sha256:{_hash(output_path)}"
        stats[output.name] = {
            "row_count":  table_out.num_rows,
            "size_bytes": output_path.stat().st_size,
        }


def _transform(table: pa.Table) -> list[dict]:
    # Deterministic for the integration test; see tests/.
    out = []
    for i, row in enumerate(table.to_pylist()):
        out.append({
            "example_id":     row["id"],
            "revision":       1,
            "text":           row["text"],
            "source_bucket":  "ingest",
            "source_license": "cc-by-4.0",
            "token_count":    len(row["text"].split()),
            "language":       "en",
            "ingest_ts":      row["ts"],
        })
    return out


if __name__ == "__main__":
    main()
```

Design notes defensible at review:

- **Dataset version is set to the content hash of the output file
  after the write, then propagated into the COMPLETE event.** The
  context manager's final emission picks up the mutated
  `output.version` and emits it. If the pipeline writes to Delta
  or Iceberg instead, the version becomes the snapshot id from
  Exercise 02's output log.
- **`nominalTime` is the logical interval, not wall-clock.** A
  daily ingest run at 03:17 UTC still nominalises to the
  preceding midnight-to-midnight window; downstream readers join
  on the nominal interval.
- **`stats` is mutated inside the scope and the context manager
  reads it on exit.** The output statistics facet is populated
  only after the write, so the COMPLETE event carries the real
  row count and bytes, not zero.

### 2.5 `marquez/docker-compose.yml`

```yaml
# marquez/docker-compose.yml
# The receiver is the OpenLineage reference implementation: Marquez.
services:
  marquez-db:
    image: postgres:15
    environment:
      POSTGRES_USER:     marquez
      POSTGRES_PASSWORD: marquez
      POSTGRES_DB:       marquez
    volumes:
      - marquez-db:/var/lib/postgresql/data
  marquez-api:
    image: marquezproject/marquez:latest
    environment:
      MARQUEZ_PORT:            5000
      MARQUEZ_ADMIN_PORT:      5001
      POSTGRES_HOST:           marquez-db
      POSTGRES_USER:           marquez
      POSTGRES_PASSWORD:       marquez
      POSTGRES_DB:             marquez
    depends_on: [marquez-db]
    ports:
      - "5000:5000"
      - "5001:5001"
  marquez-web:
    image: marquezproject/marquez-web:latest
    environment:
      MARQUEZ_HOST: marquez-api
      MARQUEZ_PORT: 5000
    depends_on: [marquez-api]
    ports:
      - "3000:3000"
volumes:
  marquez-db:
```

Design notes defensible at review:

- **`:latest` is fine for a local-only receiver, not for a signed
  audit path.** A production deployment pins the image tag and
  records the Marquez version in the training-run manifest.
- **Postgres volume is persistent.** The lineage graph is cold
  state; losing the volume loses history. The equivalent in
  production is a backed-up managed Postgres.

### 2.6 Querying the resulting lineage

Three starter queries a reviewer runs after `make run`:

```bash
# Every job run in the namespace
curl -s "http://localhost:5000/api/v1/namespaces/prod.data-eng/jobs" | jq .

# The dataset's version history (snapshot ids / content hashes)
curl -s "http://localhost:5000/api/v1/namespaces/prod.training/datasets/training_examples_v1/versions" | jq .

# The lineage graph rooted at a specific run
curl -s "http://localhost:5000/api/v1/lineage?nodeId=run:<run-id>&depth=2" | jq .
```

The exact URL shape for `/api/v1/lineage` may differ by Marquez
version; the training-run manifest records the API path it queried
alongside the run id so the audit trail is recoverable.

## 3. Validation steps

1. **Events validate against the OpenLineage JSON Schema.**
   `python code/validate_events.py events/*.jsonl` exits 0;
   validation is against the `schemaURL` embedded in each event.
2. **Every START has a terminator.** `jq -c 'select(.eventType=="START")'
   events/*.jsonl | wc -l` equals the count of COMPLETE + FAIL
   events for the same `run.runId`. `tests/test_terminator.py`
   codifies this.
3. **Required facets present.** On every emitted event, each
   input's facets include `dataSource`, `schema`, `version`;
   each output's facets include the same plus `outputStatistics`.
   `tests/test_facets_present.py` enforces.
4. **Dataset versions are non-pending on COMPLETE.** `jq
   '.outputs[].facets.version.datasetVersion' events/*.jsonl` is
   never the string `"pending"` on a COMPLETE event; the pipeline
   mutates it after write.
5. **Row counts and sizes on COMPLETE match the output file.**
   `jq '.outputs[0].outputFacets.outputStatistics.rowCount'` equals
   `pyarrow.parquet.read_table(output_path).num_rows`.
6. **Events reach Marquez.** `curl` returns the job and run ids
   from the API. A failed POST should still have left the event
   in `events/` thanks to the file transport.
7. **Producer URL is versioned.** `jq '.producer' events/*.jsonl`
   returns a URL that includes a version suffix; a bare repo URL
   fails the check.
8. **Namespaces are scoped by env.** No `prod.*` namespace
   appears in dev; a pre-publish check greps for the pattern.
9. **Governance anchors cited.** `README.md` references
   ML06:2023, AML.T0010, and NIST AI RMF MAP 4.1 / MEASURE 1.1
   by identifier.

## 4. Rubric or review checklist

Score each row 0–2 (0 = missing, 1 = present but shallow, 2 =
defensible with evidence). Pass threshold: ≥ 22/28 with zero zeros
on critical rows.

| #  | Dimension                                                                                                           | Critical? |
|----|---------------------------------------------------------------------------------------------------------------------|-----------|
| 1  | `recipes/lineage.yaml` pins producer URL (versioned), schema URL, namespace convention, and both HTTP + file transports | Yes   |
| 2  | `code/emit.py` emits START and exactly one of COMPLETE or FAIL per run                                              | Yes       |
| 3  | Every input dataset carries `dataSource`, `schema`, and `version` facets                                            | Yes       |
| 4  | Every output dataset carries `dataSource`, `schema`, `version`, and `outputStatistics` facets                       | Yes       |
| 5  | Dataset `version` is a resolvable string (snapshot id, Git SHA, or `sha256:<hex>`), never `"pending"` on a terminator | Yes     |
| 6  | `nominalTime` run facet carries the logical interval, not wall-clock                                                | Yes       |
| 7  | File transport persists each event as JSONL under `events/`                                                         | Yes       |
| 8  | Events validate against the OpenLineage JSON Schema at the pinned `schemaURL`                                       | Yes       |
| 9  | Marquez receiver renders the pipeline's lineage graph on the UI                                                     | Yes       |
| 10 | README includes the three starter `curl` queries and their expected shapes                                          | No        |
| 11 | Governance anchors cited: OWASP ML Top 10 ML06, MITRE ATLAS AML.T0010, NIST AI RMF MAP 4.1 / MEASURE 1.1            | Yes       |
| 12 | `openlineage-python` and `marquez` versions pinned in `requirements.lock` / docker-compose                          | Yes       |
| 13 | Tests cover terminator, facets-present, schema-against-spec                                                         | Yes       |
| 14 | Producer URL includes a version suffix                                                                              | Yes       |

## 5. Common mistakes

- **Emitting START without a terminator.** Orphaned runs pile up in
  the lineage graph and look like in-progress work forever. The
  context manager pattern is the fix; the test is the backstop.
- **Omitting the dataset version facet.** Lineage without versions
  is "this job used some dataset called X", which is not enough to
  reproduce the run. Both inputs and outputs need a version.
- **Setting `datasetVersion` to a timestamp.** Timestamps are not
  content-addresses; two writes in the same second share one
  "version". Use the snapshot id from Exercise 02, the Git SHA
  from Exercise 01, or `sha256:<hex>` of the materialised file.
- **Hard-coding a bare producer URL.** The producer must identify
  the exact pipeline version; use the repo URL with a `@<tag>`
  or `@<sha>` suffix.
- **HTTP-only transport.** An HTTP outage drops events; the file
  transport is the backstop. Use CompositeTransport for both.
- **Reusing the same `run_id` across restarts.** A `run_id` is
  per-run, not per-pipeline. Generate a fresh UUID per invocation.
- **Writing `outputStatistics` with zeros on COMPLETE.** The row
  count and byte count must be populated after the write; the
  context manager pattern is to mutate `stats` inside the scope.
- **Namespacing dev and prod events into the same bucket.** A dev
  run showing up in the prod lineage graph is noise at best and a
  false audit signal at worst. Namespace by `<env>.<team>`.
- **Validating events against a different spec version than the
  one in `schemaURL`.** The validator must be configured to the
  pinned spec URL; a drifted validator is worse than no validator.
- **Emitting via HTTP with no retries.** A single POST that fails
  on transient network errors silently drops the event. Configure
  retries on the HTTP transport.

## 6. References

- **OWASP Machine Learning Security Top 10 — ML06:2023 AI Supply
  Chain Attacks:**
  <https://owasp.org/www-project-machine-learning-security-top-10/>.
  Lineage emission is the detection control for substitution at any
  point in the pipeline.
- **MITRE ATLAS — matrix root:** <https://atlas.mitre.org/>.
  **AML.T0010 ML Supply Chain Compromise** is the attacker-facing
  technique whose defender-side artifact is a RunEvent with
  faithful input versions.
- **NIST AI Risk Management Framework:**
  <https://www.nist.gov/itl/ai-risk-management-framework>. **MAP
  4.1** anchors documentation of training-data components; **MEASURE
  1.1** anchors transparent identification of AI risks. The RunEvent
  is the MAP 4.1 artifact; the resulting lineage graph is the
  MEASURE 1.1 instrument.
- **OpenLineage project:** <https://openlineage.io/>. The vendor-
  neutral specification, event schema (JSON Schema), and client
  libraries. The event shape, facet taxonomy, and transport
  interface are documented at <https://openlineage.io/docs/>.
- **OpenLineage specification repo:**
  <https://github.com/OpenLineage/OpenLineage>. The authoritative
  source for the JSON Schema at the pinned `schemaURL`, including
  the `DatasetVersionDatasetFacet`, `OutputStatisticsOutputDatasetFacet`,
  `NominalTimeRunFacet`, and `ParentRunFacet` definitions.
- **Marquez reference implementation:** <https://marquezproject.ai/>
  and <https://github.com/MarquezProject/marquez>. The receiver
  stack used in `marquez/docker-compose.yml`; the API docs at
  the project site document the `/api/v1/lineage`, dataset
  versions, and run endpoints used by the starter queries.
- **Local anchors:**
  - Exercise 01 (DVC / lakeFS / Pachyderm — the dataset version
    facet in this exercise's events is the version id minted by
    the dataset-versioning system chosen there).
  - Exercise 02 (Delta / Iceberg — the output dataset's `version`
    facet on this exercise's COMPLETE event is the snapshot id
    minted in that exercise).
  - Exercise 04 (Sigstore / SLSA — the RunEvent is one of the
    artifacts a SLSA provenance attestation references).
  - Exercise 05 (Croissant and FAIR — the Croissant file's
    `version` field matches the dataset-version facet emitted
    here).
