# Exercise 02 — Delta Lake or Iceberg for a Training Table (Solution)

## 1. Solution overview

This is a **design + implementation** exercise. The learner picks
one open table format — Delta Lake or Apache Iceberg — for a single
training table and ships a design memo that defends the choice,
plus a working table stood up with the four operations that matter
for training reproducibility: **create**, **append**, **time-travel
read**, and **compact/retain**. The decision is not abstract; it is
anchored to one specific training table with declared read patterns,
retention requirements, and branching needs.

Both formats solve the same core problem: ACID transactions,
schema evolution, and time-travel over a table backed by Parquet in
an object store. The memo's job is to make the per-table choice
defensible on evidence, not vibes.

Deliverables:

- `table_spec.yaml` — the training table's canonical spec: schema,
  partitioning, retention policy, read patterns, update frequency,
  consumer list.
- `recipes/delta_table.yaml` **or** `recipes/iceberg_table.yaml` —
  the chosen format's pinned configuration (table properties,
  catalog, retention, and compaction settings). The other format is
  present as a short "would-have-looked-like" stub in `comparison.md`.
- `code/create_table.py`, `code/append.py`, `code/time_travel.py`,
  `code/compact.py` — the four canonical operations against the
  chosen format. Each writes a row to `log.jsonl` with
  `{op, snapshot_id_before, snapshot_id_after, rows_delta,
  bytes_delta, wall_clock_s}`.
- `comparison.md` — the decision memo. Side-by-side table of the
  axes the choice was made on; the "would-have-looked-like" stub
  for the rejected format; a per-training-run recommendation for
  which snapshot pin convention the downstream consumers use.
- `tests/` — pytest cases that fail on the common regressions in
  §5 (reader pinned to `latest` instead of a snapshot id, retention
  policy that voids training-run snapshot pins, schema evolution
  that is not backward-compatible).

Governance framing. An ACID training table is a **provenance and
reproducibility** control surface: every training run can pin to a
snapshot id, every snapshot id content-addresses the exact bytes
the model saw.

- **OWASP Machine Learning Security Top 10** anchor: **ML06:2023
  AI Supply Chain Attacks**. An append to the training table
  without a snapshot-pin story is a substitution attack waiting to
  happen; the format's snapshot id is the defender's leverage. See
  <https://owasp.org/www-project-machine-learning-security-top-10/>.
- **MITRE ATLAS** anchor: **AML.T0010 ML Supply Chain Compromise**
  and **AML.T0020 Poison Training Data**. A reader that pins to
  `latest` reads whatever was last appended; the attacker-facing
  technique is append-to-table without detection. See
  <https://atlas.mitre.org/>.
- **NIST AI Risk Management Framework** anchor: **MAP 4.1** (third-
  party components, training data, and other elements of the AI
  system are documented) and **MEASURE 2.11** (fairness and bias
  are documented across the lifecycle — the snapshot pin is what
  lets a retrospective subpopulation check run against the exact
  bytes the model saw). See
  <https://www.nist.gov/itl/ai-risk-management-framework>.

The memo names which MAP sub-item the chosen snapshot pin satisfies,
so an auditor tracing a training-run manifest back to its input
bytes reads one URL.

## 2. Implementation — worked answer

### 2.1 Project layout

```
exercise-02/
├── README.md
├── requirements.lock
├── Makefile
├── table_spec.yaml                       # the training table's canonical spec
├── recipes/
│   ├── delta_table.yaml                  # chosen format's config, OR
│   └── iceberg_table.yaml                # chosen format's config
├── code/
│   ├── common.py                         # loaders, catalog bootstrap
│   ├── create_table.py
│   ├── append.py
│   ├── time_travel.py
│   └── compact.py
├── outputs/
│   ├── log.jsonl                         # one row per operation
│   └── snapshots.md                      # human-readable snapshot ledger
├── comparison.md                         # the decision memo
└── tests/
    ├── test_snapshot_pin.py              # reader cannot drift to "latest"
    ├── test_retention_bound.py           # retention does not void live pins
    └── test_schema_evolution.py          # forward and backward compat
```

### 2.2 `table_spec.yaml` — the single source of truth

Every design decision in `comparison.md` points back to a field in
this file. Reviewers attack the spec first.

```yaml
# table_spec.yaml
table:
  name: training_examples_v1
  owner: data-engineering@
  description: |
    Per-example rows for the pretraining mix. One row per
    (example_id, revision). Readers pin snapshot_id in the
    training-run manifest; see §"Snapshot pin convention" in
    comparison.md.

schema:
  columns:
    - { name: example_id,      type: string,    nullable: false }
    - { name: revision,        type: int,       nullable: false }
    - { name: text,            type: string,    nullable: false }
    - { name: source_bucket,   type: string,    nullable: false }
    - { name: source_license,  type: string,    nullable: false }
    - { name: token_count,     type: int,       nullable: false }
    - { name: language,        type: string,    nullable: false }
    - { name: ingest_ts,       type: timestamp, nullable: false }
  primary_key: [example_id, revision]

partitioning:
  # Partition by ingest date so time-travel reads can skip entire
  # partitions when the query is scoped to a date range.
  - { column: ingest_ts, transform: day }

sort_order:
  # Hint to the writer; both Delta and Iceberg support per-file sort.
  - example_id

retention:
  # Policy for the rejected format is written out in comparison.md
  # as the "would-have-looked-like" stub.
  snapshot_min_age_before_expiration_days: 180
  snapshot_min_count_retained:            30
  # Rationale: the longest training run that may pin a snapshot is
  # 180 days; retention before 180 days would void a live pin.

read_patterns:
  - { name: training_run_full_scan, frequency: daily,  snapshot_pin: required }
  - { name: evaluation_subpop_scan, frequency: weekly, snapshot_pin: required }
  - { name: data_qa_ad_hoc,         frequency: adhoc,  snapshot_pin: optional }

update_patterns:
  - { name: hourly_ingest,          frequency: hourly, op: append }
  - { name: nightly_dedup_compact,  frequency: nightly, op: compact }

consumers:
  - { team: pretraining,    pin_style: snapshot_id }
  - { team: evaluation,     pin_style: snapshot_id }
  - { team: analytics,      pin_style: latest }      # read-only, reportable
```

Why each field matters at review:

- **`primary_key` is declared.** Neither Delta nor Iceberg enforces
  PK natively in the pinned versions; the declaration is what the
  merge / upsert pipelines validate against, and what the compaction
  dedupe uses.
- **`retention.snapshot_min_age_before_expiration_days` is set from
  the longest training run that may hold a pin.** A retention policy
  shorter than a live pin is a correctness bug, not a tuning choice.
  The retention test enforces it.
- **`read_patterns` names which readers require a snapshot pin.**
  Training-run readers require a pin; analytics may read `latest`.
  The pin test greps the training code for `.option("versionAsOf",
  ...)` (Delta) or `.option("snapshot-id", ...)` (Iceberg).
- **`consumers.pin_style` is a per-team contract.** A team reading
  `latest` cannot block a snapshot expiration; a team pinning
  snapshot ids can.

### 2.3 `recipes/delta_table.yaml` — Delta Lake path

If Delta is chosen, this is the pinned config.

```yaml
# recipes/delta_table.yaml
delta:
  format_version: 3                          # as of Delta Lake 3.x; pin exact
  reader_version: 3
  writer_version: 7
  table_path: s3://my-bucket/training_examples_v1/

properties:
  delta.columnMapping.mode:                name
  delta.enableChangeDataFeed:              false
  delta.logRetentionDuration:              "interval 365 days"
  delta.deletedFileRetentionDuration:      "interval 180 days"
  delta.minReaderVersion:                  "3"
  delta.minWriterVersion:                  "7"

catalog:
  # Unity Catalog, Hive Metastore, or AWS Glue — declare which. The
  # catalog is the reader's entry point for snapshot resolution.
  type: unity
  table_fqn: main.training.training_examples_v1

snapshot_pin_convention:
  # The reader pins versionAsOf, not timestampAsOf. Timestamp pins
  # resolve differently across time zones and clock skew; version
  # pins are integer and byte-stable.
  pin_field: versionAsOf
  recorded_as: snapshot_id                 # the training-run manifest field

compaction:
  # OPTIMIZE compacts small files; VACUUM removes old files beyond
  # the retention window. Run OPTIMIZE nightly; run VACUUM only
  # after confirming no live pin references the removed file set.
  optimize:
    schedule: nightly
    z_order_by: [example_id]
  vacuum:
    schedule: weekly
    retention_hours: 4320                  # = 180 days, == retention policy
    # Running VACUUM with a retention shorter than 180 days voids
    # training-run pins. tests/test_retention_bound.py enforces.
```

Design notes defensible at review:

- **`delta.logRetentionDuration` and `deletedFileRetentionDuration`
  are the two knobs that govern snapshot survival.** Log retention
  must be ≥ the longest live pin; deleted-file retention must be
  ≥ the longest live pin. Shorter values void pins silently.
- **`columnMapping.mode = name` enables non-destructive column
  renames and drops.** Without it, a column rename rewrites files
  and breaks the backward-compat invariant the schema test checks.
- **Timestamp-based pins are a trap.** `timestampAsOf` resolves to
  the most-recent-commit ≤ the timestamp — which drifts as the
  table history is rewritten. Pin `versionAsOf`.

### 2.4 `recipes/iceberg_table.yaml` — Apache Iceberg path

If Iceberg is chosen, this is the pinned config.

```yaml
# recipes/iceberg_table.yaml
iceberg:
  format_version: 2                          # v2 for row-level deletes
  table_identifier: main.training.training_examples_v1
  catalog: rest                              # or glue, nessie, hive
  catalog_uri: https://iceberg-catalog.example.com/

properties:
  write.format.default:                    parquet
  write.parquet.compression-codec:         zstd
  write.distribution-mode:                 hash
  write.target-file-size-bytes:            536870912           # 512 MiB
  format-version:                          "2"

  history.expire.min-snapshots-to-keep:    30
  history.expire.max-snapshot-age-ms:      15552000000        # 180 days
  # Rationale: match table_spec.retention. An expire call with
  # shorter values voids training-run pins.

snapshot_pin_convention:
  # Readers pin snapshot-id, not as-of-timestamp. Branch pins are
  # also supported (see Iceberg branching); for training-run
  # reproducibility, snapshot-id is the primitive.
  pin_field: snapshot-id
  recorded_as: snapshot_id

branches:
  # Iceberg supports named branches (and tags). "audit" is a long-
  # lived branch that lags main by one compaction cycle, reserved
  # for reviewer reads during an incident.
  - name: audit
    retention_days: 180
  - name: main
    retention_days: 365

compaction:
  rewrite_data_files:
    schedule: nightly
    target_file_size_bytes: 536870912
  expire_snapshots:
    schedule: weekly
    older_than: 15552000000                # 180 days, matches retention
```

Design notes defensible at review:

- **`format-version: 2` is required for row-level deletes.** v1
  cannot do MERGE or DELETE without a full file rewrite; the
  nightly dedup compaction depends on v2.
- **`write.target-file-size-bytes = 512 MiB` is the compaction
  target.** Smaller targets waste S3 list calls; larger targets
  hurt query parallelism. 512 MiB is the Iceberg docs' default
  for most workloads; override only on evidence.
- **Iceberg branches are first-class.** An `audit` branch that lags
  main by one compaction cycle is a reviewable artifact; readers
  who need a stable long-lived view can pin the branch.

### 2.5 The four canonical operations

Every operation writes one row to `outputs/log.jsonl`:

```json
{
  "op": "append",
  "started_at": "...",
  "ended_at": "...",
  "snapshot_id_before": "<id>",
  "snapshot_id_after":  "<id>",
  "rows_delta":         17421,
  "bytes_delta":        134217728,
  "wall_clock_s":       4.2,
  "notes":              ""
}
```

1. **Create.** `code/create_table.py` creates the table from the
   spec. For Delta: `DeltaTable.create(spark).tableName(...)`. For
   Iceberg: `catalog.create_table(identifier, schema, partition
   spec, properties)`. Records the first `snapshot_id`.
2. **Append.** `code/append.py` writes one batch of rows. The
   snapshot id advances; readers pinned to the previous snapshot
   continue to see the previous bytes.
3. **Time-travel read.** `code/time_travel.py` reads at the
   initial-create snapshot id and asserts row count and content
   hash match the pre-append state. Proves the pin.
4. **Compact / retain.** `code/compact.py` runs the format's
   compaction (OPTIMIZE for Delta, `rewrite_data_files` for
   Iceberg) and the retention (VACUUM for Delta, `expire_snapshots`
   for Iceberg) with the retention bound declared in the recipe.
   The retention bound must not void the pinned snapshot id; the
   retention test enforces.

Design notes defensible at review:

- **Append is an append-only operation.** The merge / upsert
  story lives in a later exercise; here, we isolate append so the
  snapshot advancement story is clear.
- **Time-travel reads a snapshot, not a timestamp.** The test
  reads by `versionAsOf` / `snapshot-id` and content-hashes the
  resulting rows.
- **Compaction is a rewrite, not an append.** It mints a new
  snapshot id; the data content is logically identical. Readers
  pinned to the pre-compaction snapshot still read the pre-
  compaction files until retention expires them.

### 2.6 `comparison.md` — the decision memo

One page. Required sections (reviewer-ordered):

1. **Summary.** The table name, the chosen format, the first
   snapshot id minted, the pin convention (Delta `versionAsOf`
   or Iceberg `snapshot-id`).
2. **Axes matrix.**

   | Axis                           | Delta Lake                                            | Iceberg                                            |
   |--------------------------------|-------------------------------------------------------|----------------------------------------------------|
   | Format version                 | Delta Lake 3.x, reader/writer versions pinned         | Iceberg table format v2 (row-level deletes)         |
   | Snapshot pin primitive         | `versionAsOf` (monotonic int) or `timestampAsOf`      | `snapshot-id` (int64) or `as-of-timestamp`          |
   | Branching                      | Shallow clones (branch-like); no first-class branches | First-class branches and tags                       |
   | Catalog story                  | Unity Catalog, HMS, Glue, file-system path            | REST catalog, Glue, Nessie, HMS                     |
   | Row-level deletes              | Yes (Delete, Merge)                                   | Yes (v2 positional / equality deletes)              |
   | Compaction tool                | OPTIMIZE, OPTIMIZE ZORDER BY                          | `rewrite_data_files`, `rewrite_manifests`           |
   | Retention knob                 | `logRetentionDuration`, `deletedFileRetentionDuration`| `history.expire.max-snapshot-age-ms`, `min-snapshots-to-keep` |
   | Engine coverage                | Spark, Flink, Trino, DuckDB (via `delta-rs`)          | Spark, Flink, Trino, Snowflake, BigQuery, DuckDB    |
   | Change data feed              | CDF (`enableChangeDataFeed`)                           | Incremental scan via snapshot diff                  |

3. **Rejected-format stub.** Three paragraphs describing what the
   rejected format's recipe would have looked like, including
   the knobs that would have governed snapshot survival. This is
   the honest comparison; it is **not** a dismissal.
4. **Snapshot pin convention.** One sentence per consumer: what
   field each team pins, where the pin is recorded, and the
   expected cadence of pin refresh.
5. **Retention justification.** Why 180 days (or the exercise-
   specific number) matches the longest live pin. A table
   plot would help; the number itself has to be defensible.
6. **Known gaps.** Each format's known weak spot in the context
   of *this* table. (Delta's Unity-specific features for small
   teams, Iceberg catalog-choice sprawl for multi-engine
   consumers.)
7. **Recommendation.** One sentence. "Adopt Iceberg for
   `training_examples_v1` on the strength of first-class branches
   and REST-catalog engine coverage; retain the option to migrate
   to Delta if Unity Catalog becomes the organisation's primary
   governance layer."

Any claim that cannot be verified against the chosen format's own
docs is called out inline as a placeholder; the same policy blocks
auto-merge.

## 3. Validation steps

1. **`table_spec.yaml` validates.** `python -c "import yaml;
   yaml.safe_load(open('table_spec.yaml'))"` exits 0; a lightweight
   JSON Schema check confirms the required fields are present.
2. **Recipe retention ≥ spec retention.** The recipe's retention
   knob is ≥ `table_spec.retention.snapshot_min_age_before_expiration_days`.
   `tests/test_retention_bound.py` enforces.
3. **Create writes a snapshot id.** `jq -r '. | select(.op=="create")
   | .snapshot_id_after' outputs/log.jsonl` returns a non-empty
   string.
4. **Append advances the snapshot id.** For the append row,
   `snapshot_id_after != snapshot_id_before`; `rows_delta` is
   positive; `bytes_delta` is positive.
5. **Time-travel reads the pre-append state.** `time_travel.py`
   reads at the initial create snapshot id and asserts the row
   count matches the pre-append count (0 or whatever create-time
   count is).
6. **Compaction advances the snapshot id without changing row
   count.** The compact row's `rows_delta` is zero; the
   `snapshot_id_after` is new.
7. **Retention does not void the time-travel pin.** After the
   compact + retention run, `time_travel.py` re-reads at the
   initial snapshot id and still succeeds. If retention is
   mis-configured, this read fails; the test catches it.
8. **Schema evolution is backward-compatible.** `test_schema_evolution.py`
   adds a nullable column via the format's documented API and
   asserts the old-snapshot read still parses.
9. **`comparison.md` has one row per axis for both formats.** A
   pre-publish check greps for the nine required axes.
10. **Governance anchors cited by identifier.** `comparison.md`
    references ML06:2023, AML.T0010 / AML.T0020, and NIST AI RMF
    MAP 4.1 / MEASURE 2.11.

## 4. Rubric or review checklist

Score each row 0–2 (0 = missing, 1 = present but shallow, 2 =
defensible with evidence). Pass threshold: ≥ 22/28 with zero zeros
on critical rows.

| #  | Dimension                                                                                                       | Critical? |
|----|-----------------------------------------------------------------------------------------------------------------|-----------|
| 1  | `table_spec.yaml` declares schema, primary key, partitioning, retention, read patterns, and consumer pin styles | Yes       |
| 2  | Chosen recipe pins format version, catalog, snapshot-pin convention, and retention/compaction cadence           | Yes       |
| 3  | Retention knob in the recipe is ≥ `table_spec.retention.snapshot_min_age_before_expiration_days`                | Yes       |
| 4  | All four canonical operations (create / append / time-travel / compact) each write a row to `log.jsonl`         | Yes       |
| 5  | `snapshot_id_before` and `snapshot_id_after` are present and non-null on every log row                          | Yes       |
| 6  | Time-travel read at the initial snapshot returns the pre-append row count and content                           | Yes       |
| 7  | Post-compaction time-travel read at the initial snapshot still succeeds (retention did not void the pin)        | Yes       |
| 8  | Schema evolution test adds a nullable column and the old-snapshot read still parses                            | Yes       |
| 9  | Pin convention is `versionAsOf` (Delta) or `snapshot-id` (Iceberg), not a timestamp                            | Yes       |
| 10 | `comparison.md` axis matrix covers the nine required axes with the correct per-format values                   | Yes       |
| 11 | Rejected-format stub describes the knobs that would have governed snapshot survival                            | No        |
| 12 | Governance anchors cited: OWASP ML Top 10 ML06, MITRE ATLAS AML.T0010 / AML.T0020, NIST AI RMF MAP 4.1 / MEASURE 2.11 | Yes |
| 13 | Format version + engine version pinned in `requirements.lock`                                                  | Yes       |
| 14 | Unverifiable claims flagged with `<!-- needs-research: ... -->`                                                 | Yes       |

## 5. Common mistakes

- **Pinning timestamps instead of snapshot ids.** `timestampAsOf`
  and `as-of-timestamp` resolve to the most-recent-commit ≤ the
  timestamp — which drifts as the history is rewritten by compact
  and retention. Pin the integer id.
- **Retention shorter than the longest live pin.** `VACUUM` or
  `expire_snapshots` with an aggressive window silently voids
  training-run pins. The retention test is the backstop.
- **Reading `latest` from a training job.** The job compiles today
  and reads something different tomorrow. Training-run readers
  must pin a snapshot id; analytics may read `latest`.
- **Treating OPTIMIZE / rewrite_data_files as a logical append.**
  Compaction rewrites files and advances the snapshot id without
  changing rows. A downstream pipeline that treats every new
  snapshot as new data double-counts.
- **Enabling CDC/CDF without declaring a consumer.** Change Data
  Feed in Delta or incremental scan in Iceberg is useful for
  downstream pipelines — but every byte written to the change log
  is a byte to pay for. Declare the consumer or leave it off.
- **Storing the pin in the training job's commit history only.**
  A pin that lives only in the job's source control is not
  recoverable from the published model card. The pin must be in
  the training-run manifest (model-card or MLflow run).
- **Skipping column mapping (Delta) / column IDs (Iceberg).**
  Renaming a column without column mapping rewrites files and
  breaks backward-compat reads. Both formats require an opt-in to
  enable.
- **Mixing snapshot pin styles across consumers.** Half the teams
  pinning snapshot ids and half pinning timestamps makes the
  retention policy incoherent. Pick one; enforce with CI.
- **Running Iceberg without naming a catalog.** `table_identifier`
  without a `catalog` is ambiguous — the identifier resolves
  against the default catalog, which may be the wrong one. Name
  the catalog in the recipe.
- **Writing the "would-have-looked-like" stub as a dismissal.**
  The rejected format has strengths; the stub is a fair
  description of what its recipe would have looked like, not an
  argument against it.

## 6. References

- **OWASP Machine Learning Security Top 10 — ML06:2023 AI Supply
  Chain Attacks:**
  <https://owasp.org/www-project-machine-learning-security-top-10/>.
  Append-to-table without a pin story is a supply-chain substitution
  vector; the snapshot id is the defender's leverage.
- **MITRE ATLAS — matrix root:** <https://atlas.mitre.org/>.
  **AML.T0010 ML Supply Chain Compromise** and **AML.T0020 Poison
  Training Data** are the attacker-facing techniques whose
  operational signal is an unpinned append.
- **NIST AI Risk Management Framework:**
  <https://www.nist.gov/itl/ai-risk-management-framework>. **MAP
  4.1** anchors documentation of training-data components; **MEASURE
  2.11** anchors fairness-and-bias measurement across the lifecycle
  — which a snapshot pin lets a retrospective subpopulation check
  run against.
- **Delta Lake documentation:** <https://docs.delta.io/latest/index.html>.
  The public reference for the Delta transaction log, `versionAsOf`,
  OPTIMIZE / ZORDER BY, and VACUUM semantics. The protocol spec at
  <https://github.com/delta-io/delta/blob/master/PROTOCOL.md> is
  the authoritative source for reader/writer version requirements.
- **Apache Iceberg documentation:** <https://iceberg.apache.org/docs/latest/>.
  The public reference for the Iceberg table spec v2, snapshots,
  branches and tags, `rewrite_data_files`, and `expire_snapshots`.
  The spec at <https://iceberg.apache.org/spec/> is authoritative
  for format-version features.
- **Local anchors:**
  - Exercise 01 (DVC / lakeFS / Pachyderm — the dataset-versioning
    system chosen there holds the raw shards before they are
    materialised into this table).
  - Exercise 03 (OpenLineage event emission — the snapshot id this
    exercise mints becomes a `dataset` facet in that exercise's
    events).
  - Exercise 04 (Sigstore / SLSA attestations for dataset snapshots
    — the snapshot id is the manifest body that gets signed).
  - Exercise 05 (Croissant and FAIR metadata — the snapshot id
    is the `version` field of the published metadata record).
