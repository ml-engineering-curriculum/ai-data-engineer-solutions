# Exercise 01 — DVC vs lakeFS vs Pachyderm on One Dataset (Solution)

## 1. Solution overview

This is a **design + implementation** exercise. The learner picks a
single, realistic training-scale dataset (one that a downstream model
run will actually consume) and stands it up against all three of the
module's reference dataset-versioning systems — DVC, lakeFS, and
Pachyderm — on the same slice. The output is a reproducible comparison
packet, not an abstract "which is best" essay: each tool is pointed at
the identical bytes, exercised through the same four operations
(initial commit, mutation, branch, rollback), and the resulting
behaviour is recorded side by side.

Deliverables:

- `dataset/` — the single shared slice. Pin it by SHA-256 so the three
  tools are provably seeing the same bytes.
- `dvc/`, `lakefs/`, `pachyderm/` — one subdirectory per tool. Each
  contains its config, a `Makefile` that runs the four canonical
  operations, and a captured `log.jsonl` with timing, storage, and
  version identifiers for each operation.
- `comparison.md` — the top-level decision memo. One table per axis
  (storage model, version identifier shape, branching, lineage,
  access control, scale posture, cost). One recommendation table
  mapping the organisation's use cases (training-slice freeze,
  per-PR dataset branch, incident rollback, audit export) to a
  chosen tool with a one-sentence justification per row.
- `tests/` — pytest cases that fail on the common regressions in §5
  (hash drift between the three tools' views of the dataset,
  branch-name reuse, missing rollback metadata).

Governance framing. Dataset versioning is the **reproducibility and
provenance** control surface for any training program. Fit it into the
three frameworks before arguing about tool features:

- **OWASP Machine Learning Security Top 10** anchor: **ML06:2023 AI
  Supply Chain Attacks**. A dataset-versioning system is the first
  place an adversary can substitute poisoned content for a trusted
  revision; the pin-and-verify story the three tools support is the
  defender's leverage. See
  <https://owasp.org/www-project-machine-learning-security-top-10/>.
- **MITRE ATLAS** anchor: **AML.T0010 ML Supply Chain Compromise**
  and **AML.T0019 Publish Poisoned Datasets**. Whichever tool is
  adopted, the memo must name how a swap at the storage layer would
  be detected (content-addressed read, signed manifest, write-locked
  branch). See <https://atlas.mitre.org/>.
- **NIST AI Risk Management Framework** anchors: **MAP 4.1**
  (third-party components, training data, and other elements of the
  AI system are documented) and **GOVERN 1.2** (accountability
  structures). Dataset-versioning adoption is a MAP 4.1 instrument;
  the signed, timestamped version identifier is the artifact an
  auditor consumes. See
  <https://www.nist.gov/itl/ai-risk-management-framework>.

The memo names which MAP sub-item the tool satisfies so the audit
trail from a training-run manifest back to a frozen slice is one hop.

## 2. Implementation — worked answer

### 2.1 Project layout

```
exercise-01/
├── README.md
├── requirements.lock
├── Makefile
├── dataset/
│   ├── slice-v1/                        # the single shared slice
│   │   ├── train-00000.parquet
│   │   ├── train-00001.parquet
│   │   └── ...
│   ├── slice-v1.manifest.yaml           # row counts, column list, sha256 per file
│   └── slice-v1.sha256                  # digest over the sorted manifest
├── dvc/
│   ├── .dvc/config
│   ├── dvc.yaml
│   ├── Makefile                         # init, mutate, branch, rollback
│   └── log.jsonl
├── lakefs/
│   ├── lakectl.yaml
│   ├── Makefile
│   └── log.jsonl
├── pachyderm/
│   ├── pachctl-context.json
│   ├── pipelines/
│   │   └── passthrough.json             # repo-in → repo-out job for lineage
│   ├── Makefile
│   └── log.jsonl
├── comparison.md                        # the decision memo
└── tests/
    ├── test_shared_dataset_hash.py      # all three tools see the same bytes
    ├── test_rollback_metadata.py        # rollback leaves a reviewable event
    └── test_branch_uniqueness.py        # per-PR branches cannot collide
```

### 2.2 The shared slice — `dataset/slice-v1/`

The single most important artifact. The whole comparison is invalid if
the three tools see different bytes.

- The slice is a modestly sized training corpus (e.g. 5–50 GiB of
  parquet shards). The exact dataset is the learner's choice; what
  matters is that it is the same bytes for every tool.
- `slice-v1.manifest.yaml` lists `{path, sha256, row_count,
  size_bytes}` per shard, sorted by path.
- `slice-v1.sha256` is the SHA-256 over the canonicalised manifest
  (sorted keys, LF line endings, trailing newline). This digest is
  the stable "dataset fingerprint" the three tools' version
  identifiers are compared against.

Hygiene rules:

- `make hash-slice` regenerates the manifest and sidecar; the
  shared-dataset test fails if any tool-side reference disagrees with
  it.
- The dataset directory is read-only after commit. Mutations happen
  under each tool's working copy, never against `dataset/slice-v1`
  itself.

### 2.3 The four canonical operations

Every tool runs the same four operations in the same order. Each
operation writes one row to `log.jsonl` with `{op, started_at,
ended_at, tool_version_id_before, tool_version_id_after,
storage_bytes_delta, notes}`.

1. **Initial commit.** Point the tool at `dataset/slice-v1` and
   record the version identifier it mints (Git SHA for DVC, commit
   id for lakeFS, repo-commit for Pachyderm).
2. **Mutation.** Drop one shard and append one new shard. Record the
   new version identifier.
3. **Branch.** Create a named branch off the initial commit and
   apply a *different* mutation. Record the branch name, the new
   commit id, and whether the branch lives server-side (lakeFS,
   Pachyderm) or client-side (DVC via Git).
4. **Rollback.** Return the main view to the initial commit.
   Record how: a new commit that restores the old tree, a
   fast-forward to the old id, or a revert.

### 2.4 `dvc/` — Data Version Control

DVC versions data by writing a `.dvc` metafile next to the data
pointer; the metafile is tracked in Git and carries the data's
content hash. Storage lives in a configured remote (S3, GCS, local).
The version identifier for any DVC-tracked dataset is the **Git
commit SHA** that pinned the `.dvc` file.

```yaml
# dvc/.dvc/config (conceptual — the actual file is INI)
[core]
    remote = s3-remote
['remote "s3-remote"']
    url = s3://my-bucket/dvc-remote
```

```yaml
# dvc/dvc.yaml
stages:
  track_slice:
    cmd: dvc add ../dataset/slice-v1
    outs:
      - ../dataset/slice-v1
```

Operations cheat-sheet:

- **Initial commit.** `dvc add ../dataset/slice-v1 && git add
  ../dataset/slice-v1.dvc .gitignore && git commit -m "slice-v1"`.
  The version identifier is the resulting Git SHA.
- **Mutation.** Edit the slice, then `dvc add ../dataset/slice-v1`
  rewrites the metafile; a new Git commit captures the new pointer.
- **Branch.** `git checkout -b feature/slice-v1-alt`, mutate,
  `dvc add`, commit on the branch. DVC branching is Git branching.
- **Rollback.** `git revert` the mutation commit, then `dvc
  checkout` to materialise the old tree.

Design notes defensible at review:

- **The version identifier is the Git SHA, not the `.dvc` md5.**
  Only the commit that pinned the `.dvc` file is reproducibly
  retrievable; the inner md5 is a content-address, not a release.
- **Storage is deduplicated by content-hash in the remote.** Repeat
  shards cost zero incremental bytes, which bounds the mutation
  cost measurement in `log.jsonl`.
- **DVC's branch story is Git's branch story.** Branch isolation and
  merge semantics are exactly Git's; so are conflicts. There is no
  server-side branch model.

### 2.5 `lakefs/` — lakeFS

lakeFS sits in front of an object store and gives it Git-like
semantics server-side: repositories, branches, commits, and
atomic merges. The version identifier is the **commit id**
(a content-addressed SHA the server mints).

```yaml
# lakefs/lakectl.yaml
credentials:
  access_key_id:     <access-key>
  secret_access_key: <secret-key>
server:
  endpoint_url: http://localhost:8000
```

Operations cheat-sheet:

- **Initial commit.** `lakectl repo create lakefs://ds s3://bucket/ds`
  then `lakectl fs upload lakefs://ds/main/slice-v1 ...` and
  `lakectl commit lakefs://ds/main -m "slice-v1"`. The version
  identifier is the returned commit id.
- **Mutation.** `lakectl fs rm` one shard, `lakectl fs upload`
  another, `lakectl commit`. The commit id advances; the branch
  pointer moves atomically.
- **Branch.** `lakectl branch create lakefs://ds/feature-x
  --source main`. The branch is server-side and independent;
  readers can pin to the branch name or the commit id.
- **Rollback.** `lakectl branch revert lakefs://ds/main <bad-ref>`
  writes a new commit that undoes the change; the branch tip moves
  forward, history is preserved.

Design notes defensible at review:

- **Branches are O(1) in lakeFS.** Creating a branch does not copy
  data; it is a server-side pointer. This is why lakeFS fits the
  "per-PR dataset branch" use case cleanly.
- **The commit id is stable, server-minted, and content-addressed.**
  A reader quoting the commit id pins the exact tree without
  needing a Git repo.
- **Access control is per-branch.** A write-locked `main` is an
  acl rule in lakeFS; in DVC the equivalent is a Git branch
  protection rule in whatever host owns the repo.

### 2.6 `pachyderm/` — Pachyderm

Pachyderm is pipeline-first: repositories hold versioned inputs, and
pipelines produce versioned outputs whose lineage links back to the
inputs. The version identifier is the **repo-commit** (a content-
addressed id scoped to a repo and branch).

```json
// pachyderm/pipelines/passthrough.json
{
  "pipeline": { "name": "slice-v1-passthrough" },
  "input": { "pfs": { "repo": "slice-v1", "glob": "/*" } },
  "transform": {
    "image": "busybox:1.36",
    "cmd": ["sh", "-c", "cp -r /pfs/slice-v1/* /pfs/out/"]
  }
}
```

Operations cheat-sheet:

- **Initial commit.** `pachctl create repo slice-v1`, then
  `pachctl put file slice-v1@master:/ -r -f ../dataset/slice-v1`
  and `pachctl finish commit slice-v1@master`. The version
  identifier is the returned commit id.
- **Mutation.** `pachctl delete file ... && pachctl put file ...`
  on a new open commit; finish to publish. Any downstream
  pipeline re-runs automatically on the new input commit.
- **Branch.** `pachctl create branch slice-v1@feature-x --head
  <base-commit>`; writes against the branch produce commits on
  that branch head.
- **Rollback.** `pachctl create branch slice-v1@master --head
  <old-commit>` repoints `master` to the old commit; the audit
  record is the `ListBranch` history, not a revert commit.

Design notes defensible at review:

- **Lineage is first-class.** Every output commit has an inspectable
  provenance chain back to the input commits. For "which input slice
  produced this evaluation table?" Pachyderm answers with a single
  API call.
- **Pipelines are the unit of work.** Even the passthrough above is
  a pipeline; the point is to stand up the lineage record early.
- **The repo-commit is not a Git SHA.** Readers that quote
  Pachyderm version ids need the Pachyderm context (cluster,
  project, repo); unlike DVC or lakeFS, the id is not universally
  resolvable from text alone.

### 2.7 `comparison.md` — the decision memo

One page. Required sections (reviewer-ordered):

1. **Summary.** The dataset's `slice-v1.sha256` fingerprint, the
   three version identifiers each tool minted on the initial commit,
   total wall-clock and storage for the four operations per tool.
2. **Axis matrix.** One row per axis; one column per tool. Axes:

   | Axis                       | What to record                                                                 |
   |----------------------------|--------------------------------------------------------------------------------|
   | Storage model              | Content-addressed metafile + remote (DVC); object store + commit tree (lakeFS); PFS repo (Pachyderm) |
   | Version identifier         | Git SHA; lakeFS commit id; Pachyderm repo-commit                               |
   | Branching cost             | Git branch (client-side); server-side pointer; server-side branch              |
   | Lineage                    | Manual via Git log + `.dvc` deps; commit DAG; input-to-output provenance graph |
   | Access control             | Git host (GitHub/GitLab); per-branch policy; per-repo / per-pipeline RBAC      |
   | Scale posture              | Bound by remote throughput; bound by backing object store; cluster-sized       |
   | Operational surface        | Git + a CLI; a service + a CLI; a cluster + a CLI                              |
   | External auditability      | Git host + object store; lakeFS API; Pachyderm API                             |

3. **Per-use-case recommendation.** Map each of the organisation's
   use cases to a chosen tool:

   | Use case                                  | Recommended tool | Why                                                                                              |
   |-------------------------------------------|------------------|--------------------------------------------------------------------------------------------------|
   | Training-slice freeze for a published model | DVC              | The Git SHA is a universally resolvable pin; model-card references land in one place             |
   | Per-PR dataset branch                     | lakeFS           | O(1) branches server-side; readers can pin `main` while a reviewer explores `feature-x`          |
   | Pipeline provenance for an evaluation run | Pachyderm        | Input-to-output lineage is a first-class API; no bolt-on lineage event bus needed                |
   | Incident rollback with audit record       | lakeFS           | `revert` leaves a forward-moving commit history; a post-mortem reads the branch log              |

4. **Known gaps.** Each tool's known-weak spot in the context of
   this slice. (DVC storage read throughput at training-batch read
   rates, lakeFS cluster-side operation model, Pachyderm operational
   overhead for small teams.) These are the attack surface for the
   final recommendation.
5. **Recommendation.** One sentence. "Adopt lakeFS as the shared
   branching surface and DVC as the training-run freeze pin; defer
   Pachyderm adoption until the pipeline-provenance use case
   becomes the critical path," or the exercise-specific equivalent.

Any claim that cannot be verified against the three tools' own docs
is called out inline as a placeholder with a named owner; the same
policy blocks auto-merge.

## 3. Validation steps

1. **Shared-dataset hash matches.** `make hash-slice` regenerates
   `dataset/slice-v1.sha256`; all three tool directories' config
   references the same digest; `tests/test_shared_dataset_hash.py`
   enforces the invariant.
2. **All four operations recorded per tool.** `jq 'length'
   dvc/log.jsonl`, `lakefs/log.jsonl`, `pachyderm/log.jsonl` each
   return 4. Each row has `op ∈ {init, mutate, branch, rollback}`.
3. **Version identifiers are non-empty.** `jq '.[].tool_version_id_after'
   log.jsonl` is non-null for every operation.
4. **Rollback leaves a reviewable event.** For each tool, the
   rollback row's `tool_version_id_after` is a new identifier, not
   a reuse of the initial commit id; the tool's log shows the
   rollback as a forward event (new commit / revert / branch
   repoint).
5. **Branch isolation.** Reading the main view after the branch
   operation returns the pre-branch tree (the branch operation does
   not contaminate main). `tests/test_branch_uniqueness.py` codifies
   this.
6. **Storage deltas are recorded.** Each row has a numeric
   `storage_bytes_delta`; the mutation row is positive, the branch
   row is near-zero for lakeFS/Pachyderm and near-zero for DVC
   (no new content), the rollback row is zero or a small metadata
   delta.
7. **`comparison.md` has one row per axis and one row per use case.**
   The axis table has 8 rows; the use-case table has at least 4.
   A pre-publish check greps for the axis names and fails on an
   omission.
8. **Governance anchors cited.** `comparison.md` references
   ML06:2023, AML.T0010 / AML.T0019, and NIST AI RMF MAP 4.1 /
   GOVERN 1.2 by identifier, not just by framework name.
9. **Unverifiable claims flagged.** Any claim that cannot be verified
   from the tool's own docs is marked `<!-- needs-research: ... -->`;
   a pre-publish check counts remaining markers and warns.

## 4. Rubric or review checklist

Score each row 0–2 (0 = missing, 1 = present but shallow, 2 =
defensible with evidence). Pass threshold: ≥ 22/28 with zero zeros
on critical rows.

| #  | Dimension                                                                                                           | Critical? |
|----|---------------------------------------------------------------------------------------------------------------------|-----------|
| 1  | `dataset/slice-v1/` is pinned by `slice-v1.sha256` and all three tools' configs reference the same digest           | Yes       |
| 2  | Each tool runs all four operations (init, mutate, branch, rollback) and writes a 4-row `log.jsonl`                  | Yes       |
| 3  | Each log row records `tool_version_id_before`, `tool_version_id_after`, `storage_bytes_delta`                       | Yes       |
| 4  | DVC version identifier is the Git SHA that pinned the `.dvc` metafile, not the inner md5                            | Yes       |
| 5  | lakeFS branch is created as a server-side pointer; branch operation storage delta is near-zero                      | Yes       |
| 6  | Pachyderm initial commit publishes through `finish commit`; a passthrough pipeline is defined                       | Yes       |
| 7  | Rollback leaves a reviewable forward event on every tool (new commit / revert / branch repoint with log record)     | Yes       |
| 8  | `comparison.md` axis matrix covers the eight required axes                                                          | Yes       |
| 9  | Use-case recommendation table maps at least four use cases to a tool with a one-sentence justification              | Yes       |
| 10 | Known-gaps section lists one concrete weakness per tool                                                             | Yes       |
| 11 | Governance anchors cited: OWASP ML Top 10 ML06, MITRE ATLAS AML.T0010 / AML.T0019, NIST AI RMF MAP 4.1 / GOVERN 1.2 | Yes       |
| 12 | `requirements.lock` pins CLI versions (`dvc`, `lakectl`, `pachctl`)                                                 | Yes       |
| 13 | `tests/` covers shared-dataset-hash, rollback-metadata, branch-uniqueness                                           | Yes       |
| 14 | Unverifiable claims marked with `<!-- needs-research: ... -->` and a named owner                                    | Yes       |

## 5. Common mistakes

- **Pointing the three tools at different slices.** A "comparison"
  built on three different byte sequences is not a comparison. Hash
  the slice once; every tool reads from the same directory.
- **Reporting the `.dvc` md5 as the DVC version id.** The md5 inside
  the metafile is a content-address; only the Git commit that pinned
  the metafile is universally resolvable. Report the Git SHA.
- **Skipping the branch isolation check.** It is the single most
  common user mistake: mutating on a branch and being surprised that
  `main` moved. The test is one assertion on each tool's log.
- **Treating Pachyderm's repo-commit as portable text.** The id
  resolves only against the Pachyderm cluster that minted it; a
  training-run manifest that quotes a Pachyderm commit without
  naming the cluster is a non-reproducible pin.
- **Claiming lakeFS branches cost "nothing".** They cost near-zero
  storage, not zero operational attention; a thousand stale
  branches is still a thousand things an on-call engineer has to
  reason about.
- **Ignoring object-store egress cost.** DVC pulls through its
  remote; a training job that reads the slice twice a day moves the
  slice twice a day. The axis matrix should call this out.
- **Writing a universal recommendation.** "Use lakeFS for
  everything" fails the per-use-case justification bar. The point
  of the memo is that different use cases pick different tools.
- **Not pinning the CLI versions.** `dvc`, `lakectl`, `pachctl` all
  change CLI surface across minor versions; reproducibility of the
  *comparison* depends on pinning the tools, not just the dataset.
- **Running Pachyderm without a pipeline.** The point of standing up
  Pachyderm is the lineage story; a `put file` into a repo without
  any pipeline is not exercising the control the comparison is
  supposed to evaluate.
- **Hand-written storage deltas.** Every `storage_bytes_delta` must
  come from the tool's own metrics or a `du` on the backing path;
  guessing the number defeats the comparison.

## 6. References

- **OWASP Machine Learning Security Top 10 — ML06:2023 AI Supply
  Chain Attacks:**
  <https://owasp.org/www-project-machine-learning-security-top-10/>.
  The governance anchor for substitution attacks against a dataset's
  storage layer; the three tools' version identifiers are the
  defender's leverage.
- **MITRE ATLAS — matrix root:** <https://atlas.mitre.org/>.
  **AML.T0010 ML Supply Chain Compromise** and **AML.T0019 Publish
  Poisoned Datasets** are the attacker-facing anchors for a swap at
  the storage layer. Cite the matrix root and name the technique
  identifier in the memo.
- **NIST AI Risk Management Framework:**
  <https://www.nist.gov/itl/ai-risk-management-framework>. **MAP
  4.1** anchors documentation of training-data components; **GOVERN
  1.2** anchors accountability structures. The signed, timestamped
  version identifier the chosen tool mints is the MAP 4.1 artifact.
- **DVC documentation:** <https://dvc.org/doc>. The public reference
  for `dvc add`, remotes, and the `.dvc` metafile format. The
  version-identifier claim (Git SHA, not inner md5) is grounded in
  the "versioning data and models" and "get started" pages.
- **lakeFS documentation:** <https://docs.lakefs.io/>. The public
  reference for repositories, branches, commits, and the revert
  operation. The O(1) branch claim is documented in the
  "architecture / zero-copy branching" page.
- **Pachyderm documentation:** <https://docs.pachyderm.com/>. The
  public reference for repos, commits, branches, and pipeline
  provenance. The input-to-output provenance claim is documented
  in the "data lineage" page.
- **Local anchors:**
  - Exercise 03 (OpenLineage event emission — the version identifier
    chosen here becomes a dataset version facet in that exercise's
    events).
  - Exercise 04 (Sigstore / SLSA attestations for dataset snapshots
    — the chosen tool's commit id is what the attestation signs
    over).
  - Exercise 05 (Croissant and FAIR metadata — the chosen version
    identifier appears as the `version` field of the published
    metadata).
