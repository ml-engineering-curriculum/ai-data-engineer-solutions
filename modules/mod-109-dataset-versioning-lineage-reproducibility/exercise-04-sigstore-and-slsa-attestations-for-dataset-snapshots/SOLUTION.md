# Exercise 04 — Sigstore and SLSA Attestations for Dataset Snapshots (Solution)

## 1. Solution overview

This is an **implementation** exercise. The learner signs one
dataset snapshot with Sigstore and publishes a SLSA Provenance
attestation that records how the snapshot was produced. The
snapshot here is the output of Exercise 01's chosen dataset-
versioning system or Exercise 02's chosen table format; the
exercise is agnostic to which so long as the snapshot is identified
by a content-addressable id (SHA-256 digest, lakeFS commit id,
Delta `versionAsOf`, Iceberg snapshot id, etc.).

Two artifacts are produced per snapshot:

- A **Sigstore signature bundle** over the snapshot's manifest.
  Produced with `cosign sign-blob --bundle` using keyless OIDC
  identity (or `cosign sign-blob --key` for a managed key); the
  bundle contains the signature, the certificate from the
  Sigstore transparency log (Rekor), and the SignedEntryTimestamp.
- A **SLSA Provenance attestation** wrapped in an in-toto Statement
  and signed with cosign. Follows the SLSA Provenance v1.0 schema;
  describes the builder (the ingest pipeline), the build metadata
  (invocation parameters, source repository), and the list of
  `subject` digests being attested to.

Deliverables:

- `manifest/snapshot.manifest.yaml` — the canonical manifest of the
  dataset snapshot: name, version id, per-file SHA-256, row count,
  column schema, source pointer. The thing that gets signed.
- `provenance/slsa.provenance.json` — the SLSA Provenance v1.0
  predicate wrapped in an in-toto Statement. References the
  manifest's subjects (per-file digests).
- `signatures/snapshot.manifest.yaml.sigstore.json` — the Sigstore
  bundle file produced by `cosign sign-blob --bundle`.
- `signatures/slsa.provenance.intoto.jsonl` — the signed in-toto
  attestation produced by `cosign attest-blob --predicate ...
  --type slsaprovenance1`.
- `code/build_manifest.py` — walks the snapshot tree and emits
  the manifest.
- `code/build_provenance.py` — emits the SLSA Provenance JSON
  from the pipeline's known inputs.
- `code/verify.py` — end-to-end verifier: checks the Sigstore
  bundle, recovers the Rekor entry, validates the SLSA Provenance
  against the schema, and confirms the subject digests match the
  on-disk files.
- `README.md` — "how to sign, how to verify" with the exact
  `cosign` invocations and the expected outputs.
- `tests/` — pytest cases that fail on the common regressions in §5.

Governance framing. Signatures and SLSA Provenance are the
**integrity and supply-chain** control surface. Without them, a
training-run manifest's reference to a snapshot id is only as
strong as the registry that resolves the id.

- **OWASP Machine Learning Security Top 10** anchor: **ML06:2023
  AI Supply Chain Attacks**. Signing the snapshot manifest and
  publishing provenance is the primary defender control against
  substitution anywhere on the path from producer to trainer. See
  <https://owasp.org/www-project-machine-learning-security-top-10/>.
- **MITRE ATLAS** anchors: **AML.T0010 ML Supply Chain Compromise**,
  **AML.T0019 Publish Poisoned Datasets**. SLSA Provenance records
  the builder identity and invocation parameters, which is what a
  defender needs to tell a legitimate publisher from a poisoned
  one. See <https://atlas.mitre.org/>.
- **NIST AI Risk Management Framework** anchors: **MAP 4.1**
  (components of the AI system are documented) and **GOVERN 1.2**
  (accountability structures). The signed manifest and its
  provenance are the MAP 4.1 artifacts that an auditor consumes.
  See <https://www.nist.gov/itl/ai-risk-management-framework>.

## 2. Implementation — worked answer

### 2.1 Project layout

```
exercise-04/
├── README.md
├── requirements.lock
├── Makefile
├── snapshot/                              # the data being signed
│   ├── train-00000.parquet
│   ├── train-00001.parquet
│   └── ...
├── manifest/
│   ├── snapshot.manifest.yaml             # canonical manifest
│   └── snapshot.manifest.yaml.sha256      # sidecar, for quick checks
├── provenance/
│   └── slsa.provenance.json               # in-toto Statement + SLSA predicate
├── signatures/
│   ├── snapshot.manifest.yaml.sigstore.json   # cosign sign-blob bundle
│   └── slsa.provenance.intoto.jsonl           # cosign attest-blob output
├── code/
│   ├── build_manifest.py
│   ├── build_provenance.py
│   └── verify.py
├── keys/
│   └── cosign.pub                         # public key, for keyed mode
└── tests/
    ├── test_manifest_round_trip.py        # modified file fails verify
    ├── test_provenance_schema.py          # predicate validates against SLSA v1.0
    └── test_rekor_inclusion.py            # bundle contains a Rekor entry (keyless)
```

### 2.2 `manifest/snapshot.manifest.yaml`

The manifest is small, canonical, and the only thing that is
directly signed. Every per-file digest it lists is one of the
`subject` entries in the SLSA Provenance Statement.

```yaml
# manifest/snapshot.manifest.yaml
# One manifest per dataset snapshot. Sorted keys, LF line endings,
# trailing newline — the byte-for-byte content is what the Sigstore
# signature is computed over.
schema_version: 1

dataset:
  name:    training_examples_v1
  # The upstream version identifier (Exercise 01's commit id,
  # Exercise 02's snapshot id, or a Git SHA). The manifest records
  # it verbatim so a reviewer can trace back to the source of truth.
  version: "iceberg:snapshot-id:4327853432765543"
  source_uri: s3://my-bucket/training_examples_v1/
  row_count:  173_421_902
  column_schema:
    - { name: example_id,      type: string }
    - { name: revision,        type: int }
    - { name: text,            type: string }
    - { name: source_bucket,   type: string }
    - { name: source_license,  type: string }
    - { name: token_count,     type: int }
    - { name: language,        type: string }
    - { name: ingest_ts,       type: timestamp }

files:
  - { path: train-00000.parquet, sha256: <64-hex>, size_bytes: 536870912, row_count: 1200000 }
  - { path: train-00001.parquet, sha256: <64-hex>, size_bytes: 536870911, row_count: 1198742 }
  # ... one entry per file in the snapshot ...

# Optional pointer to the pipeline run that produced the snapshot;
# matches the OpenLineage run id from Exercise 03.
produced_by:
  pipeline:        ingest.training_examples_v1
  pipeline_version: https://github.com/<org>/<repo>/pipelines/ingest@v1.4.0
  run_id:          "<uuid-from-Exercise-03>"
```

Hygiene rules:

- `build_manifest.py` normalises key order and line endings
  deterministically; two calls on the same tree produce byte-
  identical manifests. A non-deterministic emit is a signature
  reproducibility bug.
- `snapshot.manifest.yaml.sha256` is a plain sidecar for quick
  checks; the authoritative integrity statement is the Sigstore
  bundle, not the sidecar.

### 2.3 `code/build_manifest.py`

```python
# code/build_manifest.py
# Walk snapshot/, compute per-file SHA-256, emit a canonical YAML.
from __future__ import annotations

import argparse
import hashlib
import io
from pathlib import Path

import pyarrow.parquet as pq
import yaml


def _sha256(path: Path, chunk: int = 1 << 20) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(chunk), b""):
            h.update(block)
    return h.hexdigest()


def _file_entry(path: Path, root: Path) -> dict:
    tbl = pq.read_table(path)
    return {
        "path":       str(path.relative_to(root)),
        "sha256":     _sha256(path),
        "size_bytes": path.stat().st_size,
        "row_count":  tbl.num_rows,
    }


def _canonical_dump(obj: dict) -> str:
    # sort_keys ensures byte-stable output; default_flow_style=False keeps
    # the YAML readable.
    buf = io.StringIO()
    yaml.safe_dump(obj, buf, sort_keys=True, default_flow_style=False,
                   allow_unicode=True)
    out = buf.getvalue()
    if not out.endswith("\n"):
        out += "\n"
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root",     required=True, type=Path,
                    help="Snapshot root directory")
    ap.add_argument("--name",     required=True, type=str)
    ap.add_argument("--version",  required=True, type=str)
    ap.add_argument("--source-uri", required=True, type=str)
    ap.add_argument("--run-id",   required=True, type=str)
    ap.add_argument("--pipeline", required=True, type=str)
    ap.add_argument("--pipeline-version", required=True, type=str)
    ap.add_argument("--out",      required=True, type=Path)
    args = ap.parse_args()

    files = sorted(args.root.rglob("*.parquet"))
    file_entries = [_file_entry(p, args.root) for p in files]
    total_rows = sum(e["row_count"] for e in file_entries)

    manifest = {
        "schema_version": 1,
        "dataset": {
            "name":          args.name,
            "version":       args.version,
            "source_uri":    args.source_uri,
            "row_count":     total_rows,
            "column_schema": _schema_from_first(files[0]),
        },
        "files": file_entries,
        "produced_by": {
            "pipeline":          args.pipeline,
            "pipeline_version":  args.pipeline_version,
            "run_id":            args.run_id,
        },
    }
    args.out.write_text(_canonical_dump(manifest))


def _schema_from_first(p: Path) -> list[dict]:
    schema = pq.read_schema(p)
    return [
        {"name": f.name, "type": str(f.type)}
        for f in schema
    ]


if __name__ == "__main__":
    main()
```

Design notes defensible at review:

- **Determinism is the invariant.** `sort_keys=True`, explicit
  trailing newline, LF line endings. Two builds against the same
  tree produce byte-identical manifests; the signature is
  reproducible.
- **Per-file SHA-256 is the subject-level digest.** It is the
  primitive the SLSA Provenance Statement references, and the
  one the verifier checks against on-disk files.

### 2.4 `provenance/slsa.provenance.json`

The SLSA Provenance v1.0 predicate wrapped in an in-toto v1
Statement. The Statement's `subject` list is the per-file digests
from the manifest; the `predicate` describes the builder.

```json
{
  "_type": "https://in-toto.io/Statement/v1",
  "subject": [
    {
      "name": "train-00000.parquet",
      "digest": { "sha256": "<64-hex>" }
    },
    {
      "name": "train-00001.parquet",
      "digest": { "sha256": "<64-hex>" }
    }
  ],
  "predicateType": "https://slsa.dev/provenance/v1",
  "predicate": {
    "buildDefinition": {
      "buildType": "https://slsa.dev/pipeline-ingest/v1",
      "externalParameters": {
        "sourceRepoUri":    "https://github.com/<org>/<repo>",
        "sourceRepoDigest": "git+sha1:<40-hex>",
        "pipelineConfig":   "recipes/lineage.yaml",
        "upstreamVersion":  "iceberg:snapshot-id:4327853432765543"
      },
      "internalParameters": {
        "runtime":     "python-3.11",
        "entrypoint":  "code/pipeline.py"
      },
      "resolvedDependencies": [
        {
          "uri":    "pkg:pypi/pyarrow@15.0.0",
          "digest": { "sha256": "<64-hex>" }
        },
        {
          "uri":    "pkg:pypi/openlineage-python@1.17.0",
          "digest": { "sha256": "<64-hex>" }
        }
      ]
    },
    "runDetails": {
      "builder": {
        "id":      "https://github.com/<org>/<repo>/.github/workflows/ingest.yaml@refs/tags/v1.4.0",
        "version": { "cicd": "github-actions-v4" }
      },
      "metadata": {
        "invocationId":  "<github-actions-run-id>",
        "startedOn":     "2026-04-01T03:00:00Z",
        "finishedOn":    "2026-04-01T03:14:22Z"
      },
      "byproducts": [
        {
          "name":   "openlineage-run",
          "uri":    "openlineage://prod.data-eng/ingest.training_examples_v1/runs/<run-id>"
        }
      ]
    }
  }
}
```

Design notes defensible at review:

- **`predicateType` is the SLSA Provenance v1.0 URI.** A
  Provenance v0.2 URI refers to the older schema; readers that
  check the `predicateType` must know which schema to apply.
- **`builder.id` is a stable, resolvable URI.** A hosted builder
  (GitHub Actions, GitLab, Buildkite) is identified by its
  workflow URL plus a ref; a bare builder name fails the
  SLSA requirements for Build level L2+.
- **`resolvedDependencies` includes the package digests.** This is
  what distinguishes "the pipeline said it used pyarrow" from
  "the pipeline resolved to a specific pyarrow wheel"; the
  second is what reproducibility actually requires.
- **`byproducts` links back to the OpenLineage run id.** One hop
  from provenance to the full lineage graph.

### 2.5 Signing and verifying with cosign

Keyless (recommended) signing path:

```bash
# Sign the manifest. Keyless — uses the signer's OIDC identity
# (GitHub Actions, Google Workload Identity, etc.) and publishes a
# certificate to Fulcio with an inclusion proof in Rekor.
cosign sign-blob \
  --bundle signatures/snapshot.manifest.yaml.sigstore.json \
  manifest/snapshot.manifest.yaml

# Sign the SLSA Provenance attestation. The --type flag tells cosign
# which predicateType to embed; cosign wraps the predicate in a
# DSSE envelope.
cosign attest-blob \
  --predicate provenance/slsa.provenance.json \
  --type slsaprovenance1 \
  --bundle signatures/slsa.provenance.intoto.jsonl \
  manifest/snapshot.manifest.yaml
```

Verification (keyless):

```bash
cosign verify-blob \
  --bundle signatures/snapshot.manifest.yaml.sigstore.json \
  --certificate-identity "<signer OIDC identity>" \
  --certificate-oidc-issuer "<issuer URL>" \
  manifest/snapshot.manifest.yaml

cosign verify-blob-attestation \
  --bundle signatures/slsa.provenance.intoto.jsonl \
  --certificate-identity "<signer OIDC identity>" \
  --certificate-oidc-issuer "<issuer URL>" \
  --type slsaprovenance1 \
  manifest/snapshot.manifest.yaml
```

Design notes defensible at review:

- **Keyless signing is the default.** Fulcio issues a short-lived
  certificate bound to the signer's OIDC identity, Rekor records
  an inclusion proof, and the bundle is self-describing. Keyed
  signing (`--key`) is the fallback when OIDC is not available;
  it shifts the key-management problem back to the operator.
- **Verification without `--certificate-identity` and
  `--certificate-oidc-issuer` is incomplete.** cosign will
  cryptographically check the signature but will not check *who
  signed it*; an attacker who can obtain any Fulcio certificate
  can produce a valid-looking bundle without that pin.
- **The attestation is a DSSE envelope.** cosign wraps the in-toto
  Statement in a Dead Simple Signing Envelope so signature
  verification and payload parsing are decoupled; the verifier
  extracts the Statement from the envelope and validates the
  Statement body against the SLSA schema.

### 2.6 `code/verify.py` — end-to-end verifier

Shells out to cosign for the cryptographic checks, parses the
emitted JSON, validates the predicate against the SLSA schema,
and re-hashes the on-disk files against the Statement's subjects.

```python
# code/verify.py
from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path

import jsonschema
import yaml


def _sha256(path: Path, chunk: int = 1 << 20) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for b in iter(lambda: f.read(chunk), b""):
            h.update(b)
    return h.hexdigest()


def _cosign_verify_blob(bundle: Path, payload: Path, identity: str, issuer: str) -> None:
    subprocess.run([
        "cosign", "verify-blob",
        "--bundle", str(bundle),
        "--certificate-identity", identity,
        "--certificate-oidc-issuer", issuer,
        str(payload),
    ], check=True)


def _cosign_verify_attestation(bundle: Path, payload: Path, identity: str, issuer: str,
                               predicate_type: str) -> dict:
    out = subprocess.run([
        "cosign", "verify-blob-attestation",
        "--bundle", str(bundle),
        "--certificate-identity", identity,
        "--certificate-oidc-issuer", issuer,
        "--type", predicate_type,
        str(payload),
        "--output", "json",
    ], capture_output=True, text=True, check=True)
    return json.loads(out.stdout)


def _validate_slsa_v1(predicate: dict, schema_path: Path) -> None:
    schema = json.loads(schema_path.read_text())
    jsonschema.validate(instance=predicate, schema=schema)


def _check_subjects(statement: dict, root: Path) -> None:
    for s in statement.get("subject", []):
        path = root / s["name"]
        actual = _sha256(path)
        expected = s["digest"]["sha256"]
        if actual != expected:
            sys.exit(f"subject digest mismatch for {s['name']}: "
                     f"expected {expected}, on-disk {actual}")


def _check_manifest_matches_subjects(manifest: dict, statement: dict) -> None:
    mf_digests = {f["path"]: f["sha256"] for f in manifest["files"]}
    sub_digests = {s["name"]: s["digest"]["sha256"] for s in statement["subject"]}
    missing = set(mf_digests) - set(sub_digests)
    if missing:
        sys.exit(f"manifest files not covered by provenance subjects: "
                 f"{sorted(missing)}")
    extra = set(sub_digests) - set(mf_digests)
    if extra:
        sys.exit(f"provenance subjects not covered by manifest: "
                 f"{sorted(extra)}")
    for path, digest in mf_digests.items():
        if sub_digests[path] != digest:
            sys.exit(f"digest mismatch between manifest and provenance "
                     f"for {path}: manifest={digest}, provenance={sub_digests[path]}")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--manifest",     required=True, type=Path)
    ap.add_argument("--manifest-bundle", required=True, type=Path)
    ap.add_argument("--provenance-bundle", required=True, type=Path)
    ap.add_argument("--snapshot-root", required=True, type=Path)
    ap.add_argument("--schema",       required=True, type=Path,
                    help="Local path to the SLSA Provenance v1.0 JSON Schema")
    ap.add_argument("--identity",     required=True, type=str)
    ap.add_argument("--issuer",       required=True, type=str)
    args = ap.parse_args()

    _cosign_verify_blob(args.manifest_bundle, args.manifest,
                        args.identity, args.issuer)
    attestation = _cosign_verify_attestation(
        args.provenance_bundle, args.manifest,
        args.identity, args.issuer,
        "slsaprovenance1",
    )
    statement = attestation  # cosign returns the Statement body
    _validate_slsa_v1(statement["predicate"], args.schema)

    manifest = yaml.safe_load(args.manifest.read_text())
    _check_manifest_matches_subjects(manifest, statement)
    _check_subjects(statement, args.snapshot_root)

    print("OK — manifest signature verified; provenance verified; "
          "subject digests match on-disk files.")


if __name__ == "__main__":
    main()
```

Design notes defensible at review:

- **Three independent checks, in order.** Signature → provenance
  schema → subject-digest equivalence. Any single failure fails
  the overall verify; the order fails loud and fast.
- **Manifest-vs-provenance digest cross-check.** The manifest
  lists files with digests; the Statement lists subjects with
  digests. They must agree. A manifest-only signature with a
  disagreeing provenance is a silent bypass surface.
- **No `--insecure-ignore-tlog` flag.** The default verification
  path requires a Rekor inclusion proof; disabling it defeats the
  transparency property that makes Sigstore useful.

## 3. Validation steps

1. **Manifest determinism.** `code/build_manifest.py` run twice
   against the same snapshot produces byte-identical YAML.
   `sha256sum` of the two runs returns the same digest.
2. **Manifest signature verifies.** `cosign verify-blob --bundle ...
   --certificate-identity ... --certificate-oidc-issuer ...`
   exits 0 for the manifest.
3. **Attestation verifies.** `cosign verify-blob-attestation`
   with the same identity and issuer exits 0 and returns the
   in-toto Statement body.
4. **Predicate validates against SLSA v1.0 schema.** `jsonschema`
   validation against the official schema at
   <https://slsa.dev/provenance/v1> succeeds.
5. **Subject digests match on-disk files.** `code/verify.py`
   re-hashes every file under `snapshot/` and asserts the digest
   matches the Statement's `subject[*].digest.sha256`.
6. **Manifest-provenance cross-check holds.** Every file in the
   manifest is in the Statement's subjects (and vice versa) with
   matching digests.
7. **Rekor entry exists.** For keyless signing, the bundle includes
   a Rekor SET (SignedEntryTimestamp); `tests/test_rekor_inclusion.py`
   parses the bundle and asserts the SET field is non-empty.
8. **Modified file fails verify.** `tests/test_manifest_round_trip.py`
   mutates one byte of one file and asserts `verify.py` fails
   with the subject-digest mismatch message.
9. **Governance anchors cited.** `README.md` references
   ML06:2023, AML.T0010 / AML.T0019, and NIST AI RMF MAP 4.1 /
   GOVERN 1.2 by identifier.

## 4. Rubric or review checklist

Score each row 0–2 (0 = missing, 1 = present but shallow, 2 =
defensible with evidence). Pass threshold: ≥ 22/28 with zero zeros
on critical rows.

| #  | Dimension                                                                                                           | Critical? |
|----|---------------------------------------------------------------------------------------------------------------------|-----------|
| 1  | `manifest/snapshot.manifest.yaml` is deterministic (sorted keys, LF, trailing newline)                              | Yes       |
| 2  | Per-file SHA-256 digests in the manifest match the on-disk files                                                    | Yes       |
| 3  | Sigstore bundle produced via `cosign sign-blob --bundle` and verifies with identity + issuer pins                   | Yes       |
| 4  | SLSA Provenance Statement wraps a `predicateType = slsa.dev/provenance/v1` predicate                                | Yes       |
| 5  | `predicate.buildDefinition` names `buildType`, `externalParameters`, and `resolvedDependencies` with digests        | Yes       |
| 6  | `predicate.runDetails.builder.id` is a resolvable URI (workflow URL + ref), not a bare name                         | Yes       |
| 7  | Attestation is signed with `cosign attest-blob --type slsaprovenance1`                                              | Yes       |
| 8  | Statement's subject list matches the manifest's files on both names and digests                                     | Yes       |
| 9  | Verification uses `--certificate-identity` and `--certificate-oidc-issuer` (keyless) or `--key` (keyed) — never neither | Yes   |
| 10 | Rekor inclusion proof present on the bundle (keyless) OR the keyed path documents key rotation policy               | Yes       |
| 11 | `code/verify.py` re-hashes on-disk files and fails on mismatch                                                      | Yes       |
| 12 | Governance anchors cited: OWASP ML Top 10 ML06, MITRE ATLAS AML.T0010 / AML.T0019, NIST AI RMF MAP 4.1 / GOVERN 1.2 | Yes       |
| 13 | `cosign` version pinned in `requirements.lock` (or Makefile) with a documented upgrade policy                       | Yes       |
| 14 | README names the OIDC issuer and identity the signing pipeline uses                                                 | Yes       |

## 5. Common mistakes

- **Signing the directory of files, not the manifest.** cosign can
  sign one blob at a time. Sign a canonical manifest that lists the
  files with digests; let the Statement's subjects be the per-file
  identifiers.
- **Verifying without `--certificate-identity`.** cosign will happily
  verify a valid signature from *any* Fulcio certificate. The
  identity pin is what makes the verification mean "signed by the
  person we expected".
- **Using Provenance v0.2 URI with a v1.0 predicate (or vice versa).**
  The predicate shape differs between the two versions; a reader
  that validates against the wrong schema either rejects a valid
  predicate or silently accepts an invalid one.
- **Omitting `resolvedDependencies`.** A Provenance that names the
  pipeline but not the library digests is non-reproducible; the
  pipeline could have resolved to a different pyarrow version
  tomorrow and the same Provenance would still verify.
- **Hand-writing the manifest instead of generating it.** Hand
  writing drifts; the digest check fails on the first unrelated
  file edit. Generate it from the tree.
- **Using `--insecure-ignore-tlog`.** The flag exists for air-gapped
  environments; using it in a connected environment defeats the
  transparency guarantee.
- **Not persisting the Rekor SET.** For keyless signing, the SET
  inside the bundle is what proves the signature is logged. A
  bundle produced with `--rekor-url=<disabled>` has no SET and
  cannot be verified against the public log.
- **Signing with a bare key without rotation.** `cosign sign-blob
  --key` with a static, long-lived private key is operationally
  worse than keyless; rotation is manual, the key is a durable
  secret, and there is no transparency log.
- **Omitting the OpenLineage run id from `byproducts`.** The
  byproducts field is the one that links a Provenance Statement
  to the lineage graph. One hop from signature to lineage is the
  whole point.
- **Confusing in-toto Attestation with in-toto Statement.** cosign's
  `attest-blob` output is a DSSE envelope wrapping the Statement.
  The Statement carries `_type`, `subject`, `predicateType`,
  `predicate`; the envelope carries signatures and the payload is
  the Statement. Verifier code must extract the Statement before
  validating.

## 6. References

- **OWASP Machine Learning Security Top 10 — ML06:2023 AI Supply
  Chain Attacks:**
  <https://owasp.org/www-project-machine-learning-security-top-10/>.
  Signed manifests and SLSA Provenance are the primary defender
  controls against substitution on the dataset path.
- **MITRE ATLAS — matrix root:** <https://atlas.mitre.org/>.
  **AML.T0010 ML Supply Chain Compromise** and **AML.T0019 Publish
  Poisoned Datasets** are the attacker-facing techniques whose
  defender-side artifacts are the signed manifest and SLSA
  Provenance.
- **NIST AI Risk Management Framework:**
  <https://www.nist.gov/itl/ai-risk-management-framework>. **MAP
  4.1** anchors documentation of training-data components; **GOVERN
  1.2** anchors accountability structures. The signed Provenance is
  the MAP 4.1 artifact tied to an accountable signer identity.
- **Sigstore project:** <https://www.sigstore.dev/> and
  <https://docs.sigstore.dev/>. The public reference for Fulcio
  (OIDC-backed CA), Rekor (transparency log), and cosign (CLI).
- **cosign CLI:** <https://github.com/sigstore/cosign>. The
  `sign-blob`, `verify-blob`, `attest-blob`, and
  `verify-blob-attestation` commands, their flags, and the DSSE
  envelope format.
- **SLSA framework:** <https://slsa.dev/>. The levels, the build
  requirements, and the Provenance predicate schema (v1.0 at
  <https://slsa.dev/provenance/v1>).
- **in-toto Attestation Framework:** <https://in-toto.io/> and
  <https://github.com/in-toto/attestation>. The Statement shape
  used as the SLSA Provenance envelope payload; the `subject` and
  `predicateType` fields are defined there.
- **Local anchors:**
  - Exercise 01 (DVC / lakeFS / Pachyderm — the dataset version
    the manifest references is the version id minted by the
    dataset-versioning system chosen there).
  - Exercise 02 (Delta / Iceberg — the snapshot id in the
    manifest's `dataset.version` field is the pin minted there).
  - Exercise 03 (OpenLineage — the `byproducts.openlineage-run`
    URI in the SLSA Provenance references the run id emitted
    there).
  - Exercise 05 (Croissant and FAIR — the Croissant file's
    `license` and `distribution` records reference the signed
    manifest).
