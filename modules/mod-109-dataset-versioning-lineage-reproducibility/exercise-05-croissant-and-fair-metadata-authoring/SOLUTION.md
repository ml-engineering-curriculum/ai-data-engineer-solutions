# Exercise 05 — Croissant and FAIR Metadata Authoring (Solution)

## 1. Solution overview

This is an **implementation + design** exercise. The learner authors
a Croissant metadata file for one dataset — again, the same slice
that Exercises 01–04 have been pinning, signing, and emitting
lineage events for — and shows how each FAIR principle (Findable,
Accessible, Interoperable, Reusable) is satisfied by a specific
field in that file. The output is a published, validated,
machine-readable metadata record plus a short memo mapping each
FAIR principle to the field that satisfies it.

Croissant is the ML Commons specification for describing ML
datasets: a JSON-LD vocabulary layered on top of `schema.org`
`Dataset`, extended with ML-specific concepts (record sets, fields,
splits). The specification is maintained by ML Commons; validators
and tooling are published alongside it.

Deliverables:

- `metadata/croissant.json` — the Croissant metadata record.
  Describes the dataset's identity, license, distribution,
  record sets, fields, and (where applicable) splits.
- `metadata/fair_mapping.md` — one row per FAIR principle, pointing
  at the Croissant field that satisfies it with a one-sentence
  justification.
- `code/validate_croissant.py` — runs the ML Commons Croissant
  validator against `metadata/croissant.json` and emits a human-
  readable report.
- `code/load_with_croissant.py` — demonstrates loading the dataset
  through the `mlcroissant` Python library so a reviewer sees the
  metadata is *useful*, not just well-formed.
- `README.md` — "how to validate, how to publish" with the exact
  commands.
- `tests/` — pytest cases that fail on the common regressions in §5.

Governance framing. Croissant metadata is the **publication and
reusability** control surface. A well-formed Croissant file makes
the dataset discoverable by metadata-aware tooling (search,
compliance audit, training-platform ingestion) without
hand-reading a README.

- **OWASP Machine Learning Security Top 10** anchor: **ML06:2023
  AI Supply Chain Attacks**. A Croissant file signed via Exercise
  04 is the auditable envelope a downstream consumer verifies
  before trusting the dataset. See
  <https://owasp.org/www-project-machine-learning-security-top-10/>.
- **MITRE ATLAS** anchor: **AML.T0019 Publish Poisoned Datasets**.
  Published metadata that misrepresents a dataset (license, record
  set, source) is the attacker's camouflage; Croissant's
  machine-readable surface makes the misrepresentation detectable
  by tooling. See <https://atlas.mitre.org/>.
- **NIST AI Risk Management Framework** anchors: **MAP 4.1**
  (components of the AI system are documented) and **GOVERN 1.4**
  (processes for transparency and traceability). The Croissant
  file is the MAP 4.1 artifact a downstream training program
  ingests; the FAIR mapping is the GOVERN 1.4 instrument. See
  <https://www.nist.gov/itl/ai-risk-management-framework>.

## 2. Implementation — worked answer

### 2.1 Project layout

```
exercise-05/
├── README.md
├── requirements.lock
├── Makefile
├── metadata/
│   ├── croissant.json                    # the Croissant record
│   └── fair_mapping.md                   # FAIR-to-field crosswalk
├── code/
│   ├── validate_croissant.py
│   └── load_with_croissant.py
├── outputs/
│   └── validation_report.md
└── tests/
    ├── test_validator_passes.py
    ├── test_fair_mapping_complete.py
    └── test_license_present.py
```

### 2.2 `metadata/croissant.json`

The record below follows the Croissant specification. It describes
the training-example dataset the previous exercises have been
pinning. Replace placeholder digests and URLs with the real values
from Exercise 04's manifest.

```json
{
  "@context": {
    "@language": "en",
    "@vocab":    "https://schema.org/",
    "citeAs":    "cr:citeAs",
    "column":    "cr:column",
    "conformsTo":"dct:conformsTo",
    "cr":        "http://mlcommons.org/croissant/",
    "data":      { "@id": "cr:data", "@type": "@json" },
    "dataType":  { "@id": "cr:dataType", "@type": "@vocab" },
    "dct":       "http://purl.org/dc/terms/",
    "examples":  { "@id": "cr:examples", "@type": "@json" },
    "extract":   "cr:extract",
    "field":     "cr:field",
    "fileProperty": "cr:fileProperty",
    "fileObject":   "cr:fileObject",
    "fileSet":      "cr:fileSet",
    "format":    "cr:format",
    "includes":  "cr:includes",
    "isLiveDataset": "cr:isLiveDataset",
    "jsonPath":  "cr:jsonPath",
    "key":       "cr:key",
    "md5":       "cr:md5",
    "parentField":  "cr:parentField",
    "path":      "cr:path",
    "recordSet": "cr:recordSet",
    "references":"cr:references",
    "regex":     "cr:regex",
    "repeated":  "cr:repeated",
    "replace":   "cr:replace",
    "sc":        "https://schema.org/",
    "separator": "cr:separator",
    "source":    "cr:source",
    "subField":  "cr:subField",
    "transform": "cr:transform"
  },
  "@type": "sc:Dataset",
  "conformsTo": "http://mlcommons.org/croissant/1.0",
  "name": "training_examples_v1",
  "description": "Per-example rows for the pretraining mix. One row per (example_id, revision).",
  "url": "https://datasets.example.com/training_examples_v1",
  "identifier": [
    "doi:10.0000/training-examples-v1",
    "iceberg:snapshot-id:4327853432765543"
  ],
  "version": "1.0.0",
  "datePublished": "2026-04-01",
  "creator": {
    "@type": "sc:Organization",
    "name":  "Example Org — Data Engineering",
    "url":   "https://example.com/data-engineering"
  },
  "publisher": {
    "@type": "sc:Organization",
    "name":  "Example Org",
    "url":   "https://example.com"
  },
  "license": "https://creativecommons.org/licenses/by/4.0/",
  "citeAs": "@misc{training_examples_v1_2026, title={training_examples_v1}, author={Example Org}, year={2026}}",
  "keywords": ["language", "pretraining", "english"],
  "isLiveDataset": false,

  "distribution": [
    {
      "@type": "cr:FileObject",
      "@id": "manifest",
      "name": "snapshot.manifest.yaml",
      "description": "Signed snapshot manifest; see Exercise 04 for the signing procedure.",
      "contentUrl": "https://datasets.example.com/training_examples_v1/snapshot.manifest.yaml",
      "encodingFormat": "application/x-yaml",
      "sha256": "<64-hex-digest>"
    },
    {
      "@type": "cr:FileSet",
      "@id": "parquet-shards",
      "name": "parquet-shards",
      "description": "Parquet shards. See the signed manifest for per-file digests.",
      "containedIn": { "@id": "manifest" },
      "encodingFormat": "application/x-parquet",
      "includes": "train-*.parquet"
    }
  ],

  "recordSet": [
    {
      "@type": "cr:RecordSet",
      "@id": "examples",
      "name": "examples",
      "description": "One row per (example_id, revision).",
      "key": { "@id": "examples/example_id" },
      "field": [
        {
          "@type": "cr:Field",
          "@id": "examples/example_id",
          "name": "example_id",
          "description": "Stable identifier for the example across revisions.",
          "dataType": "sc:Text",
          "source": {
            "fileSet": { "@id": "parquet-shards" },
            "extract": { "column": "example_id" }
          }
        },
        {
          "@type": "cr:Field",
          "@id": "examples/revision",
          "name": "revision",
          "description": "Monotonic revision id for this example.",
          "dataType": "sc:Integer",
          "source": {
            "fileSet": { "@id": "parquet-shards" },
            "extract": { "column": "revision" }
          }
        },
        {
          "@type": "cr:Field",
          "@id": "examples/text",
          "name": "text",
          "description": "The example text.",
          "dataType": "sc:Text",
          "source": {
            "fileSet": { "@id": "parquet-shards" },
            "extract": { "column": "text" }
          }
        },
        {
          "@type": "cr:Field",
          "@id": "examples/source_bucket",
          "name": "source_bucket",
          "description": "Upstream corpus the example was drawn from.",
          "dataType": "sc:Text",
          "source": {
            "fileSet": { "@id": "parquet-shards" },
            "extract": { "column": "source_bucket" }
          }
        },
        {
          "@type": "cr:Field",
          "@id": "examples/source_license",
          "name": "source_license",
          "description": "License of the upstream corpus. SPDX identifier or URL.",
          "dataType": "sc:Text",
          "source": {
            "fileSet": { "@id": "parquet-shards" },
            "extract": { "column": "source_license" }
          }
        },
        {
          "@type": "cr:Field",
          "@id": "examples/token_count",
          "name": "token_count",
          "description": "Approximate token count under the tokenizer named in this dataset's documentation.",
          "dataType": "sc:Integer",
          "source": {
            "fileSet": { "@id": "parquet-shards" },
            "extract": { "column": "token_count" }
          }
        },
        {
          "@type": "cr:Field",
          "@id": "examples/language",
          "name": "language",
          "description": "ISO 639-1 language code.",
          "dataType": "sc:Text",
          "source": {
            "fileSet": { "@id": "parquet-shards" },
            "extract": { "column": "language" }
          }
        },
        {
          "@type": "cr:Field",
          "@id": "examples/ingest_ts",
          "name": "ingest_ts",
          "description": "UTC timestamp at which the example was ingested.",
          "dataType": "sc:DateTime",
          "source": {
            "fileSet": { "@id": "parquet-shards" },
            "extract": { "column": "ingest_ts" }
          }
        }
      ]
    }
  ]
}
```

Why each knob matters at review:

- **`@context` is the Croissant vocabulary.** Copy the block from the
  specification repo; do not hand-roll it. A missing or renamed
  key in `@context` is the single most common Croissant bug.
- **`conformsTo` pins the Croissant version.** Readers can route
  to the right validator by this URI.
- **`identifier` is multi-valued.** A DOI for citation plus the
  internal snapshot id (Exercise 02's pin). Multi-valued identifier
  is the Croissant-sanctioned way to carry both.
- **`distribution` names the signed manifest as a `cr:FileObject`.**
  The `sha256` field pins its byte content; the parquet shards'
  `cr:FileSet` is `containedIn` the manifest. This is the hook
  between Croissant and Exercise 04.
- **`recordSet.field.source.extract.column` maps a Croissant field
  to a Parquet column.** Tools that load the dataset through
  Croissant use this map to select columns without reading the
  schema from the files themselves.
- **`license` is a URL, not a bare SPDX string.** Downstream tools
  (search, compliance audit) resolve license URLs; a bare SPDX
  string like `CC-BY-4.0` needs an additional resolver step.

### 2.3 `metadata/fair_mapping.md`

```markdown
# FAIR Principles Crosswalk for `training_examples_v1`

| FAIR principle | Croissant field(s) that satisfy it                                                  | Justification                                                                                              |
|----------------|-------------------------------------------------------------------------------------|------------------------------------------------------------------------------------------------------------|
| **F1** — unique persistent identifier    | `identifier` (DOI + snapshot id)                             | Both a globally-resolvable DOI and the internal content-addressed snapshot id                              |
| **F2** — rich metadata                   | `description`, `keywords`, `creator`, `publisher`, `recordSet.field.description` | Record-set fields each carry their own descriptions, not just the dataset-level blob                       |
| **F3** — metadata references the identifier | `identifier` referenced by `distribution.contentUrl` (via resolver) | The DOI resolves to the dataset landing page that hosts the Croissant file; the snapshot id resolves inside the catalog |
| **F4** — registered in a searchable resource | `datePublished` and `publisher` enable discovery indices | A Croissant-aware crawler (e.g. ML Commons' catalog) indexes on these fields                                |
| **A1** — retrievable by identifier via standard protocol | `distribution[*].contentUrl` served over HTTPS | HTTP(S) is the "standard protocol"; the URL is the resolver                                                 |
| **A1.1** — protocol is open, free, universally implementable | HTTPS                                           | HTTPS is open, free, standardised                                                                           |
| **A1.2** — protocol allows authentication and authorisation where needed | HTTPS + bearer / SigV4 / OIDC where required | Private slices gate `contentUrl` behind the standard auth protocols              |
| **A2** — metadata remains accessible even when data is no longer available | `conformsTo`, `datePublished`, `license` persist independently of the data | The Croissant JSON is small and can be mirrored separately                   |
| **I1** — formal, accessible, shared, broadly applicable language | JSON-LD + `@context` + `schema.org` + Croissant       | JSON-LD + schema.org is the published lingua franca; Croissant extends it                                   |
| **I2** — vocabularies that follow FAIR principles themselves | `@context` references `schema.org`, `dct:`, `cr:`         | All three vocabularies have persistent URIs and are publicly resolvable                                     |
| **I3** — qualified references to other metadata | `distribution[*].containedIn`, `recordSet.field.references` | Cross-references use JSON-LD `@id` resolution                                                        |
| **R1** — richly described with a plurality of accurate and relevant attributes | `recordSet.field.description` and `dataType` on every field | Every column has a type and a description                                                      |
| **R1.1** — released with a clear and accessible data usage license | `license` (URL)                                     | License URL resolves to the full license text                                                                    |
| **R1.2** — associated with detailed provenance                 | `citeAs`, `creator`, `publisher`, plus the signed SLSA Provenance from Exercise 04 | Croissant carries citation / author; SLSA Provenance carries the build-side provenance                |
| **R1.3** — meets domain-relevant community standards | `conformsTo: http://mlcommons.org/croissant/1.0`                      | Croissant is the ML-dataset community standard                                                              |
```

Why the crosswalk matters at review:

- **FAIR is a system-level property.** A single field can satisfy
  multiple principles; two FAIR principles can be satisfied by
  different fields. The crosswalk makes the mapping explicit
  rather than leaving reviewers to inspect the record.
- **R1.2 ties to Exercise 04.** The SLSA Provenance Statement is
  the detailed-provenance half of R1.2 that Croissant does not
  natively carry; the FAIR mapping is where this is spelled out.

### 2.4 `code/validate_croissant.py`

```python
# code/validate_croissant.py
# Runs the ML Commons Croissant validator and emits a readable report.
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from mlcroissant import Dataset


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--jsonld", required=True, type=Path)
    ap.add_argument("--report", required=True, type=Path)
    args = ap.parse_args()

    # The library's canonical validation entry point. Instantiating
    # Dataset(jsonld=...) runs schema validation; errors raise and
    # successful loads expose `metadata.issues` with the non-fatal
    # findings the checker surfaces.
    ds = Dataset(jsonld=str(args.jsonld))
    issues = ds.metadata.issues

    lines = ["# Croissant validation report", ""]
    lines.append(f"- JSON-LD file:  `{args.jsonld}`")
    lines.append(f"- Dataset name: `{ds.metadata.name}`")
    lines.append(f"- Conforms to:  `{ds.metadata.conforms_to}`")
    lines.append("")
    if issues.errors:
        lines.append("## Errors")
        for e in issues.errors:
            lines.append(f"- {e}")
    else:
        lines.append("## Errors — none")
    lines.append("")
    if issues.warnings:
        lines.append("## Warnings")
        for w in issues.warnings:
            lines.append(f"- {w}")
    else:
        lines.append("## Warnings — none")
    args.report.write_text("\n".join(lines) + "\n")

    if issues.errors:
        sys.exit(1)


if __name__ == "__main__":
    main()
```

Design notes defensible at review:

- **`mlcroissant.Dataset` is the ML Commons reference validator.**
  Use it, do not hand-roll a schema check. The library is the
  authoritative implementation and ships with the reference
  JSON Schema.
- **Warnings are not errors.** The report distinguishes them so a
  reviewer can decide whether a warning blocks publication. The
  CI gate fails only on errors; warnings go to an accept-list.

### 2.5 `code/load_with_croissant.py`

```python
# code/load_with_croissant.py
# Loads the dataset through the Croissant record and prints a few rows
# from each record set. The point is to prove the metadata is useful,
# not merely well-formed.
from __future__ import annotations

import argparse
from pathlib import Path

from mlcroissant import Dataset


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--jsonld", required=True, type=Path)
    ap.add_argument("--record-set", default="examples", type=str)
    ap.add_argument("--limit", default=5, type=int)
    args = ap.parse_args()

    ds = Dataset(jsonld=str(args.jsonld))
    record_set = ds.records(record_set=args.record_set)

    for i, record in enumerate(record_set):
        if i >= args.limit:
            break
        print(record)


if __name__ == "__main__":
    main()
```

Design notes defensible at review:

- **The library loads the record set by `@id`.** The field map
  declared in `croissant.json` is what the library uses to extract
  columns from the Parquet shards; a reviewer sees the metadata
  doing the work, not a hand-written loader.
- **`records()` is the public iteration API.** Reading `.records()`
  is how downstream consumers (Hugging Face Datasets, TFDS) are
  expected to integrate; proving it works locally is the
  interoperability claim.

## 3. Validation steps

1. **Croissant validator passes with zero errors.**
   `python code/validate_croissant.py --jsonld metadata/croissant.json
   --report outputs/validation_report.md` exits 0. The report lists
   warnings separately from errors; warnings are allowed, errors are
   not. `tests/test_validator_passes.py` codifies this.
2. **`conformsTo` is pinned.** `jq -r '.conformsTo' metadata/croissant.json`
   returns a Croissant URI of the form
   `http://mlcommons.org/croissant/<version>`.
3. **License is a URL, not a bare SPDX string.** `jq -r '.license'
   metadata/croissant.json` returns a URL; `tests/test_license_present.py`
   enforces.
4. **Every field has a description and a dataType.** `jq
   '.recordSet[0].field[] | select(.description == null or
   .dataType == null)' metadata/croissant.json` is empty.
5. **File-level sha256 matches Exercise 04's manifest.** The
   `distribution[?@id==manifest].sha256` value equals the signed
   manifest's digest on disk.
6. **Load demo works.** `python code/load_with_croissant.py
   --jsonld metadata/croissant.json --record-set examples --limit 5`
   prints five records from the Parquet shards.
7. **FAIR mapping covers all 15 principles.**
   `tests/test_fair_mapping_complete.py` parses
   `metadata/fair_mapping.md` and asserts one row per principle
   (F1, F2, F3, F4, A1, A1.1, A1.2, A2, I1, I2, I3, R1, R1.1,
   R1.2, R1.3).
8. **Governance anchors cited.** `README.md` references
   ML06:2023, AML.T0019, and NIST AI RMF MAP 4.1 / GOVERN 1.4
   by identifier.

## 4. Rubric or review checklist

Score each row 0–2 (0 = missing, 1 = present but shallow, 2 =
defensible with evidence). Pass threshold: ≥ 22/28 with zero zeros
on critical rows.

| #  | Dimension                                                                                                       | Critical? |
|----|-----------------------------------------------------------------------------------------------------------------|-----------|
| 1  | `metadata/croissant.json` includes `@context`, `@type: sc:Dataset`, `conformsTo`, `name`, `description`, `license`, `version` | Yes |
| 2  | `identifier` is multi-valued: DOI (or equivalent persistent id) plus internal snapshot id                       | Yes       |
| 3  | `license` is a URL to the license text, not a bare SPDX identifier                                              | Yes       |
| 4  | `distribution` includes a `cr:FileObject` for the signed manifest with `sha256`                                 | Yes       |
| 5  | `distribution` includes a `cr:FileSet` for the data files with `includes` glob and `encodingFormat`             | Yes       |
| 6  | `recordSet` declares at least one record set with `key` and `field` list                                        | Yes       |
| 7  | Every field has a `description`, a `dataType`, and a `source.extract.column` mapping                            | Yes       |
| 8  | ML Commons Croissant validator (`mlcroissant.Dataset(jsonld=...)`) passes with zero errors                      | Yes       |
| 9  | `mlcroissant` library loads the record set and iterates without error                                            | Yes       |
| 10 | `fair_mapping.md` covers all 15 FAIR principle sub-items (F1-F4, A1-A2, I1-I3, R1-R1.3)                          | Yes       |
| 11 | R1.2 explicitly links to Exercise 04's SLSA Provenance as the detailed-provenance artifact                      | Yes       |
| 12 | Governance anchors cited: OWASP ML Top 10 ML06, MITRE ATLAS AML.T0019, NIST AI RMF MAP 4.1 / GOVERN 1.4         | Yes       |
| 13 | `mlcroissant` version pinned in `requirements.lock`                                                              | Yes       |
| 14 | Tests cover validator-passes, fair-mapping-complete, license-present                                            | Yes       |

## 5. Common mistakes

- **Hand-rolling the `@context`.** The vocabulary is non-trivial
  and subtle; copying the published block from the specification
  repo is the only safe path. A missing `cr:` namespace is the
  single most common bug.
- **Shipping `license` as a bare SPDX string.** `"CC-BY-4.0"` is
  parseable by humans but not by license-resolver tooling; use
  the Creative Commons URL.
- **Omitting `conformsTo`.** Without it, the validator cannot
  route to the right schema version and may silently accept
  invalid records.
- **Hand-writing field descriptions as "foo column".** The whole
  point of FAIR R1 is the plurality of accurate descriptions; a
  reviewer rejects boilerplate descriptions on sight.
- **Confusing `cr:FileObject` and `cr:FileSet`.** `FileObject` is
  one file; `FileSet` is a glob over many. Parquet shards go in
  a `FileSet`; the signed manifest is a `FileObject`.
- **Omitting `source.extract.column`.** Without the column map,
  the `mlcroissant` loader cannot materialise the record set.
  The load demo in §2.5 is the test that catches this.
- **Referencing a `FileSet` that is not `containedIn` anything.**
  The `FileSet` can stand alone, but if the parquet shards are
  logically bundled by the signed manifest, say so with
  `containedIn`. This is the FAIR I3 "qualified reference"
  surface.
- **Skipping the FAIR crosswalk.** A Croissant file without a
  crosswalk is "formally valid" and "not demonstrably FAIR". The
  crosswalk is what makes the FAIR claim auditable.
- **Burying the snapshot id.** The internal snapshot id (Exercise
  02's pin) belongs in `identifier` as a second value, not in a
  free-text `description`. Downstream tooling reads structured
  identifiers; prose is invisible to it.
- **Claiming R1.2 (provenance) without the SLSA Provenance link.**
  Croissant does not natively carry build-side provenance; R1.2
  requires linking to Exercise 04's attestation, and the
  crosswalk must say so.

## 6. References

- **OWASP Machine Learning Security Top 10 — ML06:2023 AI Supply
  Chain Attacks:**
  <https://owasp.org/www-project-machine-learning-security-top-10/>.
  Croissant metadata is the auditable envelope a downstream
  consumer parses before trusting a dataset.
- **MITRE ATLAS — matrix root:** <https://atlas.mitre.org/>.
  **AML.T0019 Publish Poisoned Datasets** is the attacker-facing
  technique whose detection surface is the machine-readable
  metadata record.
- **NIST AI Risk Management Framework:**
  <https://www.nist.gov/itl/ai-risk-management-framework>. **MAP
  4.1** anchors documentation of training-data components;
  **GOVERN 1.4** anchors processes for transparency and
  traceability. The Croissant file is the MAP 4.1 artifact a
  training program ingests; the FAIR crosswalk is the GOVERN 1.4
  instrument.
- **ML Commons Croissant specification:**
  <https://docs.mlcommons.org/croissant/>. The public reference for
  the vocabulary, the JSON-LD `@context` block, and the record-set
  and field schema.
- **Croissant repository:**
  <https://github.com/mlcommons/croissant>. The authoritative
  source for the JSON Schema, the `mlcroissant` Python library,
  validator CLI, and current version under `conformsTo`.
- **FAIR Principles (GO FAIR):**
  <https://www.go-fair.org/fair-principles/>. The public reference
  for F1-F4, A1-A2, I1-I3, R1-R1.3 and their definitions; the
  crosswalk in `fair_mapping.md` is anchored here.
- **schema.org `Dataset`:**
  <https://schema.org/Dataset>. The base vocabulary Croissant
  extends; fields like `name`, `description`, `license`,
  `distribution`, `creator`, `publisher`, `datePublished`,
  `keywords`, and `identifier` are inherited from here.
- **Local anchors:**
  - Exercise 01 (DVC / lakeFS / Pachyderm — the dataset-versioning
    system chosen there supplies the internal snapshot id in
    `identifier`).
  - Exercise 02 (Delta / Iceberg — the training-table snapshot id
    appears as the second value in the Croissant `identifier`
    list).
  - Exercise 03 (OpenLineage — the Croissant file's `creator` and
    `publisher` match the producer URL recorded in OpenLineage
    events).
  - Exercise 04 (Sigstore / SLSA — the FAIR R1.2 (provenance)
    row in the crosswalk links to the SLSA Provenance Statement
    signed there; the Croissant file's `cr:FileObject` for the
    manifest carries the same `sha256` digest).
