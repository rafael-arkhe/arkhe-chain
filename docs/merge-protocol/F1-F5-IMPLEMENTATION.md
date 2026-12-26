# AACA read-only merge gate (F1–F5)

Status: `DRAFT` / `NOT_FROZEN` / `NOT_IMPLEMENTED_AS_PRODUCTION_CONTROL`.

This package provides four JSON Schema Draft 2020-12 contracts and a read-only
preflight evaluator. It reads four JSON documents, validates their schemas and
cross-document consistency, and writes one JSON result to stdout.

It does **not** call GitHub APIs, change refs, create or close PRs, merge, delete,
archive, deploy, execute subprocesses, or write evidence files. It is not an
authorization service. Even `ELIGIBLE_FOR_HUMAN_MERGE_DECISION` is only a
preflight result and never performs an action.

The gate checks the presence of an externally verified provenance record; it
does not re-verify Cosign/Sigstore signatures or SLSA attestations. Its output
explicitly reports `external_attestation_reverified: false`.

## Inputs

- `merge-readiness-manifest.schema.json`
- `invariant-impact-matrix.schema.json`
- `authorization-record.schema.json`
- `merge-decision-record.schema.json`

## Run

Install `jsonschema==4.26.0`, then:

```bash
python ops/merge_gate/action_gate.py \
  --manifest manifest.json \
  --impact-matrix impact-matrix.json \
  --authorization authorization.json \
  --decision decision.json
```

Exit code `2` means `BLOCKED`; exit code `0` means the documents reached a non-blocked
preflight state for the next human decision. Neither exit code is a merge operation.

## Tests

```bash
python -m unittest scripts.tests.test_aaca_merge_action_gate -v
```

The tests include schema validation and negative cases for missing/unknown
fields, mismatched SHAs, expired/revoked/wrong-scope authorization, missing or
failed evidence, unknown invariant impact, reviewer conflicts, and SHA-bound
review approval.
