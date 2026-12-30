# SWI-SDR v0.3.0 — Structural Diagnosis and Recovery Engine

SWI-SDR inspects a target before and after a workflow, compares structural
snapshots, inventories static assumptions, estimates structural inertia, checks
metadata completeness for ingested policy/law/standard references, and proposes
a human-reviewed repair pathway.

## Safety boundary

- Read-only inspection of target files.
- Does not execute target code or target tests.
- Does not modify target files.
- Does not apply repairs.
- Does not admit, authorize, or deploy.
- Commonsense and prior lessons are not proof or authority.
- Inertia is a transparent heuristic, not probability, proof, or permission.
- Legal/policy reference ingestion checks metadata only; it does not interpret
  law or certify compliance.
- Protected-path changes require authenticated, scoped human authority.

## Termux usage

```bash
python engine/swi_sdr.py before --target /path/to/project --flow-id FLOW-001 --state-dir /path/to/sdr-evidence
# Run the workflow under its existing authority.
python engine/swi_sdr.py after --target /path/to/project --flow-id FLOW-001 --state-dir /path/to/sdr-evidence
```

Use a new flow ID for each flow. The before snapshot is immutable; the after
step refuses a missing baseline or target mismatch. Reports are stored outside
the target directory.

## Inertia model

The 0–100 estimate is a review-priority heuristic based on changed paths,
statically visible dependency fan-in, protected-path changes, unresolved
assumption markers, and reference-registry metadata issues. It is not a
scientific measurement. Missing or incomplete evidence increases uncertainty.

## Reference registry

Add references to `governance/references.json`. Preserve original source URI,
jurisdiction, scope, effective date, version and verification status. Only
`HUMAN_VERIFIED` should mean a human checked the original instrument. A
summary, search result or model output is not the original legal instrument.
