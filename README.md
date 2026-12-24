# SWI Build Health and Repair Kit

Version: 0.2.0

## Operating model

COLLECT -> NORMALISE -> GROUP -> RECALL_COMMONSENSE ->
CHECK_REQUIREMENTS -> SANDBOX_VERIFY -> REPORT -> JOE_AUTHORIZATION

## Capabilities

- Snapshot-based source collection and SHA-256 inventory.
- Python AST and JSON syntax inspection without target execution.
- Finding grouping by type and root-cause hypothesis.
- Commonsense lesson correlation.
- Requirements-based batch checks.
- Sandbox snapshot copies with hash verification.
- Coordinated repair-batch integrity tests.
- JSON and Markdown evidence reports.
- Continuous inspection with report caps and no automatic deletion.

## Authority boundary

- Target applications are never executed.
- Target test suites are never executed.
- Target source is never modified.
- Repairs are never automatically applied.
- Commonsense cannot authorize actions.
- Protected source changes require explicit JOE authorization.
- Admission and deployment are not performed.
- PRODUCTION_AUTHORIZED remains NO.

## Interpretation

A root-cause hypothesis is not a proven diagnosis.
A Commonsense match is not proof.
A sandbox integrity test is not a target build test.
A passing BHRK test suite is not production authorization.
