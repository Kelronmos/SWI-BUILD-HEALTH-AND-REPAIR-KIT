# SWI-SDR v0.3.0 — Test Evidence

## Verification scope

This record documents local source-integrity verification and unit-test
execution in the isolated publishing worktree.

## Source integrity

The six source files listed in
`evidence/manifests/swi-sdr-v0.3.0.sha256` were checked with SHA-256.
All six checks returned OK.

## Unit tests

Command:

`python -m unittest discover -s tests -v`

Result observed: 5 tests passed, 0 failures, 0 errors.

Full output: `test-output.txt`.

## Governance boundary

- Target execution: NOT PERFORMED
- Target modification: NOT PERFORMED
- Repair application: NOT PERFORMED
- Admission: NOT PERFORMED
- Deployment: NOT PERFORMED
- Production authorization: NO

## Interpretation and limitations

Passing these tests establishes only the behavior exercised by the
included test suite. It does not establish production readiness,
legal compliance, operational safety, or authorization.

The inertia score is a diagnostic heuristic, not proof or permission.
Proposed repair pathways are not executed by this release.
