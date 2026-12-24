# SWI Build Health and Repair Kit

Version: 0.1.0

## Purpose

A continuous, local, pre-admission build inspection and repair-proposal
toolkit. It is deliberately separated from target application execution.

## Capabilities

- Read-only project inventory.
- SHA-256 file inventory.
- Python AST syntax inspection without importing or executing target code.
- JSON syntax inspection.
- Static indicators for potential execution paths.
- Legacy status detection.
- Local sandbox copies of files with findings.
- Proposed diffs for the known legacy status.
- JSON and Markdown inspection reports.
- Continuous monitoring at a configurable interval.

## Prohibited capabilities

- No target application execution.
- No target test-suite execution.
- No original-project modifications.
- No automatic repair application.
- No admission decisions.
- No deployment or production authorization.

## Important

A static inspection is not a complete security audit. A clean report
does not prove that a build is secure, correct, or production-ready.

All repair proposals remain proposals until independently reviewed.
