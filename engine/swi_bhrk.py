#!/usr/bin/env python3

import argparse
import ast
import difflib
import hashlib
import json
import os
import shutil
import time
import uuid

from datetime import datetime, timezone
from pathlib import Path


OLD_STATUS = "READY_FOR_ADAPTER"
EXPECTED_STATUS = "ADMISSION_RECORDED_NO_EXECUTION"

EXCLUDED_NAMES = {
    ".env", ".env.local", ".env.production",
    "id_rsa", "id_ed25519"
}


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def safe_read(path, maximum):
    try:
        if path.stat().st_size > maximum:
            return None, "FILE_TOO_LARGE"
        return path.read_bytes(), None
    except OSError:
        return None, "READ_ERROR"


def classify_finding(kind, severity, path, line, detail):
    return {
        "type": kind,
        "severity": severity,
        "path": str(path),
        "line": line,
        "detail": detail
    }


def inspect_file(path, relative, maximum):
    findings = []
    data, error = safe_read(path, maximum)

    if error:
        findings.append(
            classify_finding(
                "FILE_INSPECTION", "UNKNOWN",
                relative, None, error
            )
        )
        return findings, None

    digest = sha256(data)

    try:
        content = data.decode("utf-8")
    except UnicodeDecodeError:
        return findings, digest

    suffix = path.suffix.lower()

    if suffix == ".py":
        try:
            ast.parse(content, filename=str(relative))
        except SyntaxError as exc:
            findings.append(
                classify_finding(
                    "PYTHON_SYNTAX", "FAIL",
                    relative, exc.lineno,
                    exc.msg or "Syntax error"
                )
            )

    elif suffix == ".json":
        try:
            json.loads(content)
        except json.JSONDecodeError as exc:
            findings.append(
                classify_finding(
                    "JSON_SYNTAX", "FAIL",
                    relative, exc.lineno,
                    exc.msg
                )
            )

    for number, line in enumerate(content.splitlines(), 1):
        if OLD_STATUS in line:
            findings.append(
                classify_finding(
                    "LEGACY_STATUS", "REVIEW",
                    relative, number,
                    "Legacy status found; inspect lifecycle compatibility."
                )
            )

        for marker in (
            "os.system(",
            "subprocess.",
            "Popen(",
            "create_subprocess",
            "startActivity(",
            "sendBroadcast("
        ):
            if marker in line:
                findings.append(
                    classify_finding(
                        "EXECUTION_PATH_REVIEW", "REVIEW",
                        relative, number,
                        "Potential execution or external-action path; static indicator only."
                    )
                )

    return findings, digest


def discover_files(root, policy, output_root):
    excluded = set(policy["excluded_directories"])
    allowed = set(policy["allowed_extensions"])
    fragments = tuple(policy["excluded_filename_fragments"])
    maximum = int(policy["max_file_bytes"])

    inventory = []
    findings = []

    for current, dirs, files in os.walk(root, followlinks=False):
        current_path = Path(current)

        dirs[:] = [
            d for d in dirs
            if d not in excluded
            and not (current_path / d).is_symlink()
            and not (current_path / d).resolve().is_relative_to(
                output_root.resolve()
            )
        ]

        for filename in files:
            path = current_path / filename

            if path.is_symlink():
                continue
            if filename in EXCLUDED_NAMES:
                continue
            if any(fragment in filename.lower() for fragment in fragments):
                continue
            if path.suffix.lower() not in allowed:
                continue

            relative = path.relative_to(root)

            file_findings, digest = inspect_file(
                path, relative, maximum
            )

            if digest is None:
                findings.extend(file_findings)
                continue

            inventory.append({
                "path": str(relative),
                "sha256": digest,
                "size": path.stat().st_size
            })
            findings.extend(file_findings)

    return inventory, findings


def build_sandbox(root, sandbox_root, run_id, findings):
    run_dir = sandbox_root / run_id
    run_dir.mkdir(parents=True, exist_ok=False)

    affected = sorted({
        item["path"]
        for item in findings
        if item["severity"] in ("FAIL", "REVIEW", "UNKNOWN")
    })

    proposals = []

    for relative in affected:
        source = root / relative
        destination = run_dir / "originals" / relative

        if not source.is_file() or source.is_symlink():
            continue

        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, destination)

        if source.suffix.lower() not in (".py", ".md", ".txt"):
            continue

        try:
            original = source.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue

        if OLD_STATUS in original:
            proposed = original.replace(
                OLD_STATUS, EXPECTED_STATUS
            )

            diff = difflib.unified_diff(
                original.splitlines(True),
                proposed.splitlines(True),
                fromfile=f"original/{relative}",
                tofile=f"proposed/{relative}"
            )

            patch_path = (
                run_dir / "proposals" /
                (str(relative).replace("/", "__") + ".patch")
            )
            patch_path.parent.mkdir(parents=True, exist_ok=True)
            patch_path.write_text(
                "".join(diff), encoding="utf-8"
            )

            proposals.append({
                "path": relative,
                "type": "LEGACY_STATUS_REPLACEMENT",
                "expected_change": (
                    f"{OLD_STATUS} -> {EXPECTED_STATUS}"
                ),
                "status": "PROPOSAL_ONLY_NOT_APPLIED"
            })

    return str(run_dir), proposals


def create_report(root, output, policy):
    run_id = datetime.now(timezone.utc).strftime(
        "%Y%m%dT%H%M%SZ"
    ) + "-" + uuid.uuid4().hex[:8]

    inventory, findings = discover_files(
        root, policy, output
    )

    sandbox_path, proposals = build_sandbox(
        root, output / "sandbox", run_id, findings
    )

    counts = {
        "PASS": 0,
        "REVIEW": 0,
        "FAIL": 0,
        "UNKNOWN": 0
    }

    for finding in findings:
        severity = finding["severity"]
        counts[severity] = counts.get(severity, 0) + 1

    report = {
        "report_id": run_id,
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "target": str(root),
        "mode": policy["mode"],
        "allocation": {
            "collection_and_analysis_percent": 75,
            "sandbox_and_reporting_percent": 25
        },
        "inventory_count": len(inventory),
        "inventory": inventory,
        "finding_counts": counts,
        "findings": findings,
        "repair_proposals": proposals,
        "sandbox": sandbox_path,
        "target_execution": "NOT_PERFORMED",
        "target_modification": "NOT_PERFORMED",
        "repair_application": "NOT_PERFORMED",
        "admission": "NOT_PERFORMED",
        "deployment": "NOT_PERFORMED",
        "production_authorized": "NO"
    }

    report_dir = output / "reports"
    report_dir.mkdir(parents=True, exist_ok=True)

    json_path = report_dir / f"{run_id}.json"
    md_path = report_dir / f"{run_id}.md"

    json_path.write_text(
        json.dumps(report, indent=2),
        encoding="utf-8"
    )

    lines = [
        "# SWI Build Health and Repair Report",
        "",
        f"- Report: `{run_id}`",
        f"- Target: `{root}`",
        f"- Files inspected: {len(inventory)}",
        f"- Findings: {len(findings)}",
        f"- Sandbox: `{sandbox_path}`",
        "",
        "## Finding counts",
        ""
    ]

    for key, value in counts.items():
        lines.append(f"- {key}: {value}")

    lines.extend([
        "",
        "## Findings",
        ""
    ])

    for item in findings:
        lines.append(
            f"- **{item['severity']}** `{item['path']}` "
            f"line {item['line']}: {item['type']} — {item['detail']}"
        )

    lines.extend([
        "",
        "## Repair proposals",
        ""
    ])

    for item in proposals:
        lines.append(
            f"- `{item['path']}`: {item['expected_change']} "
            f"({item['status']})"
        )

    lines.extend([
        "",
        "## Execution and authority boundary",
        "",
        "- Target execution: NOT_PERFORMED",
        "- Target modification: NOT_PERFORMED",
        "- Repair application: NOT_PERFORMED",
        "- Admission: NOT_PERFORMED",
        "- Deployment: NOT_PERFORMED",
        "- PRODUCTION_AUTHORIZED: NO",
        "",
        "Static inspection does not establish production safety."
    ])

    md_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    print(f"REPORT_JSON={json_path}")
    print(f"REPORT_MD={md_path}")
    print(f"FILES_INSPECTED={len(inventory)}")
    print(f"FINDINGS={len(findings)}")
    print(f"PROPOSALS={len(proposals)}")
    print("TARGET_EXECUTION=NOT_PERFORMED")
    print("PRODUCTION_AUTHORIZED=NO")

    return report


def load_policy(path):
    policy = json.loads(path.read_text(encoding="utf-8"))

    required = (
        "allowed_extensions",
        "excluded_directories",
        "excluded_filename_fragments",
        "max_file_bytes"
    )

    for key in required:
        if key not in policy:
            raise ValueError(f"Missing policy key: {key}")

    if policy.get("never_execute_target") is not True:
        raise ValueError("Target execution boundary invalid")
    if policy.get("never_modify_target") is not True:
        raise ValueError("Target modification boundary invalid")
    if policy.get("never_apply_repairs") is not True:
        raise ValueError("Repair application boundary invalid")
    if policy.get("never_admit") is not True:
        raise ValueError("Admission boundary invalid")

    return policy


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", required=True)
    parser.add_argument("--continuous", action="store_true")
    parser.add_argument("--interval", type=int, default=300)
    args = parser.parse_args()

    here = Path(__file__).resolve().parents[1]
    policy = load_policy(here / "config" / "policy.json")

    root = Path(args.target).resolve()
    output = here.resolve()

    if not root.is_dir():
        raise SystemExit("BLOCKED: target directory does not exist")

    if root == output or output.is_relative_to(root):
        raise SystemExit(
            "BLOCKED: toolkit output must not be inside target"
        )

    if args.interval < 60:
        raise SystemExit(
            "BLOCKED: minimum continuous interval is 60 seconds"
        )

    while True:
        try:
            print("\n=== SWI PRE-ADMISSION INSPECTION ===")
            create_report(root, output, policy)
        except KeyboardInterrupt:
            print("STOPPED_BY_OPERATOR")
            break
        except Exception as exc:
            print(f"INSPECTION_ERROR={type(exc).__name__}: {exc}")
            print("TARGET_EXECUTION=NOT_PERFORMED")

        if not args.continuous:
            break

        try:
            time.sleep(args.interval)
        except KeyboardInterrupt:
            print("STOPPED_BY_OPERATOR")
            break


if __name__ == "__main__":
    main()
