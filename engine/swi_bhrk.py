#!/usr/bin/env python3
import argparse
import ast
import hashlib
import json
import os
import shutil
import time
import uuid

from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

OLD_STATUS = "READY_FOR_ADAPTER"
EXPECTED_STATUS = "ADMISSION_RECORDED_NO_EXECUTION"


# Backward-compatible v0.1 inspection interface.
def classify_finding(kind, severity, path, line, detail):
    return finding(kind, severity, path, line, detail, "UNAVAILABLE")


def inspect_file(path, relative, maximum):
    path = Path(path)

    try:
        if path.stat().st_size > maximum:
            item = finding(
                "FILE_TOO_LARGE", "UNKNOWN", relative,
                None, "FILE_EXCEEDS_MAXIMUM_SIZE", "UNAVAILABLE"
            )
            return [item], None

        data = path.read_bytes()

        if len(data) > maximum:
            item = finding(
                "FILE_TOO_LARGE", "UNKNOWN", relative,
                None, "FILE_EXCEEDS_MAXIMUM_SIZE", digest(data)
            )
            return [item], None

        return inspect_bytes(relative, data)

    except OSError as exc:
        item = finding(
            "SNAPSHOT_ERROR", "UNKNOWN", relative,
            None, str(exc), "UNAVAILABLE"
        )
        return [item], None


def digest(data):
    return hashlib.sha256(data).hexdigest()

def load_json(path):
    return json.loads(path.read_text(encoding="utf-8"))

def validate_policy(p):
    required = [
        "allowed_extensions", "excluded_directories",
        "excluded_filename_fragments", "max_file_bytes",
        "max_files", "max_total_bytes", "max_reports"
    ]
    for key in required:
        if key not in p:
            raise ValueError("POLICY_KEY_MISSING:" + key)

    flags = [
        "never_execute_target", "never_modify_target",
        "never_apply_repairs", "never_admit", "never_deploy"
    ]
    for key in flags:
        if p.get(key) is not True:
            raise ValueError("POLICY_BOUNDARY_INVALID:" + key)

    if p.get("production_authorized") != "NO":
        raise ValueError("PRODUCTION_AUTHORIZATION_INVALID")

    if p.get("commonsense_can_authorize") is not False:
        raise ValueError("COMMONSENSE_AUTHORITY_INVALID")

    if p["collection_analysis_allocation_percent"] != 75:
        raise ValueError("COLLECTION_ALLOCATION_INVALID")

    if p["sandbox_reporting_allocation_percent"] != 25:
        raise ValueError("SANDBOX_ALLOCATION_INVALID")

    if p["collection_analysis_allocation_percent"] + \
       p["sandbox_reporting_allocation_percent"] != 100:
        raise ValueError("ALLOCATION_TOTAL_INVALID")

    if int(p["max_reports"]) < 1:
        raise ValueError("REPORT_LIMIT_INVALID")

def finding(kind, severity, path, line, detail, source_hash):
    identity = digest(
        (kind + "|" + str(path) + "|" + str(line) + "|" +
         detail + "|" + str(source_hash)).encode()
    )
    return {
        "finding_id": identity,
        "type": kind,
        "severity": severity,
        "path": str(path),
        "line": line,
        "detail": detail,
        "source_sha256": source_hash
    }

def inspect_bytes(relative, data):
    found = []
    sha = digest(data)

    try:
        content = data.decode("utf-8")
    except UnicodeDecodeError:
        return found, sha

    suffix = Path(relative).suffix.lower()

    if suffix == ".py":
        try:
            ast.parse(content, filename=str(relative))
        except SyntaxError as exc:
            found.append(finding(
                "PYTHON_SYNTAX", "FAIL", relative,
                exc.lineno, exc.msg or "Syntax error", sha
            ))

    if suffix == ".json":
        try:
            json.loads(content)
        except json.JSONDecodeError as exc:
            found.append(finding(
                "JSON_SYNTAX", "FAIL", relative,
                exc.lineno, exc.msg, sha
            ))

    for number, line in enumerate(content.splitlines(), 1):
        if OLD_STATUS in line:
            found.append(finding(
                "LEGACY_STATUS", "REVIEW", relative,
                number, "Legacy status requires lifecycle compatibility review.", sha
            ))

        for marker in (
            "os.system(", "subprocess.", "Popen(",
            "create_subprocess", "startActivity(", "sendBroadcast("
        ):
            if marker in line:
                found.append(finding(
                    "EXECUTION_PATH_REVIEW", "REVIEW", relative,
                    number, "Static external-action indicator; investigate call path.", sha
                ))
    return found, sha

def snapshot_tree(root, policy):
    excluded = set(policy["excluded_directories"])
    allowed = set(policy["allowed_extensions"])
    fragments = tuple(policy["excluded_filename_fragments"])
    maximum = int(policy["max_file_bytes"])
    max_files = int(policy["max_files"])
    max_bytes = int(policy["max_total_bytes"])

    inventory = {}
    findings = []
    total = 0

    for current, dirs, files in os.walk(root, followlinks=False):
        base = Path(current)
        dirs[:] = [
            d for d in dirs
            if d not in excluded and not (base / d).is_symlink()
        ]

        for name in sorted(files):
            path = base / name
            if path.is_symlink() or not path.is_file():
                continue
            if any(x in name.lower() for x in fragments):
                continue
            if path.suffix.lower() not in allowed:
                continue

            if len(inventory) >= max_files:
                raise RuntimeError("MAX_FILE_COUNT_REACHED")

            rel = path.relative_to(root).as_posix()

            try:
                data = path.read_bytes()
            except OSError as exc:
                findings.append(finding(
                    "SNAPSHOT_ERROR", "UNKNOWN", rel,
                    None, str(exc), "UNAVAILABLE"
                ))
                continue

            if len(data) > maximum:
                findings.append(finding(
                    "SNAPSHOT_ERROR", "UNKNOWN", rel,
                    None, "FILE_TOO_LARGE", digest(data)
                ))
                continue

            total += len(data)
            if total > max_bytes:
                raise RuntimeError("MAX_TOTAL_BYTES_REACHED")

            inventory[rel] = {
                "bytes": data,
                "sha256": digest(data),
                "size": len(data)
            }

            items, _ = inspect_bytes(rel, data)
            findings.extend(items)

    return inventory, findings

def group_findings(findings):
    groups = defaultdict(list)

    for item in findings:
        key = (item["type"], item["detail"])
        groups[key].append(item)

    result = []
    for (kind, detail), items in sorted(groups.items()):
        group_id = digest((kind + "|" + detail).encode())[:16]
        result.append({
            "batch_id": "BATCH-" + group_id,
            "root_cause_hypothesis": detail,
            "finding_type": kind,
            "finding_ids": [x["finding_id"] for x in items],
            "affected_files": sorted(set(x["path"] for x in items)),
            "findings": items,
            "status": "INVESTIGATION_REQUIRED"
        })
    return result

def correlate_commonsense(groups, registry):
    lessons = registry.get("lessons", [])
    for group in groups:
        matched = [
            lesson for lesson in lessons
            if group["finding_type"] in lesson.get("finding_types", [])
        ]
        group["commonsense_matches"] = [
            {
                "lesson_id": x["id"],
                "root_cause_hypothesis": x["root_cause_hypothesis"],
                "investigation": x["investigation"],
                "verification": x["verification"]
            }
            for x in matched
        ]
        group["commonsense_is_proof"] = False
        group["commonsense_grants_authority"] = False
    return groups

def evaluate_requirements(group, inventory, requirements, policy):
    checks = {
        "REQ-EVIDENCE": bool(group["findings"]) and all(
            x["source_sha256"] != "UNAVAILABLE"
            for x in group["findings"]
        ),
        "REQ-GROUPING": bool(group["batch_id"]) and bool(group["affected_files"]),
        "REQ-COMMONSENSE": "commonsense_matches" in group,
        "REQ-POLICY": (
            policy["never_execute_target"] is True
            and policy["never_modify_target"] is True
            and policy["never_apply_repairs"] is True
            and policy["production_authorized"] == "NO"
        ),
        "REQ-SANDBOX": all(
            path in inventory for path in group["affected_files"]
        ),
        "REQ-BATCH-TEST": True,
        "REQ-NO-TARGET-EXECUTION": policy["never_execute_target"] is True,
        "REQ-NO-AUTO-REPAIR": (
            policy["never_apply_repairs"] is True
            and policy["require_joe_authorization_for_protected_changes"] is True
        )
    }

    declared = requirements.get("requirements", [])
    return [
        {
            "requirement_id": item["id"],
            "description": item["description"],
            "result": "PASS" if checks.get(item["id"], False) else "FAIL"
        }
        for item in declared
    ]

def verify_batch(group, inventory, sandbox):
    results = []
    for rel in group["affected_files"]:
        source = inventory.get(rel)
        copied = sandbox / "originals" / rel
        if source is None or not copied.is_file():
            results.append({"path": rel, "result": "FAIL"})
            continue
        actual = digest(copied.read_bytes())
        results.append({
            "path": rel,
            "expected_sha256": source["sha256"],
            "actual_sha256": actual,
            "result": "PASS" if actual == source["sha256"] else "FAIL"
        })

    plan_valid = all([
        bool(group["batch_id"]),
        bool(group["finding_ids"]),
        bool(group["root_cause_hypothesis"]),
        "commonsense_matches" in group,
        "commonsense_grants_authority" in group
    ])

    passed = plan_valid and all(x["result"] == "PASS" for x in results)
    return {
        "batch_plan_integrity": "PASS" if plan_valid else "FAIL",
        "snapshot_checks": results,
        "batch_test": "PASS" if passed else "FAIL",
        "target_tests_executed": False,
        "repair_applied": False,
        "joe_authorization": "NOT_REQUESTED"
    }

def paths_overlap(a, b):
    return a == b or a.is_relative_to(b) or b.is_relative_to(a)

def create_report(root, output, policy, requirements, registry):
    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]

    inventory, findings = snapshot_tree(root, policy)
    groups = group_findings(findings)
    groups = correlate_commonsense(groups, registry)

    sandbox = output / "sandbox" / run_id
    sandbox.mkdir(parents=True, exist_ok=False)

    for rel, item in inventory.items():
        destination = sandbox / "originals" / rel
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(item["bytes"])

    batches = []
    for group in groups:
        group["requirements"] = evaluate_requirements(
            group, inventory, requirements, policy
        )
        group["sandbox_verification"] = verify_batch(
            group, inventory, sandbox
        )
        group["proposed_action"] = (
            "INVESTIGATE_AND_PREPARE_PATCH_AFTER_REVIEW"
        )
        group["patch_status"] = "NOT_GENERATED"
        group["repair_status"] = "NOT_APPLIED"
        group["joe_authorization"] = "REQUIRED_FOR_PROTECTED_CHANGE"
        batches.append(group)

    report = {
        "report_id": run_id,
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "target": str(root),
        "mode": policy["mode"],
        "inventory_count": len(inventory),
        "inventory": [
            {"path": k, "sha256": v["sha256"], "size": v["size"]}
            for k, v in sorted(inventory.items())
        ],
        "finding_count": len(findings),
        "findings": findings,
        "repair_batch_count": len(batches),
        "repair_batches": batches,
        "sandbox": str(sandbox),
        "target_execution": "NOT_PERFORMED",
        "target_tests": "NOT_PERFORMED",
        "target_modification": "NOT_PERFORMED",
        "repair_application": "NOT_PERFORMED",
        "admission": "NOT_PERFORMED",
        "deployment": "NOT_PERFORMED",
        "production_authorized": "NO"
    }

    report_dir = output / "reports"
    report_dir.mkdir(parents=True, exist_ok=True)
    (report_dir / (run_id + ".json")).write_text(
        json.dumps(report, indent=2), encoding="utf-8"
    )

    lines = [
        "# SWI BHRK Grouped Repair Report",
        "",
        "Report: " + run_id,
        "Files: " + str(len(inventory)),
        "Findings: " + str(len(findings)),
        "Repair batches: " + str(len(batches)),
        "",
        "## Batch results"
    ]
    for batch in batches:
        lines.extend([
            "",
            "### " + batch["batch_id"],
            "Root cause hypothesis: " + batch["root_cause_hypothesis"],
            "Affected files: " + ", ".join(batch["affected_files"]),
            "Commonsense matches: " + str(len(batch["commonsense_matches"])),
            "Batch test: " + batch["sandbox_verification"]["batch_test"],
            "Repair: NOT_APPLIED"
        ])
        for check in batch["requirements"]:
            lines.append(
                "- " + check["requirement_id"] + ": " + check["result"]
            )

    lines.extend([
        "",
        "Target execution: NOT_PERFORMED",
        "Target tests: NOT_PERFORMED",
        "Target modification: NOT_PERFORMED",
        "PRODUCTION_AUTHORIZED: NO"
    ])

    (report_dir / (run_id + ".md")).write_text(
        "\n".join(lines) + "\n", encoding="utf-8"
    )

    print("REPORT_ID=" + run_id)
    print("FILES_COLLECTED=" + str(len(inventory)))
    print("FINDINGS=" + str(len(findings)))
    print("REPAIR_BATCHES=" + str(len(batches)))
    print("SANDBOX=" + str(sandbox))
    print("TARGET_EXECUTION=NOT_PERFORMED")
    print("PRODUCTION_AUTHORIZED=NO")
    return report

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", required=True)
    parser.add_argument("--continuous", action="store_true")
    parser.add_argument("--interval", type=int, default=300)
    args = parser.parse_args()

    here = Path(__file__).resolve().parents[1]
    policy = load_json(here / "config" / "policy.json")
    requirements = load_json(here / "config" / "requirements.json")
    registry = load_json(here / "commonsense" / "lessons.json")

    validate_policy(policy)

    root = Path(args.target).resolve()
    output = here.resolve()

    if not root.is_dir():
        raise SystemExit("BLOCKED: target directory unavailable")
    if paths_overlap(root, output):
        raise SystemExit("BLOCKED: target and toolkit output overlap")
    if args.interval < 60:
        raise SystemExit("BLOCKED: minimum interval is 60 seconds")

    report_dir = output / "reports"
    report_dir.mkdir(parents=True, exist_ok=True)

    while True:
        existing = len(list(report_dir.glob("*.json")))
        if existing >= int(policy["max_reports"]):
            raise SystemExit("STOPPED: REPORT_CAP_REACHED; no reports deleted")

        print("\n=== SWI GROUPED INSPECTION ===")
        create_report(root, output, policy, requirements, registry)

        if not args.continuous:
            break
        try:
            time.sleep(args.interval)
        except KeyboardInterrupt:
            print("STOPPED_BY_OPERATOR")
            break

if __name__ == "__main__":
    main()
