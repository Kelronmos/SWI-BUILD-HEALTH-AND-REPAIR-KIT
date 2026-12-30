#!/usr/bin/env python3
"""SWI Structural Diagnosis and Recovery Engine (SDR) v0.3.0.

Read-only target inspection. Produces before/after evidence, structural drift,
assumption inventory, inertia estimates, and human-reviewed repair pathways.
Never executes target code, modifies target files, applies repairs, admits,
authorizes, or deploys.
"""
from __future__ import annotations
import argparse, ast, hashlib, json, os, re, sys, uuid
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

VERSION = "0.3.0"
PROTECTED_PARTS = {
    "joe", "alita", "kernel", "authorization", "authorisation",
    "policy", "governance", "permission", "security", "identity",
    "nonce", "admission", "production", "firefly", "s9"
}
EXTENSIONS = {".py", ".json", ".toml", ".yaml", ".yml", ".md", ".txt",
              ".sh", ".kt", ".kts", ".java", ".xml", ".gradle"}
EXCLUDED = {".git", ".venv", "venv", "__pycache__", "node_modules",
            ".gradle", "build", "dist", ".idea"}
ASSUMPTION_PATTERNS = [
    ("TODO", re.compile(r"\bTODO\b", re.I)),
    ("FIXME", re.compile(r"\bFIXME\b", re.I)),
    ("PLACEHOLDER", re.compile(r"\bPLACEHOLDER\b|\bIMPLEMENT_ME\b", re.I)),
    ("UNVERIFIED_ASSUMPTION", re.compile(r"\b(assume|assumption|presumed)\b", re.I)),
    ("NOT_IMPLEMENTED", re.compile(r"\bnot implemented\b|\bNOT_IMPLEMENTED\b", re.I)),
]
def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
def utc():
    return datetime.now(timezone.utc).isoformat()
def load_json(path, default):
    if not path.exists(): return default
    return json.loads(path.read_text(encoding="utf-8"))
def safe_rel(root: Path, path: Path) -> str:
    return path.relative_to(root).as_posix()
def is_protected(rel: str) -> bool:
    parts = {p.lower() for p in Path(rel).parts}
    name = Path(rel).stem.lower()
    return bool(parts & PROTECTED_PARTS) or any(x in name for x in PROTECTED_PARTS)
def inspect_content(rel, data):
    findings, assumptions, imports = [], [], []
    digest = sha(data)
    try: content = data.decode("utf-8")
    except UnicodeDecodeError:
        return findings, assumptions, imports
    suffix = Path(rel).suffix.lower()
    if suffix == ".py":
        try:
            tree = ast.parse(content, filename=rel)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    imports.extend(a.name.split(".")[0] for a in node.names)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    imports.append(node.module.split(".")[0])
        except SyntaxError as exc:
            findings.append({"type":"PYTHON_SYNTAX","severity":"FAIL","path":rel,
                             "line":exc.lineno,"detail":exc.msg,"source_sha256":digest})
    if suffix == ".json":
        try: json.loads(content)
        except json.JSONDecodeError as exc:
            findings.append({"type":"JSON_SYNTAX","severity":"FAIL","path":rel,
                             "line":exc.lineno,"detail":exc.msg,"source_sha256":digest})
    for n, line in enumerate(content.splitlines(), 1):
        for kind, pattern in ASSUMPTION_PATTERNS:
            if pattern.search(line):
                assumptions.append({"type":kind,"path":rel,"line":n,
                                    "excerpt":line.strip()[:240],
                                    "source_sha256":digest,
                                    "verification":"UNVERIFIED"})
    return findings, assumptions, sorted(set(imports))
def snapshot(target: Path, limits):
    inventory, findings, assumptions, import_map = {}, [], [], {}
    total = 0
    for current, dirs, files in os.walk(target, followlinks=False):
        base = Path(current)
        dirs[:] = sorted(d for d in dirs if d not in EXCLUDED and not (base/d).is_symlink())
        for filename in sorted(files):
            p = base / filename
            if p.is_symlink() or p.suffix.lower() not in EXTENSIONS: continue
            rel = safe_rel(target, p)
            try: data = p.read_bytes()
            except OSError as exc:
                findings.append({"type":"READ_ERROR","severity":"UNKNOWN","path":rel,
                                 "detail":str(exc),"source_sha256":"UNAVAILABLE"})
                continue
            if len(data) > limits["max_file_bytes"]:
                findings.append({"type":"FILE_TOO_LARGE","severity":"UNKNOWN","path":rel,
                                 "detail":"FILE_EXCEEDS_LIMIT","source_sha256":sha(data)})
                continue
            total += len(data)
            if len(inventory) >= limits["max_files"] or total > limits["max_total_bytes"]:
                raise RuntimeError("SNAPSHOT_LIMIT_REACHED; partial snapshot rejected")
            inventory[rel] = {"sha256":sha(data),"size":len(data)}
            f, a, imports = inspect_content(rel, data)
            findings.extend(f); assumptions.extend(a)
            import_map[rel] = imports
    return {"inventory":inventory,"findings":findings,"assumptions":assumptions,
            "imports":import_map}
def validate_references(registry):
    issues=[]
    for i, item in enumerate(registry.get("references", [])):
        required=("id","kind","title","source_uri","jurisdiction","scope",
                  "effective_date","version","verification_status")
        missing=[k for k in required if not item.get(k)]
        if missing: issues.append({"index":i,"type":"REFERENCE_METADATA_MISSING","missing":missing})
        if item.get("verification_status") not in {"UNVERIFIED","HUMAN_VERIFIED","SUPERSEDED","DISPUTED"}:
            issues.append({"index":i,"type":"INVALID_VERIFICATION_STATUS"})
    return issues
def estimate_inertia(before, after, protected_paths, reference_issues):
    changed = sorted(set(before["inventory"]) ^ set(after["inventory"]) |
        {p for p in set(before["inventory"]) & set(after["inventory"])
         if before["inventory"][p]["sha256"] != after["inventory"][p]["sha256"]})
    # Estimate reverse dependency fan-in from statically visible Python imports.
    reverse = defaultdict(set)
    for path, modules in after["imports"].items():
        for mod in modules: reverse[mod].add(path)
    fan_in = sum(min(5, len(reverse.get(Path(p).stem, set()))) for p in changed)
    protected = [p for p in changed if is_protected(p)]
    assumption_count = len(after["assumptions"])
    # A transparent heuristic, not a probability or authorization score.
    raw = min(100, len(changed)*3 + fan_in*4 + len(protected)*15 +
              min(20, assumption_count) + min(15, len(reference_issues)*3))
    uncertainty = "HIGH" if not before["inventory"] or not after["inventory"] else (
        "MEDIUM" if after["assumptions"] or reference_issues else "LOW")
    return {"score":raw,"band":"LOW" if raw < 20 else "MODERATE" if raw < 50 else "HIGH",
            "uncertainty":uncertainty,"changed_paths":changed,
            "protected_paths":protected,"dependency_fan_in_estimate":fan_in,
            "unverified_assumption_count":assumption_count,
            "reference_registry_issue_count":len(reference_issues),
            "method":"HEURISTIC_NOT_PROBABILITY_NOT_AUTHORIZATION"}
def pathway(findings, assumptions, inertia, reference_issues):
    actions=[]
    if any(x["type"] in {"PYTHON_SYNTAX","JSON_SYNTAX"} for x in findings):
        actions.append("ISOLATE_SYNTAX_FAILURES; inspect complete context and schema; prepare candidate patch in separate sandbox")
    if assumptions:
        actions.append("TRACE_ASSUMPTIONS_TO_ORIGIN; classify as verified, rejected, or unresolved; do not convert repetition into evidence")
    if inertia["protected_paths"]:
        actions.append("HUMAN_AUTHORITY_REQUIRED; freeze protected changes; inspect policy and dependency impact")
    if reference_issues:
        actions.append("QUARANTINE_UNVERIFIED_REFERENCE_CLAIMS; obtain original source and human verification")
    if not actions:
        actions.append("NO_STRUCTURAL_REPAIR_INDICATED_BY_AVAILABLE_STATIC_CHECKS; continue bounded monitoring")
    actions.append("RE-RUN_POST-FLOW_INSPECTION; compare evidence; preserve failed cycle; require human approval before protected repair")
    return actions
def write_json(path, obj):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj,indent=2,sort_keys=True)+"\n",encoding="utf-8")
def main():
    ap=argparse.ArgumentParser(description="SWI-SDR read-only structural pre/post flow inspector")
    ap.add_argument("stage",choices=("before","after"))
    ap.add_argument("--target",required=True)
    ap.add_argument("--flow-id",required=True)
    ap.add_argument("--state-dir",default="./sdr-state")
    ap.add_argument("--reference-registry",default="")
    args=ap.parse_args()
    target=Path(args.target).resolve()
    state=Path(args.state_dir).resolve()
    if not target.is_dir(): raise SystemExit("BLOCKED: target directory unavailable")
    if target == state or target in state.parents or state in target.parents:
        raise SystemExit("BLOCKED: target and evidence state directories overlap")
    limits={"max_files":10000,"max_file_bytes":2*1024*1024,"max_total_bytes":256*1024*1024}
    registry_path=Path(args.reference_registry).resolve() if args.reference_registry else Path(__file__).resolve().parents[1]/"governance"/"references.json"
    registry=load_json(registry_path,{"references":[]})
    ref_issues=validate_references(registry)
    snap=snapshot(target,limits)
    payload={"schema":"swi-sdr-snapshot-v0.3","engine_version":VERSION,
             "flow_id":args.flow_id,"stage":args.stage,"captured_utc":utc(),
             "target":str(target),"snapshot":snap,
             "reference_registry_path":str(registry_path),
             "reference_registry_issues":ref_issues,
             "target_execution":"NOT_PERFORMED","target_modification":"NOT_PERFORMED",
             "repair_application":"NOT_PERFORMED","admission":"NOT_PERFORMED",
             "deployment":"NOT_PERFORMED","production_authorized":"NO"}
    flow_dir=state/args.flow_id
    if args.stage=="before":
        if flow_dir.exists(): raise SystemExit("BLOCKED: flow baseline already exists; use a new flow-id")
        write_json(flow_dir/"before.json",payload)
        print("BASELINE_RECORDED="+str(flow_dir/"before.json"))
    else:
        before_path=flow_dir/"before.json"
        if not before_path.is_file(): raise SystemExit("BLOCKED: before-flow baseline missing")
        before=json.loads(before_path.read_text(encoding="utf-8"))
        if before["target"] != str(target): raise SystemExit("BLOCKED: target mismatch")
        write_json(flow_dir/"after.json",payload)
        inertia=estimate_inertia(before["snapshot"],snap,PROTECTED_PARTS,ref_issues)
        actions=pathway(snap["findings"],snap["assumptions"],inertia,ref_issues)
        report={"schema":"swi-sdr-report-v0.3","flow_id":args.flow_id,
                "created_utc":utc(),"before":str(before_path),
                "after":str(flow_dir/"after.json"),"inertia":inertia,
                "findings":snap["findings"],"assumptions":snap["assumptions"],
                "reference_registry_issues":ref_issues,"repair_pathway":actions,
                "repair_status":"PROPOSED_ONLY","target_execution":"NOT_PERFORMED",
                "target_modification":"NOT_PERFORMED","repair_application":"NOT_PERFORMED",
                "admission":"NOT_PERFORMED","deployment":"NOT_PERFORMED",
                "production_authorized":"NO"}
        write_json(flow_dir/"report.json",report)
        md=["# SWI-SDR Structural Flow Report","",f"Flow: {args.flow_id}",
            f"Created: {report['created_utc']}",
            f"Inertia estimate: {inertia['score']}/100 ({inertia['band']})",
            f"Uncertainty: {inertia['uncertainty']}",
            f"Changed paths: {len(inertia['changed_paths'])}",
            f"Protected paths: {len(inertia['protected_paths'])}",
            f"Unverified assumptions: {len(snap['assumptions'])}","","## Repair pathway"]
        md += [f"{i}. {a}" for i,a in enumerate(actions,1)]
        md += ["","## Authority boundary","- Target execution: NOT_PERFORMED",
               "- Target modification: NOT_PERFORMED","- Repair application: NOT_PERFORMED",
               "- Admission: NOT_PERFORMED","- Deployment: NOT_PERFORMED",
               "- PRODUCTION_AUTHORIZED: NO",
               "- Inertia is a heuristic, not proof or authorization."]
        (flow_dir/"report.md").write_text("\n".join(md)+"\n",encoding="utf-8")
        print("REPORT="+str(flow_dir/"report.json"))
        print("INERTIA="+str(inertia["score"])+"/100 "+inertia["band"])
        print("PRODUCTION_AUTHORIZED=NO")
if __name__=="__main__":
    main()
