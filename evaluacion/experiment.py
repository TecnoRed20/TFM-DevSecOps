import argparse
import hashlib
import json
import os
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
STAGES = ("secret-scan", "build-test", "sast", "sca", "iac-scan",
          "container-build", "container-scan", "sbom", "gating")
COPY_PATHS = ("codigo", "infraestructura", "scripts", "policies", "security", ".gitleaks.toml", ".gitignore")


def snapshot(source, destination):
    excluded = shutil.ignore_patterns("node_modules", "bin", "obj", "dist", "coverage", "__pycache__",
                                     ".git", ".env", ".env.*", "*.key", "*.pem", "*.tsbuildinfo")
    destination.mkdir()
    for name in COPY_PATHS:
        path = source / name
        if path.is_dir():
            shutil.copytree(path, destination / name, ignore=excluded)
        elif path.is_file():
            shutil.copy2(path, destination / name)


def snapshot_digest(directory):
    digest = hashlib.sha256()
    for path in sorted(item for item in directory.rglob("*") if item.is_file()):
        digest.update(path.relative_to(directory).as_posix().encode("utf-8") + b"\0")
        digest.update(path.read_bytes())
    return digest.hexdigest()


def stage_completed(stage, exit_code, reports):
    if stage != "gating":
        return exit_code == 0
    try:
        decision = json.loads((reports / "gating-report.json").read_text(encoding="utf-8"))
        if not isinstance(decision.get("block"), bool) or decision.get("mode") not in ("block", "warn"):
            return False
        expected_code = int(decision["block"] and decision["mode"] == "block")
        return exit_code == expected_code
    except (OSError, ValueError, AttributeError):
        return False


def measure_stages(repository, stages, output, environment):
    reports = output / "reports"
    reports.mkdir(parents=True)
    environment = {**environment, "REPO_ROOT": str(repository), "REPORTS_DIR": str(reports),
                   "SBOM_DIR": str(output / "sbom"), "ENABLE_PUBLISH": "false", "PIPELINE_BRANCH": "main"}
    result = {"completed": True, "stages": [], "findings": [], "started_at": datetime.now(timezone.utc).isoformat()}
    for stage in stages:
        started = time.perf_counter_ns()
        with (output / f"{stage}.log").open("w", encoding="utf-8") as log:
            execution = subprocess.run(["bash", str(repository / "scripts" / f"run-{stage}.sh")],
                                       cwd=repository, env=environment, stdout=log, stderr=subprocess.STDOUT, check=False)
        elapsed = (time.perf_counter_ns() - started) / 1_000_000
        completed = stage_completed(stage, execution.returncode, reports)
        result["stages"].append({"stage": stage, "elapsed_ms": elapsed, "exit_code": execution.returncode,
                                 "completed": completed})
        if not completed:
            result["completed"] = False
            result["error"] = f"Stage failed: {stage}"
            break
    result["total_ms"] = sum(stage["elapsed_ms"] for stage in result["stages"])
    if result["completed"] and "gating" in stages:
        findings_file = reports / "findings.enriched.json"
        try:
            result["findings"] = json.loads(findings_file.read_text(encoding="utf-8"))["findings"]
            result["decision"] = json.loads((reports / "gating-report.json").read_text(encoding="utf-8"))
            if not isinstance(result["findings"], list):
                raise ValueError("Findings must be an array")
        except (OSError, ValueError, KeyError):
            result["completed"] = False
            result["error"] = "Missing or invalid normalized findings"
    return result


def refresh_seed_lock(repository, seed_id, environment, log):
    if seed_id == "v1":
        command = ["dotnet", "restore", "codigo/api-dotnet/Api.sln", "--use-lock-file", "--force-evaluate", "/p:NuGetAudit=false"]
    elif seed_id == "v2":
        command = ["npm", "--prefix", "codigo/svc-node", "install", "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund"]
    else:
        return
    subprocess.run(command, cwd=repository, env=environment, stdout=log, stderr=subprocess.STDOUT, check=True)


def run_variant(source, seed, stages, output, environment):
    output.mkdir(parents=True)
    with tempfile.TemporaryDirectory(prefix="tfm-eval-") as temporary:
        repository = Path(temporary) / "snapshot"
        snapshot(source, repository)
        if seed and seed.get("requires_git_history"):
            return {"completed": False, "status": "BLOQUEADO", "error": "Controlled Git history evidence required", "stages": []}
        try:
            if seed:
                patch_file = source / "evaluacion/seeds" / f"{seed['id'].lower()}.patch"
                with (output / "seed-preparation.log").open("w", encoding="utf-8") as log:
                    for options in (["--check"], []):
                        subprocess.run(["git", "apply", *options, str(patch_file)], cwd=repository,
                                       stdout=log, stderr=subprocess.STDOUT, check=True)
                    refresh_seed_lock(repository, seed["id"].lower(), environment, log)
            digest = snapshot_digest(repository)
            result = measure_stages(repository, stages, output, environment)
            result["source_snapshot_sha256"] = digest
        except (OSError, subprocess.CalledProcessError) as error:
            result = {"completed": False, "status": "ERROR", "error": str(error), "stages": []}
    result["evidence"] = str(output.relative_to(source)) if output.is_relative_to(source) else str(output)
    (output / "run.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    return result


def summarize_timings(records):
    valid = [record for record in records if record.get("completed")]
    by_stage = {}
    for record in valid:
        for stage in record["stages"]:
            by_stage.setdefault(stage["stage"], []).append(stage["elapsed_ms"])
    return {
        "valid_runs": len(valid),
        "by_stage_ms_avg": {stage: statistics.mean(values) for stage, values in by_stage.items()},
        "by_stage_ms_total": {stage: sum(values) for stage, values in by_stage.items()},
        "by_stage_runs": {stage: len(values) for stage, values in by_stage.items()},
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=("baseline", "seeds"))
    parser.add_argument("--runs", type=int, default=int(os.environ.get("RUNS", "5")))
    parser.add_argument("--out", type=Path)
    arguments = parser.parse_args()
    if sys.platform != "linux":
        parser.error("Run under Linux/WSL2 with the documented toolchain; Windows results are not substituted")
    if arguments.runs < 1:
        parser.error("--runs must be positive (at least 5 for the final study)")
    required = ("bash", "git", "dotnet", "node", "npm", "python3", "docker", "jq", "gitleaks", "semgrep", "trivy", "checkov", "syft", "opa")
    missing = [tool for tool in required if not shutil.which(tool)]
    if missing:
        parser.error("Missing tools: " + ", ".join(missing))
    for source in ("EPSS_CSV", "KEV_JSON"):
        if not os.environ.get(source) or not Path(os.environ[source]).is_file():
            parser.error(f"{source} must identify an existing frozen feed")
    output = arguments.out or ROOT / "evaluacion/results" / ("baseline.json" if arguments.mode == "baseline" else "seeds-summary.json")
    if output.exists():
        parser.error("Output exists; use --out with a new path to preserve evidence")
    dataset_path = ROOT / "evaluacion/dataset/seeds.yaml"
    dataset = yaml.safe_load(dataset_path.read_text(encoding="utf-8"))["seeds"]
    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
    run_root = ROOT / "evaluacion/results/runs" / run_id
    environment = {**os.environ, "ENRICH_OFFLINE": "true"}
    for name in ("EPSS_CSV", "KEV_JSON"):
        environment[name] = str(Path(environment[name]).resolve())
    report = {"schema_version": 1, "runs": arguments.runs, "run_id": run_id,
              "dataset_sha256": hashlib.sha256(dataset_path.read_bytes()).hexdigest(),
              "policy_sha256": hashlib.sha256((ROOT / "policies/gating.yaml").read_bytes()).hexdigest()}
    variants = [(None, "full", STAGES), (None, "build-only", ("build-test",))] if arguments.mode == "baseline" else [
        (seed, seed["id"].lower(), STAGES) for seed in dataset
    ]
    records = []
    for seed, variant, stages in variants:
        for repetition in range(1, arguments.runs + 1):
            record = run_variant(ROOT, seed, stages, run_root / variant / str(repetition), environment)
            record.update({"variant": variant, "seed": seed["id"].lower() if seed else None, "repetition": repetition})
            records.append(record)
    report["records"] = records
    report["completed"] = all(record["completed"] for record in records)
    if arguments.mode == "baseline":
        report.update(summarize_timings([record for record in records if record["variant"] == "full"]))
    else:
        report["seeds"] = records
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"Experiment records: {output}; completed={report['completed']}")
    return 0 if report["completed"] else 1


if __name__ == "__main__":
    sys.exit(main())