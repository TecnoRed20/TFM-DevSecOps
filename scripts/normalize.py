#!/usr/bin/env python3
# =========================================================================
# normalize.py — normaliza reportes de Trivy / Dependency-Check / Semgrep /
# SecurityCodeScan (SARIF) / ESLint (SARIF) / Gitleaks / TruffleHog / Checkov
# a un formato común consumido por policies/gating.rego.
#
# Uso:
#   normalize.py --out reports/findings.json \
#                --trivy reports/trivy-*.json \
#                --dc reports/dc-*.json \
#                --semgrep reports/semgrep.sarif \
#                --eslint reports/eslint-*.sarif \
#                --scs reports/scs.sarif \
#                --gitleaks reports/gitleaks.json \
#                --trufflehog reports/trufflehog.json \
#                --checkov reports/checkov.json \
#                --trivy-config reports/trivy-config.json
# =========================================================================
from __future__ import annotations
import argparse, glob, hashlib, json, os, re, sys
from pathlib import Path
from datetime import date
from typing import Any, Iterable

# ----------------------- helpers -----------------------

SEV_MAP = {
    # canonical
    "critical": "critical", "high": "high", "medium": "medium",
    "low": "low", "info": "info", "unknown": "info", "none": "info",
    # variants
    "blocker": "critical", "error": "high", "warning": "medium",
    "note": "low", "moderate": "medium",
}

def sev(s: str | None) -> str:
    if not s:
        return "info"
    return SEV_MAP.get(str(s).lower(), "info")

def cvss_to_sev(score: float | None) -> str:
    if score is None:
        return "info"
    if score >= 9.0: return "critical"
    if score >= 7.0: return "high"
    if score >= 4.0: return "medium"
    if score >= 0.1: return "low"
    return "info"

def stable_id(*parts: str) -> str:
    raw = "|".join(p for p in parts if p)
    return hashlib.sha1(raw.encode("utf-8")).hexdigest()[:16]

def read_json(p: str) -> Any:
    with open(p, "r", encoding="utf-8-sig") as stream:
        return json.load(stream)

def read_trufflehog(path: str) -> Any:
    with open(path, "r", encoding="utf-8-sig") as stream:
        content = stream.read().strip()
    if not content:
        return []
    try:
        return json.loads(content)
    except json.JSONDecodeError:
        return [json.loads(line) for line in content.splitlines() if line.strip()]

def expand(patterns: list[str]) -> list[str]:
    out: list[str] = []
    for pat in patterns or []:
        matches = sorted(path for path in glob.glob(pat) if os.path.isfile(path))
        if not matches:
            raise FileNotFoundError(f"No report matches: {pat}")
        out.extend(matches)
    return list(dict.fromkeys(out))

def finding(**kw: Any) -> dict:
    base = {
        "id": "", "source": "", "category": "sca",
        "severity": "info", "cvss": None, "epss": None, "kev": False,
        "package": None, "fixed_in": None, "location": "", "vex_status": None,
        "title": None,
    }
    base.update(kw)
    if not base["id"]:
        base["id"] = stable_id(base["source"], base["location"], base.get("title") or "")
    return base

# ----------------------- parsers -----------------------

def parse_trivy(data: Any, file: str) -> Iterable[dict]:
    if not isinstance(data, dict) or not ("Results" in data or "SchemaVersion" in data):
        raise ValueError(f"Invalid Trivy report: {file}")
    out: list[dict] = []
    for res in data.get("Results", []) or []:
        target = res.get("Target", file)
        for v in res.get("Vulnerabilities", []) or []:
            scores = [value for rating in (v.get("CVSS") or {}).values()
                      for value in [rating.get("V3Score", rating.get("V2Score"))]
                      if isinstance(value, (int, float)) and not isinstance(value, bool)]
            score = max(scores) if scores else None
            severity = sev(v.get("Severity"))
            if score is not None:
                # Si Trivy no asigna severity, derivamos de CVSS
                severity = cvss_to_sev(float(score)) if severity == "info" else severity
            out.append(finding(
                id=v.get("VulnerabilityID", ""),
                source="trivy",
                category="sca",
                severity=severity,
                cvss=score,
                package=(v.get("PkgIdentifier") or {}).get("PURL") or f"{v.get('PkgName')}@{v.get('InstalledVersion')}",
                fixed_in=v.get("FixedVersion"),
                location=target,
                title=v.get("Title"),
            ))
        for secret in res.get("Secrets", []) or []:
            out.append(finding(
                id=secret.get("RuleID", "TRIVY-SECRET"), source="trivy-secret", category="secret",
                severity=sev(secret.get("Severity", "HIGH")),
                location=f"{target}:{secret.get('StartLine', '')}", title=secret.get("Title", "secret detected")
            ))
    out.extend(parse_trivy_config(data, file))
    return out

def parse_dependency_check(data: Any, file: str) -> Iterable[dict]:
    if not isinstance(data, dict) or not isinstance(data.get("dependencies"), list):
        raise ValueError(f"Invalid Dependency-Check report: {file}")
    out: list[dict] = []
    for dep in data.get("dependencies", []) or []:
        fp = dep.get("filePath") or dep.get("fileName") or file
        for v in dep.get("vulnerabilities", []) or []:
            score = v.get("cvssv3", {}).get("baseScore") or v.get("cvssv2", {}).get("score")
            severity = sev(v.get("severity")) if v.get("severity") else cvss_to_sev(score)
            out.append(finding(
                id=v.get("name", ""),
                source="dependency-check",
                category="sca",
                severity=severity,
                cvss=score,
                package=(dep.get("packages") or [{}])[0].get("id"),
                location=fp,
                title=v.get("description", "")[:120] if v.get("description") else None,
            ))
    return out

def parse_sarif(data: Any, file: str, source_hint: str, category: str) -> Iterable[dict]:
    if not isinstance(data, dict) or not isinstance(data.get("runs"), list):
        raise ValueError(f"Invalid SARIF report: {file}")
    out: list[dict] = []
    for run in data.get("runs", []) or []:
        if any(invocation.get("executionSuccessful") is False for invocation in run.get("invocations", [])):
            raise ValueError(f"Scanner execution failed: {file}")
        tool = (run.get("tool", {}).get("driver", {}) or {}).get("name", source_hint)
        rules = {r.get("id"): r for r in (run.get("tool", {}).get("driver", {}).get("rules", []) or [])}
        for r in run.get("results", []) or []:
            rid = r.get("ruleId", "")
            rule = rules.get(rid, {})
            level = r.get("level") or rule.get("defaultConfiguration", {}).get("level", "warning")
            # Heurística de severidad: rule properties.security-severity (CVSS-like)
            score = None
            props = rule.get("properties", {}) or {}
            try:
                score = float(props.get("security-severity")) if props.get("security-severity") else None
            except Exception:
                score = None
            severity = cvss_to_sev(score) if score is not None else sev(level)
            loc = ""
            locs = r.get("locations") or []
            if locs:
                pl = (locs[0].get("physicalLocation") or {})
                uri = (pl.get("artifactLocation") or {}).get("uri", "")
                line = (pl.get("region") or {}).get("startLine", "")
                loc = f"{uri}:{line}" if line else uri
            out.append(finding(
                id=rid,
                source=source_hint,
                category=category,
                severity=severity,
                cvss=score,
                location=loc or file,
                title=(r.get("message") or {}).get("text", "")[:120],
            ))
    return out

def parse_gitleaks(data: Any, file: str) -> Iterable[dict]:
    if not isinstance(data, list) and not (isinstance(data, dict) and isinstance(data.get("findings"), list)):
        raise ValueError(f"Invalid Gitleaks report: {file}")
    items = data if isinstance(data, list) else (data.get("findings") or [])
    out = []
    for it in items:
        out.append(finding(
            id=it.get("RuleID") or it.get("ruleID") or "GITLEAKS",
            source="gitleaks",
            category="secret",
            severity="high",
            location=f"{it.get('File','')}:{it.get('StartLine','')}",
            title=it.get("Description") or "secret leaked",
        ))
    return out

def parse_trufflehog(data: Any, file: str) -> Iterable[dict]:
    # TruffleHog emite NDJSON; aceptamos también un único JSON list.
    out = []
    rows: list[dict] = []
    if isinstance(data, list):
        rows = data
    elif isinstance(data, dict):
        rows = [data]
    else:
        raise ValueError(f"Invalid TruffleHog report: {file}")
    for r in rows:
        det = r.get("DetectorName") or r.get("detector_name") or "trufflehog"
        out.append(finding(
            id=f"TH-{det}",
            source="trufflehog",
            category="secret",
            severity="high" if r.get("Verified") else "medium",
            location=(r.get("SourceMetadata", {}).get("Data", {}).get("Git", {}).get("file") or file),
            title=f"detector={det} verified={r.get('Verified', False)}",
        ))
    return out

def parse_checkov(data: Any, file: str) -> Iterable[dict]:
    if not isinstance(data, (dict, list)):
        raise ValueError(f"Invalid Checkov report: {file}")
    out = []
    # Soporte para outputs múltiples y único
    blocks = data if isinstance(data, list) else [data]
    for block in blocks:
        if not isinstance(block, dict) or "results" not in block:
            raise ValueError(f"Invalid Checkov results: {file}")
        results = (block.get("results") or {}).get("failed_checks", []) or []
        for c in results:
            sevtxt = (c.get("severity") or "").lower() if c.get("severity") else None
            severity = sev(sevtxt) if sevtxt else "medium"
            out.append(finding(
                id=c.get("check_id"),
                source="checkov",
                category="iac",
                severity=severity,
                location=f"{c.get('file_path','')}:{(c.get('file_line_range') or [0])[0]}",
                title=c.get("check_name"),
            ))
    return out

def parse_trivy_config(data: Any, file: str) -> Iterable[dict]:
    if not isinstance(data, dict) or not ("Results" in data or "SchemaVersion" in data):
        raise ValueError(f"Invalid Trivy config report: {file}")
    out = []
    for res in data.get("Results", []) or []:
        target = res.get("Target", file)
        for m in res.get("Misconfigurations", []) or []:
            out.append(finding(
                id=m.get("ID", ""),
                source="trivy-config",
                category="iac",
                severity=sev(m.get("Severity")),
                location=f"{target}:{(m.get('CauseMetadata') or {}).get('StartLine','')}",
                title=m.get("Title"),
            ))
    return out

# ----------------------- VEX overlay -----------------------

def apply_vex(findings: list[dict], vex_path: str | None) -> list[dict]:
    if not vex_path:
        return findings
    vex = read_json(vex_path)
    if not isinstance(vex, dict) or vex.get("bomFormat") != "CycloneDX":
        raise ValueError("VEX must be a CycloneDX document")
    # CycloneDX VEX: vulnerabilities[].analysis.state ∈ {not_affected, exploitable, in_triage, false_positive, resolved}
    index: dict[tuple[str, str], str] = {}
    for v in vex.get("vulnerabilities", []) or []:
        vid = v.get("id")
        analysis = v.get("analysis") or {}
        state = (analysis.get("state") or "").lower()
        if not vid or state not in ("not_affected", "false_positive", "resolved", "fixed"):
            continue
        refs = [affected.get("ref") for affected in v.get("affects", []) if affected.get("ref")]
        properties = {item.get("name"): item.get("value") for item in v.get("properties", [])}
        expires = properties.get("tfm:expires")
        if not refs or not analysis.get("detail") or not expires:
            raise ValueError(f"VEX {vid} requires scoped affects, evidence detail and tfm:expires")
        if state in ("not_affected", "false_positive") and not analysis.get("justification"):
            raise ValueError(f"VEX {vid} requires a justification")
        if date.fromisoformat(expires) < date.today():
            continue
        if state in ("not_affected", "false_positive"):
            status = "not_affected"
        else:
            status = "fixed"
        for ref in refs:
            index[(vid, ref)] = status
    for f in findings:
        key = (f["id"], f["package"])
        if key in index:
            f["vex_status"] = index[key]
    return findings

# ----------------------- main -----------------------

def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--trivy", nargs="*", action="extend", default=[])
    ap.add_argument("--dc", nargs="*", default=[])
    ap.add_argument("--semgrep", nargs="*", default=[])
    ap.add_argument("--eslint", nargs="*", action="extend", default=[])
    ap.add_argument("--scs", nargs="*", action="extend", default=[])
    ap.add_argument("--gitleaks", nargs="*", default=[])
    ap.add_argument("--trufflehog", nargs="*", default=[])
    ap.add_argument("--checkov", nargs="*", default=[])
    ap.add_argument("--trivy-config", nargs="*", default=[])
    ap.add_argument("--vex", default=None)
    args = ap.parse_args()

    findings: list[dict] = []
    if not any((args.trivy, args.dc, args.semgrep, args.eslint, args.scs,
                args.gitleaks, args.trufflehog, args.checkov, args.trivy_config)):
        ap.error("At least one scanner report is required")

    for f in expand(args.trivy):
        findings.extend(parse_trivy(read_json(f), f))
    for f in expand(args.dc):
        findings.extend(parse_dependency_check(read_json(f), f))
    for f in expand(args.semgrep):
        findings.extend(parse_sarif(read_json(f), f, "semgrep", "sast"))
    for f in expand(args.eslint):
        findings.extend(parse_sarif(read_json(f), f, "eslint", "sast"))
    for f in expand(args.scs):
        findings.extend(parse_sarif(read_json(f), f, "securitycodescan", "sast"))
    for f in expand(args.gitleaks):
        findings.extend(parse_gitleaks(read_json(f), f))
    for f in expand(args.trufflehog):
        findings.extend(parse_trufflehog(read_trufflehog(f), f))
    for f in expand(args.checkov):
        findings.extend(parse_checkov(read_json(f), f))
    for f in expand(args.trivy_config):
        findings.extend(parse_trivy_config(read_json(f), f))

    seen: set[tuple] = set()
    deduped: list[dict] = []
    for f in findings:
        k = (f["source"], f["category"], f["id"], f["package"], f["location"])
        if k in seen: continue
        seen.add(k)
        deduped.append(f)

    # VEX overlay
    deduped = apply_vex(deduped, args.vex)

    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as out:
        json.dump({"findings": deduped}, out, indent=2)
    print(f"normalize: {len(deduped)} findings → {args.out}")
    return 0

if __name__ == "__main__":
    sys.exit(main())
