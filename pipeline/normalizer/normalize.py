#!/usr/bin/env python3
"""Convierte los informes nativos de cada analizador al contrato común de hallazgos.

Un informe ausente, vacío o con formato inesperado es un error de ejecución
(código 2); nunca se interpreta como «sin hallazgos».
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any, Callable, Iterable

SEVERITIES = ("info", "low", "medium", "high", "critical")
CVE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
CVSS_ORDER = ("nvd", "ghsa", "redhat")
SEVERITY_ALIASES = {
    "critical": "critical", "high": "high", "medium": "medium", "low": "low",
    "info": "info", "unknown": "info", "none": "info",
    "error": "high", "warning": "medium", "note": "low",
}
# Solo se conservan las reglas de seguridad: el SARIF del compilador y el de
# ESLint contienen también avisos de estilo que no son hallazgos.
DOTNET_SECURITY_RULE = re.compile(r"^(SCS\d+|CA2100|CA23\d\d|CA3\d{3}|CA5\d{3}|EF100[23])$")
ESLINT_SECURITY_RULE = re.compile(r"^(security|no-unsanitized)/")


class ReportError(ValueError):
    """Informe ausente o inválido."""


def severity(value: Any) -> str:
    return SEVERITY_ALIASES.get(str(value or "info").lower(), "info")


def severity_from_cvss(score: float) -> str:
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score >= 0.1:
        return "low"
    return "info"


def select_cvss(ratings: dict[str, Any] | None, rule: str = "orden") -> tuple[float | None, str | None]:
    """Devuelve (puntuación v3, fuente) según D-05.

    `orden`: NVD, GHSA, Red Hat y después la primera fuente por orden alfabético.
    `maximo`: puntuación más alta entre fuentes; solo para el análisis de sensibilidad.
    """
    scores = {
        source.lower(): float(rating["V3Score"])
        for source, rating in (ratings or {}).items()
        if isinstance(rating, dict)
        and isinstance(rating.get("V3Score"), (int, float))
        and not isinstance(rating.get("V3Score"), bool)
    }
    if not scores:
        return None, None
    if rule == "maximo":
        source = max(sorted(scores), key=lambda name: scores[name])
    else:
        source = next((name for name in CVSS_ORDER if name in scores), min(scores))
    return scores[source], source


def read_report(path: Path) -> Any:
    if not path.is_file():
        raise ReportError(f"Falta el informe obligatorio: {path.name}")
    if path.stat().st_size == 0:
        raise ReportError(f"Informe vacío: {path.name}")
    try:
        return json.loads(path.read_text(encoding="utf-8-sig"))
    except json.JSONDecodeError as error:
        raise ReportError(f"Informe ilegible: {path.name}: {error}") from error


class Context:
    def __init__(self, roots: list[str], iac_severity: dict[str, Any], cvss_rule: str = "orden"):
        self.roots = [root.rstrip("/") + "/" for root in roots if root]
        self.iac = iac_severity
        self.cvss_rule = cvss_rule

    def relative(self, path: str) -> str:
        path = path.replace("\\", "/")
        if path.startswith("file://"):
            path = path[len("file://"):]
        for root in self.roots:
            if path.startswith(root):
                return path[len(root):]
        return path.lstrip("/")

    def iac_level(self, rule: str) -> str:
        return self.iac["severidades"].get(rule, self.iac["por_defecto"])


def finding(**values: Any) -> dict[str, Any]:
    result = {
        "id": "", "aliases": [], "source": "", "category": "",
        "severity": "info", "severity_source": None,
        "cvss": None, "cvss_source": None, "epss": None, "kev": False,
        "package": None, "fixed_in": None, "location": "",
        "vex_status": None, "rule_origin": None, "title": None,
    }
    result.update(values)
    if not result["id"] or not result["category"]:
        raise ReportError("Hallazgo sin identificador o categoría")
    return result


def identify(vulnerability: dict[str, Any]) -> tuple[str, list[str]]:
    """Prefiere el CVE: un GHSA sin traducir no recibiría EPSS ni KEV."""
    identifier = vulnerability.get("VulnerabilityID") or ""
    aliases = {str(item) for item in vulnerability.get("VendorIDs") or []}
    if not CVE.fullmatch(identifier):
        candidates = {match.upper() for alias in aliases for match in CVE.findall(alias)}
        if not candidates:
            candidates = {
                match.upper()
                for reference in vulnerability.get("References") or []
                if "nvd.nist.gov" in reference
                for match in CVE.findall(reference)
            }
        if len(candidates) == 1:
            aliases.add(identifier)
            identifier = candidates.pop()
    aliases.discard(identifier)
    return identifier, sorted(aliases)


def parse_trivy(data: Any, name: str, context: Context) -> Iterable[dict[str, Any]]:
    if not isinstance(data, dict) or "SchemaVersion" not in data:
        raise ReportError(f"No es un informe de Trivy: {name}")
    if data.get("ArtifactType") == "container_image" and not (data.get("Metadata") or {}).get("ImageID"):
        raise ReportError(f"Informe de imagen sin identificador: {name}")
    for result in data.get("Results") or []:
        target = context.relative(result.get("Target") or name)
        for item in result.get("Vulnerabilities") or []:
            identifier, aliases = identify(item)
            score, source = select_cvss(item.get("CVSS"), context.cvss_rule)
            declared = severity(item.get("Severity"))
            purl = (item.get("PkgIdentifier") or {}).get("PURL")
            yield finding(
                id=identifier, aliases=aliases, source="trivy", category="sca",
                severity=severity_from_cvss(score) if score is not None else declared,
                severity_source=declared, cvss=score, cvss_source=source,
                package=purl or f"{item.get('PkgName')}@{item.get('InstalledVersion')}",
                fixed_in=item.get("FixedVersion") or None,
                location=context.relative(item.get("PkgPath") or target),
                title=item.get("Title"),
            )
        for item in result.get("Secrets") or []:
            yield finding(
                id=item.get("RuleID"), source="trivy", category="secret",
                severity="high", severity_source=severity(item.get("Severity")),
                location=f"{target}:{item.get('StartLine', 0)}",
                rule_origin="general", title=item.get("Title"),
            )


def parse_sarif(data: Any, name: str, source: str, context: Context,
                accepts: Callable[[str], bool]) -> Iterable[dict[str, Any]]:
    if not isinstance(data, dict) or not isinstance(data.get("runs"), list) or not data["runs"]:
        raise ReportError(f"No es un informe SARIF: {name}")
    for run in data["runs"]:
        if any(item.get("executionSuccessful") is False for item in run.get("invocations") or []):
            raise ReportError(f"El analizador declara una ejecución fallida: {name}")
        driver = (run.get("tool") or {}).get("driver") or {}
        levels = {
            rule.get("id"): (rule.get("defaultConfiguration") or {}).get("level", "warning")
            for rule in driver.get("rules") or []
        }
        for item in run.get("results") or []:
            full_id = item.get("ruleId") or ""
            rule = full_id.rsplit(".", 1)[-1] if source == "semgrep" else full_id
            if not accepts(rule) or item.get("suppressions"):
                continue
            location = ""
            for place in (item.get("locations") or [])[:1]:
                physical = place.get("physicalLocation") or place.get("resultFile") or {}
                uri = (physical.get("artifactLocation") or {}).get("uri") or physical.get("uri") or ""
                line = (physical.get("region") or {}).get("startLine", 0)
                location = f"{context.relative(uri)}:{line}"
            declared = severity(item.get("level") or levels.get(full_id, "warning"))
            is_iac = rule in context.iac["severidades"] or "docker-compose" in full_id
            message = item.get("message")
            yield finding(
                id=rule, source=source, category="iac" if is_iac else "sast",
                severity=context.iac_level(rule) if is_iac else declared,
                severity_source=declared, location=location,
                rule_origin="propia" if rule.startswith("tfm-") else "general",
                title=(message.get("text") if isinstance(message, dict) else message or "")[:160],
            )


def parse_gitleaks(data: Any, name: str, context: Context) -> Iterable[dict[str, Any]]:
    if not isinstance(data, list):
        raise ReportError(f"No es un informe de Gitleaks: {name}")
    for item in data:
        rule = item.get("RuleID")
        commit = (item.get("Commit") or "")[:12]
        yield finding(
            id=rule, source="gitleaks", category="secret", severity="high",
            location=f"{context.relative(item.get('File') or '')}:{item.get('StartLine', 0)}"
                     + (f"@{commit}" if commit else ""),
            rule_origin="propia" if str(rule).startswith("tfm-") else "general",
            title=item.get("Description"),
        )


def parse_checkov(data: Any, name: str, context: Context) -> Iterable[dict[str, Any]]:
    blocks = data if isinstance(data, list) else [data]
    for block in blocks:
        if not isinstance(block, dict) or not isinstance(block.get("results"), dict):
            raise ReportError(f"No es un informe de Checkov: {name}")
        if (block.get("summary") or {}).get("parsing_errors"):
            raise ReportError(f"Checkov no pudo interpretar algún fichero: {name}")
        for item in block["results"].get("failed_checks") or []:
            rule = item.get("check_id")
            path = context.relative(item.get("repo_file_path") or item.get("file_path") or "")
            yield finding(
                id=rule, source="checkov", category="iac",
                severity=context.iac_level(rule), severity_source=item.get("severity"),
                location=f"{path}:{(item.get('file_line_range') or [0])[0]}",
                rule_origin="general", title=item.get("check_name"),
            )


def parse_trivy_config(data: Any, name: str, context: Context) -> Iterable[dict[str, Any]]:
    if not isinstance(data, dict) or "SchemaVersion" not in data:
        raise ReportError(f"No es un informe de Trivy config: {name}")
    for result in data.get("Results") or []:
        for item in result.get("Misconfigurations") or []:
            rule = item.get("ID")
            line = (item.get("CauseMetadata") or {}).get("StartLine", 0)
            yield finding(
                id=rule, source="trivy-config", category="iac",
                severity=context.iac_level(rule), severity_source=severity(item.get("Severity")),
                location=f"{context.relative(result.get('Target') or name)}:{line}",
                rule_origin="general", title=item.get("Title"),
            )


def required_reports(services: list[str]) -> list[str]:
    names = ["gitleaks.json", "semgrep.sarif", "checkov.json"]
    for service in services:
        names += [f"trivy-fs-{service}.json", f"trivy-image-{service}.json"]
        names.append("scs.sarif" if service == "api-dotnet" else f"eslint-{service}.sarif")
    return names


def parse_file(path: Path, context: Context) -> Iterable[dict[str, Any]]:
    data, name = read_report(path), path.name
    if name == "gitleaks.json":
        return parse_gitleaks(data, name, context)
    if name == "checkov.json":
        return parse_checkov(data, name, context)
    if name == "trivy-config.json":
        return parse_trivy_config(data, name, context)
    if name.startswith("trivy-"):
        return parse_trivy(data, name, context)
    if name == "semgrep.sarif":
        return parse_sarif(data, name, "semgrep", context, lambda _: True)
    if name == "scs.sarif":
        return parse_sarif(data, name, "dotnet-analyzers", context,
                           lambda rule: bool(DOTNET_SECURITY_RULE.match(rule)))
    if name.startswith("eslint-"):
        return parse_sarif(data, name, "eslint", context,
                           lambda rule: bool(ESLINT_SECURITY_RULE.match(rule)))
    raise ReportError(f"Informe no reconocido: {name}")


def technical_key(item: dict[str, Any]) -> tuple[Any, ...]:
    return item["source"], item["category"], item["id"], item["package"], item["location"]


def purl_base(package: str | None) -> str | None:
    return package.split("?", 1)[0] if package else package


def h2_key(item: dict[str, Any]) -> tuple[Any, ...]:
    """Unidad de H2 (D-10): cuenta una vez lo que se arregla una vez."""
    return item["category"], item["id"], purl_base(item["package"]) or item["location"]


def normalize(reports: Path, services: list[str], context: Context) -> dict[str, Any]:
    names = required_reports(services)
    if (reports / "trivy-config.json").is_file():
        names.append("trivy-config.json")
    unique: dict[tuple[Any, ...], dict[str, Any]] = {}
    inputs = []
    for name in names:
        path = reports / name
        items = list(parse_file(path, context))
        inputs.append({
            "informe": name, "hallazgos": len(items),
            "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        })
        for item in items:
            unique.setdefault(technical_key(item), item)
    findings = sorted(unique.values(), key=lambda item: tuple(str(part) for part in technical_key(item)))
    return {"esquema": "tfm-hallazgos/1", "informes": inputs, "findings": findings}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reports", type=Path, required=True)
    parser.add_argument("--services", nargs="+", required=True)
    parser.add_argument("--iac-severity", type=Path, required=True)
    parser.add_argument("--root", action="append", default=[], help="Prefijo que se elimina de las rutas")
    parser.add_argument("--cvss-rule", choices=("orden", "maximo"), default="orden")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    try:
        context = Context(args.root, read_report(args.iac_severity), args.cvss_rule)
        result = normalize(args.reports, args.services, context)
    except (ReportError, KeyError, TypeError, AttributeError) as error:
        print(f"[ERROR] normalización: {error}", file=sys.stderr)
        return 2
    args.out.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"normalizados {len(result['findings'])} hallazgos de {len(result['informes'])} informes")
    return 0


if __name__ == "__main__":
    sys.exit(main())
