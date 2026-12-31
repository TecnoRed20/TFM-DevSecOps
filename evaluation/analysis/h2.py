#!/usr/bin/env python3
"""H2: prepara la hoja de etiquetado y compara las dos políticas.

preparar  extrae los hallazgos únicos que bloquea CVSS, sin puntuación, EPSS, KEV ni decisión
comparar  cruza las etiquetas con las dos políticas y calcula las métricas prerregistradas
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import subprocess
import sys
import tarfile
import tempfile
from collections import Counter
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pipeline" / "normalizer"))
from normalize import h2_key, identify, purl_base  # noqa: E402

PACKAGE = ROOT / "evaluation" / "data" / "paquetes" / "bloqueado-piloto.tar.gz"
LABELS = ROOT / "evaluation" / "data" / "h2-etiquetas.csv"
COLUMNS = ["id", "componente", "imagenes", "corregido_en", "titulo", "a1_presencia", "a2_correccion", "a3_exposicion", "motivo_a3"]
Key = tuple[Any, ...]


def decide(work: Path, policy: str, cvss_rule: str = "orden", epss: float | None = None) -> tuple[list[dict], set[Key]]:
    """Ejecuta la etapa de decisión real y devuelve los hallazgos y las claves bloqueadas."""
    context = dict(line.split("=", 1) for line in (work / "contexto.env").read_text().split())
    policy_file = ROOT / "policy" / policy
    if epss is not None:
        policy_file = work / f"epss-{epss}.yaml"
        policy_file.write_text((ROOT / "policy" / policy).read_text(encoding="utf-8")
                               .replace("epss_gt: 0.5", f"epss_gt: {epss}"), encoding="utf-8")
    environment = {**os.environ, "REPORTS_DIR": str(work / "reports"), "SNAPSHOT_DIR": str(work / "instantaneas"),
                   "DECISION_DATE": context["DECISION_DATE"], "REPORT_ROOT": context["REPORT_ROOT"],
                   "POLICY_BRANCH": "main", "POLICY_COMMIT": context["PACKAGE_COMMIT"],
                   "POLICY_FILE": str(policy_file), "CVSS_RULE": cvss_rule}
    environment.pop("GITHUB_STEP_SUMMARY", None)
    result = subprocess.run(["bash", str(ROOT / "pipeline" / "scripts" / "decide.sh")],
                            env=environment, capture_output=True, text=True)
    if result.returncode not in (0, 1):
        raise SystemExit(result.stderr)
    findings = json.loads((work / "reports" / "findings.json").read_text(encoding="utf-8"))["findings"]
    decision = json.loads((work / "reports" / "decision.json").read_text(encoding="utf-8"))
    blocked = {(item["category"], item["finding"], purl_base(item["package"]) or item["location"])
               for item in decision["violations"]}
    return findings, blocked


def prepare(work: Path, output: Path) -> None:
    findings, blocked = decide(work, "gating-cvss.yaml")
    images = {service: json.loads((work / "sbom" / f"{service}-image.cdx.json").read_text(encoding="utf-8"))
              for service in ("api-dotnet", "svc-node", "web-react")}
    contents = {service: {purl_base(item.get("purl")) for item in sbom["components"]} for service, sbom in images.items()}
    reported: dict[Key, set[str]] = {}
    for service in images:
        report = json.loads((work / "reports" / f"trivy-image-{service}.json").read_text(encoding="utf-8"))
        for result in report.get("Results") or []:
            for item in result.get("Vulnerabilities") or []:
                purl = purl_base((item.get("PkgIdentifier") or {}).get("PURL"))
                reported.setdefault(("sca", identify(item)[0], purl), set()).add(service)
    rows = {}
    for item in findings:
        key = h2_key(item)
        if item["category"] != "sca" or key not in blocked:
            continue
        where = reported.get(key, set()) | {service for service, purls in contents.items() if key[2] in purls}
        row = rows.setdefault(key, {
            "id": item["id"], "componente": key[2], "imagenes": " ".join(sorted(where)),
            "corregido_en": item["fixed_in"] or "", "titulo": item["title"] or "",
            "a1_presencia": "si" if where else "no", "a2_correccion": "si" if item["fixed_in"] else "no",
            "a3_exposicion": "", "motivo_a3": ""})
        row["corregido_en"] = row["corregido_en"] or item["fixed_in"] or ""
    with output.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, COLUMNS, lineterminator="\n")
        writer.writeheader()
        writer.writerows(sorted(rows.values(), key=lambda row: (row["imagenes"], row["componente"], row["id"])))
    print(f"{len(rows)} hallazgos únicos; pendientes de A3: "
          f"{sum(row['a1_presencia'] == row['a2_correccion'] == 'si' for row in rows.values())}")


def label(row: dict[str, str]) -> str:
    values = row["a1_presencia"], row["a2_correccion"], row["a3_exposicion"]
    if "no" in values:
        return "no accionable"
    if values == ("si", "si", "si"):
        return "accionable"
    if values == ("si", "si", "indeterminado"):
        return "indeterminado"
    raise SystemExit(f"Etiqueta incompleta: {row['id']} {row['componente']}")


def percentage(part: int, total: int) -> float | None:
    return round(100 * part / total, 1) if total else None


def metrics(labels: dict[Key, str], cvss: set[Key], risk: set[Key]) -> dict[str, Any]:
    groups = {name: {key for key, value in labels.items() if value == name and key in cvss}
              for name in ("accionable", "no accionable", "indeterminado")}
    table = {name: {"cvss": len(keys), "riesgo": len(keys & risk), "liberados": len(keys - risk),
                    "liberados_pct": percentage(len(keys - risk), len(keys))} for name, keys in groups.items()}
    extra = {key for key in risk - cvss if key[0] == "sca"}
    total = sum(len(keys) for keys in groups.values())
    kept = sum(len(keys & risk) for keys in groups.values())
    return {"por_etiqueta": table, "solo_riesgo": len(extra),
            "reduccion_no_accionables_pct": table["no accionable"]["liberados_pct"],
            "reduccion_total_pct": percentage(total - kept, total),
            "accionables_perdidos": table["accionable"]["liberados"],
            "accionables_perdidos_pct": table["accionable"]["liberados_pct"]}


def compare(work: Path, output: Path) -> None:
    with LABELS.open(encoding="utf-8") as stream:
        rows = list(csv.DictReader(stream))
    labels = {("sca", row["id"], row["componente"]): label(row) for row in rows}
    findings, cvss = decide(work, "gating-cvss.yaml")
    _, risk = decide(work, "gating.yaml")
    sca = {key for key in cvss if key[0] == "sca"}
    if sca != set(labels):
        raise SystemExit(f"Las etiquetas no cubren el conjunto: faltan {len(sca - set(labels))}, sobran {len(set(labels) - sca)}")
    kev = {h2_key(item) for item in findings if item["kev"]}
    main = metrics(labels, sca, risk)
    result = {
        "conjunto": {"hallazgos_unicos_sca": len({h2_key(item) for item in findings if item["category"] == "sca"}),
                     "bloqueados_cvss": len(sca), "bloqueados_riesgo": len({key for key in risk if key[0] == "sca"}),
                     "bloqueos_totales_cvss": len(cvss), "bloqueos_totales_riesgo": len(risk)},
        "etiquetas": Counter(labels.values()),
        "motivo_no_accionable": Counter("sin corrección" if row["a2_correccion"] == "no" else "sin exposición"
                                        for row in rows if label(row) == "no accionable"),
        **main, "discriminacion_pp": round(main["reduccion_no_accionables_pct"] - (main["accionables_perdidos_pct"] or 0), 1),
        "kev": {"presentes": len(kev), "bloqueados_cvss": len(kev & cvss), "bloqueados_riesgo": len(kev & risk)},
        "accionables": [{"id": row["id"], "componente": row["componente"],
                         "bloquea_riesgo": ("sca", row["id"], row["componente"]) in risk}
                        for row in rows if label(row) == "accionable"],
    }
    result["h2_aceptada"] = main["reduccion_no_accionables_pct"] >= 30 and len(kev) == len(kev & risk)
    result["sensibilidad"] = {
        "epss": {str(value): metrics(labels, sca, decide(work, "gating.yaml", epss=value)[1]) for value in (0.01, 0.05, 0.1, 0.5)},
        "indeterminados_como_accionables": metrics({key: "accionable" if value == "indeterminado" else value for key, value in labels.items()}, sca, risk),
        "indeterminados_como_no_accionables": metrics({key: "no accionable" if value == "indeterminado" else value for key, value in labels.items()}, sca, risk),
        "cvss_maximo": {name: len({key for key in decide(work, policy, "maximo")[1] if key[0] == "sca"})
                        for name, policy in (("cvss", "gating-cvss.yaml"), ("riesgo", "gating.yaml"))},
    }
    output.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps({key: value for key, value in result.items() if key not in ("sensibilidad", "accionables")}, indent=2, ensure_ascii=False))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("action", choices=("preparar", "comparar"))
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        with tarfile.open(PACKAGE) as archive:
            archive.extractall(directory, filter="data")
        (prepare if args.action == "preparar" else compare)(Path(directory), args.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
