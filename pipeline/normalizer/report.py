#!/usr/bin/env python3
"""Completa la decisión con su contexto y genera el informe legible.

Responde a tres preguntas: qué ha bloqueado, por qué y qué hay que cambiar.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any

from normalize import purl_base

NAMES = {"sca": "Dependencias", "sast": "Código", "secret": "Secretos", "iac": "Infraestructura"}
LEVELS = {"critical": "crítica", "high": "alta", "medium": "media", "low": "baja", "info": "informativa"}
MODES = {"block": "bloqueo", "warn": "aviso"}


def policy_hash(directory: Path) -> str:
    """Identifica la política completa: lógica, datos, severidades y excepciones."""
    digest = hashlib.sha256()
    for path in sorted(directory.glob("*")):
        if path.is_file():
            digest.update(path.name.encode() + b"\0" + path.read_bytes() + b"\0")
    return digest.hexdigest()


def trivy_database(path: Path) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    data = json.loads(path.read_text(encoding="utf-8"))
    database = data.get("VulnerabilityDB") or {}
    return {"version": data.get("Version"), "actualizada": database.get("UpdatedAt"),
            "descargada": database.get("DownloadedAt")}


def number(value: float | None, digits: int) -> str:
    return "sin dato" if value is None else f"{value:.{digits}f}".replace(".", ",")


def remedy(violation: dict[str, Any]) -> str:
    if violation["category"] == "sca":
        fixed = violation["fixed_in"]
        return f"Actualizar a {fixed}" if fixed else "Sin versión corregida: sustituir o justificar con VEX"
    if violation["category"] == "secret":
        return "Revocar la credencial y retirarla del histórico"
    if violation["category"] == "iac":
        return "Corregir la configuración indicada"
    return "Corregir el código o suprimir con justificación"


def cell(text: Any) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def markdown(decision: dict[str, Any]) -> str:
    summary, context, traces = decision["summary"], decision["context"], decision["trazabilidad"]
    lines = [
        f"# Entrega {decision['decision'].upper()}", "",
        f"- **Rama y modo:** `{context['branch']}` · {MODES[decision['mode']]}",
        f"- **Commit:** `{context['commit'][:12]}`",
        f"- **Política:** {decision['policy']} · `{traces['politica_sha256'][:12]}`",
        f"- **Infracciones:** {summary['violations']} de {summary['findings']} hallazgos", "",
    ]
    groups: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for violation in decision["violations"]:
        groups[violation["finding"], purl_base(violation["package"]) or violation["location"]].append(violation)
    if groups:
        lines += ["## Qué ha fallado y qué hay que cambiar", "",
                  "| Hallazgo | Dónde | Por qué | Qué cambiar |", "| --- | --- | --- | --- |"]
        for (identifier, where), items in sorted(groups.items()):
            first = items[0]
            reasons = "; ".join(sorted({f"`{item['rule']}` {item['reason']}" for item in items}))
            detail = f"Severidad {LEVELS[first['severity']]}"
            if first["category"] == "sca":
                detail += (f", CVSS {number(first['cvss'], 1)} ({first['cvss_source'] or 'herramienta'}), "
                           f"EPSS {number(first['epss'], 3)}{', en KEV' if first['kev'] else ''}")
            places = sorted({item["location"] for item in items})
            place = where if where in places else f"{where} ({places[0]}{f' y {len(places) - 1} más' if len(places) > 1 else ''})"
            lines.append(f"| {cell(identifier)}<br>{detail} | `{cell(place)}` | {cell(reasons)} | {cell(remedy(first))} |")
        lines.append("")
    else:
        lines += ["Ningún hallazgo incumple la política.", ""]
    exceptions = decision["excepciones"]
    if exceptions["aplicadas"] or exceptions["caducadas"]:
        lines += ["## Excepciones VEX", "", "| Vulnerabilidad | Componente | Estado | Motivo | Responsable | Caduca |",
                  "| --- | --- | --- | --- | --- | --- |"]
        for item in exceptions["aplicadas"]:
            lines.append("| " + " | ".join(cell(item[key]) for key in
                         ("id", "componente", "estado", "motivo", "responsable", "caduca")) + " |")
        for item in exceptions["caducadas"]:
            lines.append(f"| {item['id']} | {cell(', '.join(item['componentes']))} | **caducada: no se aplica** | "
                         f"{cell(item['motivo'])} | {cell(item['responsable'])} | {item['caduca']} |")
        lines.append("")
    if decision["kev_con_excepcion"]:
        lines += [f"> KEV con excepción, bloqueados igualmente: {', '.join(decision['kev_con_excepcion'])}", ""]
    lines += ["## Resumen", "", "| Categoría | Hallazgos |", "| --- | ---: |"]
    lines += [f"| {NAMES[key]} | {value} |" for key, value in sorted(summary["by_category"].items())]
    lines += ["", "| Severidad efectiva | Hallazgos |", "| --- | ---: |"]
    lines += [f"| {LEVELS[key]} | {summary['by_severity'][key]} |" for key in LEVELS if key in summary["by_severity"]]
    database = traces["trivy"] or {}
    lines += ["", f"EPSS: {traces['epss']['fecha'] or 'sin fecha'} · KEV: {traces['kev']['fecha'] or 'sin fecha'} · "
                  f"base de Trivy: {database.get('actualizada') or 'no registrada'}", ""]
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--decision", type=Path, required=True)
    parser.add_argument("--findings", type=Path, required=True)
    parser.add_argument("--policy-dir", type=Path, required=True)
    parser.add_argument("--trivy-version", type=Path, required=True)
    parser.add_argument("--markdown", type=Path, required=True)
    args = parser.parse_args()
    try:
        decision = json.loads(args.decision.read_text(encoding="utf-8"))
        data = json.loads(args.findings.read_text(encoding="utf-8"))
        enrichment = data["enriquecimiento"]
        decision["excepciones"] = {key: enrichment["vex"][key] for key in ("aplicadas", "caducadas")}
        decision["trazabilidad"] = {
            "politica_sha256": policy_hash(args.policy_dir), "epss": enrichment["epss"], "kev": enrichment["kev"],
            "trivy": trivy_database(args.trivy_version), "informes": data["informes"],
        }
        text = markdown(decision)
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f"[ERROR] informe: {error!r}", file=sys.stderr)
        return 2
    args.decision.write_text(json.dumps(decision, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    args.markdown.write_text(text, encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
