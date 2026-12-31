#!/usr/bin/env python3
"""Añade EPSS, KEV y VEX a los hallazgos normalizados.

Las tres fuentes se leen siempre de ficheros. Con `--download` se obtienen antes
las instantáneas oficiales; si no responden, es un error de ejecución.
"""
from __future__ import annotations

import argparse
import csv
import gzip
import hashlib
import io
import json
import re
import sys
import urllib.request
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from normalize import CVE, purl_base

EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
VEX_STATES = {
    "not_affected": "not_affected", "false_positive": "not_affected", "resolved": "fixed",
    "exploitable": "affected", "in_triage": "under_investigation",
}
VEX_MAX_DAYS = 184


class FeedError(ValueError):
    """Instantánea ausente o inválida."""


def download(directory: Path) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    for url, name in ((EPSS_URL, "epss.csv.gz"), (KEV_URL, "kev.json")):
        request = urllib.request.Request(url, headers={"User-Agent": "tfm-devsecops"})
        with urllib.request.urlopen(request, timeout=60) as response:
            (directory / name).write_bytes(response.read())


def load_epss(directory: Path) -> tuple[dict[str, float], dict[str, Any]]:
    path = next((directory / name for name in ("epss.csv.gz", "epss.csv") if (directory / name).is_file()), None)
    if path is None:
        raise FeedError("Falta la instantánea de EPSS")
    raw = path.read_bytes()
    text = (gzip.decompress(raw) if path.suffix == ".gz" else raw).decode("utf-8-sig")
    header = re.match(r"#model_version:([^,\s]+),score_date:(\S+)", text)
    rows = csv.DictReader(io.StringIO("\n".join(line for line in text.splitlines() if not line.startswith("#"))))
    if not rows.fieldnames or not {"cve", "epss"} <= set(rows.fieldnames):
        raise FeedError("EPSS no tiene las columnas esperadas")
    scores = {}
    for row in rows:
        score = float(row["epss"])
        if not 0 <= score <= 1:
            raise FeedError("EPSS fuera del intervalo de 0 a 1")
        scores[row["cve"].upper()] = score
    if not scores:
        raise FeedError("EPSS no contiene puntuaciones")
    return scores, {
        "fichero": path.name, "sha256": hashlib.sha256(raw).hexdigest(), "entradas": len(scores),
        "fecha": header.group(2) if header else None, "modelo": header.group(1) if header else None,
    }


def load_kev(directory: Path) -> tuple[set[str], dict[str, Any]]:
    path = directory / "kev.json"
    if not path.is_file():
        raise FeedError("Falta la instantánea de KEV")
    raw = path.read_bytes()
    data = json.loads(raw.decode("utf-8-sig"))
    entries = data.get("vulnerabilities") if isinstance(data, dict) else None
    if not isinstance(entries, list) or not entries:
        raise FeedError("KEV no contiene vulnerabilidades")
    return {entry["cveID"].upper() for entry in entries}, {
        "fichero": path.name, "sha256": hashlib.sha256(raw).hexdigest(), "entradas": len(entries),
        "fecha": data.get("dateReleased"), "version": data.get("catalogVersion"),
    }


def load_vex(path: Path, today: date) -> tuple[dict[tuple[str, str], dict[str, Any]], list[dict[str, Any]]]:
    """Devuelve las excepciones vigentes y las caducadas; una incompleta es un error."""
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(data, dict) or data.get("bomFormat") != "CycloneDX":
        raise FeedError("El VEX no es un documento CycloneDX")
    active: dict[tuple[str, str], dict[str, Any]] = {}
    expired = []
    for item in data.get("vulnerabilities") or []:
        identifier = item.get("id")
        analysis = item.get("analysis") or {}
        properties = {entry.get("name"): entry.get("value") for entry in item.get("properties") or []}
        state = analysis.get("state")
        references = [entry.get("ref") for entry in item.get("affects") or [] if entry.get("ref")]
        missing = [name for name, value in (
            ("id", identifier), ("affects", references), ("analysis.detail", analysis.get("detail")),
            ("tfm:responsable", properties.get("tfm:responsable")),
            ("tfm:emitida", properties.get("tfm:emitida")), ("tfm:caduca", properties.get("tfm:caduca")),
        ) if not value]
        if state in ("not_affected", "false_positive") and not analysis.get("justification"):
            missing.append("analysis.justification")
        if state not in VEX_STATES:
            missing.append("analysis.state válido")
        if missing:
            raise FeedError(f"Excepción VEX incompleta ({identifier}): falta {', '.join(missing)}")
        issued, expires = (date.fromisoformat(properties[name]) for name in ("tfm:emitida", "tfm:caduca"))
        if expires - issued > timedelta(days=VEX_MAX_DAYS) or expires < issued:
            raise FeedError(f"Excepción VEX con vigencia no permitida ({identifier})")
        record = {
            "id": identifier, "estado": VEX_STATES[state], "justificacion": analysis.get("justification"),
            "motivo": analysis["detail"], "responsable": properties["tfm:responsable"],
            "caduca": properties["tfm:caduca"], "componentes": references,
        }
        if expires < today:
            expired.append(record)
            continue
        for reference in references:
            active[identifier, purl_base(reference)] = record
    return active, expired


def enrich(data: dict[str, Any], snapshots: Path, vex_path: Path, today: date) -> dict[str, Any]:
    epss, epss_info = load_epss(snapshots)
    kev, kev_info = load_kev(snapshots)
    active, expired = load_vex(vex_path, today)
    applied: dict[tuple[str, str], dict[str, Any]] = {}
    missing = set()
    for item in data["findings"]:
        if CVE.fullmatch(item["id"]):
            item["epss"] = epss.get(item["id"].upper())
            item["kev"] = item["id"].upper() in kev
            if item["epss"] is None:
                missing.add(item["id"])
        if item["category"] == "sca":
            key = (item["id"], purl_base(item["package"]))
            if key in active:
                item["vex_status"] = active[key]["estado"]
                applied[key] = active[key]
    data["enriquecimiento"] = {
        "epss": epss_info, "kev": kev_info, "sin_epss": sorted(missing),
        "vex": {
            "sha256": hashlib.sha256(vex_path.read_bytes()).hexdigest(),
            "aplicadas": [{**record, "componente": key[1]} for key, record in sorted(applied.items())],
            "caducadas": expired, "fecha_de_referencia": today.isoformat(),
        },
    }
    return data


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--in", dest="source", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--snapshots", type=Path, required=True)
    parser.add_argument("--vex", type=Path, required=True)
    parser.add_argument("--download", action="store_true")
    parser.add_argument("--today", type=date.fromisoformat, default=datetime.now(timezone.utc).date(),
                        help="Fecha para la caducidad de VEX; permite recalcular un paquete antiguo")
    args = parser.parse_args()
    try:
        if args.download:
            download(args.snapshots)
        data = enrich(json.loads(args.source.read_text(encoding="utf-8")), args.snapshots, args.vex, args.today)
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        print(f"[ERROR] enriquecimiento: {error}", file=sys.stderr)
        return 2
    args.out.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    info = data["enriquecimiento"]
    print(f"EPSS {info['epss']['fecha'] or 'sin fecha'} · KEV {info['kev']['fecha'] or 'sin fecha'} · "
          f"sin EPSS: {len(info['sin_epss'])} · VEX aplicadas: {len(info['vex']['aplicadas'])}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
