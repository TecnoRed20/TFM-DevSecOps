#!/usr/bin/env python3
"""Compara los hallazgos y la decisión de dos auditorías del mismo commit.

Uso: comparar.py carpeta-a carpeta-b --out resultado.json
Cada carpeta contiene findings.json, decision.json y, si existen, etapas.csv y trivy-version.json.
"""
from __future__ import annotations

import argparse
import csv
import json
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any

IMAGE_TAG = re.compile(r"tfm/([\w-]+):[0-9a-f]+")


def load(directory: Path) -> dict[str, Any]:
    decision = json.loads((directory / "decision.json").read_text(encoding="utf-8"))
    findings = json.loads((directory / "findings.json").read_text(encoding="utf-8"))["findings"]
    stages = {}
    if (directory / "etapas.csv").is_file():
        with (directory / "etapas.csv").open(encoding="utf-8") as stream:
            stages = {row["etapa"]: float(row["segundos"]) for row in csv.DictReader(stream)}
    # La etiqueta de imagen lleva el commit: se retira para comparar entre commits.
    keys = {(item["source"], item["category"], item["id"], item["package"],
             IMAGE_TAG.sub(r"tfm/\1", item["location"]), item["severity"]) for item in findings}
    return {"decision": decision, "findings": keys, "stages": stages}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("a", type=Path)
    parser.add_argument("b", type=Path)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    a, b = load(args.a), load(args.b)
    only_a, only_b = a["findings"] - b["findings"], b["findings"] - a["findings"]

    def summary(run: dict[str, Any]) -> dict[str, Any]:
        decision, traces = run["decision"], run["decision"]["trazabilidad"]
        return {
            "plataforma": decision["context"]["platform"], "commit": decision["context"]["commit"],
            "ejecucion": decision["context"]["run"], "decision": decision["decision"], "reglas": decision["rules"],
            "hallazgos": len(run["findings"]), "por_detector": Counter(key[0] for key in run["findings"]),
            "politica_sha256": traces["politica_sha256"], "epss": traces["epss"]["fecha"], "kev": traces["kev"]["fecha"],
            "base_trivy": (traces["trivy"] or {}).get("actualizada"), "segundos_por_etapa": run["stages"],
            "segundos": round(sum(run["stages"].values()), 1),
        }

    result = {
        "a": summary(a), "b": summary(b), "comunes": len(a["findings"] & b["findings"]),
        "solo_a": sorted(map(str, only_a)), "solo_b": sorted(map(str, only_b)),
        "misma_decision": a["decision"]["decision"] == b["decision"]["decision"] and a["decision"]["rules"] == b["decision"]["rules"],
        "mismos_hallazgos": not only_a and not only_b,
    }
    text = json.dumps(result, indent=2, ensure_ascii=False)
    if args.out:
        args.out.write_text(text + "\n", encoding="utf-8")
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
