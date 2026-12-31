#!/usr/bin/env python3
"""H3: sobrecoste de AUDIT frente a BASE-T, y estabilidad de la decisión.

Espera carpetas `h3-p<par>-<configuración>/` con ficha.json y etapas.csv. El par 0 es
de calentamiento y se excluye. Solo usa la biblioteca estándar.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import itertools
import json
import re
import statistics
import sys
from pathlib import Path
from typing import Any

THRESHOLD = 600
SECURITY = ("secrets", "sast", "sca", "iac", "image-scan", "sbom", "decide")


def describe(values: list[float]) -> dict[str, float]:
    return {"n": len(values), "media": round(statistics.mean(values), 2), "mediana": round(statistics.median(values), 2),
            "desviacion": round(statistics.stdev(values), 2) if len(values) > 1 else 0.0,
            "minimo": round(min(values), 2), "maximo": round(max(values), 2)}


def permutation(differences: list[float]) -> float:
    """Prueba de permutación pareada exacta, a dos colas, sobre la media."""
    observed = abs(sum(differences))
    signs = list(itertools.product((1, -1), repeat=len(differences)))
    extreme = sum(abs(sum(sign * value for sign, value in zip(row, differences))) >= observed - 1e-9 for row in signs)
    return extreme / len(signs)


def fingerprint(directory: Path) -> str:
    findings = json.loads((directory / "findings.json").read_text(encoding="utf-8"))["findings"]
    keys = sorted([item["source"], item["category"], item["id"], item["package"] or "", item["location"], item["severity"]]
                  for item in findings)
    return hashlib.sha256(json.dumps(keys).encode()).hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("runs", type=Path)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    runs: dict[int, dict[str, dict[str, Any]]] = {}
    invalid, setup = [], []
    for directory in sorted(args.runs.iterdir()):
        match = re.fullmatch(r"h3-p(\d+)-(base-t|audit)", directory.name)
        if not match:
            continue
        sheet = directory / "ficha.json"
        data = json.loads(sheet.read_text(encoding="utf-8")) if sheet.is_file() else {"valida": False}
        if not data["valida"]:
            invalid.append(directory.name)
            continue
        with (directory / "etapas.csv").open(encoding="utf-8") as stream:
            data["etapas"] = {row["etapa"]: float(row["segundos"]) for row in csv.DictReader(stream)}
        if (directory / "preparacion.csv").is_file():
            setup.append(float((directory / "preparacion.csv").read_text().strip().split(",")[1]))
        if match.group(2) == "audit":
            data["huella"] = fingerprint(directory)
        runs.setdefault(int(match.group(1)), {})[match.group(2)] = data
    pairs = {number: pair for number, pair in sorted(runs.items()) if number and len(pair) == 2}
    if not pairs:
        raise SystemExit("No hay pares válidos")
    base = [pair["base-t"]["segundos"] for pair in pairs.values()]
    audit = [pair["audit"]["segundos"] for pair in pairs.values()]
    differences = [later - earlier for later, earlier in zip(audit, base)]
    stages = {name: describe([pair["audit"]["etapas"][name] for pair in pairs.values()])
              for name in next(iter(pairs.values()))["audit"]["etapas"]}
    security = [sum(pair["audit"]["etapas"][name] for name in SECURITY) for pair in pairs.values()]
    decisions = [pair["audit"] for pair in pairs.values()]
    result = {
        "pares_validos": len(pairs), "invalidas": invalid, "umbral_s": THRESHOLD,
        "base_t": describe(base), "audit": describe(audit), "sobrecoste_s": describe(differences),
        "sobrecoste_pct": describe([100 * value / start for value, start in zip(differences, base)]),
        "cociente": describe([later / start for later, start in zip(audit, base)]),
        "etapas_de_seguridad_s": describe(security), "etapas_audit": stages,
        "instalacion_s": describe(setup) if setup else None,
        "permutacion_p": permutation(differences),
        "h3_aceptada": statistics.median(audit) <= THRESHOLD,
        "reproducibilidad": {
            "ejecuciones": len(decisions),
            "decisiones": sorted({item["decision"]["decision"] for item in decisions}),
            "reglas": sorted({",".join(item["decision"]["reglas"]) for item in decisions}),
            "conjuntos_de_hallazgos_distintos": len({item["huella"] for item in decisions}),
        },
        "pares": [{"par": number, "base_t": pair["base-t"]["segundos"], "audit": pair["audit"]["segundos"],
                   "inicio_base": pair["base-t"]["inicio_utc"], "inicio_audit": pair["audit"]["inicio_utc"]}
                  for number, pair in pairs.items()],
    }
    text = json.dumps(result, indent=2, ensure_ascii=False)
    if args.out:
        args.out.write_text(text + "\n", encoding="utf-8")
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
