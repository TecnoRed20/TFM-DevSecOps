#!/usr/bin/env python3
"""H1: compara cada variante con la base según el catálogo de semillas.

Espera carpetas `<variante>-r<n>/` (base, V1…V5) con findings.json y decision.json.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pipeline" / "normalizer"))
from normalize import h2_key  # noqa: E402

Findings = list[dict[str, Any]]


def signals(findings: Findings, check: dict[str, Any]) -> Findings:
    """Hallazgos que cumplen identificador, detector, categoría y lugar esperados."""
    return [
        item for item in findings
        if item["category"] == check["categoria"] and item["source"] in check["detectores"]
        and item["id"] in check["ids"]
        and check["contiene"].lower() in f"{item['package'] or ''} {item['location']}".lower()
    ]


def evaluate(check: dict[str, Any], base: Findings, variant: Findings, decision: dict[str, Any]) -> dict[str, Any]:
    in_base = signals(base, check)
    found = signals(variant, check)
    ids = {item["id"] for item in found}
    rules = sorted({violation["rule"] for violation in decision["violations"]
                    if violation["finding"] in ids
                    and check["contiene"].lower() in f"{violation['package'] or ''} {violation['location']}".lower()})
    return {
        "ausente_en_base": not in_base,
        "detectada": bool(found) and not in_base,
        "detecciones": sorted({(item["source"], item["id"], item["rule_origin"] or "base de vulnerabilidades",
                                item["severity"]) for item in found}),
        "bloquea": bool(rules), "reglas": rules,
        "epss": max((item["epss"] for item in found if item["epss"] is not None), default=None),
        "coincide_con_lo_esperado": bool(rules) == check["bloqueo_esperado"]
                                    and (not check["regla"] or check["regla"] in rules),
    }


def load(directory: Path) -> tuple[Findings, dict[str, Any]]:
    return (json.loads((directory / "findings.json").read_text(encoding="utf-8"))["findings"],
            json.loads((directory / "decision.json").read_text(encoding="utf-8")))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("runs", type=Path)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    catalogue = json.loads((ROOT / "evaluation" / "seeds" / "catalogo.json").read_text(encoding="utf-8"))
    runs: dict[str, dict[int, Path]] = defaultdict(dict)
    for directory in sorted(args.runs.iterdir()):
        if match := re.fullmatch(r"(base|V\d)-r(\d+)", directory.name):
            if (directory / "decision.json").is_file():
                runs[match.group(1)][int(match.group(2))] = directory
    base = {number: load(path) for number, path in runs["base"].items()}
    if not base:
        raise SystemExit("No hay ninguna ejecución válida de la base")
    reference = base[min(base)][0]
    seeds = []
    for seed in catalogue["semillas"]:
        repetitions = {}
        for number, path in sorted(runs[seed["id"]].items()):
            findings, decision = load(path)
            against = base[number][0] if number in base else reference
            checks = {check["id"]: evaluate(check, against, findings, decision) for check in seed["comprobaciones"]}
            new = {h2_key(item) for item in findings} - {h2_key(item) for item in against}
            repetitions[number] = {
                "detectada": all(check["detectada"] for check in checks.values()),
                "decision": decision["decision"], "comprobaciones": checks, "hallazgos_nuevos": len(new),
            }
        seeds.append({
            "id": seed["id"], "titulo": seed["titulo"], "ejecuciones_validas": len(repetitions),
            "detectada_en": sum(item["detectada"] for item in repetitions.values()), "repeticiones": repetitions,
        })
    executed = [seed for seed in seeds if seed["ejecuciones_validas"]]
    detected = [seed for seed in executed if seed["detectada_en"] == seed["ejecuciones_validas"]]
    result = {
        "base": {"ejecuciones_validas": len(base), "decisiones": sorted({item[1]["decision"] for item in base.values()})},
        "cobertura": f"{len(executed)} de {len(seeds)}", "deteccion": f"{len(detected)} de {len(executed)}",
        "h1_aceptada": len(executed) == len(detected) == len(seeds), "semillas": seeds,
    }
    text = json.dumps(result, indent=2, ensure_ascii=False)
    if args.out:
        args.out.write_text(text + "\n", encoding="utf-8")
    for seed in seeds:
        print(f"{seed['id']}: {seed['detectada_en']}/{seed['ejecuciones_validas']}")
        for number, item in list(seed["repeticiones"].items())[:1]:
            for name, check in item["comprobaciones"].items():
                print(f"   {name}: detectada={check['detectada']} bloquea={check['bloquea']} {check['reglas']} "
                      f"esperado={check['coincide_con_lo_esperado']} {check['detecciones']}")
    print(f"Cobertura {result['cobertura']} · detección {result['deteccion']} · H1 aceptada: {result['h1_aceptada']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
