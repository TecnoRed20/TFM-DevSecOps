#!/usr/bin/env python3
# =========================================================================
# analyze.py — agrega métricas de baseline + seeds y genera tablas Markdown
#              + métricas de TP/FP/FN/precision/recall/F1 por detector.
# Uso:
#   analyze.py --baseline results/baseline.json \
#              --seeds    results/seeds-summary.json \
#              --dataset  dataset/seeds.yaml \
#              --out      results/analysis.md
# =========================================================================
from __future__ import annotations
import argparse, json, sys, statistics
from pathlib import Path

try:
    import yaml
except ImportError:
    print("Falta PyYAML: pip install pyyaml", file=sys.stderr); sys.exit(127)

def load_json(p): return json.loads(Path(p).read_text(encoding="utf-8"))
def load_yaml(p): return yaml.safe_load(Path(p).read_text(encoding="utf-8"))

def fmt_ms(ms):
    if ms >= 60000: return f"{ms/60000:.2f} min"
    if ms >= 1000:  return f"{ms/1000:.2f} s"
    return f"{ms:.0f} ms"

def confusion_metrics(cases):
    if not cases:
        return None
    counts = dict.fromkeys(("TP", "FP", "FN", "TN"), 0)
    seen = set()
    for case in cases:
        identifier = case.get("id")
        label = case.get("label")
        if not identifier or identifier in seen or label not in counts:
            raise ValueError("Each reviewed case needs a unique id and TP/FP/FN/TN label")
        if not case.get("evidence") or not case.get("justification"):
            raise ValueError("Reviewed labels need evidence and justification")
        seen.add(identifier)
        counts[label] += 1
    true_positive, false_positive, false_negative = counts["TP"], counts["FP"], counts["FN"]
    counts["precision"] = true_positive / (true_positive + false_positive) if true_positive + false_positive else None
    counts["recall"] = true_positive / (true_positive + false_negative) if true_positive + false_negative else None
    denominator = 2 * true_positive + false_positive + false_negative
    counts["f1"] = 2 * true_positive / denominator if denominator else None
    return counts

def matches_seed(finding, seed):
    match = seed.get("match", {})
    identifiers = match.get("ids", [seed["cve"]] if seed.get("cve") else [])
    if not identifiers:
        raise ValueError(f"Missing ground-truth identifiers for {seed['id']}")
    observed = finding.get("id", "")
    return (finding.get("category") == seed["category"]
            and any(observed == identifier or observed.endswith("." + identifier) for identifier in identifiers)
            and match.get("location_contains", "") in finding.get("location", "").replace("\\", "/"))

def seed_statistics(records, dataset):
    expected = {seed["id"].lower(): seed for seed in dataset}
    if len(expected) != len(dataset):
        raise ValueError("Duplicate seed identifiers")
    summary = {identifier: {"valid_runs": 0, "detected_runs": 0, "blocked_runs": 0, "incomplete_runs": 0}
               for identifier in expected}
    for record in records:
        identifier = record["seed"].lower()
        if identifier not in expected:
            raise ValueError(f"Unknown seed: {identifier}")
        row = summary[identifier]
        if not record.get("completed"):
            row["incomplete_runs"] += 1
            continue
        if not isinstance(record.get("findings"), list):
            raise ValueError("Completed runs must contain normalized findings")
        row["valid_runs"] += 1
        row["detected_runs"] += int(any(matches_seed(finding, expected[identifier]) for finding in record["findings"]))
        row["blocked_runs"] += int(record.get("decision", {}).get("block") is True)
    return summary

def overhead_metrics(records):
    groups = {variant: [record["total_ms"] for record in records
                       if record.get("completed") and record["variant"] == variant]
              for variant in ("full", "build-only")}
    if not all(groups.values()):
        return None
    baseline = statistics.mean(groups["build-only"])
    full = statistics.mean(groups["full"])
    return {"build_test_ms_avg": baseline, "full_ms_avg": full,
            "overhead_pct": (full - baseline) / baseline * 100 if baseline > 0 else None,
            "build_test_runs": len(groups["build-only"]), "full_runs": len(groups["full"])}

def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--baseline", required=True)
    ap.add_argument("--seeds",    required=True)
    ap.add_argument("--dataset",  required=True)
    ap.add_argument("--out",      required=True)
    ap.add_argument("--labels", default=None)
    args = ap.parse_args()

    baseline = load_json(args.baseline)
    seeds    = load_json(args.seeds)
    dataset  = load_yaml(args.dataset).get("seeds", [])

    if baseline.get("schema_version") != 1 or seeds.get("schema_version") != 1:
        raise ValueError("Legacy aggregates without per-run evidence cannot establish experimental results")
    if baseline.get("dataset_sha256") != seeds.get("dataset_sha256") or baseline.get("policy_sha256") != seeds.get("policy_sha256"):
        raise ValueError("Baseline and seeds must use the same dataset and policy")
    rows = seed_statistics(seeds["seeds"], dataset)
    metrics = confusion_metrics(load_json(args.labels).get("cases", [])) if args.labels else None
    overhead = overhead_metrics(baseline["records"])

    # ----- duraciones medias -----
    stages = baseline.get("by_stage_ms_avg", {})

    lines = []
    lines.append("# Análisis de resultados — TFM DevSecOps multi-stack\n")
    lines.append("## 1. Línea base sin semillas deliberadas\n")
    lines.append(f"- Repeticiones: **{baseline.get('runs', '?')}**\n")
    lines.append(f"- Ejecuciones completas: **{baseline.get('valid_runs', 0)}**. No presupone ausencia de vulnerabilidades reales.\n")
    lines.append("| Etapa | Duración media | Duración total |")
    lines.append("|---|---:|---:|")
    for s, ms in stages.items():
        total = baseline.get("by_stage_ms_total", {}).get(s, 0)
        lines.append(f"| {s} | {fmt_ms(ms)} | {fmt_ms(total)} |")
    lines.append("")
    total_avg = sum(stages.values())
    lines.append(f"**Duración media de pipeline completo:** {fmt_ms(total_avg)}\n")

    lines.append("## 2. Detección de vulnerabilidades sembradas\n")
    lines.append("| Seed | Runs válidos | Detecciones | Bloqueos | Incompletos |")
    lines.append("|---|---:|---:|---:|---:|")
    for identifier, row in rows.items():
        lines.append(f"| {identifier.upper()} | {row['valid_runs']} | {row['detected_runs']} | {row['blocked_runs']} | {row['incomplete_runs']} |")
    lines.append("")
    lines.append("### 2.1 Métricas")
    lines.append("La detección se contrasta con los hallazgos y el ground truth, no con el bloqueo de una rama.")
    if metrics is None:
        lines.append("TP/FP/FN, precisión, recall y F1: **NO VERIFICADO**; falta clasificación revisada de instancias con evidencia y justificación.")
    else:
        for name, value in metrics.items():
            lines.append(f"- {name}: {value if value is not None else 'NO DEFINIDO'}")
    lines.append("\n## 3. Sobrecoste frente a build+test\n")
    lines.append(json.dumps(overhead, ensure_ascii=False) if overhead else "NO VERIFICADO: faltan ejecuciones completas de ambos escenarios.")
    lines.append("\nH1 requiere todas las semillas y al menos cinco ejecuciones válidas; H2 requiere revisión de accionabilidad y comparación de políticas. El umbral de H3 debe fijarse antes del estudio final.")
    lines.append("")

    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text("\n".join(lines), encoding="utf-8")
    Path(args.out).with_suffix(".json").write_text(json.dumps({"seed_statistics": rows, "reviewed_metrics": metrics, "overhead": overhead}, indent=2), encoding="utf-8")
    print(f"analysis -> {args.out}")
    return 0

if __name__ == "__main__":
    sys.exit(main())
