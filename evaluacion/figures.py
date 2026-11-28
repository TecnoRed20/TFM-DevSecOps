#!/usr/bin/env python3
# =========================================================================
# figures.py — genera figuras matplotlib para la memoria (PNG + SVG).
# =========================================================================
from __future__ import annotations
import argparse, json, sys
from pathlib import Path
from analyze import load_yaml, seed_statistics

try:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
except ImportError:
    print("Falta matplotlib: pip install matplotlib", file=sys.stderr); sys.exit(127)

def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--baseline", required=True)
    ap.add_argument("--seeds",    required=True)
    ap.add_argument("--outdir",   required=True)
    ap.add_argument("--dataset", required=True)
    args = ap.parse_args()

    out = Path(args.outdir); out.mkdir(parents=True, exist_ok=True)
    baseline = json.loads(Path(args.baseline).read_text(encoding="utf-8"))
    seeds    = json.loads(Path(args.seeds).read_text(encoding="utf-8"))
    if baseline.get("schema_version") != 1 or seeds.get("schema_version") != 1:
        raise ValueError("Per-run measured evidence is required")

    # ---- Fig 1: duración media por etapa
    stages = baseline.get("by_stage_ms_avg", {})
    if not stages:
        raise ValueError("No complete baseline measurements")
    names  = list(stages.keys())
    vals   = [stages[k] / 1000.0 for k in names]   # → segundos
    fig, ax = plt.subplots(figsize=(10, 4))
    ax.bar(names, vals)
    ax.set_ylabel("segundos")
    ax.set_title("Duración media por etapa (baseline, main)")
    plt.xticks(rotation=30, ha="right")
    plt.tight_layout()
    fig.savefig(out / "fig-stage-duration.png", dpi=144)
    fig.savefig(out / "fig-stage-duration.svg")
    plt.close(fig)

    # ---- Fig 2: detección por seed
    statistics = seed_statistics(seeds["seeds"], load_yaml(args.dataset)["seeds"])
    measured = {identifier: row for identifier, row in statistics.items() if row["valid_runs"] > 0}
    if not measured:
        raise ValueError("No complete seed measurements")
    labels = [identifier.upper() for identifier in measured]
    blocked = [row["blocked_runs"] / row["valid_runs"] for row in measured.values()]
    matched = [row["detected_runs"] / row["valid_runs"] for row in measured.values()]
    fig, ax = plt.subplots(figsize=(8, 4))
    x = range(len(labels))
    ax.bar([i - 0.2 for i in x], blocked, width=0.4, label="Bloqueado")
    ax.bar([i + 0.2 for i in x], matched, width=0.4, label="Detectada según ground truth")
    ax.set_xticks(list(x))
    ax.set_xticklabels(labels)
    ax.set_ylim(0, 1.2)
    ax.set_ylabel("Fracción de ejecuciones válidas")
    ax.set_title("Detección de vulnerabilidades sembradas")
    ax.legend()
    plt.tight_layout()
    fig.savefig(out / "fig-seeds-detection.png", dpi=144)
    fig.savefig(out / "fig-seeds-detection.svg")
    plt.close(fig)

    print(f"figures -> {out}")
    return 0

if __name__ == "__main__":
    sys.exit(main())
