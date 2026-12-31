#!/usr/bin/env python3
"""Genera las figuras de resultados a partir de evaluation/results. Requiere matplotlib.

Uso: figuras.py carpeta-de-salida
"""
import json
import sys
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

RESULTS = Path(__file__).resolve().parents[1] / "results"
BLUE, GREY, RED, GREEN = "#0b6fa4", "#b8c4cc", "#b5382a", "#3a7d44"
NAMES = {"secrets": "Secretos", "build-test": "Compilación y pruebas", "sast": "Código", "sca": "Dependencias",
         "iac": "Infraestructura", "images": "Construcción de imágenes", "image-scan": "Análisis de imágenes",
         "sbom": "SBOM", "decide": "Decisión"}
plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 10, "axes.spines.top": False, "axes.spines.right": False,
                     "figure.dpi": 200})


def comma(value: float, digits: int = 1) -> str:
    return f"{value:.{digits}f}".replace(".", ",")


def h2(output: Path) -> None:
    data = json.loads((RESULTS / "h2.json").read_text(encoding="utf-8"))["por_etiqueta"]
    figure, axis = plt.subplots(figsize=(7, 2.6))
    for row, policy in enumerate(("riesgo", "cvss")):
        noise, useful = data["no accionable"][policy], data["accionable"][policy]
        axis.barh(row, noise, color=GREY, label="No accionables" if row else None)
        axis.barh(row, useful, left=noise, color=RED, label="Accionables" if row else None)
        axis.text(noise + useful + 2, row, f"{noise} no accionables, {useful} accionable{'s' if useful != 1 else ''}", va="center")
    axis.set_yticks([0, 1], ["Política de riesgo", "CVSS ≥ 7,0"])
    axis.set_xlabel("Hallazgos únicos de dependencias que bloquean")
    axis.set_xlim(0, 265)
    axis.legend(frameon=False, loc="lower right")
    figure.tight_layout()
    figure.savefig(output / "h2-bloqueos.png")
    plt.close(figure)


def h3(output: Path) -> None:
    data = json.loads((RESULTS / "h3.json").read_text(encoding="utf-8"))
    base, audit = ([pair[name] for pair in data["pares"]] for name in ("base_t", "audit"))
    figure, axis = plt.subplots(figsize=(6, 3.6))
    axis.boxplot([base, audit], widths=0.45, showfliers=False, medianprops={"color": RED, "linewidth": 1.6})
    for position, values in enumerate((base, audit), 1):
        offsets = [position + 0.12 * ((index % 5) - 2) / 2 for index in range(len(values))]
        axis.scatter(offsets, values, s=18, color=BLUE, zorder=3, alpha=0.8)
    axis.set_xticks([1, 2], ["BASE-T\n(compilar, probar, construir)", "AUDIT\n(todas las etapas)"])
    axis.set_ylabel("Segundos")
    axis.set_ylim(0)
    figure.tight_layout()
    figure.savefig(output / "h3-tiempos.png")
    plt.close(figure)

    stages = data["etapas_audit"]
    order = sorted(stages, key=lambda name: stages[name]["mediana"])
    figure, axis = plt.subplots(figsize=(7, 3.6))
    colours = [GREY if name in ("build-test", "images") else BLUE for name in order]
    axis.barh([NAMES[name] for name in order], [stages[name]["mediana"] for name in order], color=colours)
    for row, name in enumerate(order):
        axis.text(stages[name]["mediana"] + 0.6, row, comma(stages[name]["mediana"]), va="center")
    axis.set_xlabel("Mediana en segundos (gris: etapas presentes también en BASE-T)")
    figure.tight_layout()
    figure.savefig(output / "h3-etapas.png")
    plt.close(figure)


if __name__ == "__main__":
    target = Path(sys.argv[1])
    target.mkdir(parents=True, exist_ok=True)
    h2(target)
    h3(target)
    print(*sorted(path.name for path in target.glob("h*.png")))
