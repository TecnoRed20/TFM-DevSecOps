# Resultados — placeholder

Los resultados reales se generan automáticamente al ejecutar:

```bash
make eval-baseline     # → baseline.json
make eval-seeds        # → seeds-summary.json
make eval-analyze      # → analysis.md + figuras (figs/*.png|.svg)
```

Estructura prevista:

```
results/
├── baseline.json
├── seeds-summary.json
├── seeds-detail/
│   ├── v1/{gating-report.json, gating-report.md, findings.enriched.json}
│   ├── v2/...
│   └── v5/...
├── analysis.md
└── figs/
    ├── fig-stage-duration.{png,svg}
    └── fig-seeds-detection.{png,svg}
```
