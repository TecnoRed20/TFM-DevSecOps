# Catálogo de seeds (vulnerabilidades sembradas)

Cada `seed/vN` introduce un defecto reproducible que el pipeline debe detectar y
**bloquear** en `block-mode`. Los seeds se aplican como **patches** desde la rama
`main` (que es la versión segura).

Aplicar/quitar:

```bash
# Aplicar
git checkout -b seed/v1 main
git apply evaluacion/seeds/v1.patch
git commit -am "seed(v1): Newtonsoft.Json 12.0.1 vulnerable"

# Quitar (volver a main)
git checkout main
```

## Inventario

| ID  | Servicio      | Categoría    | Detector esperado          | Severidad esperada | Regla gating                  |
|-----|---------------|--------------|----------------------------|--------------------|-------------------------------|
| V1  | api-dotnet    | SCA          | Trivy fs / Dependency-Check| high               | VULN-HIGH-EPSS (si EPSS>0.5)  |
| V2  | svc-node      | SCA          | Trivy fs                   | critical/high      | VULN-CRITICAL / VULN-KEV      |
| V3  | repo          | Secret       | Gitleaks                   | high               | SECRET-FOUND                  |
| V4  | api-dotnet    | SAST (SQLi)  | Semgrep + SCS              | high               | SAST-HIGH                     |
| V5  | api-dotnet    | IaC (Docker) | Checkov + Trivy config     | high               | IAC-HIGH                      |

## Reproducibilidad

```bash
make eval-seeds
```

Ejecuta para cada seed:
1. `git checkout -b seed/vN main && git apply evaluacion/seeds/vN.patch`
2. `make pipeline-local`
3. Espera **exit 1** del gating con la regla declarada.
4. Restaura `main`.

Los resultados se persisten en `evaluacion/results/seeds-summary.json` y se
agregan en `evaluacion/results/comparison.md`.
