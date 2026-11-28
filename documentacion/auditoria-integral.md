# Auditoria integral del TFM

Fecha de ejecucion: 2026-09-30. Revision en curso; el cierre incorporara las validaciones globales y la matriz academica completa.

La Propuesta A esta entregada y aprobada segun confirmacion expresa del estudiante. No se modifica. Las correcciones se realizan en Trabajo y, de forma limitada, en el Plan de Trabajo. No se presume autorizacion de deposito ni aprobacion de resultados.

## Estado Inicial

- No existen metadatos Git en el workspace ni un repositorio padre: `git status` y `git -C Trabajo status` devolvieron `not a git repository`. No se crean repositorios, ramas ni commits.
- WSL2 dispone de Ubuntu 24.04, pero faltan make, .NET y los escaneres principales en su PATH.
- Docker Desktop tiene cliente disponible, pero el motor Linux no responde. Solo se valida Compose como configuracion; no se arranca ni detiene ningun contenedor.
- La memoria afirmaba resultados, paridad y SLSA L2 sin datos disponibles. Se estan separando esas afirmaciones de las pruebas reales.

## Hallazgos Verificados

| Prioridad | Hallazgo y correccion | Evidencia |
|---|---|---|
| P0 | OPA no cargaba por acceso al campo reservado package; faltaba block=false y el YAML no gobernaba la decision. Corregido y probado. | [../policies/gating.rego](../policies/gating.rego), [../policies/test/gating_test.rego](../policies/test/gating_test.rego) |
| P0 | Informes ausentes y errores de escaneres se ocultaban. Lectura estricta y propagacion de fallos implementadas. | [../scripts/normalize.py](../scripts/normalize.py), [../testing/test_security_tools.py](../testing/test_security_tools.py) |
| P0 | El evaluador creaba commits y restauraba el checkout; FP se fijaba a cero sin revision. Sustituido por copias aisladas y metricas condicionadas a etiquetas. | [../evaluacion/experiment.py](../evaluacion/experiment.py), [../evaluacion/analyze.py](../evaluacion/analyze.py), [../testing/test_evaluation.py](../testing/test_evaluation.py) |
| P1 | El workflow activo era un puntero y GitLab no tenia entrada raiz. Entradas activas y scripts comunes; publicacion opt-in posterior al gating. | [../.github/workflows/pipeline.yml](../.github/workflows/pipeline.yml), [../.gitlab-ci.yml](../.gitlab-ci.yml), [../testing/test_ci_contracts.py](../testing/test_ci_contracts.py) |
| P1 | La API no compilaba, no aplicaba validadores y emitia un rol incompatible con Node. Corregido con regresiones. | [../codigo/api-dotnet/Api.Tests/ApiSmokeTests.cs](../codigo/api-dotnet/Api.Tests/ApiSmokeTests.cs), [../codigo/svc-node/test/smoke.test.ts](../codigo/svc-node/test/smoke.test.ts) |
| P1 | Node emitia tests junto a fuentes; React no tenia tests y no mostraba errores de carga/envio. Corregido. | [../codigo/svc-node/tsconfig.build.json](../codigo/svc-node/tsconfig.build.json), [../codigo/web-react/src/pages/TicketDetailPage.test.tsx](../codigo/web-react/src/pages/TicketDetailPage.test.tsx) |
| P1 | Sonda .NET inexistente, globalizacion incompatible con SQL y puertos abiertos en todas las interfaces. Corregido; integracion Docker pendiente. | [../codigo/api-dotnet/Dockerfile](../codigo/api-dotnet/Dockerfile), [../infraestructura/docker-compose.yml](../infraestructura/docker-compose.yml) |
| P1 | Verificacion de firma aceptaba cualquier identidad y tags mutables. Ahora exige digest, identidad, issuer y builder concretos. | [../scripts/verify-deploy.sh](../scripts/verify-deploy.sh), [../scripts/run-sign.sh](../scripts/run-sign.sh) |

## Verificacion Parcial

- OPA 0.69.0 temporal con SHA256 oficial verificado: 16 pruebas de politica superadas.
- SDK .NET 8.0.425 temporal con SHA512 oficial: compilacion y 6 pruebas superadas; siguen avisos CA1707 en nombres de tests existentes.
- Node: lint, tipos y 5 pruebas superadas con Node 24 local; repetir con Node 20 antes de acreditar el runtime aprobado.
- React: lint, tipos, build y 6 pruebas superadas; SARIF ESLint generado.
- Python: pruebas de normalizacion, enriquecimiento, contratos CI y evaluacion ejecutadas por grupos, sin convertir fixtures sinteticos en evidencia del estudio.
- Los cinco parches pasan `git apply --check`, sin aplicarlos al origen.
- Compose base y CI resueltos por el cliente: puertos base loopback y ausencia de puertos publicados en CI.

## Bloqueos

Faltan ejecuciones completas en GHA/GitLab y Docker, evidencia firmada y acreditacion SLSA, historico controlado para V3, medidas repetidas y revision de falsos positivos, comparacion de politicas y usabilidad. Tambien debe contrastarse la plantilla, rubrica, calendario y autorizacion academica vigentes. No se han inventado datos ni resultados para cerrar esas carencias.