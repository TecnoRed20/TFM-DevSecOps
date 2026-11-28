# TFM — Pipeline DevSecOps multi-stack (.NET + Node + React)

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

> Trabajo Fin de Máster — Máster Universitario en Ciberseguridad (UNIR, Plan 2022).
>
> Implementación en revisión del pipeline previsto en la Propuesta A aprobada. Incluye scripts de SAST, SCA, secretos, IaC, SBOM y gating CVSS+EPSS+KEV, con entradas para GitHub Actions y GitLab CI. La ejecución completa, la paridad experimental y SLSA L2 no están acreditados.

Estado y pruebas verificadas: [documentacion/auditoria-integral.md](documentacion/auditoria-integral.md).

---

## Tabla de contenidos

- [Estructura del repositorio](#estructura-del-repositorio)
- [Arranque local](#arranque-local)
- [Arquitectura](#arquitectura)
- [Pipeline](#pipeline)
- [Política de gating](#política-de-gating)
- [Vulnerabilidades sembradas (académicas)](#vulnerabilidades-sembradas-académicas)
- [Verificación de firmas](#verificación-de-firmas)
- [Reproducir la evaluación](#reproducir-la-evaluación)
- [Licencia y autoría](#licencia-y-autoría)

---

## Estructura del repositorio

```
.
├─ codigo/                       # aplicación de referencia (3 servicios)
│  ├─ api-dotnet/                ASP.NET Core 8 + EF Core + SQL Server
│  ├─ svc-node/                  Express + TypeScript + MongoDB
│  └─ web-react/                 React + Vite + nginx
├─ infraestructura/              docker-compose, init SQL/Mongo
├─ pipelines/
│  ├─ github-actions/            copia comprobada del workflow activo
│  └─ gitlab-ci/                 .gitlab-ci.yml + templates
├─ policies/                     OPA/Rego + YAML + VEX + tests Conftest
├─ scripts/                      normalize.py, enrich.py, run-gating.sh, ...
├─ security/                     reglas Semgrep, .gitleaks.toml, eslint config
├─ sbom/                         destino de SBOMs generados; no evidencia incluida
├─ testing/                      tests transversales, fixtures
├─ evaluacion/                   dataset, métricas, scripts de análisis
└─ documentacion/                manuales operativos y de despliegue
```

> Aviso académico: se incluyen parches de vulnerabilidades deliberadas, no evidencia de ramas ya ejecutadas. Se aplican solo a copias aisladas. No desplegar variantes sembradas. El evaluador no crea commits ni cambia el checkout original.

## Arranque local

Requiere Linux/WSL2, Docker con motor activo, .NET 8 y Node 20 según el alcance aprobado.
Node 20 requiere valorar su fin de soporte antes de cualquier uso fuera del laboratorio.
No copiar comandos antiguos del plan sin contrastarlos con los scripts actuales.

```bash
# 1. Validar entorno
make doctor

# 2. Levantar la app de referencia
cp infraestructura/.env.example infraestructura/.env
# Configurar JWT_SECRET y contraseñas locales antes de continuar.
make up

# 3. Comprobar
curl -fsS http://localhost:5080/healthz
curl -fsS http://localhost:5081/healthz
curl -fsS http://localhost:8080/

# 4. Ejecutar controles locales; no publica ni firma en un registry
make pipeline-local
```

Los puertos publicados están limitados a loopback. `make down` conserva los volúmenes.
Los datos y cuentas de demostración .NET se crean solo en Development. Mongo usa
un usuario limitado a la base de la aplicación; SQL sigue usando una cuenta de
administración en este laboratorio, no una configuración autorizada para producción.

## Arquitectura

Ver [la documentación de arquitectura](documentacion/arquitectura.md). Resumen:

- Flujo local: secret → build/test → SAST → SCA → IaC → container build → container scan → SBOM → gating.
- Capa de abstracción: la lógica vive en `scripts/`; GHA y GitLab son envolturas.
- Publicación, firma y verificación posteriores al gating, desactivadas por defecto.
- SLSA L2 es un objetivo pendiente de acreditar, no un nivel obtenido.

## Pipeline

| Plataforma | Entrada |
|---|---|
| GitHub Actions | [.github/workflows/pipeline.yml](.github/workflows/pipeline.yml) |
| GitLab CI | [.gitlab-ci.yml](.gitlab-ci.yml), con templates en [pipelines/gitlab-ci/.gitlab-ci.yml](pipelines/gitlab-ci/.gitlab-ci.yml) |

El instalador compartido fija las herramientas en [scripts/install-ci-tools.sh](scripts/install-ci-tools.sh).
La copia documental de GHA se comprueba con tests. GitLab requiere un runner Docker
aislado, Docker-in-Docker con TLS y el volumen de certificados compartido entre
job y servicio. Esa configuración externa no está incluida ni verificada.

## Política de gating

Política como código en Rego + datos en YAML.

- `policies/gating.rego` — lógica.
- `policies/gating.yaml` — umbrales (CVSS, EPSS, KEV) y reglas por rama.
- `policies/exceptions.vex.json` — excepciones VEX (CycloneDX VEX 1.6).
- `policies/test/*.rego` — tests Conftest.

```bash
make policies-test
make test-security
```

Los informes requeridos ausentes o inválidos hacen fallar el gating. Las excepciones
VEX necesitan `affects` específico, justificación, evidencia y propiedad `tfm:expires`.
No hay excepciones activas. Para evaluación se proporcionan snapshots mediante
`EPSS_CSV`, `KEV_JSON` y `ENRICH_OFFLINE=true`; una fuente ausente no equivale a riesgo cero.

## Vulnerabilidades sembradas (académicas)

| ID | Categoría | Rama | Descripción breve |
|---|---|---|---|
| V1 | SCA .NET | `seed/v1-sca-dotnet` | Newtonsoft.Json 12.0.1 con CVE |
| V2 | SCA Node | `seed/v2-sca-node` | lodash 4.17.4 prototype pollution |
| V3 | Secret | Histórico pendiente | Fixture sintético; no se inventa un commit |
| V4 | SAST | `seed/v4-sast-sqli` | EF Core `FromSqlRaw` interpolado |
| V5 | IaC | `seed/v5-iac` | Dockerfile/compose privilegiado |

Detalle: [`documentacion/seeded-issues.md`](documentacion/seeded-issues.md).

## Verificación de firmas

```bash
: "${IMAGE_DIGEST:?Definir una referencia real registry/image@sha256:...}"
: "${COSIGN_CERTIFICATE_IDENTITY:?Definir la identidad exacta del workflow}"
: "${COSIGN_OIDC_ISSUER:?Definir el issuer esperado}"
: "${EXPECTED_BUILDER_ID:?Definir el builder esperado}"
make verify IMG="$IMAGE_DIGEST"
```

Script todo-en-uno: [`scripts/verify-deploy.sh`](scripts/verify-deploy.sh).

No se distribuyen imágenes firmadas como evidencia en este estado. `ENABLE_PUBLISH=true`
debe habilitarse expresamente en el alojamiento, con ramas protegidas y credenciales
adecuadas. Los scripts rechazan ramas de semillas, tags mutables y commits no verificables.
La procedencia de un script no basta por sí sola para certificar SLSA L2.

## Reproducir la evaluación

```bash
make eval-baseline    # 5 runs build+test y 5 del pipeline, con feeds congelados
make eval-seeds       # copias aisladas; V3 queda bloqueada sin histórico
make eval-analyze     # solo después de disponer de resultados reales
```

Se necesitan `EPSS_CSV` y `KEV_JSON` existentes. El ejecutor conserva cada run y
rechaza sobrescribir resúmenes existentes; `--out` permite elegir otro destino.
Precisión y F1 requieren etiquetas revisadas, con `id`, `label`, `evidence` y
`justification`; sin ellas se muestran como no verificadas. Las pruebas unitarias
usan datos sintéticos que no son resultados experimentales.

## Licencia y autoría

- Código: MIT (ver [`LICENSE`](LICENSE)).
- Memoria: CC BY-SA 4.0.
- Autor, director y curso: **PENDIENTE DE CONFIRMAR**.

## Política de seguridad

Ver [`SECURITY.md`](SECURITY.md) para divulgación responsable.
