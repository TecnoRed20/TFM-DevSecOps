# Pipeline DevSecOps multi-stack con decisión por riesgo

Plantilla reproducible para proyectos .NET y Node.js/React. Reúne los informes de varios analizadores, los traduce a un formato común y decide, con una política versionada, si una entrega se publica. Si se publica, la firma y permite comprobar de dónde viene.

Es el artefacto de un Trabajo Fin de Máster en Ciberseguridad (UNIR).

## Qué hace

| Etapa | Script | Herramientas |
| --- | --- | --- |
| 1. Secretos, código e histórico | `secrets.sh` | Gitleaks |
| 2. Compilación y pruebas | `build-test.sh` | .NET SDK, npm |
| 3. Análisis estático | `sast.sh` | Semgrep, analizadores de .NET, ESLint |
| 4. Dependencias | `sca.sh` | Trivy |
| 5. Infraestructura | `iac.sh` | Checkov (Compose lo revisa Semgrep) |
| 6. Imágenes | `images.sh`, `image-scan.sh` | Docker, Trivy |
| 7. Inventario | `sbom.sh` | Syft, CycloneDX CLI |
| 8. **Decisión** | `decide.sh` | Normalizador propio, EPSS, CISA KEV, VEX, OPA |
| 9. Publicación | `publish.sh` y `actions/attest` | cosign, atestaciones de GitHub |
| 10. Verificación del consumidor | `verify.sh` | cosign |

Los YAML de GitHub Actions y de GitLab CI solo invocan estos scripts.

## La política

Bloquea si hay una vulnerabilidad en KEV, una crítica, una alta con EPSS mayor que 0,5 o sin dato EPSS, un secreto, o un defecto alto de código o de infraestructura. Las reglas son datos: [`policy/gating.yaml`](policy/gating.yaml). Una excepción VEX necesita motivo, responsable y caducidad, y **nunca** libera un KEV.

| Código de salida | Significado |
| --- | --- |
| 0 | Entrega apta |
| 1 | Bloqueada por la política |
| 2 | Error de ejecución: falta un informe o una fuente. Nunca se interpreta como «sin hallazgos» |

## Uso

Requisitos: Linux x86_64, Docker, Python 3.12, Git y jq. En Windows, WSL2.

```bash
bash pipeline/scripts/install-tools.sh audit   # versiones y sumas fijadas en pipeline/versions.env
bash pipeline/scripts/test.sh                  # prueba el propio pipeline
bash pipeline/scripts/run.sh audit             # informe en reports/decision.md
```

- [Guía de uso](docs/guia-de-uso.md): leer un bloqueo, añadir una excepción, adaptar la plantilla y verificar una imagen.
- [Decisiones de diseño](docs/decisiones.md)
- [Evaluación](evaluation/README.md): semillas, prerregistro, datos y resultados.

## Advertencias

- .NET 8 terminó su soporte el 10 de noviembre de 2026. Se mantiene en su último parche por ser la versión aprobada del trabajo; no es una recomendación.
- Las vulnerabilidades sembradas están en `evaluation/seeds` y solo se aplican en copias desechables.
- La aplicación de `app/` es un caso de prueba, no un producto.