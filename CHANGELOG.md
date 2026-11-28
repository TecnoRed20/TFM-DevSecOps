# Changelog

Todos los cambios notables de este proyecto se documentan en este fichero. Sigue [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/) y [SemVer](https://semver.org/lang/es/).

## [Unreleased]

### Added
- Pipeline DevSecOps multi-stack inicial.
- Aplicación de referencia con 3 servicios (`api-dotnet`, `svc-node`, `web-react`).
- 10 stages: secret-scan, build-test, SAST, SCA, IaC, container-build, container-scan, SBOM, sign-attest, gating, publish.
- Motor de gating CVSS + EPSS + CISA KEV en OPA/Rego.
- Catálogo de vulnerabilidades sembradas V1–V5.
- Plantilla GitHub Actions + paridad funcional en GitLab CI.

## [0.1.0] — tag `entrega-1`

- Marco teórico y estado del arte cerrados.

## [0.2.0] — tag `entrega-2`

- Pipeline funcional en GitHub Actions.

## [0.3.0] — tag `entrega-3`

- Pipeline en GitLab CI + evaluación con dataset reproducible.

## [1.0.0] — tag `defensa-final`

- Release de defensa.
