# Security Policy

## Naturaleza académica del repositorio

Este repositorio forma parte de un Trabajo Fin de Máster (UNIR) y contiene **ramas `seed/*`** con vulnerabilidades introducidas deliberadamente para validar el pipeline DevSecOps. **No usar estas ramas en producción.**

## Versiones soportadas

| Rama | Soporte |
|---|---|
| `main` | ✅ Recibe parches |
| `develop` | ✅ Integración |
| `seed/*` | ❌ Vulnerable por diseño — no soportada |

## Reporting

Si descubre una vulnerabilidad en `main` (no en `seed/*`):

1. **No** abra un issue público.
2. Envíe correo cifrado a `REPLACE@unir.es` con asunto `[SECURITY]`.
3. Incluya: descripción, impacto, PoC, mitigación sugerida.
4. Recibirá acuse en ≤ 72 h.

## Coordinación

- CVSS v3.1 para puntuación.
- Embargo público mínimo: 30 días tras parche.
- Crédito al reportador en `CHANGELOG.md` (si lo desea).

## Cadena de suministro

- Todas las dependencias revisadas por Dependabot semanalmente.
- Firma de artefactos: cosign keyless (Sigstore).
- SBOM CycloneDX 1.6 por release.
- SLSA Build L2 verificable.

## Hardening del repositorio

- Branch protection en `main` (PR + status checks + signed commits).
- SHA pinning de todas las GitHub Actions externas.
- Secrets gestionados vía OIDC (sin secrets persistentes cuando es posible).
- `permissions:` mínimos por workflow.
