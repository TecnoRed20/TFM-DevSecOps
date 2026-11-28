# Contributing

Este repositorio es académico (TFM UNIR). Las contribuciones externas son bienvenidas como ejercicio docente, no como mantenimiento productivo.

## Flujo

1. Fork → rama `feature/<descripcion>`.
2. Conventional Commits obligatorio (`feat:`, `fix:`, `docs:`, `ci:`, `sec:`, ...).
3. PR contra `develop` (NUNCA contra `main`).
4. CI debe estar verde (todos los jobs).
5. PR template incluye: tests añadidos, SBOM regenerado si toca, política revisada si toca.

## Estándares de código

| Stack | Lint | Test |
|---|---|---|
| C# | `dotnet format` + `TreatWarningsAsErrors=true` + SecurityCodeScan | xUnit |
| TS (Node) | ESLint + plugin-security + plugin-no-unsanitized | Vitest |
| TS (React) | ESLint + react/recommended + security | Vitest + Testing Library |
| Shell | shellcheck | bats (opcional) |
| YAML | yamllint | — |
| Rego | `opa fmt` | conftest verify |

## Commit signing

Los commits a `main` deben estar firmados (GPG o SSH). Configurar:

```bash
git config --global user.signingkey <key-id>
git config --global commit.gpgsign true
```

## Code of Conduct

Aplicamos el [Contributor Covenant v2.1](https://www.contributor-covenant.org/version/2/1/code_of_conduct/).
