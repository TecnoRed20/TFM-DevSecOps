# Testing — estrategia transversal

## Pirámide

```
                ┌─────────────┐
                │  E2E (smoke)│   — pocos, manual / opcional Cypress
                ├─────────────┤
                │ Integración │   — supertest, sqlite in-mem
                ├─────────────┤
                │   Unitarios │   — xUnit / Vitest / Jest
                └─────────────┘
```

## api-dotnet

- xUnit 2.9 + WebApplicationFactory (Microsoft.AspNetCore.Mvc.Testing).
- Tests en `codigo/api-dotnet/Api.Tests/`:
  - Health 200.
  - Login 401 con credenciales inválidas.
  - Login 200 + token + reuso en `/me`.
- Cobertura: coverlet → `reports/coverage-dotnet.cobertura.xml`.

## svc-node

- Vitest + supertest + mongodb-memory-server.
- Tests en `codigo/svc-node/test/`:
  - `/healthz` 200.
  - `/api/v1/comments` 401 sin token.
- Cobertura: `vitest run --coverage` (v8).

## web-react

- Vitest + Testing Library (sketch en `__tests__`).
- Lint estático cubre la mayoría de patrones XSS gracias a
  `eslint-plugin-no-unsanitized`.

## Política

- Mínimo de cobertura **no** se gatea estrictamente (TFM, evita
  vanity-metrics) pero se reporta en CI.
- Lo que SÍ se gatea: SAST high, secret, IaC high, etc.
