# Arquitectura — TFM DevSecOps multi-stack

> Documento C4 + ADRs principales. Para diagramas renderizados ver `arquitectura/diagrams/`.

## 1. Contexto (C4 Level 1)

```mermaid
flowchart LR
    user[Usuario] -->|HTTPS| web[web-react<br/>nginx 1.27]
    web -->|/api/v1/...| api[api-dotnet<br/>ASP.NET Core 8]
    web -->|/api/comments/v1| svc[svc-node<br/>Express 4 + TS]
    api  --> sql[(SQL Server 2022)]
    svc  --> mongo[(MongoDB 7)]
    devops[Pipeline CI/CD] -->|firma + push| registry[(Container Registry<br/>OCI + Cosign)]
    registry --> api
    registry --> svc
    registry --> web
```

## 2. Contenedores (C4 Level 2)

- **web-react** (TS+Vite, nginx). Sirve SPA + reverse-proxy a backends.
- **api-dotnet** (Minimal API, JWT, EF Core 8 + SQL Server). Tickets + Auth + Users.
- **svc-node** (Express + TS, Mongoose 8 + MongoDB 7, JWT). Comments.
- **SQL Server 2022** y **MongoDB 7** como almacenes.
- **Pipeline** (GitHub Actions + GitLab CI parity) ejecuta:
  secret → build/test → SAST → SCA → IaC → container-build → container-scan → SBOM → sign → gating → publish.

## 3. Decisiones (ADRs)

| ID    | Decisión                                          | Estado    |
|-------|---------------------------------------------------|-----------|
| ADR-01| .NET 8 (LTS) + Minimal API                        | Adoptado  |
| ADR-02| Node 20 LTS + Express + Mongoose                  | Adoptado  |
| ADR-03| JWT compartido (HS256) entre `api` y `svc`        | Adoptado  |
| ADR-04| Cloud-agnostic (no Azure obligatorio)             | Adoptado  |
| ADR-05| Gating Rego con OPA + EPSS + KEV + VEX            | Adoptado  |
| ADR-06| SBOM CycloneDX (Syft) + firma cosign keyless      | Adoptado  |
| ADR-07| Imágenes distroless/chiseled, non-root, read-only | Adoptado  |
| ADR-08| Paridad GitHub Actions ↔ GitLab CI                | Adoptado  |
| ADR-09| Branching `main` (safe) + `seed/vN` (vulnerable)  | Adoptado  |

## 4. Flujos críticos

### 4.1 Login + creación de ticket + comentario

```mermaid
sequenceDiagram
    participant U as Usuario
    participant W as web-react
    participant A as api-dotnet
    participant S as svc-node
    U->>W: POST /login {email,password}
    W->>A: POST /api/v1/auth/login
    A->>A: BCrypt.Verify
    A-->>W: 200 {token, role}
    U->>W: POST /tickets {title,...}
    W->>A: POST /api/v1/tickets (Bearer token)
    A-->>W: 201 {id,...}
    U->>W: POST /tickets/:id/comment
    W->>S: POST /api/v1/comments (Bearer token)
    S->>S: JWT verify (HS256, mismo secret)
    S-->>W: 201 {comment}
```

### 4.2 Pipeline (gating)

```mermaid
flowchart LR
    A[push/PR] --> B[secret-scan]
    B --> C[build+test]
    C --> D[SAST]
    C --> E[SCA]
    C --> F[IaC]
    D & E & F --> G[container-build]
    G --> H[container-scan]
    G --> I[SBOM]
    H & I --> J[cosign sign + attest]
    J --> K[OPA gating + EPSS+KEV]
    K -- pass --> L[publish]
    K -- block --> X[STOP]
```
