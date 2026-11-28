# Despliegue

## Local (docker compose)

```bash
cp infraestructura/.env.example infraestructura/.env
# Generar JWT_SECRET fuerte:
openssl rand -base64 48 | tee /tmp/jwt && sed -i "s|^JWT_SECRET=.*|JWT_SECRET=$(cat /tmp/jwt)|" infraestructura/.env
make up
```

Verificación:
- `curl -sf http://localhost:5080/healthz | jq`
- `curl -sf http://localhost:5081/healthz | jq`
- `curl -sf http://localhost:8080`

## CI/CD (GitHub Actions)

- Workflow: [.github/workflows/pipeline.yml](.github/workflows/pipeline.yml)
- Triggers: push a `main`, `release/*`, `develop`, `feature/*`, `seed/*`; tags `v*`; PRs a `main`/`develop`.
- Secretos requeridos:
  - `NVD_API_KEY` (opcional, acelera Dependency-Check).
  - `GITHUB_TOKEN` se inyecta automáticamente.
- OIDC para cosign keyless: `permissions: id-token: write` ya configurado en job `sign`.

## CI/CD (GitLab)

- Pipeline: [pipelines/gitlab-ci/.gitlab-ci.yml](pipelines/gitlab-ci/.gitlab-ci.yml)
- Requiere registry `CI_REGISTRY_IMAGE` accesible; cosign usa `id_tokens`.

## Producción (opcional, fuera de alcance del TFM)

- Imágenes publicadas a `ghcr.io/<owner>/<svc>:<sha>`.
- `verify-deploy.sh` antes de `kubectl apply`/Helm para garantizar firma + attestation.
- Recomendado: K8s con `policy-controller` (sigstore) o `kyverno`.
