# Operativo — runbook diario

## Comandos esenciales

```bash
make doctor              # verifica herramientas
make up                  # docker compose up (dev)
make pipeline-local      # ejecuta TODO el pipeline en local
make eval-baseline RUNS=5
make eval-seeds
make eval-analyze
make verify              # cosign verify imágenes publicadas
```

## Servicios y puertos

| Servicio   | URL                              |
|------------|----------------------------------|
| web-react  | http://localhost:8080            |
| api-dotnet | http://localhost:5080/swagger    |
| svc-node   | http://localhost:5081/healthz    |
| SQL Server | localhost:1433                   |
| MongoDB    | localhost:27017                  |
| Grafana    | http://localhost:3000 (opt)      |

## Credenciales seed

| Usuario              | Rol   | Password (dev) |
|----------------------|-------|----------------|
| admin@tfm.local      | admin | Admin_12345!   |
| alice@tfm.local      | user  | Alice_12345!   |

## Logs

```bash
docker compose logs -f api-dotnet
docker compose logs -f svc-node
```

## Backups

- SQL Server: volumen `sqlserver-data` → `docker run --rm -v sqlserver-data:/data busybox tar czf - /data > backup-$(date +%F).tgz`
- MongoDB: `docker compose exec mongo mongodump --archive=/tmp/dump.archive && docker cp tfm-mongo:/tmp/dump.archive ./mongo-$(date +%F).archive`
