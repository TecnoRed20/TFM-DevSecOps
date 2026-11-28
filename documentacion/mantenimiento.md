# Mantenimiento

## Cadencia de actualización

| Componente          | Periodicidad |
|---------------------|--------------|
| Imágenes base       | mensual      |
| Acciones SHA-pinned | trimestral   |
| Dependencias (npm/dotnet) | mensual + ad-hoc por CVE |
| Rotación JWT_SECRET | trimestral   |
| Revisión policies   | trimestral   |
| Revisión VEX        | mensual      |

## Renovación de dependencias

```bash
# .NET
( cd codigo/api-dotnet && dotnet list package --outdated )
# Node
( cd codigo/svc-node  && npm outdated --long )
( cd codigo/web-react && npm outdated --long )
```

## Rotación de JWT_SECRET (cero downtime)

1. Generar nuevo secret: `openssl rand -base64 48`.
2. Desplegar `api-dotnet` y `svc-node` con **doble validación** (`JWT_SECRET` actual + previo) temporalmente.
3. Cambiar secret en emisor (login).
4. Tras TTL del token (≤1 h), eliminar secret previo.

## Revocación de imágenes comprometidas

```bash
cosign clean <ref>
crane delete <ref>
```
