# SBOM — directorio de salida

Generado por:

```bash
make sbom
```

Contenido esperado tras una ejecución completa:

```
sbom/
├── api-dotnet-image.cdx.json
├── api-dotnet-image.spdx.json
├── api-dotnet-source.cdx.json
├── svc-node-image.cdx.json
├── svc-node-image.spdx.json
├── svc-node-source.cdx.json
├── web-react-image.cdx.json
├── web-react-image.spdx.json
└── web-react-source.cdx.json
```

Verificación rápida:

```bash
jq '.components | length' sbom/api-dotnet-image.cdx.json
syft scan dir:codigo/api-dotnet -o table
```
