# Guía de uso

## Leer una decisión

Tras cada ejecución, `reports/decision.md` (y la página de la ejecución en GitHub) muestra si la entrega es **apta** o está **bloqueada** y, para cada bloqueo, tres datos: dónde está, qué regla incumple y qué hay que cambiar.

Si el proceso termina con código 2 no hay decisión: falló una herramienta o falta un informe. Se corrige la ejecución, no el código de la aplicación.

## Añadir una excepción

Solo para dependencias, en `policy/vex.cdx.json`:

```json
{
  "id": "CVE-2026-0000",
  "analysis": { "state": "not_affected", "justification": "code_not_reachable", "detail": "Por qué no afecta" },
  "affects": [{ "ref": "pkg:npm/paquete@1.2.3" }],
  "properties": [
    { "name": "tfm:responsable", "value": "quién responde" },
    { "name": "tfm:emitida", "value": "2026-12-31" },
    { "name": "tfm:caduca", "value": "2027-06-30" }
  ]
}
```

- Falta un campo: error de ejecución. Vigencia de más de seis meses: error.
- Caducada: se ignora y el informe avisa.
- La vulnerabilidad está en KEV: la excepción queda registrada, pero **se bloquea igual**.

Un falso positivo de código no se trata con VEX: se corrige la regla o se suprime en la línea con su motivo.

## Verificar una imagen publicada

No hacen falta el código ni credenciales. Use siempre el digest, no la etiqueta.

```bash
bash pipeline/scripts/install-tools.sh verify
EXPECTED_REPO=TecnoRed20/TFM-DevSecOps \
  bash pipeline/scripts/verify.sh ghcr.io/tecnored20/tfm-devsecops/api-dotnet@sha256:…
```

Comprueba la firma, el SBOM y la procedencia con una identidad exacta. Termina con código 0 si todo es correcto y con 2 si algo se rechaza.

## Adaptar la plantilla a otro proyecto

1. Sustituya `app/` por sus servicios y ajuste `SERVICES`. Cada servicio necesita su `Dockerfile`.
2. En `build-test.sh` y `sast.sh`, el servicio `api-dotnet` sigue la rama de .NET y el resto, la de Node.js.
3. Revise umbrales y ramas en `policy/gating.yaml` y severidades en `policy/iac-severity.json`.
4. Ejecute `test.sh`: la batería de política falla si un cambio altera un límite.

## Recalcular una decisión guardada

```bash
bash evaluation/equivalencia.sh resultados
```

Aplica la política a los paquetes de `evaluation/data/paquetes` y compara con la decisión registrada.

## Aplicación de ejemplo

```bash
cd app/compose && cp .env.example .env   # sustituya cada replace_me
docker compose up --build --wait         # http://localhost:8080
```