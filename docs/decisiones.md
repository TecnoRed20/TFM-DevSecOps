# Decisiones de diseño

| Decisión | Motivo |
| --- | --- |
| Scripts comunes; los YAML de cada CI solo los invocan | Portabilidad y ejecución local |
| Lógica en Rego y umbrales en YAML | Se cambia un umbral sin tocar código y se puede probar |
| Fallo cerrado | Un informe ausente no equivale a «sin hallazgos» |
| Firmar después de decidir | Una firma no debe sugerir que un artefacto rechazado es válido |
| .NET 8.0.34, sin soporte | Versión aprobada del trabajo, en su último parche. Se declara como limitación |
| Node.js 24 LTS sobre Debian 13 | Node.js 20 terminó su vida el 30 de abril de 2026 |
| mongoose 9 | La rama 8 depende de un driver con CVE-2026-126837, sin corrección en ella |
| nginx de Alpine en lugar de `nginx-unprivileged` | Esa imagen fija nginx 1.30.6, afectado por CVE-2026-123007 (EPSS 0,906), y `apk upgrade` no la actualiza |
| Los analizadores de .NET y EF Core cubren C# junto a Semgrep | Security Code Scan (última versión, 2022) carga sus reglas, pero no detectó V4 en el ensayo; EF1002 sí. Se mantiene por estar en el alcance aprobado, sin depender de él. Solo cuentan reglas de seguridad: el SARIF trae también avisos de estilo |
| CVSS v3 por orden: NVD, GHSA, Red Hat, resto | El máximo entre fuentes multiplicaba los críticos. La fuente queda en `cvss_source` |
| Severidad de infraestructura en una tabla propia | Checkov no la informa sin su servicio comercial |
| Una excepción VEX no libera un KEV | Si lo hiciera, se podría ocultar una explotación conocida |
| Reglas públicas de Semgrep descargadas por commit | Su licencia no permite redistribuirlas |
| Regla propia para `privileged` en Compose | La pública exige la clave `version:`, que Compose ya no usa |
| Procedencia generada por GitHub | SLSA Build L2 exige que la genere la plataforma, no los pasos del usuario |
| Publicación solo desde GitHub | La equivalencia se mide en la decisión; publicar dos veces no responde a ninguna pregunta |
| Trivy config y Dependency-Check, fuera del camino obligatorio | Son opcionales en el alcance aprobado |