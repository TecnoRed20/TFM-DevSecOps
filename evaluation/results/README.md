# Resultados

Estudio del 31 de diciembre de 2026. Criterios en `../prerregistro`.

| Hipótesis | Resultado | Dictamen | Datos |
| --- | --- | --- | --- |
| H1. Detección | 5 de 5 semillas, en las cinco repeticiones | Se acepta | `h1.json` |
| H2. Ruido | Bloqueos no accionables: de 150 a 19 (−87,3 %). KEV bloqueados: 3 de 3. **Accionables perdidos: 2 de 3** | Se acepta, con la advertencia del criterio secundario | `h2.json`, `h2-base-limpia.json` |
| H3. Tiempo | Mediana de 108,2 s; sobrecoste mediano de 23,0 s | Se acepta (umbral, 600 s) | `h3.json` |
| H4. Trazabilidad | 3 de 3 imágenes con firma, SBOM y procedencia; 7 de 7 pruebas negativas rechazadas | Se acepta | `h4.csv`, `h4-detalle.json`, `publicacion.json` |

| Verificación | Resultado | Datos |
| --- | --- | --- |
| Equivalencia, nivel 1 | Misma decisión, reglas e infracciones en GitHub y GitLab con dos paquetes | `../data/paquetes/*.esperado.json` |
| Equivalencia, nivel 2 | 101 de 101 hallazgos iguales con el mismo *commit* | `equivalencia-nivel2.json` |
| Reproducibilidad | 16 auditorías de la base con el mismo conjunto de hallazgos | `h3.json` |

**Cómo leer H2.** La política de riesgo reduce el ruido, pero no debe ser el único control: hay que añadir un plazo de corrección para los hallazgos altos con parche que libera. El etiquetado lo hizo una sola parte, con asistencia de un modelo de lenguaje; está en `../data/h2-etiquetas.csv` para que pueda revisarse.

## Repetir los cálculos

```bash
python3 evaluation/analysis/h2.py comparar --out h2.json      # necesita opa: install-tools.sh decide
bash evaluation/equivalencia.sh resultados
bash evaluation/h4.sh evaluation/results/publicacion.json h4  # necesita install-tools.sh verify
```

H1 y H3 se calculan con `h1.py` y `h3.py` sobre los artefactos de la ejecución [53013335228](https://github.com/TecnoRed20/TFM-DevSecOps/actions/runs/53013335228), disponibles hasta marzo de 2027.