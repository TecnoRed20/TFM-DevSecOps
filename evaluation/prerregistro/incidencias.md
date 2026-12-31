# Incidencias del estudio

Se anotan aquí los cambios y fallos posteriores al prerregistro. Los criterios no se modifican.

| N.º | Fecha | Qué pasó | Qué se hizo | ¿Afecta a los criterios o a los datos? |
| --- | --- | --- | --- | --- |
| 1 | 31-dic-2026 | La ejecución `53013065100` falló al guardar las instantáneas: la acción de subida no admite rutas con `..` | Se cambió la carpeta a `/tmp/instantaneas` en `estudio.yml` y se relanzó con otro *commit* | No. Falló antes de cualquier medición; el código evaluado, la política y el catálogo son los mismos |
| 2 | 31-dic-2026 | El *commit* de las etiquetas de H2 (`4bd6cab`) se enmendó después de cruzarlas con las políticas, porque su mensaje daba un recuento equivocado | Solo cambió el mensaje: el árbol de ficheros es el mismo que en el original, `8732157` | No. Ninguna etiqueta cambió |
