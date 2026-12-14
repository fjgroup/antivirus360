# Corpus de comparación

Muestras etiquetadas que usa `a360 compare` (Antivirus360 vs ClamAV) y la
tarjeta de comparación del panel de administración.

- `infected/`: archivos maliciosos o de prueba (incluye el fichero de prueba EICAR).
- `clean/`: archivos legítimos que no deben generar alarmas.

**Aviso:** los archivos de `infected/` son inofensivos, pero algunos antivirus
pueden marcarlos. No ejecutarlos.

Es material de desarrollo: no se instala con el producto. Para usarlo, pásalo
explícitamente al CLI, por ejemplo `a360 compare corpus/`, o copia las muestras
a la ruta que prefieras.
