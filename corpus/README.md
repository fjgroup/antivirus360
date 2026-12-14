# Corpus de comparación

Muestras etiquetadas que usa `a360 compare` (Antivirus360 vs ClamAV) y la
tarjeta de comparación del panel de administración.

- `infected/`: archivos maliciosos o de prueba (incluye el fichero de prueba EICAR).
- `clean/`: archivos legítimos que no deben generar alarmas.

**Aviso:** los archivos de `infected/` son inofensivos, pero algunos antivirus
pueden marcarlos. No ejecutarlos.

El instalador copia este corpus a `/var/lib/antivirus360/corpus` solo si esa
ruta no existe, así no se pisa un corpus propio del usuario.
