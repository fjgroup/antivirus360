# antivirus360 (daemon)

Motor de escaneo en Python y CLI `a360`. Fase 1: **solo lectura** (detecta, clasifica y planifica la limpieza; nunca escribe en los archivos escaneados).

## Uso

```bash
# Desde daemon/
PYTHONPATH=src python -m antivirus360 scan /ruta/a/escanclear

# Con el worker AST de PHP y reglas YARA
PYTHONPATH=src python -m antivirus360 scan /ruta/a/escanclear \
  --php-worker ../php-ast-worker/bin/worker.php

# Salida JSON a un archivo
PYTHONPATH=src python -m antivirus360 scan /ruta/a/escanclear --json --output informe.json

# Comparar Antivirus360 con ClamAV sobre un corpus etiquetado
# (corpus/infected/... y corpus/clean/...)
PYTHONPATH=src python -m antivirus360 compare /ruta/al/corpus --clamscan clamdscan
```

Códigos de salida: `0` sin detecciones, `1` detecciones, `2` error.

## Pruebas

```bash
# Desde la raíz del repositorio, con el venv de desarrollo
.venv/Scripts/python -m pytest daemon/tests -q          # Windows
.venv/bin/python -m pytest daemon/tests -q              # Linux
```

Las pruebas de YARA y del worker PHP se omiten automáticamente si esas dependencias no están disponibles.

## Dependencias

- Python 3.9+ (3.11+ recomendado; sin dependencias obligatorias).
- Opcional: `yara-python` para reglas YARA.
- Opcional: PHP 8.1+ con `nikic/php-parser` (ver `php-ast-worker/`) para el análisis AST.
