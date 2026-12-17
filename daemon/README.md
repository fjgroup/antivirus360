# antivirus360 (daemon)

Motor de escaneo en Python y CLI `a360`, más el daemon `antivirus360d` que escucha en un Unix Domain Socket (en la instalación: `/.socket/antivirus360/daemon.sock`). El escaneo (`a360 scan`) es de solo lectura; las órdenes que escriben (`clean --apply`, `db --apply`, `cms --restore`) guardan siempre una copia previa en el Vault.

## Uso

```bash
# Desde daemon/
PYTHONPATH=src python -m antivirus360 scan /ruta/a/escanear

# Con el worker AST de PHP y reglas YARA
PYTHONPATH=src python -m antivirus360 scan /ruta/a/escanear \
  --php-worker ../php-ast-worker/bin/worker.php

# Salida JSON a un archivo
PYTHONPATH=src python -m antivirus360 scan /ruta/a/escanear --json --output informe.json

# Verificación de integridad de WordPress (core), Joomla/Moodle (manifiesto) o Laravel
PYTHONPATH=src python -m antivirus360 cms /ruta/sitio --cms auto
PYTHONPATH=src python -m antivirus360 cms /ruta/moodle --cms moodle --manifest moodle.json

# Base de datos: descubrimiento desde wp-config.php/configuration.php/config.php/.env
PYTHONPATH=src python -m antivirus360 db /ruta/sitio
PYTHONPATH=src python -m antivirus360 db /ruta/sitio --apply

# Limpieza quirúrgica (simulación por defecto) y rollback
PYTHONPATH=src python -m antivirus360 clean /ruta/archivo.php
PYTHONPATH=src python -m antivirus360 clean /ruta/archivo.php --apply
PYTHONPATH=src python -m antivirus360 vault
PYTHONPATH=src python -m antivirus360 restore <incident_id>

# Comparar Antivirus360 con ClamAV sobre un corpus etiquetado
# (corpus/infected/... y corpus/clean/...)
PYTHONPATH=src python -m antivirus360 compare /ruta/al/corpus --clamscan clamdscan

# Daemon y watchdog fanotify (Linux)
PYTHONPATH=src python -m antivirus360 daemon run --socket /.socket/antivirus360/daemon.sock
PYTHONPATH=src python -m antivirus360 daemon status
PYTHONPATH=src python -m antivirus360 watch /home/virtual
```

Códigos de salida: `0` sin detecciones, `1` detecciones, `2` error.

## Pruebas

```bash
# Desde la raíz del repositorio, con el venv de desarrollo
.venv/Scripts/python -m pytest daemon/tests -q          # Windows
.venv/bin/python -m pytest daemon/tests -q              # Linux
```

Las pruebas de YARA, del worker PHP y de fanotify se omiten automáticamente si esas dependencias no están disponibles.

## Dependencias

- Python 3.9+ (3.11+ recomendado; sin dependencias obligatorias).
- Opcional: `yara-python` para reglas YARA.
- Opcional: `PyMySQL` para escanear bases de datos de CMS.
- Opcional: PHP 8.1+ con `nikic/php-parser` (ver `php-ast-worker/`) para el análisis AST.
- `fanotify` solo está disponible en Linux.
