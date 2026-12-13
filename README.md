# Antivirus360

Suite de seguridad y **limpieza quirúrgica de malware** para servidores [ApisCP](https://apiscp.com/), pensada para no dejar fuera de línea los sitios de los clientes al remediar infecciones.

El pilar del proyecto es extirpar únicamente el código malicioso de archivos legítimos infectados (`wp-config.php`, `index.php`, `functions.php`, plantillas de Joomla/Laravel, etc.) usando el AST de PHP, en lugar de mover el archivo completo a cuarentena como hacen ClamAV/maldet. Toda modificación se respalda en un Vault con `diff` y rollback.

## Estado

Fases 1–4 completadas y Fase 5 en curso, validadas en el laboratorio ApisCP (`192.168.1.101`, Rocky Linux 9.8, PHP 8.4, Python 3.9) y contra MariaDB 11.4 real: CLI `a360` de escaneo **solo lectura**, worker AST en PHP, reglas YARA, **Vault** con snapshot + `diff` + rollback, escritura atómica, comandos `clean`/`restore`/`vault`, **verificación por checksums oficiales de WordPress** con restauración segura, **auditoría de Joomla/Moodle/Laravel**, **limpiador de bases de datos** consciente de la serialización PHP con snapshot de fila en el Vault, **watchdog en tiempo real** (`fanotify` + cola de debounce + caché SQLite WAL), **demonio `antivirus360d`** con API JSON sobre Unix Socket, control de acceso por `SO_PEERCRED` y autorización por sitio, watchdog integrado, métricas de consumo y unidad `systemd` endurecida; WAF de Virtual Patching validado en vivo, Snuffleupagus compilado y validado, WebShield Nivel A (jaula Fail2ban + firewall), simulación de ataque end-to-end con `a360 simulate`, y **app del panel ApisCP** (`apps/antivirus360` + módulo `antivirus360`) con vista Blade validada en el panel real (menú, estado del daemon, incidentes y formulario de escaneo con CSRF). 102 pruebas automatizadas; el demonio consume ~29–38 MB RSS en la VM. Pendiente de la Fase 5: resultado del escaneo en la UI y acciones de escritura (restaurar/whitelist).

## Inicio rápido (desarrollo)

```bash
python -m venv .venv
.venv/Scripts/pip install -e daemon[dev] yara-python   # Windows
.venv/bin/pip install -e daemon[dev] yara-python       # Linux

cd php-ast-worker && composer install && cd ..

# Escaneo de prueba (solo lectura, sin modificar nada)
.venv/Scripts/python -m antivirus360 scan daemon/tests/fixtures \
  --php-worker php-ast-worker/bin/worker.php
```

## Estructura del repositorio

```
docs/                 Arquitectura, motor quirúrgico, WAF/WebShield, integración ApisCP, plan
daemon/               Motor y CLI en Python (antivirus360d / a360)
php-ast-worker/       Worker PHP con nikic/php-parser (análisis AST y plan de extirpación)
rules/                Reglas YARA, ModSecurity y Snuffleupagus
deploy/               Instalación, unidades systemd y empaquetado (más adelante)
```

La arquitectura completa está en [`docs/README.md`](docs/README.md).

## Entorno objetivo

- Laboratorio de desarrollo: Rocky Linux 9.8 sobre VirtualBox (`192.168.1.101`), ApisCP 8.0, PHP 8.4.
- Producción: VPS Linux con ApisCP, mínimo 4 vCPU / 4 GB RAM (6 GB recomendado).

## Licencia

MIT (propuesta, pendiente de confirmación).
