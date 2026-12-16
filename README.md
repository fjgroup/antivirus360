# Antivirus360

Suite de seguridad y **limpieza quirúrgica de malware** para servidores [ApisCP](https://apiscp.com/), pensada para no dejar fuera de línea los sitios de los clientes al remediar infecciones.

El pilar del proyecto es extirpar únicamente el código malicioso de archivos legítimos infectados (`wp-config.php`, `index.php`, `functions.php`, plantillas de Joomla/Laravel, etc.) usando el AST de PHP, en lugar de mover el archivo completo a cuarentena como hacen ClamAV/maldet. Toda modificación se respalda en un Vault con `diff` y rollback.

## Estado

Fases 1–5 implementadas (v1 en desarrollo), validadas en el laboratorio ApisCP (`192.168.1.101`, Rocky Linux 9.8, PHP 8.4, Python 3.9) y contra MariaDB 11.4 real: CLI `a360` de escaneo **solo lectura**, worker AST en PHP, reglas YARA, **Vault** con snapshot + `diff` + rollback, escritura atómica, comandos `clean`/`restore`/`vault`, **verificación por checksums oficiales de WordPress** con restauración segura, **auditoría de Joomla/Moodle/Laravel**, **limpiador de bases de datos** consciente de la serialización PHP con snapshot de fila en el Vault, **watchdog en tiempo real** (`fanotify` + cola de debounce + caché SQLite WAL), **demonio `antivirus360d`** con API JSON sobre Unix Socket, control de acceso por `SO_PEERCRED` y autorización por sitio, watchdog integrado, métricas de consumo y unidad `systemd` endurecida; WAF de Virtual Patching validado en vivo, Snuffleupagus compilado y validado, WebShield Nivel A (jaula Fail2ban + firewall), simulación de ataque end-to-end con `a360 simulate`, y **app del panel ApisCP** (`apps/antivirus360` + módulo `antivirus360`) con vista Blade validada en el panel real (menú, estado del daemon, incidentes y formulario de escaneo con CSRF). 140 pruebas automatizadas; el demonio consume ~29–38 MB RSS en la VM. La UI ya muestra el resultado del escaneo, permite restaurar del Vault, gestionar la lista blanca y desinstalar (solo administrador), y el ciclo completo desinstalar → reinstalar está validado en el laboratorio.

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

## Instalación

Resumen: `git clone https://github.com/fjgroup/antivirus360.git /root/a360 && cd /root/a360 && sudo ./deploy/install.sh`

### Requisitos

- Servidor con **ApisCP 8** (Rocky Linux 9 / AlmaLinux 9 o compatible) y acceso `root`.
- **Python 3.9+** y el **PHP CLI** de ApisCP (el worker AST usa el PHP del servidor).
- **ClamAV se mantiene instalado**: Antivirus360 no lo reemplaza (sigue cubriendo binarios y correo, y `a360 compare` lo usa como referencia).

### Desde GitHub (consola)

```bash
git clone https://github.com/fjgroup/antivirus360.git /root/a360
cd /root/a360
sudo ./deploy/install.sh
```

El instalador es idempotente y hace todo el despliegue:

1. Copia el proyecto a `/opt/antivirus360` (si el repo no está ya ahí), crea el entorno virtual e instala `yara-python` y `PyMySQL`.
2. Instala la unidad `antivirus360d.service`, la habilita y la arranca (socket en `/.socket/antivirus360/daemon.sock`).
3. Instala los comandos `a360`, `a360-compare` y `a360-healthcheck` en `/usr/local/bin`.
4. Añade el chequeo de Monit/Argos (`/etc/monit.d/antivirus360.conf`).
5. Integra el panel ApisCP: app en `apps/antivirus360`, módulo `antivirus360` y entrada en el menú lateral para administrador y cuentas de sitio.

Verificación:

```bash
a360 status                 # estado del daemon
a360 health                 # exit 0 = daemon OK (lo usa Monit/Argos)
systemctl status antivirus360d
```

Después abre el panel en `http://<servidor>:2082`: la entrada **Antivirus360** aparece en el menú lateral tanto para `admin` como para los usuarios de sitio.

### Actualizar

```bash
cd /root/a360
git pull
sudo ./deploy/install.sh
```

El instalador es idempotente (instala o actualiza). `a360 install` vuelve a ejecutar el instalador desde la copia ya instalada en `/opt/antivirus360`; úsalo solo si esa copia es la que quieres reaplicar.

### Rutas y variables

| Ruta / variable | Uso | Valor por defecto |
| :--- | :--- | :--- |
| `A360_ROOT` | Código y entorno virtual | `/opt/antivirus360` |
| `A360_STATE_DIR` | Estado: incidentes, Vault, lista blanca, caché del watchdog | `/var/lib/antivirus360` |
| `A360_SOCKET_DIR` | Socket Unix del daemon | `/.socket/antivirus360` |
| `APNSCP_ROOT` | Instalación de ApisCP | `/usr/local/apnscp` |

### Datos y retención

- Todo el estado vive en SQLite WAL (`/var/lib/antivirus360/state.db`); no depende de MariaDB.
- Las comparaciones A360 vs ClamAV se conservan **6 meses** por defecto. El daemon purga lo antiguo al arrancar y una vez al día; también se puede lanzar a mano con `a360 prune`.
- La retención se configura con `--retention-days` en la unidad `antivirus360d.service` (`180` por defecto; `0` = sin límite).
- La caché de archivos (`file_cache`) huérfana (rutas que ya no existen) se limpia en la misma purga.
- Los incidentes desaparecen al limpiar/restaurar el archivo; los snapshots reparables quedan en el Vault.
- Copia de seguridad: `sqlite3 /var/lib/antivirus360/state.db ".backup '/root/a360-state.db'"` y el directorio `/var/lib/antivirus360/vault/`.

## Desinstalación

Resumen: `sudo ./deploy/uninstall.sh --yes` (conserva datos) o `sudo ./deploy/uninstall.sh --yes --purge` (lo borra todo).

Por defecto se conservan los datos (Vault e incidentes) en `/var/lib/antivirus360`; usa `--purge` solo si quieres borrarlos.

### Desde la consola

```bash
sudo a360 uninstall              # pide confirmación y conserva los datos
sudo a360 uninstall --yes        # sin preguntar
sudo a360 uninstall --yes --purge  # elimina también el Vault y los incidentes
```

También se puede ejecutar directamente desde el repo: `sudo ./deploy/uninstall.sh [--yes] [--purge]`.

La desinstalación detiene y elimina el servicio `antivirus360d` (unidad systemd), el chequeo de Monit/Argos, los comandos `a360*`, la app y el módulo del panel y su entrada del menú (más las cachés compiladas de Blade y plantillas). El checkout del repositorio no se toca.

### Desde el panel (solo administrador)

1. Entra al panel como `admin` y abre **Antivirus360**.
2. En la tarjeta **Desinstalar Antivirus360**, marca la casilla de confirmación y pulsa **Desinstalar**.
3. La petición programa `systemd-run --on-active=8 … a360 uninstall --yes`, de modo que la página responde antes de retirar la app del panel; el panel y el daemon desaparecen unos segundos después y los datos se conservan.

Si después del botón quieres borrar también los datos, ejecuta desde el repo: `sudo ./deploy/uninstall.sh --yes --purge`.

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

MIT © 2026 Cesar JM Figueroa J. Proyecto en desarrollo (v1), público y sin garantías:
cualquiera puede usarlo, pero el autor no se responsabiliza de su idoneidad.
Ver [`LICENSE`](LICENSE).
