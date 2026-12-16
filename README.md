# Antivirus360

Antivirus y **limpieza quirúrgica de malware web** para servidores [ApisCP](https://apiscp.com/). Detecta código malicioso en PHP, JavaScript, HTML y `.htaccess`, revisa la integridad de los CMS y sus bases de datos, y **repara sin tumbar el sitio**: extirpa solo el fragmento malicioso de un archivo legítimo (`wp-config.php`, `index.php`, `functions.php`, plantillas de Joomla/Laravel, etc.), valida que el PHP siga siendo correcto y guarda el original en un **Vault** con `diff` y restauración.

No reemplaza a ClamAV: es una **capa adicional** para el código web que ClamAV no cubre bien.

---

## ¿Qué aporta Antivirus360 y cómo complementa a ClamAV?

| | **ClamAV** | **Antivirus360** |
| :--- | :--- | :--- |
| Qué es | Motor de firmas masivo para malware conocido | Capa de análisis y reparación para código web en ApisCP |
| Dónde destaca | Binarios, correo, adjuntos, archivos comprimidos | PHP/JS/HTML/`.htaccess`, integridad de CMS y bases de datos de CMS |
| Cómo detecta | Firma/contenido conocido | Reglas YARA, heurísticas (ofuscación, entropía), AST de PHP, checksums oficiales de CMS y escaneo de BD |
| Cómo actúa | Bloquea o pone en cuarentena el archivo completo | Extirpa únicamente el nodo malicioso, valida con `php -l`, escribe de forma atómica y guarda en el Vault con rollback |
| Integración en ApisCP | Correo y archivos subidos | Daemon `antivirus360d` + panel para administrador y clientes, aislado por sitio |

**Cómo trabajan juntos:**

- **ClamAV** es la malla ancha: atrapa malware ya conocido en cualquier tipo de archivo (correo, binarios, adjuntos, comprimidos). Se mantiene instalado.
- **Antivirus360** es el cirujano: entiende la estructura del código web, detecta inyecciones y ofuscaciones que no tienen firma, y **repara** un archivo infectado sin dejar el sitio caído.
- El verificador usa ClamAV como referencia (`a360 compare` / `a360 analyze`): cuando ClamAV detecta algo que A360 no, esa diferencia sirve para mejorar reglas YARA o aprender el hash.

**Funciones principales:**

- Análisis con **YARA + heurísticas + AST de PHP** (`nikic/php-parser`), con planes de extirpación quirúrgica.
- Verificación de integridad de **WordPress** (checksums oficiales) y auditoría de **Joomla, Moodle y Laravel**.
- Escaneo y limpieza de **bases de datos de CMS** (MariaDB/MySQL) respetando datos serializados de PHP.
- **Vault** con snapshot, `diff`, restauración y rollback; el original nunca se pierde.
- **Vigilancia en tiempo real** con `fanotify` y caché SQLite WAL.
- **Daemon** con socket Unix y autorización por sitio (`SO_PEERCRED`): cada cliente solo ve y escanea su propio sitio.
- **Panel ApisCP**: el administrador ve y analiza todos los sitios; cada cliente analiza, limpia y restaura el suyo.
- **Automatización**: escaneo A360 semanal, análisis A360+ClamAV mensual y comprobación de salud cada minuto.
- Bajo consumo: el daemon usa ~29–38 MB RSS (frente a ~1.1 GB de `clamd`).
- Incluye reglas de Virtual Patching (ModSecurity), Snuffleupagus y jaula Fail2ban (WebShield Nivel A).

---

## Instalación

### En un solo comando

En el servidor con ApisCP, como `root`:

```bash
git clone https://github.com/fjgroup/antivirus360.git /root/a360 && cd /root/a360 && sudo ./deploy/install.sh
```

### Requisitos

- **ApisCP 8** (Rocky Linux 9 / AlmaLinux 9 o compatible) con acceso `root`.
- **Python 3.9+** y el **PHP CLI** de ApisCP.
- **ClamAV instalado** (se mantiene; A360 lo usa como referencia y no lo sustituye).

### Qué hace el instalador

Es idempotente (instala o actualiza):

1. Copia el proyecto a `/opt/antivirus360` y crea su entorno virtual con `yara-python` y `PyMySQL`.
2. Instala y arranca el servicio `antivirus360d` (socket en `/.socket/antivirus360/daemon.sock`) con la unidad `systemd` endurecida.
3. Instala los comandos `a360`, `a360-compare` y `a360-healthcheck` en `/usr/local/bin`.
4. Instala el chequeo de Monit (`/etc/monit.d/antivirus360.conf`).
5. Integra el panel ApisCP: app `antivirus360`, módulo y entrada en el menú lateral para administrador y clientes.

### Comprobar la instalación

```bash
a360 status        # estado del daemon, motores y watchdog
a360 health        # exit 0 = daemon responde
systemctl status antivirus360d
```

Luego abre el panel en `http://<servidor>:2082`: la entrada **Antivirus360** aparece en el menú lateral.

### Actualizar

```bash
cd /root/a360
git pull
sudo ./deploy/install.sh
```

---

## Uso

### Desde el panel

- **Administrador**: ve los incidentes de todos los sitios, el Vault, el comparador A360 vs ClamAV y puede lanzar **Analizar ahora** (A360 + ClamAV en todos los sitios).
- **Cliente**: ve los incidentes de su sitio, ejecuta **Escanear mi sitio** (A360 + ClamAV solo en su cuenta), limpia, restaura desde el Vault y gestiona su lista blanca.

Los incidentes se muestran en una sola tabla con el motor (`a360` / `clamav`) y el sitio. Al limpiar o restaurar un archivo, su incidente desaparece.

### Desde la consola (`a360`)

```bash
a360 status                 # estado del daemon
a360 health                 # comprobación de salud (Monit/Argos)
a360 scan /ruta             # escaneo (solo lectura)
a360 scan-all               # A360 en todos los sitios (registra incidentes)
a360 analyze                # A360 + ClamAV en todos los sitios
a360 clean /ruta/archivo.php            # simulación de limpieza
a360 clean /ruta/archivo.php --apply    # limpia y guarda en el Vault
a360 vault                  # copias guardadas
a360 restore <id>           # restaura desde el Vault
a360 prune                  # purga comparaciones antiguas y caché huérfana
```

### Automatización

| Tarea | Frecuencia | Qué ejecuta |
| :--- | :--- | :--- |
| `antivirus360-health.timer` | Cada minuto | Comprueba que el daemon responde y lo reinicia si se cuelga |
| `antivirus360-scan.timer` | Semanal | A360 en todos los sitios |
| `antivirus360-compare.timer` | Mensual | A360 + ClamAV en todos los sitios |

---

## Desinstalación

Por defecto se conservan los datos (Vault e incidentes) en `/var/lib/antivirus360`; `--purge` los elimina.

### Desde la consola

```bash
sudo a360 uninstall                 # pide confirmación y conserva datos
sudo a360 uninstall --yes           # sin preguntar
sudo a360 uninstall --yes --purge   # elimina también el Vault y los incidentes
```

También desde el repositorio: `sudo ./deploy/uninstall.sh [--yes] [--purge]`.

La desinstalación elimina el servicio `antivirus360d`, el chequeo de Monit, los comandos `a360*`, la app y el módulo del panel (y sus cachés), sin tocar el checkout del repositorio.

### Desde el panel (solo administrador)

1. Entra como administrador y abre **Antivirus360**.
2. En la tarjeta **Desinstalar Antivirus360**, confirma y pulsa **Desinstalar**.
3. La petición pasa por el daemon (que corre como `root`); el panel y el daemon desaparecen unos segundos después y los datos se conservan.

Para borrar también los datos tras usarlo: `sudo a360 uninstall --yes --purge`.

---

## Datos y retención

- Todo el estado vive en SQLite WAL (`/var/lib/antivirus360/state.db`); no depende de MariaDB.
- Las comparaciones A360 vs ClamAV se conservan **6 meses** por defecto. El daemon purga lo antiguo al arrancar y una vez al día; también se puede lanzar a mano con `a360 prune`.
- La retención se configura con `--retention-days` en la unidad `antivirus360d.service` (`180` por defecto; `0` = sin límite).
- La caché de archivos cuyos paths ya no existen se limpia en la misma purga.
- Los incidentes desaparecen al limpiar/restaurar el archivo; los snapshots reparables quedan en el Vault.
- Copia de seguridad: `sqlite3 /var/lib/antivirus360/state.db ".backup '/root/a360-state.db'"` y el directorio `/var/lib/antivirus360/vault/`.

## Rutas y variables

| Ruta / variable | Uso | Valor por defecto |
| :--- | :--- | :--- |
| `A360_ROOT` | Código y entorno virtual | `/opt/antivirus360` |
| `A360_STATE_DIR` | Estado: incidentes, Vault, lista blanca, caché | `/var/lib/antivirus360` |
| `A360_SOCKET_DIR` | Socket Unix del daemon | `/.socket/antivirus360` |
| `APNSCP_ROOT` | Instalación de ApisCP | `/usr/local/apnscp` |

---

## Estado del proyecto

**Versión 1, en desarrollo activo.** Es funcional y está validada de punta a punta en un laboratorio con ApisCP 8 (Rocky Linux 9.8, PHP 8.4, Python 3.9) y MariaDB 11.4: instalación, panel, escaneo, limpieza quirúrgica, Vault/rollback, comparador con ClamAV, timers, desinstalación y reinstalación. Calidad: **140 pruebas automatizadas**; el daemon consume ~29–38 MB RSS en la VM.

**Qué está implementado:** motor de escaneo (YARA, heurísticas, AST PHP), Vault con rollback, checksums de CMS, limpieza de bases de datos, daemon con socket Unix y watchdog `fanotify`, WAF/Virtual Patching, Snuffleupagus, WebShield Nivel A (Fail2ban + firewall), panel de administrador y clientes, timers automáticos y licencia MIT.

**Qué falta por implementar o mejorar:**

- **Validación en un VPS de producción real:** hasta ahora solo se ha probado en el laboratorio; falta desplegarlo y observarlo en un servidor real durante algunas semanas.
- **Notificaciones externas vía Argos:** A360 instala el chequeo de Monit, pero los avisos por un canal externo (ntfy, Pushover, Slack, etc.) requieren configurar `/root/.argos.conf` en el servidor; sin eso, no salen alertas.
- **Rollback automático de filas de base de datos:** la limpieza de BD guarda un snapshot de la fila en el Vault, pero restaurarla hoy es manual (no hay rollback automático como en archivos).
- **WebShield Nivel B:** el proxy con desafío JavaScript Proof-of-Work no está implementado.
- **Endurecimiento del canal panel–daemon:** hoy se protege con el socket Unix, permisos y autorización por `SO_PEERCRED`/sitio; falta añadir firma HMAC con secreto compartido.
- **Reglas YARA comunitarias:** el flujo de PR con compuerta de calidad (`a360 rules-check` + CI) ya existe; falta ampliar el conjunto de reglas.
- **Snuffleupagus:** las opciones agresivas quedan opt-in y no se activan por defecto.

El autor no garantiza su idoneidad para todo entorno (ver [`LICENSE`](LICENSE)).

---

## Desarrollo

Solo para contribuir o probar el motor fuera de ApisCP. Para instalar en un servidor usa la sección [Instalación](#instalación).

```bash
python -m venv .venv
.venv/Scripts/pip install -e daemon[dev] yara-python   # Windows
.venv/bin/pip install -e daemon[dev] yara-python       # Linux

cd php-ast-worker && composer install && cd ..

# Pruebas del motor
PYTHONPATH=daemon/src .venv/bin/python -m pytest -q daemon/tests

# Escaneo de prueba (solo lectura)
.venv/Scripts/python -m antivirus360 scan daemon/tests/fixtures \
  --php-worker php-ast-worker/bin/worker.php
```

## Estructura del repositorio

```
docs/                 Arquitectura, motor quirúrgico, WAF/WebShield, integración ApisCP, plan, guía YARA
daemon/               Motor y CLI en Python (antivirus360d / a360)
php-ast-worker/       Worker PHP con nikic/php-parser (análisis AST y plan de extirpación)
rules/                Reglas YARA, ModSecurity y Snuffleupagus
deploy/               Instalación, unidades systemd y scripts
```

La arquitectura completa está en [`docs/README.md`](docs/README.md).

## Entorno objetivo

- Laboratorio de desarrollo: Rocky Linux 9.8 sobre VirtualBox (`192.168.1.101`), ApisCP 8.0, PHP 8.4.
- Producción: VPS Linux con ApisCP, mínimo 4 vCPU / 4 GB RAM (6 GB recomendado).

## Licencia

MIT © 2026 Cesar JM Figueroa J. Proyecto en desarrollo (v1), público y sin garantías:
cualquiera puede usarlo, pero el autor no se responsabiliza de su idoneidad.
Ver [`LICENSE`](LICENSE).
