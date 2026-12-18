# Antivirus360

Antivirus y **limpieza quirúrgica de malware web** para servidores [ApisCP](https://apiscp.com/). Detecta código malicioso en PHP, JavaScript, HTML y `.htaccess`, revisa la integridad de los CMS y sus bases de datos, y **repara sin tumbar el sitio**: extirpa solo el fragmento malicioso de un archivo legítimo (`wp-config.php`, `index.php`, `functions.php`, plantillas de Joomla/Moodle/Laravel, etc.), valida que el PHP siga siendo correcto y guarda el original en un **Vault** con `diff` y restauración.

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
- **Vault** con snapshot, `diff`, restauración y rollback de archivos **y de filas de base de datos**; el original nunca se pierde.
- **Vigilancia en tiempo real** con `fanotify` y caché SQLite WAL.
- **Daemon** con socket Unix, autorización por sitio (`SO_PEERCRED`), **separación criptográfica `root` vs `panel` vs tokens por sitio (`kid`)**, trabajos asíncronos con progreso y recuperación automática tras `FAN_Q_OVERFLOW`.
- **Telemetría WAF y reglas por dominio**: ingesta de logs de ModSecurity/Snuffleupagus, baneo automático opt-in en Fail2ban y excepciones `SecRuleRemoveById` gestionables desde el panel.
- **Auditoría de host** (`a360 hostaudit`): revisa cron de sitios, claves SSH (`authorized_keys`), persistencia en `.user.ini`/`php.ini`/`.htaccess` (`auto_prepend_file`, `allow_url_include`), binarios SUID/SGID en sitios, procesos por tenant y cola de correo saliente.
- **Feed firmado de reglas** (`a360 rules-update`): descarga e instala ZIPs verificados con GPG (YARA + firmas ClamAV `a360-*` con recarga de `clamd`).
- **Avisos por correo**: al aparecer una detección nueva se envía un email al administrador mediante el MTA local (se configura en la instalación o desde el panel; incluye correo de prueba).
- **Panel ApisCP**: el administrador ve y analiza todos los sitios, gestiona excepciones WAF y lanza auditorías; cada cliente escanea con progreso en vivo, limpia, fortifica (`webapp:fortify`), restaura desde el Vault y gestiona su lista blanca.
- **Automatización**: escaneo A360 semanal, análisis A360+ClamAV mensual y comprobación de salud cada minuto.
- **WebShield Nivel B opcional**: proxy inverso con desafío JavaScript Proof-of-Work, cabeceras de seguridad (CSP, `nosniff`, `DENY`), endpoint `/__a360/health`, límite de tasa, listas IP/CIDR de reputación con recarga automática y cookie firmada; solo se activa si el administrador lo indica (`a360 webshield` / variables de instalación).
- Bajo consumo: el daemon usa ~29–38 MB RSS (frente a ~1.1 GB de `clamd`).
- Incluye reglas ampliadas de YARA, Virtual Patching (ModSecurity `900001`–`900013`), Snuffleupagus y jaula Fail2ban (WebShield Nivel A) en el repositorio. Las reglas agresivas de Snuffleupagus son opt-in y comentadas: **nunca se activan solas ni se desactiva nada por defecto**.

---

## Instalación

### En un solo comando

En el servidor con ApisCP, como `root`:

```bash
git clone https://github.com/fjgroup/antivirus360.git /root/a360 && cd /root/a360 && sudo ./deploy/install.sh
```

Durante la instalación se solicita el **correo del administrador** para los avisos de detecciones (puedes omitirlo con Enter o pasarlo sin interacción con `--admin-email admin@dominio.com`). Después puedes cambiarlo desde el panel de administrador.

### Requisitos

- **ApisCP 8** (Rocky Linux 9 / AlmaLinux 9 o compatible) con acceso `root`.
- **Python 3.9+** y el **PHP CLI** de ApisCP.
- **ClamAV instalado** (se mantiene; A360 lo usa como referencia y no lo sustituye).

### Qué hace el instalador

Es idempotente (instala o actualiza):

1. Copia el proyecto a `/opt/antivirus360` y crea su entorno virtual con `yara-python` y `PyMySQL`.
2. Genera secretos HMAC separados (`/etc/antivirus360/panel.secret` solo `root`, `/etc/antivirus360/panel.token` exclusivo para el panel ApisCP y `/etc/antivirus360/tokens/` para tokens por sitio) y guarda el correo del administrador en `/etc/antivirus360/notify.json`.
3. Instala y arranca el servicio `antivirus360d` (socket en `/.socket/antivirus360/daemon.sock`) con la unidad `systemd` endurecida.
4. Instala los comandos `a360`, `a360-compare`, `a360-healthcheck` y `a360-healthguard` en `/usr/local/bin`.
5. Instala el chequeo de Monit (`/etc/monit.d/antivirus360.conf`).
6. Integra el panel ApisCP: app `antivirus360`, módulo y entrada en el menú lateral para administrador y clientes.
7. Opcional (opt-in): si defines `A360_WEBSHIELD_LISTEN` y `A360_WEBSHIELD_BACKEND` al instalar, crea y arranca el proxy WebShield Nivel B. Sin esas variables no se activa ni se toca Apache.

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

- **Administrador**: ve los incidentes de todos los sitios, el Vault, el comparador A360 vs ClamAV, puede lanzar **Analizar ahora** (A360 + ClamAV en todos los sitios) y configurar el **correo de avisos** (dirección, activar/desactivar y enviar prueba).
- **Cliente**: ve los incidentes de su sitio, ejecuta **Escanear mi sitio** (A360 + ClamAV solo en su cuenta), limpia, restaura desde el Vault (archivos o filas de BD) y gestiona su lista blanca.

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
a360 vault                  # copias guardadas (archivos y filas de BD)
a360 restore <id>           # restaura un archivo o una fila de BD desde el Vault
a360 prune                  # purga comparaciones antiguas y caché huérfana
a360 hostaudit              # audita cron, claves SSH, PHP ini, SUID, procesos y correo
a360 tokens list            # lista tokens HMAC aislados por sitio
a360 rules-update --manifest <URL> --archive <URL>  # instala feed GPG (YARA/ClamAV)
a360 webshield --listen 127.0.0.1:8081 --backend 127.0.0.1:8080 \
  --secret-file /etc/antivirus360/shield.secret   # WebShield Nivel B (opt-in)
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

### Desde el panel

El panel muestra la tarjeta **Desinstalar Antivirus360** solo como aviso: por seguridad, la desinstalación se ejecuta únicamente desde la consola como `root`, ya que afecta a todo el servidor. Para borrar también los datos: `sudo a360 uninstall --yes --purge`.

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
| `A360_CONFIG_DIR` | Secretos y configuración (`panel.secret`, `panel.token`, `tokens/`, `notify.json`, `shield.secret`) | `/etc/antivirus360` |
| `A360_ADMIN_EMAIL` / `--admin-email` | Correo del administrador para avisos | se pregunta en instalación |
| `A360_WEBSHIELD_LISTEN` / `A360_WEBSHIELD_BACKEND` | Activan WebShield Nivel B (opt-in) | desactivado |
| `APNSCP_ROOT` | Instalación de ApisCP | `/usr/local/apnscp` |

---

## Estado del proyecto

**Versión 1, en desarrollo activo** (paquete Python `0.1.0`). Es funcional y está validada de punta a punta en un laboratorio con ApisCP 8 (Rocky Linux 9.8, PHP 8.4, Python 3.9) y MariaDB 11.4: instalación, panel, escaneo, limpieza quirúrgica, Vault/rollback, comparador con ClamAV, telemetría WAF, auditoría de host, feed GPG, timers, desinstalación y reinstalación.

**Qué está implementado:** motor de escaneo (YARA ampliado con respaldo multi-directorio, heurísticas, AST PHP con reciclado de workers), Vault con rollback de archivos y de filas de BD, checksums de CMS y plugins/temas WordPress, limpieza de bases de datos, daemon con socket Unix y trabajos asíncronos con progreso, watchdog `fanotify` con recuperación ante `FAN_Q_OVERFLOW`, firmas HMAC, avisos por correo al administrador, telemetría WAF y reglas ModSecurity gestionables por dominio, auditoría de host, feed firmado GPG (YARA + ClamAV), WebShield Nivel A (Fail2ban) y Nivel B (proxy streaming con desafío JS y reputación IP/CIDR opt-in), panel de administrador y clientes, timers automáticos y licencia MIT.

**Qué falta por implementar o mejorar:**

- **Ciclo final desde cero en el laboratorio:** las últimas mejoras (avisos por correo, HMAC, rollback de filas de BD, WebShield Nivel B y reglas YARA) ya están desplegadas y probadas en la VM; falta repetir el ciclo completo instalar → verificar → desinstalar sin residuos → reinstalar cuando se cierre el desarrollo.
- **Validación en un VPS de producción real:** hasta ahora solo se ha probado en el laboratorio; falta desplegarlo y observarlo en un servidor real durante algunas semanas.
- **Notificaciones externas vía Argos:** los avisos por correo salen por el MTA local del servidor; para canales externos (ntfy, Pushover, Slack, etc.) sigue haciendo falta configurar `/root/.argos.conf`. Sin eso, Argos no envía alertas externas.
- **Compilación automática de Snuffleupagus:** el instalador ya despliega de forma idempotente las reglas de ModSecurity, el filtro/jail de Fail2ban y la configuración de Snuffleupagus cuando esos paquetes están presentes, pero no compila la extensión Zend (requiere compilarla por versión de PHP). Las opciones agresivas de Snuffleupagus (`unserialize_hmac`, `readonly_exec`, `global_strict`, bloqueo de `eval`) quedan comentadas y opt-in; nada se desactiva automáticamente.
- **WebShield Nivel B en producción:** el proxy funciona como servicio aparte; falta conectarlo delante de Apache/TLS en un servidor real y ajustar umbrales de tasa por sitio.
- **Correo con SMTP autenticado externo:** hoy se usa el MTA local (`127.0.0.1:25` o `sendmail`); no hay configuración de credenciales SMTP remotas.
- **Reglas YARA comunitarias:** el flujo de PR con compuerta de calidad (`a360 rules-check` + CI) existe y el conjunto se amplió; sigue abierto a más familias y variantes revisadas por PR.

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
