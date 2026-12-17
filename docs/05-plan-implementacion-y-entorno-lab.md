# 05. Plan de Implementación por Fases, Librerías y Entorno de Laboratorio

Este documento traza la hoja de ruta técnica para construir **Antivirus360** de forma incremental, validando cada capa en la máquina virtual **VirtualBox (`192.168.1.101`)** antes de pasar a un VPS de producción.

---

## 1. Inventario Exacto de Librerías y Paquetes

### 1.1. Paquetes del Sistema Linux (Rocky Linux / AlmaLinux — Entorno ApisCP)
- **Base y compilación:** `python3.11`, `python3.11-devel`, `gcc`, `make`, `php-devel`, `pcre2-devel`, `yara`, `yara-devel`, `git`, `jq`
- **Opcional / Defensa Complementaria:** `clamav`, `clamd` (segunda opinión en binarios), `mod_security`, `mod_security_crs`, `crowdsec`, `crowdsec-firewall-bouncer-nftables`
- **Extensión PHP:** `snuffleupagus` (compilado desde fuente oficial contra cada versión PHP-FPM de ApisCP)

### 1.2. Dependencias Python (`/opt/antivirus360/venv`)
| Librería | Propósito |
| :--- | :--- |
| `asyncio` (stdlib) | Servidor JSON-lines sobre Unix Domain Socket (`/.socket/antivirus360/daemon.sock`) |
| `sqlite3` (stdlib) | Estado en SQLite WAL (incidentes, caché, lista blanca, comparaciones) |
| `ctypes` (stdlib) | Binding directo a `fanotify_init`/`fanotify_mark` del kernel |
| `hashlib` / `difflib` (stdlib) | Hashes SHA-256 y generación de `patch.diff` del Vault |
| `subprocess` (stdlib) | Comparador ClamAV (`clamscan` / `clamdscan --stream`) |
| `yara-python` | Motor de firmas YARA (opcional; el escaneo sigue sin él) |
| `PyMySQL` | Conexión a MariaDB/MySQL para escaneo de BDs de CMS |
| `pytest` | Solo desarrollo: pruebas unitarias y de regresión del motor |

> El parser/serializador de datos PHP es propio (`daemon/src/antivirus360/db/serialized.py`): no se usa `phpserialize` ni se instancian objetos.

### 1.3. Dependencias PHP (`/opt/antivirus360/php-ast-worker`)
| Paquete Composer | Propósito |
| :--- | :--- |
| `nikic/php-parser` (`^5.0`) | Parseo AST completo de PHP 7/8, visitor de de-ofuscación constante y extirpación quirúrgica preservando formato |

---

## 2. Entorno de Laboratorio: VirtualBox `192.168.1.101`

Antes de escribir código productivo, el laboratorio debe replicar las condiciones reales de ApisCP de forma segura y aislada:

### 2.1. Configuración Recomendada en `192.168.1.101`
1. **Snapshots de VirtualBox:** Tomar un snapshot limpio (`base-apiscp-clean`) inmediatamente después de instalar ApisCP para poder revertir pruebas destructivas en segundos.
2. **Sitios de Prueba Multi-Tenant:**
   - Crear al menos 2 sitios de prueba en ApisCP (ej. `site1` = `wp-test.local`, `site2` = `joomla-test.local`) accesibles localmente vía `/etc/hosts` en tu PC de desarrollo.
   - Esto permite comprobar **BoxFS (`fst` vs `shadow`)**, permisos UID/GID y aislamiento estricto entre `site1` y `site2`.
3. **Corpus de Malware Controlado (Inofensivo para el Host):**
   - Reunir muestras reales desactivadas / muestras sintéticas representativas dentro de `daemon/tests/fixtures/` (en tu entorno local y en el lab sin exponerlas al puerto 80 público):
     - `wp-config.php` infectado con `@include "\x2f...";` al inicio.
     - `functions.php` con una función backdoor inyectada (`eval(base64_decode(...))`) al final.
     - `index.php` con payload de concatenación `chr()`/`str_rot13()`.
     - Archivo `.htaccess` con redirección SEO condicional por `HTTP_REFERER`.
     - Archivo `.js` (`jquery.min.js`) con skimmer inyectado al final.
     - Dump SQL de prueba con inyección serializada en `wp_options` y `<script>` en `wp_posts`.
   - **Regla de seguridad:** Nunca ejecutar las muestras PHP infectadas; todo análisis AST y de-ofuscación debe ser **100% estático**.
4. **Inspección Inicial en `192.168.1.101` (verificada el 13-dic-2026):**
   - **Sistema:** Rocky Linux 9.8 (Blue Onyx), kernel `5.14.0-687.53.1.el9_8`, 4 vCPU, **3.6 GiB de RAM**, disco de 46 GB (12 GB usados).
   - **ApisCP 8.0** en `/usr/local/apnscp` (`.platform.version`), con PHP **8.4.28** (CLI/FPM, ionCube Loader 15.5.1 y OPcache), MariaDB 11.4.13, rspamd, Fail2ban y pools `php-fpm@siteN` por sitio.
   - **BoxFS confirmado:** `/home/virtual/siteN/fst` es el montaje OverlayFS y `upperdir=/home/virtual/siteN/shadow`. El webroot típico es `/home/virtual/siteN/fst/var/www/html`.
   - **ModSecurity activo** (`SecRuleEngine On` en `/etc/httpd/conf.d/mod_security.conf`; reglas en `/etc/httpd/modsecurity.d/activated_rules`). El script `runAV.lua` invoca `clamdscan` para las subidas vía Apache.
   - **ClamAV** (`clamd@scan`): 1.1 GB RSS y pico de 2.1 GB (la base en disco es de 197 MB). **`maldet` no está instalado.** En esta VM de 3.6 GB, ClamAV es el mayor consumidor de memoria y debe acotarse (`MemoryMax`) o quedarse como escaneo bajo demanda.
   - **UI del panel:** las aplicaciones viven en `/usr/local/apnscp/apps/<app>/` (`application.yml`, `routes.php`, `<app>.php`, `views/*.blade.php`); los módulos backend en `lib/modules/*.php` (heredan de `Module_Skeleton`); las plantillas personalizadas en `config/custom/templates/site.php` y `config/custom/templates/menu/site.php`.
   - **OPcache:** `validate_timestamps=On` y `revalidate_freq=3`; aun así el motor de limpieza invalidará explícitamente la caché tras escribir.
   - **Consecuencia de diseño:** el presupuesto de memoria del motor Python + worker PHP debe medirse en esta VM y apuntar a **< 250 MB en reposo**; ClamAV no se apaga hasta que el reemplazo esté validado.

---

## 3. Roadmap de Implementación por Fases

```mermaid
flowchart LR
    F0["Fase 0<br/>Lab 192.168.1.101<br/>& Inspección ApisCP"] --> F1["Fase 1<br/>CLI Python + YARA +<br/>Motor AST PHP"]
    F1 --> F2["Fase 2<br/>Checksums CMS +<br/>Vault + DB Cleaner"]
    F2 --> F3["Fase 3<br/>Watchdog Tiempo Real<br/>(fanotify) + Daemon"]
    F3 --> F4["Fase 4<br/>Snuffleupagus + WAF<br/>Virtual Patch + WebShield"]
    F4 --> F5["Fase 5<br/>Módulo PHP ApisCP +<br/>Icono Sidebar + Blade UI"]
```

> **Regla de secuencia:** ninguna mutación de archivos antes de que exista el Vault. La Fase 1 trabaja en modo *dry-run* (reporte y `diff`); la escritura quirúrgica se habilita al comienzo de la Fase 2 con el Vault ya operativo.

> **Estado global (17-dic-2026):** las fases 0–5 están entregadas en el repositorio y la auditoría de código A–D está cerrada. La suite completa pasa (220 pruebas; las omitidas fuera de Linux son de permisos/symlinks POSIX). Pendiente de validación, no de desarrollo: el ciclo final de reinstalación limpia en el laboratorio y la observación en un VPS real de producción. Los estados por fase que siguen se anotaron el 13-dic-2026 y se conservan como registro histórico.

### Fase 0 — Preparación del Laboratorio e Inspección ApisCP (Semana 1)
- Validar conectividad SSH hacia `192.168.1.101`, crear snapshot base en VirtualBox y provisionar sitios de prueba (`site1`, `site2`) con WordPress y Joomla.
- Documentar las versiones exactas de Kernel, Python, PHP-FPM, Apache/ModSecurity y estructura de plantillas Blade en el `192.168.1.101`.
- Construir el corpus de pruebas de malware sintético/real para tests automatizados.

### Fase 1 — Motor de Detección y Limpieza Quirúrgica PHP (Semanas 2–3)

> **Estado (13-dic-2026): implementada en el repositorio y verificada localmente.**
> Entregado: CLI `a360` (solo lectura), filtros por tamaño/extensión/magic bytes, heurísticas PHP/JS/HTML/`.htaccess`, motor YARA opcional, worker PHP persistente con `nikic/php-parser` (de-ofuscación estática, detección AST, plan de extirpación por rangos de bytes y `php -l` del resultado) y 32 pruebas `pytest`. Pendiente: ejecutar la suite y un escaneo real en `192.168.1.101`.

- Implementar la estructura base en Python (`/opt/antivirus360`) con escáner CLI (`a360 scan <ruta>`):
  - Mapeo de rutas ApisCP (`shadow` ↔ `fst`).
  - Motor YARA + cálculo de entropía/heurística.
- Desarrollar `php-ast-worker` con `nikic/php-parser`:
  - Visitor de de-ofuscación constante (resolución estática de `chr`, `base64_decode`, `gzinflate`, concatenaciones).
  - Visitor detector de nodos maliciosos y extirpador por *byte-span* / AST.
  - Compuerta `php -l` obligatoria antes de escribir.
- Validar con `pytest` sobre todo el corpus de pruebas: verificar que tras la limpieza, el código legítimo sigue siendo sintáctica y funcionalmente idéntico.

### Fase 2 — Vault de Backups, Checksums CMS y Limpieza de BDs (Semanas 4–5)

> **Estado (13-dic-2026): completada y validada (79 tests en el laboratorio + prueba contra MariaDB 11.4).**
> Entregado: Vault con snapshots comprimidos, metadatos, `patch.diff` y restauración; escritura atómica preservando permisos/propietario; CLI `clean` (simulación por defecto y `--apply` con snapshot previo y verificación de hash), `restore` y `vault`; verificación de WordPress por checksums oficiales (con caché offline) y restauración segura desde el paquete oficial; generación de manifiestos SHA-256 (`a360 manifest`) y auditoría de Joomla/Moodle (manifiesto) y Laravel (`composer.lock` vs `vendor/composer/installed.json`).
> **Limpieza de BD (2C):** descubrimiento de credenciales desde `wp-config.php`, `configuration.php`, `config.php` y `.env`; parser/serializador PHP propio que **nunca instancia objetos**; escaneo de columnas TEXT con paginación por clave primaria; limpieza en simulación por defecto (`--apply` para escribir) con **snapshot de la fila en el Vault** y re-verificación del hash antes de escribir. La restauración de una fila ya es posible desde el panel o con `a360 restore <id>`: el daemon reconecta usando la ruta de configuración guardada en el snapshot y reescribe el valor original.
- Implementar el **Vault** (`/var/lib/antivirus360/vault/`) con snapshot comprimido, generación de `patch.diff` y comando `a360 restore <incident_id>`.
- Añadir verificador y restaurador de checksums oficiales de WordPress (`core` y `plugins`) y limpiador quirúrgico de `.htaccess` / HTML / JS.
- Desarrollar el escáner/limpiador de MariaDB/MySQL con soporte seguro para datos PHP serializados (parser propio que nunca instancia objetos) en `wp_options` y `wp_posts`.

### Fase 3 — Demonio `antivirus360d` y Watchdog en Tiempo Real (Semana 6)

> **Estado (13-dic-2026): pasos 1, 2 y 3 validados en el laboratorio (88 tests).**
> Watchdog integrado dentro del demonio (`--watch /home/virtual`), métricas en `status` (`watchdog.stats`, `watchdog.results`, `memory_rss_kb`). Medido en la VM: **~29 MB RSS** del demonio, frente a 1.1 GB de `clamd`.
> Entregado: caché de hashes e incidentes en SQLite WAL, cola de debounce, binding `fanotify` (`FAN_CLOSE_WRITE` sobre el montaje), filtro por raíz/extensión y comando `a360 watch` (`--no-scan`, `--duration`, `--state-db`); demonio `antivirus360d` con API JSON sobre Unix Socket (`ping`, `status`, `scan`, `incidents`, `shutdown`), control de acceso por `SO_PEERCRED` (root para operaciones privilegiadas), comandos `a360 daemon run|status` y unidad `deploy/systemd/antivirus360d.service` con hardening (`MemoryMax`, `ProtectSystem`, `ReadWritePaths`). Validado en `192.168.1.101`: eventos en tiempo real en `shadow/`, arranque real del demonio y consulta de estado por el socket. Pendiente: despliegue definitivo y empaquetado.
- Convertir el CLI en un servicio `systemd` persistente con servidor `asyncio` JSON-lines sobre Unix Socket (`/.socket/antivirus360/daemon.sock`) y base de datos SQLite WAL.
- Implementar `antivirus360-watchdog` usando `fanotify` (`FAN_CLOSE_WRITE` sobre los puntos de montaje bajo `/home/virtual`, incluidos los bind mounts por sitio) con caché SHA-256 y cola con *debouncing*.
- Medir impacto en CPU/RAM/I/O en `192.168.1.101` durante una instalación masiva de plugins WordPress.

### Fase 4 — Defensa Proactiva, WAF y WebShield (Semanas 7–8)

> **Estado (13-dic-2026): Fase 4 validada en el laboratorio (Nivel A).**
> - **WAF/Virtual Patching:** reglas en `/etc/httpd/modsecurity.d/antivirus360.conf`, `httpd -t` OK. Prueba real: `/wp-content/uploads/evil.php` → **403**, ruta legítima → 404 sin bloqueo.
> - **Snuffleupagus:** compilado e instalado contra PHP 8.4 (`/usr/lib64/20240924/snuffleupagus.so`). Validado: `system()` desde `wp-content/uploads/` se aborta; el mismo código fuera de uploads se ejecuta. Reglas en `rules/snuffleupagus/antivirus360.rules` (opciones agresivas como `unserialize_hmac`, `readonly_exec` y `global_strict` quedan opt-in).
> - **WebShield Nivel A:** jaula Fail2ban `antivirus360-modsec` (`deploy/fail2ban/`) sobre Apache + firewalld/nftables. Filtro verificado contra líneas reales de ModSecurity; acción de baneo verificada en el ipset. Fail2ban ignora la IP local por diseño (`ignoreself`). CrowdSec no está instalado en el laboratorio (alternativa documentada).
> - **WebShield Nivel B:** implementado como proxy opt-in (`a360 webshield`, `daemon/src/antivirus360/webshield.py`) con desafío JS Proof-of-Work y cookie HMAC. Pendiente: conectarlo delante de Apache/TLS y ajustar umbrales en producción.
> **Nota del laboratorio:** Apache estaba caído porque Passenger requería `libcgroup.so.2` y el sistema tiene la ABI 3; se resolvió con un enlace de compatibilidad `libcgroup.so.2 -> libcgroup.so.3` en `192.168.1.101`. Revisar este punto en el VPS de producción.
- Compilar e integrar **Snuffleupagus** en las versiones PHP de ApisCP (iniciando en modo `.simulation()` para verificar 0 falsos positivos en WordPress/Joomla antes de pasar a `.drop()`).
- Configurar el directorio drop-in de **Virtual Patching** en ModSecurity y el colector de logs para `antivirus360d`.
- Configurar **CrowdSec + `nftables`** (Nivel A de WebShield) y evaluar/probar el proxy inverso de desafío JS Proof-of-Work (Nivel B) en el laboratorio.

### Fase 5 — Integración en Panel ApisCP (PHP + UI Cliente) (Semanas 9–10)

> **Estado (13-dic-2026): UI validada en el panel real del laboratorio.**
> Entregado: `Antivirus360_Module` (`Module_Skeleton`) que habla con el daemon por `stream_socket_client` sobre `/.socket/antivirus360/daemon.sock` con sobre HMAC-SHA256 (`panel.secret`, fail-closed) y autorización adicional por `SO_PEERCRED` (root, usuario del panel `apnscp`, o dueño del sitio) y bloqueo de un escaneo por sitio; app `apps/antivirus360/` con `Page`, `routes.php` (índice, escaneo, restauración, lista blanca, limpieza, verificador, hashes, avisos y desinstalación), `application.yml` y vista Blade; enlaces en `config/custom/templates/site.php` y `admin.php`.
> Validado en `192.168.1.101` con sesión real del panel: el menú muestra Antivirus360, `/apps/antivirus360` renderiza estado del daemon e incidentes reales, el formulario de escaneo hace POST con CSRF y redirige, y el escaneo por `cpcmd` funciona sobre `mydomain.test`. El socket se expone en `/.socket` porque `/run` no es visible desde el jail del panel. Pendiente: repetir el ciclo final de reinstalación limpia y validar en un VPS real.
- Escribir `Antivirus360_Module` (`Module_Skeleton`) en PHP con autenticación HMAC sobre Unix Socket y aislamiento estricto por `siteXX`.
- Registrar el ícono y enlace en el sidebar de ApisCP (`config/custom/templates/site.php` y `admin.php`).
- Construir las vistas Laravel Blade (`/apps/antivirus360`): Dashboard, Incidentes con visor de *diff*, Restauración en 1 clic, Gestión de Whitelist y Botón de Escaneo.
- Realizar pruebas de seguridad de aislamiento (*pen-testing* interno: verificar que `site1` no pueda ver ni modificar archivos ni incidentes de `site2`).

---

## 3.1. Estrategia de Recursos y Validación antes de Retirar ClamAV

**Decisión:** mantener ClamAV encendido con configuración por defecto y ampliar la RAM del VPS (4 GB → 6 GB). No se ajusta `MemoryMax` ni se apaga/enciende según la carga: una configuración estable y predecible.

- ClamAV es el complemento para binarios, PDFs, adjuntos y archivos comprimidos; Antivirus360 cubre el código web (PHP/JS/HTML/`.htaccess`) y las bases de datos.
- No se puede "hacer un ClamAV de bajo consumo con otras firmas": la memoria es del motor de firmas, no del origen de las firmas. Para firmas propias ya está YARA en Antivirus360.
- Consumo medido: `clamd` ~1.1 GB RSS (pico 2.1 GB al recargar firmas, con una base de 197 MB en disco); `antivirus360d` ~29–38 MB RSS.

**Validación antes de retirar ClamAV de la ruta web (criterios de salida):**
1. Corpus comparativo: muestras sintéticas, webshells conocidos, EICAR y varios CMS limpios (WordPress, Joomla, Moodle, Laravel), ejecutando ClamAV y Antivirus360 sobre los mismos archivos.
2. Paridad o mejor detección en web, con una tasa de falsos positivos documentada sobre los CMS limpios.
3. En el VPS en observación durante 2–4 semanas: ambos motores activos, revisión de incidentes y de falsos positivos.
4. Cero sitios roto tras la limpieza, y rollback probado desde el Vault.
5. Presupuesto de recursos cumplido (< 250 MB de Antivirus360 en reposo) y watchdog sin eventos perdidos.

Hasta cumplir esos criterios, ClamAV sigue activo. **Decisión: ClamAV se mantiene de forma permanente** para binarios, adjuntos, archivos comprimidos y correo (con 6 GB de RAM no hay motivo para retirarlo). Lo único que se evalúa retirar es su uso redundante en la ruta web, y solo si Antivirus360 demuestra paridad o mejor detección.

## 4. Criterios de Éxito del Proyecto (Definition of Done)

1. **Cero sitios rotos tras limpieza:** Al inyectar malware conocido en `wp-config.php`, `functions.php`, `index.php` y `wp_options` de WordPress en `192.168.1.101`, Antivirus360 extirpa el código malicioso y el sitio responde `HTTP 200 OK` inmediatamente sin intervención manual.
2. **Rollback garantizado:** Todo archivo modificado o puesto en cuarentena posee snapshot + *diff* en el Vault restaurable en 1 clic.
3. **Detección en < 1 segundo:** Un archivo webshell escrito en `shadow/var/www/html/` es neutralizado automáticamente por el watchdog `fanotify` sin ejecutar escaneos completos de disco.
4. **Autoservicio en ApisCP:** El cliente final ve el ícono de Antivirus360 en su panel ApisCP, consulta sus bloqueos/limpiezas y gestiona su whitelist sin acceso SSH ni intervención del administrador.
