# Security Summary

Se completó la auditoría defensiva de seguridad de **Antivirus360** en todas sus capas (daemon en Python, proxy WebShield, worker AST de PHP, plugin de ApisCP, scripts de despliegue, reglas de detección y panel web en Node/Express). Se corrigieron las fallas encontradas que podían comprometer el servidor/VPS o permitir evasiones desde el exterior, y se reforzó la detección para complementar mejor a ClamAV.

### Problemas corregidos por área

- **Confinamiento de rutas y enlaces simbólicos (daemon, Vault, escáner, CMS y CLI):**
  - Se endureció `resolve_within()` para validar los componentes de la ruta antes y después de resolverlos, impidiendo escapes fuera del directorio del sitio mediante enlaces simbólicos.
  - Se rechazaron enlaces simbólicos en el descubrimiento de sitios (`site_webroots()`, `--all-sites`), la lista blanca (`whitelist_add`), la lectura de diffs (`vault_diff`), el cálculo de SHA-256 (`_file_sha256`), el aprendizaje de hashes (`_learn_hash`), las reglas WAF por sitio (`_set_waf_rule`), los archivos de configuración de base de datos, las restauraciones de WordPress/manifiestos, el worker PHP (`worker.php`), los avisos por correo y el escáner.
  - Al restaurar archivos o aplicar limpiezas en el Vault o WordPress, los permisos ahora eliminan los bits especiales (SUID/SGID/sticky) con máscara `0o0777`, y se añadió límite máximo al descomprimir snapshots (`64 MB`) para evitar agotamiento de memoria.

- **Actualizaciones de reglas (feed), autenticación, actualización desde Git y red:**
  - En `feed.py`, las descargas quedaron restringidas a URLs públicas `https://`, bloqueando direcciones internas/loopback/metadata en servidor y en redirecciones, con lecturas acotadas y validación estricta de versión, hashes SHA-256, firmas GPG y contenido de archivos ZIP (rechazo de rutas peligrosas, enlaces simbólicos y tamaños manipulados).
  - En `security.py`, se acotó el tamaño del nonce y la caché anti-replay, se validó el formato hexadecimal de las firmas y se protegió la lectura/emisión de secretos y tokens con `O_NOFOLLOW` y creación exclusiva.
  - En `install-daemon.sh`, los secretos del daemon, del panel, de WebShield y la clave de Snuffleupagus ahora se crean bajo `umask 077` para que nunca sean legibles temporalmente por otros usuarios.
  - En `daemon/server.py` (`_schedule_update`), se rechazan enlaces simbólicos en `update_repo` y `deploy/install.sh`, se valida el nombre de la rama (`update_branch`) y se pasa `--` antes de la rama en `git pull --ff-only origin -- <branch>`.

- **Proxy WebShield y servidor IPC del daemon:**
  - En `webshield.py`, la cabecera `CF-Connecting-IP` solo se acepta cuando se habilita explícitamente (`trust_cf_header=True`), se añadió caché acotada para impedir la reutilización de desafíos PoW ya resueltos, se limitó el tamaño del registro en memoria del rate limiter, se rechazaron peticiones con framing ambiguo (`Transfer-Encoding` + `Content-Length`) o chunks malformados, se reforzó el escape de HTML/JS en la página de desafío y se validó el rango de puertos (`1..65535`).
  - En `daemon/server.py`, se añadieron límites inferiores (`max(1, ...)`) a `incidents` y `db_scan`/`db_apply`, lectura acotada del diff y de hashes, confinamiento por sitio en `_clean_path`, timeout de lectura (`30s`) y corte de conexión tras 5 errores consecutivos de formato/autenticación.

- **ClamAV, WAF, correos, serialización y panel:**
  - En `compare.py`, se añadió `--` antes de las rutas enviadas a ClamAV para evitar interpretación de nombres de archivo como opciones de línea de comandos, y se corrigió el analizador de salida `_parse_clamav_found()` (reemplazando un `rsplit` que habría fallado en tiempo de ejecución por `rpartition`).
  - En `waf.py`, se validaron IPs y nombres de `jail`, y se protegieron las lecturas de logs con `O_NOFOLLOW` y tamaño acotado.
  - En `notifications.py` y `src/state.ts`, se endureció la validación de correos para rechazar saltos de línea, comas, punto y coma, caracteres de control y longitudes excesivas.
  - En `db/serialized.py` y `db/scan.py`, se añadieron límites de elementos, manejo estricto de enteros/decimales inválidos y se reemplazó la expresión regular costosa para `atob` por una comprobación lineal.
  - En `apiscp-plugin`, se validaron los identificadores de ejecución (`run_id`), las fechas (`YYYY-MM-DD`) y se rechazaron rutas `.` / `..` al fortificar docroots.
  - En `php-ast-worker/src/DeobfuscatorVisitor.php`, cada función de descompresión (`gzinflate`, `gzuncompress`, `gzdecode`) llama únicamente a su equivalente exacta.
  - En `src/server.ts`, se activó la verificación real de token CSRF y comprobación de origen en todos los `POST`, se ocultó la cabecera `x-powered-by`, se agregaron cabeceras de seguridad (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`), se limitaron los cuerpos JSON/urlencoded a `64kb` y se validó el parámetro `site` en `/api/status`.

### Mejoras de detección (complemento de ClamAV)

- **Nuevas extensiones vigiladas y analizadas:** `.phar`, `.pht`, `.phpt`, `.phps`, `.php2`, `.php6` y `.suspected` en filtros, watchdog y escáner web, además de inspección de cabecera **y cola** (4 KB finales) en imágenes para detectar PHP políglota añadido al final.
- **Nuevas heurísticas y reglas YARA:** ejecución por callbacks (`array_map`, `usort`, `call_user_func_array`, etc.) con entrada HTTP, `eval/include` desde `php://input`, shells `proc_open` con tuberías, posible deserialización PHAR, backdoors de WordPress (`wp_insert_user` / `mu-plugins`), mailers de spam (`mail`/`mb_send_mail` con entrada HTTP), form-grabbers/skimmers JS (`fetch`/`sendBeacon`/`XMLHttpRequest`/WebSocket sobre campos de tarjeta o contraseña) y cloaking SEO en `.htaccess`.
- **Nuevas reglas de parcheo virtual ModSecurity (registradas también en el panel):** `900014` (acceso a `.user.ini`/`.htpasswd`), `900015` (doble extensión ejecutable PHP), `900016` (marcadores de deserialización de objetos PHP) y `900017` (logs de depuración y `phpinfo`).
- **Auditoría del host reforzada:** nuevas comprobaciones de persistencia en `/etc/ld.so.preload` y cuentas adicionales con UID `0` en `/etc/passwd`.

## PoC Verification

1. **Compilación y sintaxis:**
   - `python3 -m py_compile` sobre los 21 módulos Python modificados y pruebas actualizadas: correcto (`ALL_SYNTAX_OK` / `TESTS_COMPILE_OK`).
   - `bash -n deploy/install-daemon.sh`: correcto.
   - `compile_applet` y `lint_applet` en paralelo: compilación y ESLint exitosos.
2. **Pruebas automatizadas de seguridad en Python:**
   - Verificado bloqueo de escapes por symlink en `paths.py`, `_file_sha256()` y `filters.py`.
   - Verificado bloqueo de URLs no-HTTPS, loopback/privadas/metadata y archivos ZIP con traversal o symlinks en `feed.py`.
   - Verificado rechazo de correos malformados/con inyección de cabeceras en `notifications.py`.
   - Verificado el parser `_parse_clamav_found()` (permitió detectar y corregir el error de desempaquetado en `rsplit`).
   - Verificada detección de `.pht` e imagen políglota con PHP al final en `filters.py`.
   - Verificado rechazo de datos serializados inválidos y ejecución lineal sin bloqueo ante entradas largas con `atob(`.
   - Verificado `WebShield`: `trust_cf_header=False` por defecto, límite de memoria en `RateLimiter`, anti-replay de nonces PoW, escape de comilla simple y `</script>`, y validación estricta de puertos.
   - Verificadas nuevas heurísticas PHP/JS, validación de `jail` en `waf.py`, registro de reglas `900014`–`900017` y nuevas auditorías de host (`ld.so.preload` y UID `0`).
   - Verificada validación de `update_repo` (sin symlinks) y `update_branch` en `_schedule_update`.
   - Alineadas las pruebas `daemon/tests/test_daemon.py`, `test_wordpress.py` y `test_wp_addons.py` con las lecturas acotadas y las nuevas validaciones de actualización.
3. **Pruebas del escáner TypeScript y del servidor en vivo (`http://127.0.0.1:3000`):**
   - Pruebas ejecutadas con `npx tsx`: nuevas extensiones PHP, nuevas reglas de malware/skimmer y validación estricta de correos aprobadas (`TS_TESTS_OK`).
   - Verificaciones HTTP en vivo (`LIVE_HTTP_CHECKS_OK`):
     - Cabeceras de seguridad presentes y `x-powered-by` ausente.
     - `/api/status?site=nonexistent` devuelve `400`; `site1` devuelve `200`.
     - `POST /verify` sin token CSRF, con token falso o con `Origin` externo devuelve `403`.
     - `POST /verify` con el token CSRF emitido por `GET /` y mismo origen devuelve `303`.
     - Cuerpo JSON superior a `64kb` devuelve `413`.
4. **Limitaciones del entorno local:**
   - No están instalados los binarios `php`, `composer`, `pytest` ni el módulo Python `yara` en este contenedor. Los cambios en archivos PHP (`php-ast-worker/` y `apiscp-plugin/`) y las reglas `.yar` fueron revisados manualmente, pero deberán validarse con `php -l` y `yara-python` al desplegar en el VPS.
