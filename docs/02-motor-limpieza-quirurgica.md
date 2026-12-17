# 02. Motor de Limpieza Quirúrgica (Archivos y Bases de Datos)

Este es el núcleo diferencial de **Antivirus360**. Su objetivo es resolver el problema principal de `ClamAV` y `maldet`: **evitar que la cuarentena de un archivo legítimo infectado (ej. `wp-config.php`, `index.php`, `header.php`) deje fuera de línea la web del cliente**.

---

## 1. Estrategia de Remediación: Matriz de Decisión

No todos los archivos infectados deben tratarse igual. Cuando el motor detecta una amenaza en un archivo, clasifica el caso en una de cuatro rutas:

```mermaid
flowchart TD
    Detect["Archivo Sospechoso Detectado<br/>(YARA / Heurística / ClamAV)"] --> Backup["1. Snapshot Inmutable en Vault<br/>(Backup + Hash original + Permisos)"]
    Backup --> CheckCMS{"2. ¿Es archivo core o plugin<br/>con checksum oficial?<br/>(WP / Joomla / Moodle / Composer)"}

    CheckCMS -- "Sí (y existe fuente oficial)" --> RestoreCMS["Ruta A: Restauración Limpia<br/>Descargar/copiar archivo oficial exacto<br/>para esa versión del CMS"]
    CheckCMS -- "No" --> CheckPure{"3. ¿Es webshell puro o archivo<br/>100% malicioso?<br/>(Ej: c99.php, archivo ajeno en uploads)"}

    CheckPure -- "Sí (ej. nombre aleatorio,<br/>sin lógica legítima)" --> Quarantine["Ruta B: Cuarentena / Eliminación<br/>Mover a Vault y eliminar del webroot"]
    CheckPure -- "No (archivo legítimo<br/>con código inyectado)" --> CheckType{"4. Tipo de archivo"}

    CheckType -- "PHP (.php, .phtml, .inc)" --> AST["Ruta C: Extirpación Quirúrgica AST<br/>(Worker nikic/php-parser)"]
    CheckType -- "HTML / JS / .htaccess" --> TextClean["Ruta D: Limpieza Estructural<br/>(DOM / AST JS / Parser Apache)"]

    AST --> Lint{"Validación php -l<br/>+ ¿Quedó código válido?"}
    Lint -- "Válido" --> AtomicWrite["Escritura Atómica preservando<br/>UID, GID, chmod, ACLs/xattrs<br/>y actualizando mtime + OPcache"]
    Lint -- "Error o archivo vacío" --> FallbackQ["Fallback seguro: Restaurar backup<br/>o mover a cuarentena + Alerta Admin"]
```

---

## 2. Pipeline de Detección Multi-Etapa

Antes de invocar procesos pesados, Python filtra los archivos rápidamente:

1. **Filtro Rápido y Caché de Hashes:**
   - Verifica tamaño (10 MiB por defecto, configurable con `--max-size`) y extensión/MIME real (*magic bytes*, no solo extensión: detecta código PHP camuflado como `.jpg` o `.ico`).
   - Consulta en SQLite si el `SHA-256` + `mtime` ya fue verificado limpio con la versión actual de reglas.
2. **Motor de Firmas YARA (`yara-python`):**
   - Reglas modulares divididas por familia: Webshells PHP (`WSO`, `b374k`, `FilesMan`, `Alfa`), droppers WordPress (`wp-vcd`, `balada`), malware JavaScript (skimmers Magecart, redirecciones `atob`/`fromCharCode`), inyecciones `.htaccess`.
   - Clasifica cada regla con metadatos (`severity`, `family`, `remediation`: `surgical`, `quarantine`, `restore_cms`, `review`...).
3. **Motor Heurístico y de Entropía (Zero-Day / Ofuscación):**
   - **Entropía de Shannon:** Cadenas largas (> 200 caracteres) con entropía > 5.2 (típico de `base64`, `gzinflate`, `hex2bin`, XOR).
   - **Puntuación de Riesgo (*Heuristic Score*):** Suma puntos por combinación de primitivas sospechosas:
     - Lectura de entrada externa (`$_POST`, `$_COOKIE`, `php://input`) conectada a ejecución dinámica (`eval`, `assert`, `preg_replace` con `/e`, `create_function`, `$func()`).
     - `error_reporting(0)` + `@ini_set` al inicio de línea de 10.000 caracteres sin saltos de línea.
     - Archivos `.php` dentro de `wp-content/uploads/` o `images/`.
4. **Comparador ClamAV (`clamscan` / `clamdscan`):**
   - No es un puente embebido ni una dependencia para limpiar PHP: `compare.py` invoca el binario de ClamAV como subproceso (`clamscan` o `clamdscan --stream`) sobre los mismos archivos que escanea A360.
   - `a360 compare` calcula métricas (recall, precisión, tasa de falsos positivos) sobre un corpus etiquetado (`infected/` y `clean/`) o resume coincidencias sobre una ruta real; `a360 analyze` y el panel lanzan la comparación sobre todos los sitios vía daemon y guardan el historial.
   - Las detecciones de ClamAV se registran como incidentes con motor `clamav` para revisión; nunca se usan para decidir una extirpación AST.

---

## 3. Limpieza Quirúrgica de PHP con `nikic/php-parser`

Las expresiones regulares (*regex*) destruyen código PHP legítimo cuando hay comentarios, cadenas con `?>` o llaves anidadas. Por ello, la limpieza de PHP se delega a **`antivirus360-ast`**, un worker PHP CLI persistente basado en **`nikic/php-parser`**.

### 3.1. Técnicas Clave del Worker AST

1. **Preservación Exacta de Formato (*Token-Span Slicing* + *Format-Preserving Pretty Printer*):**
   - Configuramos `PhpParser\Lexer\Emulative` guardando los atributos `startFilePos` y `endFilePos` de cada nodo.
   - Cuando identificamos un subárbol malicioso completo (ej. una sentencia `eval(...)` inyectada en la línea 1 de `wp-config.php`, o una función `wp_tmp_backdoor()` al final de `functions.php`), podemos:
     - **Opción preferida (Slicing por bytes):** Eliminar exactamente los bytes `[startFilePos .. endFilePos]` (incluyendo el `;` o etiqueta `<?php ... ?>` envolvente si queda vacía). Esto deja el **99.9% del archivo original byte-a-byte intacto**, conservando comentarios, indentación y licencias.
     - **Opción de reconstrucción (`printFormatPreserving`):** Cuando la inyección está mezclada dentro de una expresión compleja, se modifica el AST con `NodeTraverser::REMOVE_NODE` y se imprime preservando tokens.
2. **Visitante De-ofuscador (*Constant Folding*):**
   - El malware moderno rara vez escribe `eval($_POST['x'])` en texto claro; usa concatenaciones como `$a = "\x65\x76"."\x61\x6c";` o `chr(101).chr(118)...` o `base64_decode('...')`.
   - Un primer `NodeVisitor` resuelve estáticamente en memoria:
     - Secuencias hex/octales (`\x62\x61...` → `'ba...'`).
     - Concatenaciones de strings constantes (`'ba' . 'se64'` → `'base64'`).
     - Llamadas constantes puras (`chr(97)` → `'a'`, `str_rot13(...)`, `base64_decode('...')`, `gzinflate(...)`).
   - Esto revela el propósito real del nodo **sin ejecutar jamás el código malware**.
3. **Detectores AST (`MalwareDetectorVisitor`):**
   - **Backdoors de cabecera/pie:** Etiquetas `<?php @include "\057var\057..."; ?>` inyectadas antes del código legítimo de `index.php` o `wp-load.php`.
   - **Ejecución dinámica / Funciones variables:** `$var($_POST[...])`, `call_user_func($a, $b)` alimentados por superglobales o payloads decodificados.
   - **Hooks maliciosos conocidos:** Funciones anónimas o nombradas que crean usuarios administradores ocultos (`wp_insert_user` dentro de archivos de tema sospechosos) o inyectan `<script>` vía `wp_head` / `the_content` con dominios externos ofuscados.
   - **Bloques ofuscados de alta densidad:** Nodos `Stmt\Expression` únicos que superan umbrales de complejidad/ofuscación (ej. arrays gigantes de bytes XOR + `eval`).
4. **Compuerta de Seguridad (`php -l`):**
   - Antes de reemplazar el archivo en producción, el resultado se escribe en un archivo temporal y se valida con `php -l` (usando la versión de PHP asignada a ese sitio en ApisCP).
   - Si `php -l` falla, **nunca se sobrescribe el archivo del cliente**; se conserva el original o se escala a revisión/cuarentena segura según política.
5. **Invalidación de Caché (`OPcache`):**
   - Tras el reemplazo atómico se actualiza el `mtime` y se invalida la entrada de OPcache del archivo (o se recarga el pool `php-fpm@siteN` sólo si es imprescindible). El laboratorio tiene `opcache.validate_timestamps=On` con `revalidate_freq=3`, pero no se debe depender de ello: un sitio podría tener otra política.

---

## 4. Limpieza Quirúrgica de Otros Formatos y CMS

### 4.1. Verificación de Integridad por CMS (WordPress, Joomla, Moodle, Laravel)
- **WordPress:**
  - Consulta la API oficial de checksums del core (`api.wordpress.org/core/checksums/1.0/`), cacheada localmente en `/var/lib/antivirus360/checksums/` con soporte `--offline`.
  - Si un archivo del core difiere del hash oficial, se reporta como modificado o faltante; con `--restore` se descarga (o usa `--package`) el paquete oficial de esa versión y se restaura el archivo limpio, guardando antes el original en el Vault.
  - Los archivos *extra* no pertenecientes al core se listan para revisión.
- **Joomla / Moodle:**
  - Detección de la instalación (Joomla por `administrator/index.php` y su versión; Moodle por `version.php` + `lib/moodlelib.php`) y verificación del árbol contra un manifiesto SHA-256 generado desde el paquete oficial con `a360 manifest <paquete> --output <json>` (`verify_tree`, con exclusiones propias de cada CMS como `config.php`, caché o `moodledata`).
- **Laravel:**
  - Contraste de `composer.lock` contra `vendor/composer/installed.json`: paquetes faltantes, extraños y versiones distintas.

### 4.2. HTML / JavaScript / CSS
- Muchos ataques actuales (ej. *Balada Injector*, skimmers de tarjetas en WooCommerce/PrestaShop) inyectan `<script>` maliciosos en archivos `.html`, `.js` o plantillas `.tpl`/`.blade.php`.
- **Estado actual:** A360 los **detecta** con heurísticas regex y reglas YARA (skimmers, `atob`/`eval`, `String.fromCharCode`, mineros, redirecciones) y los reporta como incidentes. La limpieza estructural con parser DOM/AST de JavaScript está planificada, **no implementada**: la única escritura automática actual es la extirpación AST de PHP.

### 4.3. `.htaccess` / `.user.ini`
- Los archivos `.htaccess` infectados suelen contener reglas `RewriteCond` / `RewriteRule` que redirigen visitantes provenientes de Google (`HTTP_REFERER`) a sitios de spam, `auto_prepend_file` malicioso o `FilesMatch` que habilita PHP en directorios de subida.
- **Estado actual:** se analizan con reglas heurísticas (`A360-HTACCESS-*`) y se reportan para revisión. La extirpación automática de bloques conservando las reglas legítimas está planificada, no implementada; hoy la corrección es manual (con el original siempre disponible en el Vault si se limpió el archivo).

---

## 5. Escáner y Limpiador Quirúrgico de Bases de Datos (CMS)

El malware persistente se esconde en la base de datos para re-infectar archivos PHP limpios (*self-healing malware*) o servir spam SEO / skimmers JS.

### 5.1. Descubrimiento Automático de Bases de Datos
- `discover_databases()` lee las credenciales de los archivos de configuración del sitio: `wp-config.php` (WordPress), `configuration.php` (Joomla), `config.php` con `$CFG->db*` (Moodle) y `.env` con `DB_*` (Laravel). También obtiene host, puerto y prefijo de tablas.
- La conexión se hace con `pymysql` usando esas credenciales; no se asume acceso `root` al socket de MariaDB.

### 5.2. Vectores Analizados
El escaneo es genérico: recorre todas las tablas de la base descubierta (o las indicadas con `--table`) que tengan columnas de texto (`TEXT`, `LONGTEXT`, `VARCHAR`, `JSON`...) y clave primaria, pagina por clave primaria y analiza cada valor con reglas regex y con el parser de serialización PHP. Por eso cubre WordPress, Joomla, Moodle y Laravel sin depender de nombres de tabla concretos.

| CMS | Origen de credenciales | Qué se busca |
| :--- | :--- | :--- |
| **WordPress** | `wp-config.php` | `eval(base64_decode(...))`, `$_POST/$_GET/$_REQUEST` en columnas de opciones/posts/meta, `<script>` con `eval`/`unescape`, `<iframe>` oculto, `String.fromCharCode` masivo y enlaces de spam. |
| **Joomla** | `configuration.php` | Las mismas reglas sobre `#__content`, `#__modules`, `#__extensions` y plantillas almacenadas en BD. |
| **Moodle** | `config.php` (`$CFG->dbname`, `$CFG->prefix`) | Las mismas reglas sobre las tablas `mdl_*` con columnas de texto (config, bloques, cursos, usuarios...). |
| **Laravel** | `.env` (`DB_DATABASE`, `DB_USERNAME`...) | Las mismas reglas sobre las tablas de la aplicación y sesiones/caché si están en BD. |

Las detecciones que requieren confirmación (`$_POST` dentro de código legítimo, por ejemplo) se marcan como no limpiables y se dejan para revisión; nunca se borran usuarios administradores automáticamente.

### 5.3. Regla de Oro: Serialización Segura en PHP
En WordPress, muchas filas de `wp_options` y `wp_postmeta` usan **datos serializados de PHP** (ej. `a:2:{s:4:"code";s:25:"<script>malo()</script>";}`).
- Si haces un `REPLACE()` directo en SQL, la longitud `s:25:` deja de coincidir con el texto modificado y **corrompe todo el array**, rompiendo el tema o widgets de WordPress.
- **Solución:** Python usa un parser/serializador PHP propio (`daemon/src/antivirus360/db/serialized.py`) que **nunca instancia objetos** (las clases se representan como datos), deserializa el valor, limpia solo las cadenas afectadas, re-serializa recalculando longitudes exactas `s:N:` en bytes y actualiza la fila solo tras verificar el hash y con snapshot previo en el Vault.

---

## 6. Vault de Backups y Rollback Atómico

Cada acción quirúrgica, cuarentena o limpieza de fila de BD genera un registro en `/var/lib/antivirus360/vault/siteXX/<incident_id>/` (directorios `0700`, archivos `0600`). El `incident_id` tiene el formato `YYYYMMDDTHHMMSSZ-<8 hex>`:
- `original.bak.gz`: Copia exacta comprimida del archivo (o del JSON con la fila de BD original) antes de ser tocado.
- `proposed.bak.gz`: Contenido propuesto por la limpieza quirúrgica (cuando aplica).
- `metadata.json`: Ruta original, `logical_path`, `uid`, `gid`, `mode`, tamaño, `sha256_before`, `sha256_proposed`, `sha256_after`, acción (`surgical`, `quarantine`, `db_surgical`...), reglas disparadas, timestamps (`created_at`, `applied_at`, `restored_at`) y versión de la herramienta. En filas de BD incluye `kind: db_row`, tabla, claves, columna y la ruta del archivo de configuración de origen.
- `patch.diff`: *Unified diff* legible mostrando exactamente qué se eliminó o cambió.

El panel ApisCP (`vault_list`, `vault_diff`, `restore`) y el CLI (`a360 vault`, `a360 restore <id>`) permiten revisar el diff y **restaurar**:
- La restauración de archivos verifica el hash del snapshot y escribe de forma atómica preservando propietario y permisos.
- La cuarentena elimina el archivo del sitio pero queda restaurable en el Vault con la misma ruta, dueño y modo.
- Las filas de BD se restauran reconectando con las credenciales del archivo de configuración guardado en el snapshot.

La lista blanca de un falso positivo es una acción aparte (botón `Aprobar`/`whitelist` en el panel ApisCP); restaurar no la añade automáticamente.
