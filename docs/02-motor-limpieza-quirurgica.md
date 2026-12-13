# 02. Motor de Limpieza Quirúrgica (Archivos y Bases de Datos)

Este es el núcleo diferencial de **Antivirus360**. Su objetivo es resolver el problema principal de `ClamAV` y `maldet`: **evitar que la cuarentena de un archivo legítimo infectado (ej. `wp-config.php`, `index.php`, `header.php`) deje fuera de línea la web del cliente**.

---

## 1. Estrategia de Remediación: Matriz de Decisión

No todos los archivos infectados deben tratarse igual. Cuando el motor detecta una amenaza en un archivo, clasifica el caso en una de cuatro rutas:

```mermaid
flowchart TD
    Detect["Archivo Sospechoso Detectado<br/>(YARA / Heurística / ClamAV)"] --> Backup["1. Snapshot Inmutable en Vault<br/>(Backup + Hash original + Permisos)"]
    Backup --> CheckCMS{"2. ¿Es archivo core o plugin<br/>con checksum oficial?<br/>(WP / Joomla / Composer)"}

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
   - Verifica tamaño (ej. ignorar archivos > 20 MB en tiempo real salvo políticas especiales) y extensión/MIME real (*magic bytes*, no solo extensión: detecta código PHP camuflado como `.jpg` o `.ico`).
   - Consulta en SQLite si el `SHA-256` + `mtime` ya fue verificado limpio con la versión actual de reglas.
2. **Motor de Firmas YARA (`yara-python`):**
   - Reglas modulares divididas por familia: Webshells PHP (`WSO`, `b374k`, `FilesMan`, `Alfa`), droppers WordPress (`wp-vcd`, `balada`), malware JavaScript (skimmers Magecart, redirecciones `atob`/`fromCharCode`), inyecciones `.htaccess`.
   - Clasifica cada regla con metadatos (`severity`, `family`, `remediation_hint`: `surgical` vs `quarantine`).
3. **Motor Heurístico y de Entropía (Zero-Day / Ofuscación):**
   - **Entropía de Shannon:** Cadenas largas (> 200 caracteres) con entropía > 5.2 (típico de `base64`, `gzinflate`, `hex2bin`, XOR).
   - **Puntuación de Riesgo (*Heuristic Score*):** Suma puntos por combinación de primitivas sospechosas:
     - Lectura de entrada externa (`$_POST`, `$_COOKIE`, `php://input`) conectada a ejecución dinámica (`eval`, `assert`, `preg_replace` con `/e`, `create_function`, `$func()`).
     - `error_reporting(0)` + `@ini_set` al inicio de línea de 10.000 caracteres sin saltos de línea.
     - Archivos `.php` dentro de `wp-content/uploads/` o `images/`.
4. **Puente ClamAV (`clamd` / `pyclamd`):**
   - Opcional como segunda opinión sobre binarios ELF, PDFs maliciosos o adjuntos, sin depender exclusivamente de él para limpiar PHP.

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

### 4.1. Restauración por Checksums Oficiales (WordPress, Joomla, Composer)
- **WordPress:**
  - Consulta la API oficial de checksums de `api.wordpress.org/core/checksums/1.0/` (cacheada localmente en `/var/lib/antivirus360/checksums/`) y la API de plugins de `wordpress.org` (o integración con `wp-cli` ejecutado dentro del contexto seguro del sitio).
  - Si un archivo de `wp-admin/`, `wp-includes/` o de un plugin del repositorio oficial difiere del hash SHA-256/MD5 oficial y dispara una regla, se restaura la versión limpia oficial directamente.
  - Los archivos *extra* no pertenecientes al core dentro de `wp-admin/` o `wp-includes/` marcados como maliciosos se mueven directamente al Vault.
- **Joomla / Laravel:**
  - Verificación contra manifiestos oficiales de versión (`administrator/`, `libraries/`, `includes/`) o `composer.lock`.

### 4.2. Limpieza de HTML / JavaScript / CSS
- Muchos ataques actuales (ej. *Balada Injector*, skimmers de tarjetas en WooCommerce/PrestaShop) inyectan `<script>` maliciosos en archivos `.html`, `.js` o plantillas `.tpl`/`.blade.php`.
- Se utiliza `lxml` / `beautifulsoup4` en Python (para HTML) y `tree-sitter-javascript` / análisis léxico JS para localizar y extraer nodos `<script src="https://dominio-malicioso...">` o bloques `eval(function(p,a,c,k,e,d)...)` / `String.fromCharCode(...)` inyectados al inicio o final de librerías legítimas (ej. `jquery.min.js`).

### 4.3. Limpieza de `.htaccess`
- Los archivos `.htaccess` infectados suelen contener reglas `RewriteCond` / `RewriteRule` que redirigen visitantes provenientes de Google (`HTTP_REFERER`) a sitios de spam o bloquean el acceso mediante `FilesMatch`.
- Un parser línea por línea identifica bloques sospechosos (`RewriteRule .* https://... [R=302,L]` hacia dominios externos no autorizados, o `auto_prepend_file` malicioso) y extirpa únicamente esas directivas conservando las reglas de WordPress (`# BEGIN WordPress`) o caché del usuario.

---

## 5. Escáner y Limpiador Quirúrgico de Bases de Datos (CMS)

El malware persistente se esconde en la base de datos para re-infectar archivos PHP limpios (*self-healing malware*) o servir spam SEO / skimmers JS.

### 5.1. Descubrimiento Automático de Bases de Datos en ApisCP
- El daemon lee las credenciales/metadatos de configuración de los sitios (o accede vía socket administrativo de MariaDB/MySQL como `root` local) mapeando qué base de datos pertenece a cada `siteXX` (leyendo `wp-config.php`, `configuration.php`, `.env` o metadatos de ApisCP).

### 5.2. Vectores Analizados
| CMS | Tablas Inspeccionadas | Qué se busca |
| :--- | :--- | :--- |
| **WordPress** | `wp_options` | Opciones `autoload='yes'` con payloads `eval(`, `base64_decode`, `gzinflate`, `<script>`, modificaciones ocultas en `siteurl`/`home`, `active_plugins` alterados o cron jobs maliciosos (`cron`). |
| **WordPress** | `wp_posts`, `wp_postmeta` | `<script>` inyectados, `<iframe>` ocultos (`display:none`), enlaces de spam farmacéutico/casino, shortcodes falsos. |
| **WordPress** | `wp_users`, `wp_usermeta` | Usuarios con rol `administrator` (`wp_capabilities`) creados recientemente o fuera de patrón legítimo (reportado como alerta de alta prioridad para validación del cliente, nunca borrado automáticamente sin confirmación). |
| **Joomla** | `#__content`, `#__modules`, `#__extensions` | Inyecciones `<script>`, extensiones/plugins desconocidos ocultos, modificaciones en plantillas almacenadas en BD. |
| **Genérico** | Tablas configurables | Búsqueda por regex/YARA en columnas `TEXT`/`LONGTEXT` de etiquetas `<script>` sospechosas y payloads `fromCharCode`. |

### 5.3. Regla de Oro: Serialización Segura en PHP
En WordPress, muchas filas de `wp_options` y `wp_postmeta` usan **datos serializados de PHP** (ej. `a:2:{s:4:"code";s:25:"<script>malo()</script>";}`).
- Si haces un `REPLACE()` directo en SQL, la longitud `s:25:` deja de coincidir con el texto modificado y **corrompe todo el array**, rompiendo el tema o widgets de WordPress.
- **Solución:** Python utiliza la librería **`phpserialize`** (o el propio worker PHP con `unserialize()`/`serialize()` seguro con `allowed_classes => false`) para deserializar el valor, limpiar el nodo del array/objeto, re-serializar recalculando longitudes exactas `s:N:` y actualizar la fila dentro de una transacción con snapshot previo en el Vault.

---

## 6. Vault de Backups y Rollback Atómico

Cada acción quirúrgica o cuarentena genera un registro inmutable en `/var/lib/antivirus360/vault/siteXX/<uuid>/`:
- `original.bak.gz`: Copia exacta comprimida del archivo (o volcado JSON/SQL de la fila de BD) antes de ser tocado.
- `metadata.json`: Ruta original, `uid`, `gid`, `mode`, `sha256_before`, `sha256_after`, regla que disparó la acción, método de limpieza (`ast_surgical`, `cms_checksum`, `quarantine`), timestamp.
- `patch.diff`: *Unified diff* legible por humanos mostrando exactamente qué líneas se eliminaron.

Esto permite al cliente desde el panel ApisCP (o al admin vía CLI) hacer **Restaurar (1 clic)** y automáticamente añadir la excepción si se tratara de un falso positivo.
