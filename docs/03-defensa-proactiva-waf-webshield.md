# 03. Defensa Proactiva, WAF con Virtual Patching y WebShield

Además de limpiar archivos ya infectados, para acercarnos a **Imunify360** necesitamos capas preventivas que detengan la infección *antes* de que ocurra o *en el momento* en que el atacante intenta explotar un plugin vulnerable.

---

## 1. Monitoreo en Tiempo Real (`fanotify`)

A diferencia de `inotify` (que requiere crear miles de *watches* recursivos y consume mucha memoria si hay cientos de cuentas), **`fanotify`** monitorea un punto de montaje o árbol completo con un único descriptor en el kernel.

### Diseño del Watchdog (`antivirus360-watchdog`)
1. **Eventos Monitoreados:**
   - Se usa `fanotify` con `FAN_CLOSE_WRITE` y `FAN_MARK_MOUNT` sobre todos los puntos de montaje bajo la raíz vigilada (`--watch /home/virtual`), incluidos los bind mounts por sitio de ApisCP. Después se filtra en memoria por raíz vigilada y por extensión/nombre interesante (`.php`, `.phtml`, `.inc`, `.js`, `.html`, `.htm`, `.htaccess`, `.user.ini`).
   - *¿Por qué `FAN_CLOSE_WRITE` y no `FAN_OPEN_PERM`?* Bloquear de forma síncrona cada apertura de PHP bajo alta concurrencia puede generar cuellos de botella o deadlocks si el demonio se reinicia. El bloqueo preventivo (`FAN_OPEN_PERM`) **no está implementado**; el watchdog es de notificación y análisis.
2. **Cola y *Debouncing*:**
   - Si un usuario actualiza WordPress o instala un tema con 1.200 archivos, el watchdog agrupa eventos por ruta con un debounce de 150 ms (`DebounceQueue`) antes de procesarlos, evitando escanear el mismo archivo varias veces.
3. **Respuesta:**
   - Por cada archivo listo consulta la caché SHA-256, escanea si cambió, actualiza la caché y registra el incidente (con aviso por correo si hay una detección nueva). **No neutraliza ni limpia automáticamente**: la limpieza quirúrgica o la cuarentena se ejecutan desde el panel o con `a360 clean`, siempre con copia previa en el Vault.

---

## 2. Defensa Proactiva en Tiempo de Ejecución PHP (Equivalente a Proactive Defense)

Imunify360 intercepta llamadas peligrosas dentro de la máquina virtual Zend de PHP. Nosotros logramos el equivalente de código abierto combinando **Snuffleupagus** y políticas de PHP-FPM en ApisCP.

### 2.1. Snuffleupagus (Extensión Zend en C)
Se compila `snuffleupagus.so` contra las versiones de PHP instaladas en el servidor ApisCP (ej. PHP 8.1, 8.2, 8.3) y se carga mediante `.ini` con reglas globales administradas por Antivirus360 (`/etc/antivirus360/snuffleupagus.rules`):

- **Matar clases enteras de vulnerabilidades zero-day:**
  - Bloqueo/firma HMAC automática de `unserialize()` (neutraliza ataques de *PHP Object Injection* en plugins de WordPress/WooCommerce).
  - Bloqueo de `eval()` con listas negras/blancas o restricción de funciones ejecutables dentro de `eval()`.
  - Bloqueo de `mail()` abusivo o con parámetros manipulados (anti-spam desde scripts comprometidos).
  - Protección automática de cookies (`HttpOnly`, `SameSite`).
- **Virtual Patching a nivel de función PHP:**
  - Bloqueo de `system()`, `exec()`, `shell_exec()`, `passthru()`, `proc_open()` cuando el script invocador reside en rutas de escritura pública (`*/wp-content/uploads/*`, `*/tmp/*`, `*/cache/*`) o cuando el argumento contiene patrones de inyección de comandos (`|`, `;`, `` ` ``, `curl`, `wget`).
- **Modo Simulación vs Modo Bloqueo:**
  - Cada regla soporta `.simulation()` (solo registra en syslog/journald para nuestro daemon sin romper apps legítimas) antes de pasar a `.drop()` en producción.
- **Aclaración importante sobre las reglas incluidas:** el archivo `rules/snuffleupagus/antivirus360.rules` contiene solo reglas conservadoras activas (cookies, `mail()` y ejecución/inclusión desde directorios de escritura pública). Las opciones agresivas (`unserialize_hmac`, `readonly_exec`, `global_strict` y el bloqueo de `eval`) están **comentadas y son opt-in**: Antivirus360 no las activa ni las desactiva automáticamente. El instalador tampoco compila ni carga la extensión Snuffleupagus por el momento: instalarla es una decisión manual del administrador por cada versión de PHP.
- **Telemetría hacia `antivirus360d` (pendiente, no implementada):**
  - El diseño prevé un lector de `journald` / syslog que capture los eventos `[snuffleupagus]`, los atribuya al `siteXX` por ruta y los muestre en el panel como **"Ataque Proactivo Bloqueado"**. Hoy el daemon no consume esos logs: la evidencia queda en journald y en las reglas de Snuffleupagus.

### 2.2. Endurecimiento de Directorios de Subidas
Complementario a Snuffleupagus, generamos una directiva Apache segura (compatible con `htrebuild` de ApisCP) que prohíbe la ejecución directa de intérpretes PHP dentro de `wp-content/uploads`, `wp-content/cache`, `images/` (Joomla) y `storage/app/public`, mitigando el 80% de webshells subidos por formularios de contacto o editores WYSIWYG.

### 2.3. Integración con la Fortificación de Web Apps (`webapp:fortify`)
ApisCP permite fortificar cada web app (WordPress, Joomla, etc.) cambiando permisos para que el proceso PHP no pueda escribir en el docroot: `cpcmd -d dominio webapp:fortify dominio '' min|max|learn|reset|release`. Es una capa que encaja con el modelo preventivo, pero **no debe activarse en silencio**:

- **Detección y recomendación:** el daemon consulta el estado de fortificación por sitio/web app y lo muestra en el panel ("sitio sin fortificar") con acción de 1 clic y registro de auditoría. La activación automática se reserva a una política explícita del administrador.
- **Integración con la limpieza:** antes de escribir un archivo fortificado, el motor hace `release`, limpia y vuelve a aplicar el perfil original (`min`/`max`), registrando ambos pasos en el incidente del Vault. Sin esto, la limpieza puede fallar o dejar permisos inconsistentes.
- **Modos:** usar `learn` durante un periodo antes de `min`/`max` para descubrir patrones legítimos de escritura (actualizaciones, subidas) y evitar romper plugins.
- **Límites:** fortify no protege contra inyecciones en base de datos ni contra escrituras hechas por el propio propietario de la cuenta; es una capa más, no un sustituto del escaneo.

---

## 3. WAF y Virtual Patching (ModSecurity)

ApisCP ya integra **ModSecurity** con **OWASP Core Rule Set (CRS)**. El problema de CRS genérico es que no cubre exploits específicos recién salidos para un plugin concreto de WordPress (ej. *Elementor*, *Contact Form 7*, *WooCommerce*) hasta que alguien escribe la regla.

### Arquitectura de Virtual Patching Propia:
1. **Directorio Drop-In Compatible con ApisCP:**
   - Las reglas personalizadas se colocan en `/etc/httpd/modsecurity.d/antivirus360/` (incluidas por Apache sin editar los archivos base gestionados por ApisCP).
2. **Motor de Reglas y Feeds CVE:**
   - `antivirus360d` mantiene un repositorio versionado de reglas ModSecurity (`rules/modsecurity/`) estructuradas por CVE/plugin:
     - Bloqueo de rutas administrativas expuestas o abuso de `xmlrpc.php`, `wp-login.php` (fuerza bruta), enumeración de usuarios (`?author=1`, `/wp-json/wp/v2/users` configurable por sitio).
     - Reglas específicas de *Virtual Patching* (parámetros HTTP, payloads JSON/REST, subida de archivos arbitrarios `action=...`).
   - **Sincronización automatizada:** Un actualizador diario descarga definiciones curadas (propias + feeds públicos de reglas ModSecurity/CVE compatibles) y valida con `httpd -t` antes de hacer `systemctl reload httpd` (si falla la prueba de sintaxis, revierte automáticamente la regla defectuosa).
3. **Gestión de Falsos Positivos por Sitio (`siteXX`):**
   - El cliente o administrador puede desactivar un ID de regla ModSecurity (`SecRuleRemoveById`) únicamente para su dominio/ruta desde el panel UI de Antivirus360, generando un include específico en la configuración custom del sitio en ApisCP.

---

## 4. Equivalente a WebShield (Mitigación de Bots, L7 DDoS y Desafío JS)

Imunify360 usa un proxy inverso para presentar un desafío JavaScript o CAPTCHA antes de saturar PHP-FPM. En un servidor ApisCP podemos implementarlo de forma limpia y progresiva en dos niveles:

### Nivel A — Filtrado Rápido en Kernel + CrowdSec (Recomendado para Fase Inicial)
- **`CrowdSec` + `nftables` Bouncer:**
  - Lee los logs de Apache, ModSecurity, SSH, Dovecot/Postfix y Snuffleupagus.
  - Detecta escáneres de vulnerabilidades, fuerza bruta distribuida y scraping agresivo.
  - Aplica baneos temporales directamente en **`nftables`** (ipsets en kernel, consumo mínimo de CPU) e integra listas comunitarias de IPs maliciosas conocidas, coordinado con el módulo `shield` / Fail2ban nativo de ApisCP sin duplicar bloqueos conflictivos.

### Nivel B — Proxy Inverso con Desafío JS Invisible (*Proof-of-Work*)
- Para replicar exactamente la experiencia "Checking your browser" / desafío JS invisible de WebShield en sitios bajo ataque L7:
  - Se coloca un proxy ligero en Go o Rust (por ejemplo **Nginx + módulo Lua/JS Challenge** o **Anubis** / proxy inverso propio en puerto 80/443 reenviando a Apache en `127.0.0.1:8080`, o activado dinámicamente por dominio/IP sospechosa).
  - **Flujo del Desafío:**
    1. Si una IP supera un umbral de peticiones a rutas dinámicas (`wp-login.php`, `xmlrpc.php`, búsqueda `?s=`) o tiene baja reputación en CrowdSec, el proxy responde HTTP `200`/`429` con una página HTML ligera y un **desafío criptográfico SHA-256 (*Proof-of-Work*) en JavaScript**.
    2. Un navegador real resuelve el desafío en ~50–150 ms de forma transparente, recibe una cookie firmada HMAC válida por 24 horas y pasa normalmente a Apache/ApisCP.
    3. Bots simples (`curl`, `python-requests`, botnets HTTP sin motor JS) quedan bloqueados en el proxy sin consumir ni un solo worker de PHP-FPM ni consultas a MariaDB.
   - **Implementación en Antivirus360 (`a360 webshield`, opt-in):**
     - Proxy HTTP ligero en Python (`daemon/src/antivirus360/webshield.py`) que escucha por defecto en `127.0.0.1:8081` y reenvía al origen (`127.0.0.1:8080` u otro). No se instala ni se activa solo: requiere indicar `A360_WEBSHIELD_LISTEN` y `A360_WEBSHIELD_BACKEND` al ejecutar `install.sh` (o arrancarlo a mano con `a360 webshield --listen ... --backend ... --secret-file /etc/antivirus360/shield.secret`).
     - Desafía cuando la IP supera el límite de tasa (`--rate-limit`, `--rate-window`) o cuando la ruta es sensible (`wp-login.php`, `xmlrpc.php`, `/wp-admin`, `/administrator`, `/phpmyadmin`, `/.env`, `/wp-json/wp/v2/users`, búsquedas `?s=`).
     - El desafío es un PoW SHA-256 (`--difficulty`, 4 ceros hexadecimales por defecto) firmado con HMAC; al resolverlo, el navegador llama a `/__a360/verify`, que valida firma, vigencia y solución y entrega la cookie `a360_shield` firmada por HMAC, ligada a la IP, válida 24 h (`--cookie-ttl`). La cookie se puede marcar `Secure` (`--cookie-secure`) y respetar proxies de confianza (`--trust-proxy`, usa `CF-Connecting-IP`/`X-Forwarded-For`).
     - Los bots sin JavaScript reciben la página del desafío y no alcanzan Apache, PHP-FPM ni MariaDB. El proxy no se interpone en peticiones normales por debajo del umbral, por lo que el impacto es mínimo.
     - Para producción se recomienda ponerlo detrás de TLS (o con `--cookie-secure` delante de un terminador HTTPS) y ajustar los umbrales por sitio.
  - *(Nota: En servidores ApisCP donde Nginx no esté como proxy frontend por defecto, se recomienda comenzar con Nivel A — CrowdSec + `nftables` + ModSecurity — y habilitar Nivel B como servicio proxy opcional por puerto o en un nodo/VIP de prueba en VirtualBox `192.168.1.101`).*

### Nivel C — Cloudflare como perímetro (recomendado si el cliente ya usa Cloudflare)
Cuando el DNS del cliente está en Cloudflare (CNAME al servidor, o nameservers de Cloudflare), la mitigación de bots/DDoS del Nivel B pasa a ser responsabilidad del borde:
- **IP real en el origen:** ApisCP carga `mod_cloudflare` con `CF-Connecting-IP` y proxies de confianza (verificado en el laboratorio), por lo que Fail2ban y ModSecurity ven la IP del visitante y no la de Cloudflare. Es crítico para no banear los rangos de Cloudflare.
- **Cerrar el origen:** el firewall debe permitir 80/443 **solo** desde los rangos publicados de Cloudflare; si no, un atacante puede golpear la IP del origen directamente y saltarse el perímetro. SSH, correo y demás servicios quedan aparte.
- **TLS:** usar certificado de origen de Cloudflare o Let's Encrypt por DNS-01 (HTTP-01 puede fallar detrás del proxy), con modo Full (Strict).
- **Qué no cubre Cloudflare:** no limpia archivos infectados ni bases de datos. La capa de contenido sigue siendo de Antivirus360.
- **Modelo final:** Cloudflare (perímetro) → firewall de origen → Rampart/Fail2ban (red, IP real) → ModSecurity + Virtual Patching → Snuffleupagus → Antivirus360 (limpieza quirúrgica, BD y rollback).
