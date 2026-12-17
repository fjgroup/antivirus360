# 04. Integración Nativa con el Panel ApisCP (Módulo PHP e Interfaz UI)

En la fase final, los clientes finales y el administrador necesitan un ícono propio en el menú lateral de ApisCP y una interfaz visual donde revisar incidentes, ver qué bloqueó el WAF/Proactive Defense, restaurar archivos limpios desde el Vault y gestionar su lista blanca — todo sin perderse ante actualizaciones de ApisCP.

---

## 1. Arquitectura de la Integración en `/usr/local/apnscp`

ApisCP utiliza una arquitectura HMVC extensible donde las personalizaciones seguras se almacenan bajo `config/custom/` (para que las actualizaciones de `upcp` no las sobrescriban) y los módulos de backend extienden `Module_Skeleton`.

```mermaid
sequenceDiagram
    actor User as Cliente ApisCP (site12)
    participant UI as Vista Blade (/apps/antivirus360)
    participant Mod as Antivirus360_Module (PHP)
    participant Sock as Unix Socket (/.socket/antivirus360/daemon.sock)
    participant Daemon as antivirus360d (Python root)

    User->>UI: Abre "Antivirus360" en el Sidebar
    UI->>Mod: Llama $this->api->antivirus360_incidents()
    Mod->>Mod: siteId() desde la sesión + sobre {q, ts, nonce, sig} con HMAC-SHA256 (panel.secret)
    Mod->>Sock: JSON-lines por stream_socket_client()
    Sock->>Daemon: Verifica HMAC, vigencia, nonce y SO_PEERCRED; aplica scope site12
    Daemon-->>Mod: JSON {ok, data} con incidentes, Vault y estado de site12
    Mod-->>UI: Datos sanitizados para el cliente
    UI-->>User: Renderiza incidentes, Vault/diff, lista blanca y acciones
```

---

## 2. Backend: Módulo PHP (`Antivirus360_Module`)

### 2.1. Ubicación y Registro
- **Archivo del módulo:** `/usr/local/apnscp/lib/modules/antivirus360.php` (o gestionado vía override en `config/custom/` / enlace simbólico mantenido por nuestro instalador).
- **Clase:** `Antivirus360_Module extends Module_Skeleton`
- **Privilegios:** `PRIVILEGE_SITE | PRIVILEGE_USER | PRIVILEGE_ADMIN` según método.

### 2.2. Métodos Públicos Expuestos (API + `cpcmd`)
En ApisCP, todo método público que no inicia con `_` queda expuesto automáticamente tanto para el UI web como para `cpcmd`:

| Método PHP | Comando `cpcmd` | Privilegio | Descripción |
| :--- | :--- | :--- | :--- |
| `status()` | `cpcmd -d dom.com antivirus360_status` | `SITE \| USER \| ADMIN` | Estado del daemon (versión, uptime, watchdog, memoria, capacidades). |
| `incidents($limit = 50)` | `cpcmd -d dom.com antivirus360_incidents` | `SITE \| USER \| ADMIN` | Incidentes del sitio (o de todas las cuentas para el admin), con motor `a360`/`clamav`. |
| `scan($path = '')` | `cpcmd -d dom.com antivirus360_scan` | `SITE \| ADMIN` | Escaneo bajo demanda del webroot o de una subruta canonicalizada dentro del sitio; además pasa ClamAV por los mismos archivos. |
| `vault_list()` | `cpcmd -d dom.com antivirus360_vault_list` | `SITE \| USER \| ADMIN` | Copias restaurables del Vault del sitio (o de todas para el admin). |
| `vault_diff($incidentId)` | `cpcmd -d dom.com antivirus360_vault_diff <id>` | `SITE \| USER \| ADMIN` | Devuelve el `patch.diff` de una copia (truncado a 512 KB). |
| `restore($incidentId)` | `cpcmd -d dom.com antivirus360_restore <id>` | `SITE \| ADMIN` | Restaura un archivo o una fila de BD desde el Vault con verificación de hash. |
| `whitelist($id)` | `cpcmd -d dom.com antivirus360_whitelist <id>` | `SITE` | Aprueba un incidente por ruta + hash (lista blanca). |
| `whitelist_list()` | `cpcmd -d dom.com antivirus360_whitelist_list` | `SITE \| USER` | Entradas activas de la lista blanca del sitio. |
| `whitelist_remove($id)` | `cpcmd -d dom.com antivirus360_whitelist_remove <id>` | `SITE` | Elimina una entrada de la lista blanca. |
| `clean($id)` | `cpcmd -d dom.com antivirus360_clean <id>` | `SITE \| ADMIN` | Aplica la extirpación AST de alta confianza con copia previa en el Vault. |
| `compare_sites()` | `cpcmd antivirus360_compare_sites` | `ADMIN` | Compara A360 y ClamAV sobre los archivos web de todos los sitios y guarda el historial. |
| `comparison_runs()` / `comparison_rows($runId)` | `cpcmd antivirus360_comparison_runs` / `..._comparison_rows <run>` | `ADMIN` | Historial y filas de cada comparación. |
| `learn_hash($path)` / `hash_blacklist()` / `unlearn_hash($id)` | `cpcmd antivirus360_learn_hash <path>` ... | `ADMIN` | Aprende/lista/olvida hashes SHA-256 marcados desde el panel. |
| `daemon_status()` | `cpcmd antivirus360_daemon_status` | `ADMIN` | Estado global del daemon. |
| `notify_settings()` / `notify_save($email, $enabled)` / `notify_test()` | `cpcmd antivirus360_notify_settings` ... | `ADMIN` | Consulta, guarda y prueba el correo de avisos. |
| `uninstall()` | `cpcmd antivirus360_uninstall` | `ADMIN` | Programa la desinstalación vía daemon (conserva los datos). |

### 2.3. Seguridad del Puente PHP ↔ Python (`IPC`)
- El módulo PHP **nunca** ejecuta comandos de shell (`exec`/`shell_exec`) como root ni lee directamente `/var/lib/antivirus360/`.
- Toda comunicación viaja por el socket Unix `/.socket/antivirus360/daemon.sock` usando `stream_socket_client` de PHP (JSON-lines), sin HTTP.
- Cada petición incluye:
  - `site`: obtenido del contexto autenticado de ApisCP (`$this->site`), **nunca** de un parámetro enviado por el navegador del usuario.
  - La ruta a escanear se canonicaliza con `realpath` y debe quedar dentro de `/home/virtual/<site>/`.
- **Sobre HMAC (implementado y fail-closed):** el módulo construye `{q, ts, nonce, sig}` donde `q` es el JSON interno, `ts` el timestamp Unix y `sig = HMAC-SHA256(ts.nonce.q, panel.secret)`. El daemon:
  - rechaza toda petición si no tiene configurado el secreto (`/etc/antivirus360/panel.secret`), y el módulo hace lo mismo si el instalador no sustituyó el marcador;
  - valida la firma en tiempo constante, la vigencia (±300 s) y el nonce (caché anti-replay);
  - valida además `SO_PEERCRED`: root puede todo; el usuario del panel (`apnscp`) puede operar sobre cualquier sitio (el panel ya controla el servidor y aplica el aislamiento de sesión); un usuario de sitio solo sobre los sitios que le pertenecen.
- El bloqueo por sitio impide dos escaneos simultáneos de la misma cuenta.

---

## 3. Frontend: Ícono en el Menú Lateral e Interfaz de Usuario

### 3.1. Registro del Ícono y Categoría en el Sidebar
Siguiendo el sistema de plantillas personalizadas de ApisCP, se crea o extiende:
- `config/custom/templates/site.php` para clientes y `config/custom/templates/admin.php` para el administrador (las plantillas de referencia están en `deploy/apiscp/templates/`).

```php
<?php
// Ejemplo de integración en config/custom/templates/site.php
// Nota: Verificar iconos SVG/rutas exactas en la versión de ApisCP del laboratorio 192.168.1.101

$templateClass->create_category(
    "Seguridad Proactiva",
    true,
    "/images/custom/antivirus360-shield.svg",
    "antivirus360_cat"
);

$templateClass->create_link(
    "Antivirus360",
    "/apps/antivirus360",
    cmd('antivirus360_enabled'),
    null,
    "antivirus360_cat"
);
```
*(También puede inyectarse directamente dentro de la categoría nativa existente de ApisCP si se prefiere mantener un sidebar compacto).*

### 3.2. Vistas Blade y Rutas de la App (`/apps/antivirus360`)
Las vistas se ubican en `/usr/local/apnscp/apps/antivirus360/views/` (estructura verificada en el laboratorio: cada app tiene `application.yml`, `routes.php`, `<app>.php` y `views/*.blade.php`), utilizando el sistema de diseño nativo de ApisCP (Bootstrap / componentes del panel) para que luzca 100% nativo y responsivo.

#### Secciones implementadas en la vista:
1. **Estado del daemon:**
   - Tarjetas con versión, tiempo activo, número de incidentes, estado del watchdog `fanotify` y memoria RSS.
   - Botón **"Escanear mi sitio"** para cuentas de sitio (POST con CSRF).
2. **Incidentes:**
   - Agrupados por motor (`a360` y `clamav`), con ruta, severidad, reglas y acción recomendada.
   - Acciones por incidente: ver diff del Vault, restaurar copia, aprobar en lista blanca y aplicar limpieza quirúrgica.
3. **Vault y visor de `patch.diff`:**
   - Copias restaurables con hash verificado; el diff se muestra antes de restaurar.
4. **Lista blanca:**
   - Entradas activas por ruta + hash + reglas y su eliminación.
5. **Verificador A360 vs ClamAV (admin):**
   - Ejecuta la comparación sobre todos los sitios, muestra historial de ejecuciones con filtro por fecha y las filas de cada una.
6. **Avisos por correo (admin):**
   - Consulta/guarda el correo del administrador, activa o desactiva los avisos y envía una prueba.
7. **Hashes aprendidos (admin):**
   - Lista los SHA-256 marcados como maliciosos y permite olvidarlos.
8. **Desinstalación (admin):**
   - Tarjeta con confirmación explícita que programa la desinstalación vía daemon conservando los datos.

Las rutas POST de la app son `scan`, `restore`, `whitelist`, `whitelist-remove`, `clean`, `verify`, `learn`, `unlearn`, `notify-settings`, `notify-test` y `uninstall` (`apiscp-plugin/apps/antivirus360/routes.php`).
