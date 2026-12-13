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
    participant Sock as Unix Socket (/run/antivirus360/daemon.sock)
    participant Daemon as antivirus360d (Python root)

    User->>UI: Abre "Antivirus360" en el Sidebar
    UI->>Mod: Llama $this->api->antivirus360_incidents()
    Mod->>Mod: Obtiene $this->site_id y firma payload con ipc.key (HMAC-SHA256)
    Mod->>Sock: POST /v1/incidents { site_id: "site12", role: "SITE", sig: "..." }
    Sock->>Daemon: Valida firma HMAC y scope site12
    Daemon-->>Mod: JSON con incidentes, diffs y estado de site12
    Mod-->>UI: Datos sanitizados para el cliente
    UI-->>User: Renderiza tabla de incidentes, botón "Restaurar" y "Whitelist"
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
| `status()` | `cpcmd -d dom.com antivirus360_status` | `SITE \| ADMIN` | Estado de protección del sitio (último escaneo, amenazas activas, modo WAF/Proactive). |
| `scan($path = '')` | `cpcmd -d dom.com antivirus360_scan` | `SITE \| ADMIN` | Lanza un escaneo bajo demanda sobre el webroot del sitio o una subruta válida. |
| `incidents($limit = 50)` | `cpcmd -d dom.com antivirus360_incidents` | `SITE \| ADMIN` | Lista archivos limpiados quirúrgicamente, en cuarentena o bloqueados por Snuffleupagus/WAF. |
| `diff($incidentId)` | `cpcmd -d dom.com antivirus360_diff <id>` | `SITE \| ADMIN` | Devuelve el *patch diff* (qué código malicioso se extirpó) sin exponer otros sitios. |
| `restore($incidentId)` | `cpcmd -d dom.com antivirus360_restore <id>` | `SITE \| ADMIN` | Restaura el archivo original desde el Vault (y opcionalmente lo agrega a whitelist). |
| `whitelist_add($path)` | `cpcmd -d dom.com antivirus360_whitelist_add` | `SITE \| ADMIN` | Añade un archivo o regla WAF (`SecRuleRemoveById`) a la lista blanca del sitio. |
| `whitelist_remove($id)` | `cpcmd -d dom.com antivirus360_whitelist_remove` | `SITE \| ADMIN` | Elimina una entrada de la lista blanca. |
| `global_stats()` | `cpcmd antivirus360_global_stats` | `ADMIN` | Resumen global del servidor (solo administrador): top sitios atacados, carga del watchdog, versión de firmas. |

### 2.3. Seguridad del Puente PHP ↔ Python (`IPC`)
- El módulo PHP **nunca** ejecuta comandos de shell (`exec`/`shell_exec`) como root ni lee directamente `/var/lib/antivirus360/`.
- Toda comunicación viaja por el socket Unix `/.socket/antivirus360/daemon.sock` usando `stream_socket_client` de PHP (JSON-lines), sin HTTP.
- Cada petición incluye:
  - `site`: obtenido del contexto autenticado de ApisCP (`$this->site`), **nunca** de un parámetro enviado por el navegador del usuario.
  - La ruta a escanear se canonicaliza con `realpath` y debe quedar dentro de `/home/virtual/<site>/`.
- El demonio Python valida `SO_PEERCRED`: root puede todo; el usuario del panel (`apnscp`) puede operar sobre cualquier sitio (el panel ya controla el servidor y aplica el aislamiento de sesión); un usuario de sitio solo sobre los sitios que le pertenecen.
- El bloqueo por sitio impide dos escaneos simultáneos de la misma cuenta.
- *(Pendiente de endurecimiento futuro: firma HMAC con secreto compartido entre módulo y daemon.)*

---

## 3. Frontend: Ícono en el Menú Lateral e Interfaz de Usuario

### 3.1. Registro del Ícono y Categoría en el Sidebar
Siguiendo el sistema de plantillas personalizadas de ApisCP, se crea o extiende:
- `/usr/local/apnscp/config/custom/templates/site.php` y `/usr/local/apnscp/config/custom/templates/menu/site.php` (verificados en el laboratorio para clientes)
- El equivalente para administrador debe verificarse en `192.168.1.101` (en el laboratorio no existe `config/custom/templates/admin.php`).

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

#### Secciones de la Interfaz del Cliente:
1. **Resumen de Protección (Dashboard):**
   - Estado en tiempo real (Activo / Escaneando).
   - Tarjetas KPI: *Archivos Limpiados Quirúrgicamente*, *Ataques PHP/WAF Bloqueados (7 días)*, *Integridad CMS (WordPress/Joomla)*, *Último Escaneo*.
   - Botón **"Escanear Sitio Ahora"** (con barra de progreso vía polling ligero a la API).
2. **Historial de Incidentes y Limpieza Quirúrgica:**
   - Tabla filtrable con: Fecha, Archivo (ruta relativa al webroot), Tipo de Amenaza (ej. `PHP.Backdoor.Eval`, `DB.Inject.SeoSpam`, `WAF.CVE-2024-XXXX`), Acción Tomada (`Limpiado Quirúrgicamente`, `Restaurado de Checksum`, `Cuarentena`, `Bloqueado`), y acciones:
     - **Ver Diff:** Modal que muestra las líneas exactas extirpadas sin exponer datos sensibles.
     - **Restaurar Backup:** Revierte el cambio desde el Vault si el usuario lo necesita.
3. **Base de Datos y CMS:**
   - Estado de checksums del core de WordPress/Joomla y alertas de tablas (`wp_options`, `wp_posts`, usuarios admin sospechosos).
4. **Lista Blanca (Whitelist) & Reglas WAF:**
   - Gestión de archivos/directorios excluidos del escáner y exclusiones puntuales de IDs ModSecurity en caso de falsos positivos.

#### Vista Adicional del Administrador (`admin`):
- Panel global multi-sitio: vista agregada de todos los `siteXX` con infecciones recientes, control del demonio (`antivirus360d`), estado de `fanotify` / `Snuffleupagus` / `CrowdSec`, actualización manual de reglas YARA/Virtual Patches y acciones masivas de escaneo.
