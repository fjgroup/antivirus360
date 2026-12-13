# 01. Arquitectura General del Sistema

Este documento define la arquitectura de **Antivirus360** sobre un servidor Linux con **ApisCP** (tanto en el laboratorio VirtualBox `192.168.1.101` como en producción VPS).

---

## 1. Diagrama de Arquitectura en Capas

```mermaid
flowchart TB
    Internet["Tráfico Web / Bots / Atacantes"] --> Edge["Capa 1: WebShield & WAF<br/>(Proxy JS Challenge / CrowdSec / ModSecurity + Virtual Patching)"]
    Edge --> Apache["Apache / PHP-FPM (ApisCP Jailed Sites)"]
    Apache --> Zend["Capa 2: Defensa Proactiva PHP<br/>(Snuffleupagus Zend Extension)"]
    Zend --> FS["Capa 3: Sistema de Archivos BoxFS<br/>(/home/virtual/siteXX/shadow & fst)"]

    FS -- "Eventos FAN_CLOSE_WRITE" --> Watchdog["Watchdog Tiempo Real<br/>(Python + fanotify)"]
    Watchdog --> Daemon["antivirus360d (Core Daemon Python)<br/>(FastAPI / asyncio / YARA / Heurística)"]
    Edge -- "Logs WAF / Bloqueos" --> Daemon
    Zend -- "Alertas Runtime" --> Daemon

    Daemon --> Surgical["Motor Quirúrgico<br/>(Worker PHP nikic/php-parser + CMS Checksums + DB Cleaner)"]
    Surgical --> Vault["Vault de Snapshots & Cuarentena<br/>(/var/lib/antivirus360/vault/siteXX)"]
    Daemon --> DB[("SQLite / PostgreSQL<br/>Incidentes, Hashes, Whitelist")]

    PanelUI["Panel Cliente & Admin ApisCP<br/>(Blade Views + Sidebar Icon)"] --> ModPHP["Módulo PHP ApisCP<br/>(Antivirus360_Module)"]
    ModPHP -- "Unix Socket + HMAC / siteXX" --> Daemon
```

---

## 2. Particularidades de ApisCP: BoxFS (`fst` vs `shadow`)

Un error común al crear herramientas para ApisCP es escanear rutas equivocadas o romper el montaje OverlayFS de cada cuenta. En ApisCP, cada sitio alojado tiene una estructura aislada bajo `/home/virtual/site<ID>/`:

- **`/home/virtual/siteXX/fst/`**: Es la vista unificada (OverlayFS) que combina la plantilla base del sistema operativo (solo lectura) con los archivos propios del cliente (lectura/escritura). Dentro está `fst/var/www/html`.
- **`/home/virtual/siteXX/shadow/`**: Es la capa **real de escritura** (*upperdir* de OverlayFS). Todo archivo subido por FTP, creado por WordPress, o inyectado por un atacante se escribe físicamente aquí (por ejemplo, `/home/virtual/siteXX/shadow/var/www/html/...`).

### Implicaciones para nuestra arquitectura:
1. **Monitoreo `fanotify`:** Escuchar sobre `/home/virtual` o sobre los puntos `shadow/` permite capturar únicamente las modificaciones reales del cliente sin escanear archivos del sistema operativo compartidos en la capa inferior de solo lectura.
2. **Mapeo de rutas:** El daemon debe mantener un **Path Resolver** (`site_mapper.py`) que traduzca entre:
   - Ruta física en `shadow`: `/home/virtual/site12/shadow/var/www/html/wp-config.php`
   - Ruta lógica del usuario (`fst`): `/home/virtual/site12/fst/var/www/html/wp-config.php`
   - Ruta visible en el panel del cliente: `/var/www/html/wp-config.php`
3. **Permisos y propietarios (`UID`/`GID`):** Al limpiar quirúrgicamente un archivo, el sistema debe preservar exactamente el `uid`, `gid` y modo (`chmod`) del archivo original para que PHP-FPM/Apache dentro de la jaula del sitio no pierda acceso de lectura/escritura.

---

## 3. Componentes del Sistema

### 3.1. `antivirus360d` (Demonio Central en Python)
Corre como servicio `systemd` con privilegios de `root` (necesarios para `fanotify`, lectura entre sitios y gestión de `nftables`/ModSecurity), pero con el menor acoplamiento posible:
- **API Interna sobre Unix Domain Socket** (`/.socket/antivirus360/daemon.sock`): No se expone a internet ni a puertos TCP públicos. `/.socket` es la ruta que ApisCP comparte con el jail del panel (como MySQL o PHP). El socket es `0660`; el grupo debe coincidir con el gid efectivo de los workers PHP-FPM del panel (en ApisCP suelen ser `apnscp:root`, por eso el grupo por defecto es `root`). La autorización real la hace el daemon por `SO_PEERCRED` (uid): root, el usuario del panel (`apnscp`) y el dueño de cada sitio.
- **Planificador de Tareas:** Escaneos programados nocturnos (baja prioridad I/O con `ionice` y CPU con `nice`), actualización diaria de firmas YARA/ClamAV/Virtual Patches, y purga de snapshots expirados en el Vault.
- **Gestor de Base de Datos Local:** SQLite en modo WAL (`/var/lib/antivirus360/state.db`) para almacenar:
  - Registro de incidentes (archivo, regla disparada, acción tomada: limpiado/restaurado/cuarentena, diff antes/después).
  - Caché de hashes SHA-256 de archivos limpios conocidos (evita re-escanear archivos inalterados).
  - Listas blancas (*allowlist*) por `siteXX` (rutas o hashes aprobados por el cliente o admin).

### 3.2. `antivirus360-ast` (Worker PHP de Limpieza Quirúrgica)
Proceso PHP persistente lanzado y supervisado por `antivirus360d` (comunicación por `stdin`/`stdout` en JSON-RPC o Unix socket local):
- Evita el costo de arrancar el intérprete PHP y Composer por cada archivo sospechoso (procesa cientos de archivos por segundo).
- Utiliza **`nikic/php-parser`** para deserializar código en AST, detectar ofuscación y extirpar subárboles maliciosos sin destruir código legítimo.

### 3.3. `antivirus360-watchdog` (Monitor en Tiempo Real)
Módulo integrado o subproceso dedicado en Python usando **`fanotify`**:
- Intercepta `FAN_CLOSE_WRITE` en rutas web (`/home/virtual/site*/shadow/var/www`, `/tmp`, `/var/tmp`).
- Aplica *debouncing* (si un plugin de WordPress descomprime 500 archivos en 2 segundos, encola los archivos evitando saturar la CPU) y descarta archivos binarios grandes irrelevantes (imágenes válidas, `.mp4`, `.zip` según política configurable).

### 3.4. Capa de Red, WAF y Defensa PHP
- **WAF + Virtual Patching:** Reglas ModSecurity gestionadas en un directorio drop-in de Apache compatible con ApisCP, sin alterar archivos core del panel.
- **WebShield:** Filtro perimetral (proxy inverso ligero / CrowdSec + desafío JS Proof-of-Work) para mitigar ataques L7, XML-RPC y fuerza bruta antes de llegar a PHP-FPM.
- **Snuffleupagus:** Extensión Zend de PHP configurada por versión de PHP en ApisCP para bloquear exploits de `unserialize()`, funciones peligrosas en `eval()` y ejecución desde `wp-content/uploads/`.

### 3.5. Integración con ApisCP (Módulo PHP + UI)
- Módulo `Antivirus360_Module` en PHP (`/usr/local/apnscp/lib/modules/antivirus360.php`) que hereda de `Module_Skeleton`.
- Expone comandos CLI via `cpcmd` (ej. `cpcmd -d dominio.com antivirus360_scan`) y endpoints internos para las vistas Blade en el panel del cliente.

---

## 4. Modelo de Seguridad y Aislamiento Multi-Tenant

Dado que un servidor ApisCP aloja múltiples clientes independientes (`site1`, `site2`, ..., `siteN`), el aislamiento entre tenants es crítico:

1. **Autenticación del Socket:** El módulo PHP de ApisCP firma o adjunta el contexto verificado de la sesión (`site_id`, `role`: `ADMIN` o `SITE`, `domain`) utilizando un secreto compartido de solo lectura para `apnscp` (`/etc/antivirus360/ipc.key`) o validando el `UID` del proceso cliente mediante `SO_PEERCRED`.
2. **Alcance Estricto (`Tenant Scoping`):**
   - Un usuario `SITE` (`site12`) **solo** puede consultar incidentes, restaurar backups, lanzar escaneos o añadir a whitelist rutas que pertenezcan canónicamente (`realpath`) dentro de `/home/virtual/site12/`.
   - Cualquier intento de *path traversal* (`../../site13/`) es rechazado en el validador de rutas antes de tocar el disco.
3. **Resguardo ante archivos modificados (Zero-Trust Remediation):**
   - Antes de modificar o limpiar **cualquier** archivo, se guarda una copia intacta comprimida/aislada (`chmod 0600`, propiedad de `root`) en el **Vault** (`/var/lib/antivirus360/vault/siteXX/<incident_id>/`).
   - Así, un cliente o administrador puede revisar el *diff* exacto de qué líneas se extirparon y revertir el cambio con un clic si hubo un falso positivo.

---

## 5. Estructura de Directorios Propuesta

### 5.1. Repositorio del Proyecto (Desarrollo)
```text
antivirus360/
├── docs/                           # Documentación de arquitectura y planes
├── daemon/                         # Código Python del core (antivirus360d)
│   ├── src/
│   │   ├── core/                   # Config, DB SQLite, logger, mapeo siteXX
│   │   ├── scanner/                # YARA, heurística entropía, ClamAV bridge
│   │   ├── watchdog/               # Monitor fanotify + cola con debounce
│   │   ├── cleaner/                # Orquestador quirúrgico, CMS checksums, DB cleaner
│   │   ├── defense/                # Gestor reglas ModSecurity, nftables, Snuffleupagus
│   │   └── api/                    # Servidor FastAPI sobre Unix Socket
│   ├── tests/                      # Suite pytest + corpus de malware inofensivo
│   └── pyproject.toml
├── php-ast-worker/                 # Worker PHP con nikic/php-parser
│   ├── bin/worker.php
│   ├── src/
│   │   ├── DeobfuscatorVisitor.php # Resolución estática de strings/constantes
│   │   ├── MalwareDetector.php     # Reglas AST de detección de backdoors
│   │   └── SurgicalRemover.php     # Extirpación selectiva preservando formato
│   └── composer.json
├── rules/                          # Reglas YARA, ModSecurity Virtual Patches, Snuffleupagus
│   ├── yara/
│   ├── modsecurity/
│   └── snuffleupagus/
├── apiscp-plugin/                  # Integración nativa con el panel ApisCP
│   ├── modules/antivirus360.php    # Module_Skeleton
│   ├── templates/site.php          # Registro de ícono en sidebar
│   └── views/                      # Vistas Laravel Blade
└── deploy/                         # Scripts de instalación, systemd units y RPM/setup
```

### 5.2. Rutas en el Servidor VPS / VirtualBox Linux
| Ruta en Linux | Propósito | Permisos |
| :--- | :--- | :--- |
| `/opt/antivirus360/` | Código fuente, `venv` Python y `php-ast-worker` | `root:root` (`0755`) |
| `/etc/antivirus360/` | `config.yaml`, `ipc.key`, reglas YARA y feeds locales | `root:apnscp` (`0750` / `0640` para `ipc.key`) |
| `/var/lib/antivirus360/` | Base de datos `state.db`, caché de checksums CMS y **Vault** de backups | `root:root` (`0700`) |
| `/var/log/antivirus360/` | Logs estructurados JSON (`daemon.log`, `surgical.log`, `waf.log`) | `root:root` (`0750`) |
| `/run/antivirus360/` | Socket Unix `daemon.sock` y PID files | `root:apnscp` (`0750`) |
| `/usr/local/apnscp/` | Módulo PHP y vistas personalizadas en `config/custom/` | Estándar ApisCP |
