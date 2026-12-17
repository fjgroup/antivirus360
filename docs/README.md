# Antivirus360 — Suite de Seguridad y Limpieza Quirúrgica para ApisCP

> **Estado:** v1 en desarrollo activo, funcional y validada en laboratorio (últimas mejoras —correo, HMAC, rollback de filas de BD y WebShield Nivel B— desplegadas y probadas en la VM; pendiente el ciclo final de reinstalación limpia y la validación en un VPS real).
>
> **Entorno de Laboratorio:** VirtualBox Linux (`192.168.1.101`)
>
> **Objetivo de Producción:** Servidor VPS Linux con ApisCP (Rocky Linux / AlmaLinux), 4 vCPU / 4 GB RAM como mínimo (6 GB recomendado por el pico de ClamAV)
>
> **Licencia:** MIT (proyecto público en desarrollo, sin garantías; ver `LICENSE`).
>
> **Alcance:** Suite completa por capas: limpieza quirúrgica → defensa proactiva/WAF → UI del panel ApisCP.
>
> **ClamAV:** se mantiene como complemento hasta validar el reemplazo; no se apaga a ciegas.

---

## 1. Propósito del Proyecto

**Antivirus360** es una plataforma de seguridad modular y de código abierto diseñada específicamente para cubrir las brechas entre **ApisCP** (nativo) y soluciones comerciales como **Imunify360** o **cPGuard**, evitando el acoplamiento a licencias cerradas y riesgos de cadena de suministro de terceros.

El pilar central y diferenciador del sistema es la **limpieza quirúrgica automatizada**: en lugar de mover archivos legítimos infectados (como `wp-config.php`, `index.php`, `functions.php` o plantillas de Joomla/Moodle/Laravel) a cuarentena —lo que deja el sitio web caído con errores HTTP 500—, Antivirus360 analiza el **Árbol de Sintaxis Abstracta (AST)**, extirpa únicamente los nodos o inyecciones maliciosas, verifica la sintaxis resultante y conserva intacta la aplicación del cliente.

---

## 2. Matriz Comparativa de Capacidades Objetivo

| Capacidad | ApisCP (De serie) | Imunify360 (Comercial) | Antivirus360 (Nuestra Arquitectura) |
| :--- | :--- | :--- | :--- |
| **Detección de malware** | Escaneo por firmas (`ClamAV` + `maldet`) | Tiempo real + heurística | `fanotify` en tiempo real + YARA + heurística de entropía + ClamAV |
| **Remediación de archivos** | Cuarentena completa (rompe sitios) | Limpieza quirúrgica automática | **Limpieza quirúrgica por AST (`nikic/php-parser`) + verificación de checksums CMS + Vault con rollback** |
| **Limpieza de Base de Datos** | No incluida | Escaneo e inyección en BD de CMS | Escáner MySQL/MariaDB consciente de serialización PHP (`wp_options`, `wp_posts`, Joomla) |
| **Defensa PHP en tiempo real** | Aislamiento por jaulas/contenedores | Proactive Defense (Zend hook) | **Snuffleupagus** (extensión Zend) + políticas estrictas en `uploads/` |
| **WAF y Virtual Patching** | ModSecurity + OWASP CRS | Reglas propietarias + Virtual Patching | ModSecurity + OWASP CRS + feed de parches virtuales CVE + bloqueo de rutas vulnerables |
| **Mitigación de Bots / WebShield** | Fail2ban + Firewall (`shield`) | Proxy inverso con desafío JS/CAPTCHA | Proxy inverso / `CrowdSec` + desafío JS Proof-of-Work (`Anubis` / módulo propio) + `nftables` |
| **Kernel / PHP Hardening** | Repositorios estándar OS | KernelCare + Hardened PHP | Repositorios OS + kpatch/livepatch opcional + hardening `php.ini`/Snuffleupagus |
| **Panel para el cliente** | Consola `cpcmd` y correo | UI integrada multi-tenant | **Módulo nativo PHP (`Module_Skeleton`) + vistas Laravel Blade + ícono en sidebar de ApisCP** |

---

## 3. Elección del Stack Tecnológico

Se adopta una arquitectura **híbrida especializada**, utilizando cada lenguaje donde ofrece mayor fiabilidad y menor riesgo de errores:

1. **Plano de Control y Orquestación — Python 3.9+ (3.11+ recomendado):**
   - Demonio principal (`antivirus360d`) gestionado por `systemd` con un servidor `asyncio` JSON-lines sobre **Unix Domain Socket** (`/.socket/antivirus360/daemon.sock`).
   - Ecosistema maduro para seguridad: `yara-python`, cálculo de entropía de Shannon, heurísticas, escaneo de bases de datos (`PyMySQL`), cola de debounce y comunicación con `fanotify` mediante `ctypes`.
   - Fácil de mantener, auditar, probar con `pytest` y empaquetar en un entorno virtual aislado (`/opt/antivirus360/venv`).
2. **Motor de Limpieza Quirúrgica PHP — PHP CLI + `nikic/php-parser`:**
   - Un parser escrito en regex o en otro lenguaje falla ante la gramática real de PHP (heredocs, etiquetas cortas `<?=`, PHP embebido en HTML, cierres omitidos `?>`, namespaces).
   - Un proceso trabajador persistente en PHP ejecutando **`nikic/php-parser`** lee el AST exacto de PHP 7.x/8.x, resuelve ofuscación constante, elimina *únicamente* los nodos maliciosos manteniendo el formato original y valida el resultado con `php -l` antes de escribir.
3. **Protección en Tiempo de Ejecución — C / Extensiones del Sistema:**
   - **`fanotify`** (kernel Linux) para monitoreo de escrituras sin polling.
   - **Snuffleupagus** (C, extensión Zend de PHP) para neutralizar `unserialize()`, `eval()` abusivos y ejecución desde directorios de subidas.
   - **ModSecurity + CrowdSec / Desafío JS** en la capa HTTP.
4. **Integración con ApisCP — PHP (`Module_Skeleton`) + Laravel Blade:**
   - Exige PHP nativo de ApisCP para registrar el módulo en `lib/modules/`, exponer comandos en `cpcmd`, añadir el ícono en el menú lateral (`config/custom/templates/`) y renderizar la interfaz del cliente final.

---

## 4. Índice de la Documentación (`/docs`)

| Documento | Descripción |
| :--- | :--- |
| [01-arquitectura-general.md](./01-arquitectura-general.md) | Topología del sistema, integración con BoxFS (`fst` vs `shadow`) de ApisCP, modelo de seguridad multi-tenant, IPC por socket + HMAC y estructura de directorios en el VPS. |
| [02-motor-limpieza-quirurgica.md](./02-motor-limpieza-quirurgica.md) | Diseño detallado del pipeline de detección, verificación de integridad de WordPress/Joomla/Moodle/Laravel, extirpación AST con `nikic/php-parser`, limpieza de HTML/JS/`.htaccess`, escaneo de BDs y Vault con `patch.diff`, cuarentena y rollback de archivos y filas. |
| [03-defensa-proactiva-waf-webshield.md](./03-defensa-proactiva-waf-webshield.md) | Watchdog en tiempo real (`fanotify`), defensa PHP en vivo (`Snuffleupagus`), WAF con Virtual Patching y mitigación de bots tipo WebShield. |
| [04-integracion-apiscp.md](./04-integracion-apiscp.md) | Módulo PHP para ApisCP (`Module_Skeleton`), autenticación multi-tenant por `siteXX`, sobre HMAC fail-closed con `panel.secret`, ícono en sidebar y vistas Blade para cliente/admin. |
| [05-plan-implementacion-y-entorno-lab.md](./05-plan-implementacion-y-entorno-lab.md) | Roadmap por fases, configuración del laboratorio VirtualBox (`192.168.1.101`), inventario exacto de librerías/paquetes y estrategia de pruebas seguras. |
| [06-yara.md](./06-yara.md) | Guía práctica de YARA: cómo la usa A360, anatomía de una regla, ejemplos, pruebas, despliegue y buenas prácticas. |
