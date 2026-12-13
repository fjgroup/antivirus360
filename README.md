# Antivirus360

Suite de seguridad y **limpieza quirúrgica de malware** para servidores [ApisCP](https://apiscp.com/), pensada para no dejar fuera de línea los sitios de los clientes al remediar infecciones.

El pilar del proyecto es extirpar únicamente el código malicioso de archivos legítimos infectados (`wp-config.php`, `index.php`, `functions.php`, plantillas de Joomla/Laravel, etc.) usando el AST de PHP, en lugar de mover el archivo completo a cuarentena como hacen ClamAV/maldet. Toda modificación se respalda en un Vault con `diff` y rollback.

## Estado

Fase 0/1 en desarrollo: arquitectura documentada y esqueleto del motor de escaneo en modo **solo lectura** (escanea, reporta y planifica la limpieza; no escribe archivos).

## Estructura del repositorio

```
docs/                 Arquitectura, motor quirúrgico, WAF/WebShield, integración ApisCP, plan
daemon/               Motor y CLI en Python (antivirus360d / a360)
php-ast-worker/       Worker PHP con nikic/php-parser (análisis AST y plan de extirpación)
rules/                Reglas YARA, ModSecurity y Snuffleupagus
deploy/               Instalación, unidades systemd y empaquetado (más adelante)
```

La arquitectura completa está en [`docs/README.md`](docs/README.md).

## Entorno objetivo

- Laboratorio de desarrollo: Rocky Linux 9.8 sobre VirtualBox (`192.168.1.101`), ApisCP 8.0, PHP 8.4.
- Producción: VPS Linux con ApisCP, mínimo 4 vCPU / 4 GB RAM (6 GB recomendado).

## Licencia

MIT (propuesta, pendiente de confirmación).
