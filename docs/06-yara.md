# YARA en Antivirus360

> Guía práctica para entender qué es YARA, cómo lo usa A360 y cómo escribir y
> probar una regla sin romper sitios.

## 1. Qué es YARA

YARA es un lenguaje para describir **patrones** en archivos. Se escribe una
regla (“si el archivo contiene estas cadenas y se cumple esta condición, es
sospechoso”) y un motor la aplica a cada archivo.

No es un antivirus completo: no repara, no entiende de AST ni de CMS. Es una
capa de detección por firmas flexibles, muy útil para familias de webshells,
skimmers, puertas traseras conocidas y variantes.

## 2. Cómo lo usa Antivirus360

- Las reglas viven en `rules/yara/*.yar` (también acepta `.yara`) y se compilan
  **al arrancar** el daemon o el escáner.
- Orden de búsqueda del directorio de reglas:
  1. `A360_RULES_DIR` (variable de entorno).
  2. `/etc/antivirus360/rules/yara` si existe.
  3. `rules/yara` dentro del paquete instalado (`/opt/antivirus360/rules/yara`).
- En el CLI también puedes indicar otro directorio: `--rules-dir`.
- Cada coincidencia se convierte en una detección con identificador
  `YARA:<nombre_de_la_regla>`, por ejemplo `YARA:A360_PHP_Shell_Request`.
- Metadatos que interpreta A360:

| Metadato | Uso |
| :--- | :--- |
| `description` | Texto que se muestra como título. |
| `severity` | `info`, `low`, `medium`, `high`, `critical` (por defecto `high`). |
| `remediation` | `none`, `review`, `surgical`, `restore_cms`, `quarantine`. |
| `family` | Familia o técnica (se muestra como detalle). |

## 3. Anatomía de una regla

```yara
rule A360_PHP_Ejemplo_Eval_Request
{
    meta:
        description = "eval sobre input HTTP"
        severity = "critical"
        remediation = "surgical"
        family = "webshell"
    strings:
        $eval = /eval\s*\(\s*\$_(POST|GET|REQUEST|COOKIE)/ nocase
        $assert = /assert\s*\(\s*\$_(POST|GET|REQUEST|COOKIE)/ nocase
    condition:
        any of them
}
```

- `rule <nombre>`: identificador único; aparecerá como `YARA:<nombre>`.
- `meta:`: información para A360 y para quien revisa.
- `strings:`: cadenas de texto (`"..."`), hexadecimales (`{ 90 90 }`) o
  expresiones regulares (`/.../`), con modificadores como `nocase`, `ascii`,
  `wide`, `fullword`.
- `condition:`: lógica booleana (`any of them`, `all of them`, `2 of ($a*)`,
  `$a and filesize < 1MB`, etc.).

## 4. Ejemplo: detectar un patrón concreto

Malicioso:

```php
<?php
if (isset($_POST['cmd'])) {
    system($_POST['cmd']);
}
```

Regla específica (función peligrosa + origen del input):

```yara
rule A360_PHP_System_Request
{
    meta:
        description = "ejecución de comandos sobre input HTTP"
        severity = "critical"
        remediation = "surgical"
        family = "webshell"
    strings:
        $sys = /(system|shell_exec|passthru|popen|proc_open)\s*\(\s*\$_(POST|GET|REQUEST|COOKIE)/ nocase
    condition:
        $sys
}
```

Evita reglas como `$a = "system("`: dispararían en código legítimo.

## 5. Cómo probar una regla antes de desplegarla

```bash
cd /root/a360

# 1. Escanea un archivo concreto usando tus reglas del repo
a360 scan /ruta/sospechoso.php --rules-dir /root/a360/rules/yara --json

# 2. Comprueba que compilan todas (y cuántos archivos)
a360 capabilities

# 3. Compuerta de calidad: la regla debe detectar la muestra y no disparar
#    sobre los archivos limpios de referencia.
a360 rules-check --rules rules/yara/mi_regla.yar \
  --sample /ruta/sospechoso.php \
  --clean daemon/tests/fixtures/clean
```

`a360 rules-check` devuelve `0` si la regla pasa, `1` si no detecta la muestra o
dispara sobre un limpio, y `2` si no compila. Busca en el JSON de `scan`
`YARA:<tu_regla>`. Si `a360 capabilities` muestra
`error compilando reglas YARA: ...`, corrige la sintaxis.

Prueba siempre la regla contra archivos limpios (WordPress core, themes,
plugins, un `index.php` normal): una regla que dispara en limpio es un falso
positivo y puede romper la experiencia del cliente. Las reglas del repositorio
se validan automáticamente con esa misma compuerta en
`.github/workflows/rules.yml`.

## 6. Cómo desplegarla

```bash
sudo ./deploy/install.sh        # copia rules/ al paquete y reinicia el daemon
```

Si editas directamente `/etc/antivirus360/rules/yara/`, basta con:

```bash
sudo systemctl restart antivirus360d
```

## 7. Buenas prácticas para no generar falsos positivos

- Combina **contexto**: función peligrosa + `$_POST/$_GET/$_REQUEST` + decodificador cercano.
- No uses una sola cadena genérica (`eval(`, `base64_decode(`, `$_REQUEST`).
- Prefiere proximidad dentro de la misma sentencia antes que archivo completo.
- Usa `nocase` solo cuando haga falta; `fullword` para nombres cortos.
- Una regla por técnica o familia, con nombre `A360_...` y metadatos completos.
- Prueba en infectado **y** en limpio. Si dudas, no la publiques.
- Recuerda que YARA es textual: el AST de A360 sigue siendo el que entiende estructura.

## 8. YARA vs AST vs “Aprender” (hash)

| Capa | Qué reconoce | Alcance |
| :--- | :--- | :--- |
| YARA | Patrón de contenido | Familia o técnica; generaliza variantes. |
| AST | Estructura del código PHP | Extirpa nodos maliciosos y repara. |
| Aprender | SHA-256 exacto | Solo el archivo idéntico; útil tras revisión. |

## 9. Flujo comunitario

1. Enviar un PR con la regla en `rules/yara/` y una muestra de prueba.
2. Compuerta automática (`a360 rules-check` + CI): la regla debe compilar,
   detectar la muestra y **no** disparar sobre archivos limpios.
3. Revisión humana antes de mezclar.

Compartir hashes sueltos es más frágil: un falso positivo ajeno afectaría a
todos. Las reglas YARA revisadas son un mejor mecanismo de colaboración.

## 10. Ruta de aprendizaje sugerida

1. Lee esta guía y las reglas existentes en `rules/yara/`.
2. Escribe una regla para un patrón que ya entiendas (webshell `system($_POST)`).
3. Pruébala con `a360 scan --rules-dir`, y contra limpios.
4. Refínala hasta que sea específica.
5. Solo después tiene sentido valorar un generador de borradores de reglas.
