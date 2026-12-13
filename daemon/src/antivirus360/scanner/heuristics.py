"""Signature-free heuristics for web code.

These checks are intentionally conservative: they produce findings and a
remediation hint, never a modification. The PHP AST worker is the authority for
deciding which node is malicious and what could be removed safely.
"""

from __future__ import annotations

import math
import re
from collections import Counter

from ..models import Finding, Remediation, Severity

MAX_MATCHES_PER_RULE = 5


def shannon_entropy(data: bytes | str) -> float:
    if isinstance(data, str):
        data = data.encode("utf-8", "replace")
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def _line_at(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def _snippet(text: str, index: int, limit: int = 160) -> str:
    start = text.rfind("\n", 0, index) + 1
    end = text.find("\n", index)
    if end == -1:
        end = len(text)
    line = " ".join(text[start:end].strip().split())
    return line[:limit]


def _make(
    rule_id: str,
    title: str,
    severity: Severity,
    remediation: Remediation,
    line: int,
    snippet: str,
    detail: str = "",
    source: str = "heuristic",
) -> Finding:
    return Finding(
        rule_id=rule_id,
        title=title,
        severity=severity,
        remediation=remediation,
        line=line,
        snippet=snippet,
        detail=detail,
        source=source,
    )


# ---------------------------------------------------------------------------
# PHP
# ---------------------------------------------------------------------------

_SUPERGLOBAL = r"\$_(?:POST|GET|REQUEST|COOKIE|FILES)"
_DECODER = r"(?:base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|hex2bin|convert_uudecode|strrev)"
_SINK = r"(?:eval|assert|system|exec|shell_exec|passthru|popen|proc_open|include|include_once|require|require_once)"

_PHP_RULES: tuple[tuple[str, re.Pattern[str], str, Severity, Remediation, str], ...] = (
    (
        "A360-PHP-EVAL",
        re.compile(r"\beval\s*\(", re.IGNORECASE),
        "Uso de eval()",
        Severity.HIGH,
        Remediation.REVIEW,
        "eval() ejecuta código arbitrario. Si el argumento es constante puede ser legítimo (plantillas); si viene de entrada externa es un backdoor.",
    ),
    (
        "A360-PHP-ASSERT",
        re.compile(r"\bassert\s*\(", re.IGNORECASE),
        "Uso de assert() como ejecutor",
        Severity.MEDIUM,
        Remediation.REVIEW,
        "assert() con una cadena ejecuta código en versiones antiguas de PHP.",
    ),
    (
        "A360-PHP-PREG-REPLACE-E",
        re.compile(r"preg_replace\s*\(\s*(['\"]).*?/e", re.IGNORECASE | re.DOTALL),
        "preg_replace con modificador /e",
        Severity.HIGH,
        Remediation.SURGICAL,
        "El modificador /e evalúa el reemplazo como código PHP.",
    ),
    (
        "A360-PHP-CREATE-FUNCTION",
        re.compile(r"\bcreate_function\s*\(", re.IGNORECASE),
        "Uso de create_function()",
        Severity.HIGH,
        Remediation.SURGICAL,
        "create_function() crea código ejecutable a partir de una cadena.",
    ),
    (
        "A360-PHP-VARFUNC-SUPERGLOBAL",
        re.compile(rf"\$[A-Za-z_]\w*\s*\(\s*{_SUPERGLOBAL}", re.IGNORECASE),
        "Llamada a función dinámica con superglobal",
        Severity.CRITICAL,
        Remediation.SURGICAL,
        "Un atacante controla el nombre de la función que se ejecuta.",
    ),
    (
        "A360-PHP-EXTRACT",
        re.compile(rf"\bextract\s*\(\s*{_SUPERGLOBAL}", re.IGNORECASE),
        "extract() sobre entrada del usuario",
        Severity.HIGH,
        Remediation.SURGICAL,
        "extract() importa variables controladas por el atacante al scope local.",
    ),
    (
        "A360-PHP-INCLUDE-VAR",
        re.compile(
            rf"\b(?:include|require)(?:_once)?\s*\(?\s*{_SUPERGLOBAL}", re.IGNORECASE
        ),
        "include/require de una variable de entrada",
        Severity.CRITICAL,
        Remediation.SURGICAL,
        "Permite inclusión remota o local arbitraria de archivos.",
    ),
    (
        "A360-PHP-INCLUDE-HEX",
        re.compile(r"\b(?:include|require)(?:_once)?\s*\(?\s*['\"]\\x[0-9a-f]{2}", re.IGNORECASE),
        "include con ruta ofuscada en hexadecimal",
        Severity.HIGH,
        Remediation.SURGICAL,
        "Patrón típico de inyección en la cabecera de wp-config.php o index.php.",
    ),
    (
        "A360-PHP-FILE-WRITE",
        re.compile(
            rf"\b(?:file_put_contents|fwrite|fputs)\s*\([^;]{{0,200}}{_SUPERGLOBAL}",
            re.IGNORECASE | re.DOTALL,
        ),
        "Escritura de archivos con datos del usuario",
        Severity.HIGH,
        Remediation.SURGICAL,
        "Puede escribir un webshell en el webroot.",
    ),
    (
        "A360-PHP-SHELL-SUPERGLOBAL",
        re.compile(
            rf"\b(?:system|exec|shell_exec|passthru|popen|proc_open)\s*\([^;]{{0,200}}{_SUPERGLOBAL}",
            re.IGNORECASE | re.DOTALL,
        ),
        "Ejecución de comandos con entrada del usuario",
        Severity.CRITICAL,
        Remediation.SURGICAL,
        "Ejecución de comandos del sistema controlada por el atacante.",
    ),
    (
        "A360-PHP-ERROR-REPORTING",
        re.compile(r"error_reporting\s*\(\s*0\s*\)", re.IGNORECASE),
        "Supresión de errores",
        Severity.LOW,
        Remediation.REVIEW,
        "Común en malware para ocultar fallos, pero también en código legítimo.",
    ),
)

_COMBO_DECODER_SINK = re.compile(rf"{_DECODER}.*?{_SINK}|{_SINK}.*?{_DECODER}", re.IGNORECASE | re.DOTALL)
_COMBO_SUPERGLOBAL_SINK = re.compile(
    rf"{_SUPERGLOBAL}[^\n]{{0,300}}?{_SINK}|{_SINK}[^\n]{{0,300}}?{_SUPERGLOBAL}",
    re.IGNORECASE | re.DOTALL,
)
_CHR_CHAIN = re.compile(r"(?:chr\s*\([^)]*\)\s*\.\s*){5,}", re.IGNORECASE)
_WP_ADMIN_CREATE = re.compile(r"wp_insert_user.{0,600}administrator", re.IGNORECASE | re.DOTALL)


def scan_php(text: str) -> list[Finding]:
    findings: list[Finding] = []
    for rule_id, pattern, title, severity, remediation, detail in _PHP_RULES:
        for index, match in enumerate(pattern.finditer(text)):
            if index >= MAX_MATCHES_PER_RULE:
                break
            findings.append(
                _make(rule_id, title, severity, remediation, _line_at(text, match.start()), _snippet(text, match.start()), detail)
            )

    for match in _COMBO_DECODER_SINK.finditer(text):
        findings.append(
            _make(
                "A360-PHP-DECODER-SINK",
                "Decodificación seguida de ejecución",
                Severity.CRITICAL,
                Remediation.SURGICAL,
                _line_at(text, match.start()),
                _snippet(text, match.start()),
                "Combina decodificación (base64, gzip, rot13...) con eval/include/ejecución: patrón clásico de backdoor.",
            )
        )
        break

    for match in _COMBO_SUPERGLOBAL_SINK.finditer(text):
        findings.append(
            _make(
                "A360-PHP-INPUT-TO-SINK",
                "Entrada del usuario conectada a un sink peligroso",
                Severity.CRITICAL,
                Remediation.SURGICAL,
                _line_at(text, match.start()),
                _snippet(text, match.start()),
                "Un superglobal llega en pocas líneas a eval/include/ejecución de comandos.",
            )
        )
        break

    for match in _CHR_CHAIN.finditer(text):
        findings.append(
            _make(
                "A360-PHP-CHR-CHAIN",
                "Cadena construida con chr()",
                Severity.MEDIUM,
                Remediation.REVIEW,
                _line_at(text, match.start()),
                _snippet(text, match.start()),
                "Ofuscación típica para esconder nombres de funciones o rutas.",
            )
        )
        break

    match = _WP_ADMIN_CREATE.search(text)
    if match:
        findings.append(
            _make(
                "A360-PHP-WP-ADMIN-CREATE",
                "Creación de usuario administrador de WordPress",
                Severity.HIGH,
                Remediation.REVIEW,
                _line_at(text, match.start()),
                _snippet(text, match.start()),
                "Puede ser un plugin legítimo; requiere revisión del cliente.",
            )
        )

    findings.extend(_entropy_findings(text))
    findings.extend(_long_line_findings(text))
    findings.extend(_hex_escape_findings(text))
    return _dedupe(findings)


def _entropy_findings(text: str) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[int] = set()
    for match in re.finditer(r"[A-Za-z0-9+/=]{200,}", text):
        if len(findings) >= MAX_MATCHES_PER_RULE:
            break
        blob = match.group(0)
        entropy = shannon_entropy(blob)
        if entropy <= 5.2:
            continue
        line = _line_at(text, match.start())
        if line in seen:
            continue
        seen.add(line)
        severity = Severity.HIGH if entropy >= 6.0 and len(blob) >= 1000 else Severity.MEDIUM
        findings.append(
            _make(
                "A360-PHP-HIGH-ENTROPY",
                "Cadena larga de alta entropía (posible payload codificado)",
                severity,
                Remediation.REVIEW,
                line,
                blob[:80] + "...",
                f"longitud={len(blob)}, entropía={entropy:.2f}. Verificar si es base64/gzip/XOR legítimo.",
            )
        )
    return findings


def _long_line_findings(text: str) -> list[Finding]:
    findings: list[Finding] = []
    for number, line in enumerate(text.splitlines(), start=1):
        if len(line) > 50_000:
            findings.append(
                _make(
                    "A360-PHP-VERY-LONG-LINE",
                    "Línea extremadamente larga",
                    Severity.HIGH,
                    Remediation.REVIEW,
                    number,
                    line[:80] + "...",
                    f"{len(line)} caracteres en una sola línea: típico de código empaquetado u ofuscado.",
                )
            )
            break
        if len(line) > 10_000:
            findings.append(
                _make(
                    "A360-PHP-LONG-LINE",
                    "Línea muy larga",
                    Severity.MEDIUM,
                    Remediation.REVIEW,
                    number,
                    line[:80] + "...",
                    f"{len(line)} caracteres en una sola línea.",
                )
            )
            break
    return findings


def _hex_escape_findings(text: str) -> list[Finding]:
    matches = list(re.finditer(r"\\x[0-9a-fA-F]{2}", text))
    if len(matches) < 20:
        return []
    first = matches[0]
    return [
        _make(
            "A360-PHP-HEX-ESCAPES",
            "Alta densidad de escapes hexadecimales",
            Severity.HIGH,
            Remediation.REVIEW,
            _line_at(text, first.start()),
            _snippet(text, first.start()),
            f"{len(matches)} secuencias \\xNN: ofuscación de cadenas o rutas.",
        )
    ]


# ---------------------------------------------------------------------------
# .htaccess / .user.ini
# ---------------------------------------------------------------------------

_HTACCESS_RULES: tuple[tuple[str, re.Pattern[str], str, Severity, Remediation], ...] = (
    (
        "A360-HTACCESS-AUTOPREPEND",
        re.compile(r"^\s*(?:php_value\s+)?auto_(?:prepend|append)_file\s+\S+", re.IGNORECASE | re.MULTILINE),
        "auto_prepend_file/auto_append_file en .htaccess",
        Severity.HIGH,
        Remediation.SURGICAL,
    ),
    (
        "A360-HTACCESS-ADDTYPE-PHP",
        re.compile(r"AddType\s+application/x-httpd-php", re.IGNORECASE),
        "Ejecución PHP forzada por AddType",
        Severity.HIGH,
        Remediation.SURGICAL,
    ),
    (
        "A360-HTACCESS-PHP-VALUE",
        re.compile(r"php_value\s+(?:include_path|open_basedir|allow_url_include)\s+", re.IGNORECASE),
        "php_value sensible en .htaccess",
        Severity.HIGH,
        Remediation.SURGICAL,
    ),
    (
        "A360-HTACCESS-REWRITE-EXTERNAL",
        re.compile(r"RewriteRule\s+.*https?://", re.IGNORECASE),
        "Redirección a dominio externo",
        Severity.MEDIUM,
        Remediation.REVIEW,
    ),
    (
        "A360-HTACCESS-FILESMATCH-PHP",
        re.compile(r"<FilesMatch[^>]*\.(?:php|phtml)", re.IGNORECASE),
        "FilesMatch sobre archivos PHP",
        Severity.MEDIUM,
        Remediation.REVIEW,
    ),
)


def scan_htaccess(text: str) -> list[Finding]:
    findings: list[Finding] = []
    for rule_id, pattern, title, severity, remediation in _HTACCESS_RULES:
        for index, match in enumerate(pattern.finditer(text)):
            if index >= MAX_MATCHES_PER_RULE:
                break
            findings.append(
                _make(rule_id, title, severity, remediation, _line_at(text, match.start()), _snippet(text, match.start()))
            )
    return findings


# ---------------------------------------------------------------------------
# JavaScript / HTML
# ---------------------------------------------------------------------------

_JS_RULES: tuple[tuple[str, re.Pattern[str], str, Severity, Remediation], ...] = (
    (
        "A360-JS-PACKED-EVAL",
        re.compile(r"eval\s*\(\s*function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k", re.IGNORECASE),
        "JavaScript empaquetado con eval (packer)",
        Severity.HIGH,
        Remediation.REVIEW,
    ),
    (
        "A360-JS-EVAL-ATOB",
        re.compile(r"eval\s*\(\s*(?:window\.)?atob\s*\(", re.IGNORECASE),
        "eval(atob(...))",
        Severity.CRITICAL,
        Remediation.REVIEW,
    ),
    (
        "A360-JS-FROMCHARCODE",
        re.compile(r"String\.fromCharCode\s*\((?:\s*0x?[0-9a-f]+\s*,){20,}", re.IGNORECASE),
        "Cadena larga con String.fromCharCode",
        Severity.HIGH,
        Remediation.REVIEW,
    ),
    (
        "A360-JS-ATOB-LONG",
        re.compile(r"atob\s*\(\s*['\"][A-Za-z0-9+/=]{200,}", re.IGNORECASE),
        "atob() sobre una cadena larga",
        Severity.HIGH,
        Remediation.REVIEW,
    ),
    (
        "A360-JS-DOCUMENT-WRITE-UNESCAPE",
        re.compile(r"document\.write\s*\(\s*unescape\s*\(", re.IGNORECASE),
        "document.write(unescape(...))",
        Severity.HIGH,
        Remediation.REVIEW,
    ),
    (
        "A360-JS-NEW-FUNCTION",
        re.compile(r"\bnew\s+Function\s*\(", re.IGNORECASE),
        "Constructor new Function()",
        Severity.MEDIUM,
        Remediation.REVIEW,
    ),
)

_HIDDEN_IFRAME = re.compile(
    r"<iframe[^>]*(?:width\s*=\s*['\"]?0|height\s*=\s*['\"]?0|display\s*:\s*none)[^>]*>",
    re.IGNORECASE,
)
_INLINE_SCRIPT = re.compile(r"<script\b[^>]*>(.*?)</script>", re.IGNORECASE | re.DOTALL)


def scan_js(text: str) -> list[Finding]:
    findings: list[Finding] = []
    for rule_id, pattern, title, severity, remediation in _JS_RULES:
        for index, match in enumerate(pattern.finditer(text)):
            if index >= MAX_MATCHES_PER_RULE:
                break
            findings.append(
                _make(rule_id, title, severity, remediation, _line_at(text, match.start()), _snippet(text, match.start()))
            )
    return findings


def scan_html(text: str) -> list[Finding]:
    findings = scan_js(text)
    match = _HIDDEN_IFRAME.search(text)
    if match:
        findings.append(
            _make(
                "A360-HTML-HIDDEN-IFRAME",
                "iframe oculto",
                Severity.MEDIUM,
                Remediation.REVIEW,
                _line_at(text, match.start()),
                _snippet(text, match.start()),
            )
        )
    for script in _INLINE_SCRIPT.finditer(text):
        body = script.group(1)
        if re.search(r"eval\s*\(|fromCharCode|atob\s*\(", body, re.IGNORECASE):
            findings.append(
                _make(
                    "A360-HTML-SUSPICIOUS-SCRIPT",
                    "Script inline con ejecución dinámica",
                    Severity.HIGH,
                    Remediation.REVIEW,
                    _line_at(text, script.start(1)),
                    _snippet(text, script.start(1)),
                )
            )
            break
    return _dedupe(findings)


# ---------------------------------------------------------------------------
# Dispatch / helpers
# ---------------------------------------------------------------------------


def scan_text(text: str, kind: str) -> list[Finding]:
    if kind == "php":
        return scan_php(text)
    if kind == "htaccess" or kind == "userini":
        return scan_htaccess(text)
    if kind == "js":
        return scan_js(text)
    if kind == "html":
        return scan_html(text)
    if kind == "php_disguised":
        return [
            _make(
                "A360-PHP-DISGUISED",
                "Código PHP dentro de un archivo no PHP",
                Severity.HIGH,
                Remediation.QUARANTINE,
                1,
                _snippet(text, 0),
                "Un archivo de imagen/texto que contiene <?php suele ser un webshell camuflado.",
            )
        ] + scan_php(text)
    return []


def _dedupe(findings: list[Finding]) -> list[Finding]:
    seen: set[tuple[str, int | None]] = set()
    unique: list[Finding] = []
    for finding in findings:
        key = (finding.rule_id, finding.line)
        if key in seen:
            continue
        seen.add(key)
        unique.append(finding)
    return unique
