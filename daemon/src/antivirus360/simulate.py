"""End-to-end attack simulation with harmless synthetic malware.

Creates a fake ApisCP site, runs the real scanner over it, applies one
surgical clean through the Vault and rolls it back. Nothing is ever executed.
"""

from __future__ import annotations

import shutil
import tempfile
from pathlib import Path
from typing import Any

from .config import ScannerConfig
from .paths import SitePathResolver
from .scanner import Scanner
from .vault import Vault, apply_removal

SAMPLES: dict[str, str] = {
    "wp-config.php": (
        "<?php\n"
        '@include "\\057t\\155\\160/\\145v\\151l.php";\n'
        "define('DB_NAME', 'wordpress');\n"
        "define('DB_USER', 'wp_user');\n"
        "$table_prefix = 'wp_';\n"
    ),
    "wp-content/themes/demo/functions.php": (
        "<?php\n"
        "function theme_setup() { add_theme_support('post-thumbnails'); }\n"
        "add_action('after_setup_theme', 'theme_setup');\n"
        "eval(base64_decode('ZWNobyAiaGVsbG8iOw=='));\n"
    ),
    "wp-content/uploads/evil.php": (
        "<?php\nif (isset($_POST['cmd'])) {\n    system($_POST['cmd']);\n}\n"
    ),
    "wp-content/uploads/logo.jpg": "GIF89a<?php echo 'antivirus360'; ?>",
    ".htaccess": (
        "# BEGIN WordPress\nRewriteEngine On\n# END WordPress\n"
        "php_value auto_prepend_file /tmp/evil.php\n"
    ),
    "wp-content/plugins/bad/skimmer.js": (
        "eval(function(p,a,c,k,e,d){return p}('x',1,1,'x'.split('|'),0,{}));\n"
    ),
}

CLEAN_SAMPLES: dict[str, str] = {
    "index.php": "<?php\necho 'hello';\n",
    "wp-content/themes/demo/page.php": (
        "<?php\nget_header();\nwhile (have_posts()) { the_post(); the_content(); }\nget_footer();\n"
    ),
}

EXPECTED_RULES: dict[str, tuple[str, bool]] = {
    "wp-config.php": ("A360-AST-INCLUDE", True),
    "wp-content/themes/demo/functions.php": ("A360-PHP-DECODER-SINK", False),
    "wp-content/uploads/evil.php": ("A360-PHP-SHELL-SUPERGLOBAL", False),
    "wp-content/uploads/logo.jpg": ("A360-PHP-DISGUISED", False),
    ".htaccess": ("A360-HTACCESS-AUTOPREPEND", False),
    "wp-content/plugins/bad/skimmer.js": ("A360-JS-PACKED-EVAL", False),
}


def run_simulation(
    config: ScannerConfig, workdir: Path | None = None, keep: bool = False
) -> dict[str, Any]:
    base = Path(workdir) if workdir else Path(tempfile.mkdtemp(prefix="a360-sim-"))
    root = base / "site1"
    webroot = root / "shadow" / "var" / "www" / "html"
    webroot.mkdir(parents=True, exist_ok=True)
    (root / "fst" / "var" / "www" / "html").mkdir(parents=True, exist_ok=True)

    for relative, content in {**SAMPLES, **CLEAN_SAMPLES}.items():
        target = webroot / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content.encode("utf-8"))

    checks: list[dict[str, Any]] = []
    resolved = SitePathResolver(base).resolve(webroot / "wp-config.php")
    checks.append(
        _check(
            "mapeo BoxFS shadow→fst",
            resolved.logical == "/var/www/html/wp-config.php",
            resolved.logical,
        )
    )

    ast_enabled = config.enable_php_ast and config.php_worker is not None
    results = {}
    with Scanner(config) as scanner:
        for relative in sorted({**SAMPLES, **CLEAN_SAMPLES}):
            results[relative] = scanner.scan_file(webroot / relative)

    for relative, (rule_id, needs_ast) in EXPECTED_RULES.items():
        if needs_ast and not ast_enabled:
            checks.append(_check(f"{relative}: {rule_id}", True, "omitido: AST deshabilitado"))
            continue
        rule_ids = {finding.rule_id for finding in results[relative].findings}
        checks.append(
            _check(
                f"{relative}: {rule_id}",
                rule_id in rule_ids,
                ", ".join(sorted(rule_ids)) or "sin detecciones",
            )
        )

    for relative in CLEAN_SAMPLES:
        findings = results[relative].findings
        checks.append(
            _check(
                f"limpio sin falsos positivos: {relative}",
                not findings,
                ", ".join(finding.rule_id for finding in findings),
            )
        )

    functions = results["wp-content/themes/demo/functions.php"]
    removal = (functions.ast or {}).get("removal")
    target = webroot / "wp-content/themes/demo/functions.php"
    if isinstance(removal, dict) and removal.get("ranges") and removal.get("lint_ok") is True:
        original = target.read_bytes()
        vault = Vault(base / "vault")
        entry = apply_removal(
            target,
            removal["ranges"],
            vault,
            site="site1",
            logical_path="/var/www/html/wp-content/themes/demo/functions.php",
            expected_sha256=functions.sha256,
        )
        cleaned = target.read_bytes()
        checks.append(_check("limpieza AST elimina eval", b"eval" not in cleaned))
        checks.append(_check("limpieza AST conserva código legítimo", b"theme_setup" in cleaned))
        vault.restore(entry.incident_id)
        checks.append(_check("rollback del Vault idéntico", target.read_bytes() == original))
    else:
        checks.append(
            _check(
                "plan quirúrgico AST con lint",
                not ast_enabled,
                "omitido: AST deshabilitado" if not ast_enabled else "no se generó plan",
            )
        )

    passed = all(item["ok"] for item in checks)
    payload = {
        "workspace": str(base),
        "passed": passed,
        "counts": {"ok": sum(1 for item in checks if item["ok"]), "total": len(checks)},
        "checks": checks,
    }
    if not keep and workdir is None:
        shutil.rmtree(base, ignore_errors=True)
        payload["workspace"] = "(directorio temporal eliminado)"
    return payload


def _check(name: str, ok: bool, detail: str = "") -> dict[str, Any]:
    return {"name": name, "ok": bool(ok), "detail": detail}
