from __future__ import annotations

from pathlib import Path

from antivirus360.scanner.heuristics import scan_text, shannon_entropy


def _read(fixtures: Path, *parts: str) -> str:
    return (fixtures.joinpath(*parts)).read_text(encoding="utf-8", errors="replace")


def test_entropy_basics() -> None:
    assert shannon_entropy(b"aaaa") == 0.0
    assert shannon_entropy(b"") == 0.0
    assert shannon_entropy(bytes(range(256))) > 7.0


def test_infected_functions_triggers_eval_and_decoder(fixtures_dir: Path) -> None:
    rules = {f.rule_id for f in scan_text(_read(fixtures_dir, "php", "infected_functions.php"), "php")}

    assert "A360-PHP-EVAL" in rules
    assert "A360-PHP-DECODER-SINK" in rules


def test_webshell_triggers_shell_and_input_flow(fixtures_dir: Path) -> None:
    rules = {f.rule_id for f in scan_text(_read(fixtures_dir, "php", "webshell.php"), "php")}

    assert "A360-PHP-SHELL-SUPERGLOBAL" in rules
    assert "A360-PHP-INPUT-TO-SINK" in rules


def test_obfuscated_constant_triggers_decoder(fixtures_dir: Path) -> None:
    rules = {f.rule_id for f in scan_text(_read(fixtures_dir, "php", "obfuscated_constant.php"), "php")}

    assert "A360-PHP-DECODER-SINK" in rules


def test_js_packer_detected(fixtures_dir: Path) -> None:
    rules = {f.rule_id for f in scan_text(_read(fixtures_dir, "js", "skimmer.js"), "js")}

    assert "A360-JS-PACKED-EVAL" in rules
    assert "A360-JS-DOCUMENT-WRITE-UNESCAPE" in rules


def test_html_injection_detected(fixtures_dir: Path) -> None:
    rules = {f.rule_id for f in scan_text(_read(fixtures_dir, "html", "infected.html"), "html")}

    assert "A360-HTML-HIDDEN-IFRAME" in rules
    assert "A360-HTML-SUSPICIOUS-SCRIPT" in rules


def test_htaccess_injection_detected(fixtures_dir: Path) -> None:
    rules = {f.rule_id for f in scan_text(_read(fixtures_dir, "htaccess", ".htaccess"), "htaccess")}

    assert "A360-HTACCESS-AUTOPREPEND" in rules
    assert "A360-HTACCESS-ADDTYPE-PHP" in rules
    assert "A360-HTACCESS-REWRITE-EXTERNAL" in rules


def test_php_redirector_detected(fixtures_dir: Path) -> None:
    rules = {f.rule_id for f in scan_text(_read(fixtures_dir, "php", "redirector.php"), "php")}

    assert "A360-REDIR-PHP-CONDITIONAL" in rules


def test_js_redirector_detected(fixtures_dir: Path) -> None:
    rules = {f.rule_id for f in scan_text(_read(fixtures_dir, "js", "redirector.js"), "js")}

    assert "A360-REDIR-JS-CONDITIONAL" in rules


def test_htaccess_conditional_redirect_detected(fixtures_dir: Path) -> None:
    rules = {
        f.rule_id
        for f in scan_text(_read(fixtures_dir, "htaccess_redirect", ".htaccess"), "htaccess")
    }

    assert "A360-HTACCESS-CONDITIONAL-REWRITE" in rules


def test_moodle_like_code_has_no_critical_findings(fixtures_dir: Path) -> None:
    findings = scan_text(_read(fixtures_dir, "clean", "moodle_like.php"), "php")
    rules = {f.rule_id for f in findings}

    assert "A360-PHP-DECODER-SINK" not in rules
    assert "A360-PHP-PREG-REPLACE-E" not in rules
    assert "A360-PHP-ASSERT" not in rules
    assert "A360-PHP-INPUT-TO-SINK" not in rules


def test_real_preg_replace_e_is_detected(fixtures_dir: Path) -> None:
    rules = {f.rule_id for f in scan_text(_read(fixtures_dir, "php", "preg_e_real.php"), "php")}

    assert "A360-PHP-PREG-REPLACE-E" in rules


def test_clean_js_location_variable_is_not_a_redirect(fixtures_dir: Path) -> None:
    rules = {f.rule_id for f in scan_text(_read(fixtures_dir, "clean", "clean_location.js"), "js")}

    assert "A360-REDIR-JS-LOCATION" not in rules


def test_clean_php_has_no_findings(fixtures_dir: Path) -> None:
    assert scan_text(_read(fixtures_dir, "clean", "clean_theme.php"), "php") == []


def test_clean_js_has_no_findings(fixtures_dir: Path) -> None:
    assert scan_text(_read(fixtures_dir, "clean", "clean.js"), "js") == []
