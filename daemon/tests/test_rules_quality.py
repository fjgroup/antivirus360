from __future__ import annotations

from pathlib import Path

import pytest

from antivirus360.rules_check import check_rules, collect_files

pytest.importorskip("yara")

REPO_ROOT = Path(__file__).resolve().parents[2]
RULES_DIR = REPO_ROOT / "rules" / "yara"
FIXTURES = Path(__file__).parent / "fixtures"

# Cada muestra infectada de referencia debe disparar al menos su regla.
EXPECTED = {
    "php/webshell.php": "A360_PHP_Shell_Request",
    "php/infected_functions.php": "A360_PHP_Decoder_Sink",
    "php/infected_wp_config.php": "A360_PHP_Hex_Include",
    "php/obfuscated_constant.php": "A360_PHP_Decoder_Sink",
    "php/preg_e_real.php": "A360_PHP_Preg_Replace_E",
    "php/superglobal_include.php": "A360_PHP_Superglobal_Include",
    "php/encoded_shell.php": "A360_PHP_Encoded_Shell_Request",
    "php/create_function_request.php": "A360_PHP_Create_Function_Request",
    "js/skimmer.js": "A360_JS_Packer_Eval",
    "js/atob_eval.js": "A360_JS_Atob_Eval",
    "js/miner.js": "A360_JS_Crypto_Miner",
    "htaccess/.htaccess": "A360_Htaccess_Php_Injection",
}


def shipped_rules() -> list[Path]:
    return collect_files([RULES_DIR])


def test_shipped_rules_do_not_fire_on_clean_fixtures() -> None:
    report = check_rules(
        shipped_rules(),
        samples=[FIXTURES / "php" / "webshell.php"],
        clean=[FIXTURES / "clean"],
    )

    assert report.error == ""
    assert report.match_errors == []
    assert report.false_positives == []
    assert report.ok


@pytest.mark.parametrize(("sample", "rule"), sorted(EXPECTED.items()))
def test_shipped_rule_detects_its_sample(sample: str, rule: str) -> None:
    report = check_rules(shipped_rules(), samples=[FIXTURES / sample])

    assert report.error == ""
    assert report.match_errors == []
    assert report.missed == []
    assert rule in report.samples[0].rules


def test_broad_rule_that_fires_on_clean_file_fails(tmp_path: Path) -> None:
    rule = tmp_path / "broad.yar"
    rule.write_text(
        'rule A360_Broad_Php { strings: $a = "<?php" condition: $a }\n',
        encoding="utf-8",
    )

    report = check_rules(
        [rule],
        samples=[FIXTURES / "php" / "webshell.php"],
        clean=[FIXTURES / "clean" / "clean_theme.php"],
    )

    assert not report.ok
    assert [item.path for item in report.false_positives] == [
        FIXTURES / "clean" / "clean_theme.php"
    ]


def test_rule_that_misses_sample_fails(tmp_path: Path) -> None:
    rule = tmp_path / "narrow.yar"
    rule.write_text(
        'rule A360_Narrow { strings: $a = "cadena-que-no-existe" condition: $a }\n',
        encoding="utf-8",
    )

    report = check_rules([rule], samples=[FIXTURES / "php" / "webshell.php"])

    assert not report.ok
    assert [item.path for item in report.missed] == [FIXTURES / "php" / "webshell.php"]


def test_broken_rule_reports_compile_error(tmp_path: Path) -> None:
    rule = tmp_path / "broken.yar"
    rule.write_text("rule A360_Broken { condition: ", encoding="utf-8")

    report = check_rules([rule], samples=[FIXTURES / "php" / "webshell.php"])

    assert not report.ok
    assert "error compilando reglas" in report.error


def test_collect_files_expands_directories_without_duplicates(tmp_path: Path) -> None:
    (tmp_path / "a").mkdir()
    first = tmp_path / "a" / "uno.txt"
    second = tmp_path / "dos.txt"
    first.write_text("uno", encoding="utf-8")
    second.write_text("dos", encoding="utf-8")

    files = collect_files([tmp_path, first])

    assert files == [first, second]
