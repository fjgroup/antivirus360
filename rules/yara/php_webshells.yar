/*
 * Antivirus360 - PHP webshell signatures
 * Keep rules specific: a false positive here means a broken customer site.
 */

rule A360_PHP_Eval_Request
{
    meta:
        description = "eval/assert over HTTP request input"
        severity = "critical"
        remediation = "surgical"
        family = "webshell"
    strings:
        $eval = /eval\s*\(\s*\$_(POST|GET|REQUEST|COOKIE)/ nocase
        $assert = /assert\s*\(\s*\$_(POST|GET|REQUEST|COOKIE)/ nocase
    condition:
        any of them
}

rule A360_PHP_Shell_Request
{
    meta:
        description = "OS command execution over HTTP request input"
        severity = "critical"
        remediation = "surgical"
        family = "webshell"
    strings:
        $a = /(system|shell_exec|passthru|popen|proc_open)\s*\(\s*\$_(POST|GET|REQUEST|COOKIE)/ nocase
        $b = /exec\s*\(\s*\$_(POST|GET|REQUEST|COOKIE)/ nocase
    condition:
        any of them
}

rule A360_PHP_Decoder_Sink
{
    meta:
        description = "Decoder feeding a dynamic execution sink"
        severity = "high"
        remediation = "surgical"
        family = "obfuscated_backdoor"
    strings:
        $decoder = /(base64_decode|gzinflate|gzuncompress|str_rot13|hex2bin|convert_uudecode)\s*\(/ nocase
        $sink = /(eval|assert|create_function)\s*\(/ nocase
    condition:
        all of them
}

rule A360_PHP_Variable_Function_Request
{
    meta:
        description = "Variable function called with request input"
        severity = "critical"
        remediation = "surgical"
        family = "webshell"
    strings:
        $a = /\$[a-zA-Z_][a-zA-Z0-9_]*\s*\(\s*\$_(POST|GET|REQUEST|COOKIE)/
    condition:
        $a
}

rule A360_PHP_Hex_Include
{
    meta:
        description = "include with hex/octal escaped path"
        severity = "high"
        remediation = "surgical"
        family = "wp_injection"
    strings:
        $hex = /(include|require)(_once)?\s*\(?\s*["']\\x[0-9a-fA-F]/
        $octal = /(include|require)(_once)?\s*\(?\s*["']\\[0-7][0-7][0-7]/
    condition:
        any of them
}

rule A360_PHP_Preg_Replace_E
{
    meta:
        description = "preg_replace with /e modifier"
        severity = "high"
        remediation = "surgical"
        family = "backdoor"
    strings:
        $a = /preg_replace\s*\(\s*["'][^"']*\/e/
    condition:
        $a
}

rule A360_PHP_Known_Webshell_Markers
{
    meta:
        description = "Known webshell family markers"
        severity = "critical"
        remediation = "quarantine"
        family = "webshell"
    strings:
        $filesman = "FilesMan"
        $wso = "WSOsetcookie"
        $b374k = "b374k"
        $alfa = "Alfa Team"
    condition:
        2 of them
}

rule A360_PHP_Disguised_In_Image
{
    meta:
        description = "PHP code embedded in an image"
        severity = "high"
        remediation = "quarantine"
        family = "webshell"
    strings:
        $php = "<?php"
        $php_short = "<?="
        $gif = "GIF89a"
        $jpeg = { FF D8 FF }
        $png = { 89 50 4E 47 }
    condition:
        ($php or $php_short) and ($gif or $jpeg or $png)
}
