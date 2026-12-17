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
        // Proximidad real dentro de la misma sentencia, en ambos órdenes.
        // Sin assert: $this->assert() de los tests es legítimo.
        $forward = /(base64_decode|gzinflate|gzuncompress|str_rot13|hex2bin|convert_uudecode)\s*\([^;]{0,250}(eval|create_function)\s*\(/ nocase
        $backward = /(eval|create_function)\s*\([^;]{0,250}(base64_decode|gzinflate|gzuncompress|str_rot13|hex2bin|convert_uudecode)\s*\(/ nocase
    condition:
        any of them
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
        // /e debe ser modificador al final del patrón, no parte de "</em>".
        $a = /preg_replace\s*\(\s*["'][^"'\n]*\/e[a-z]*["']/ nocase
    condition:
        $a
}

rule A360_PHP_Superglobal_Include
{
    meta:
        description = "include/require of HTTP request input"
        severity = "critical"
        remediation = "surgical"
        family = "webshell"
    strings:
        $a = /(include|require)(_once)?\s*\(?\s*\$_(POST|GET|REQUEST|COOKIE)/ nocase
    condition:
        $a
}

rule A360_PHP_Encoded_Shell_Request
{
    meta:
        description = "OS command execution over an encoded HTTP request value"
        severity = "critical"
        remediation = "surgical"
        family = "webshell"
    strings:
        $a = /(system|shell_exec|passthru|popen|proc_open|exec)\s*\(\s*(base64_decode|gzinflate|gzuncompress|str_rot13|hex2bin)\s*\(\s*\$_(POST|GET|REQUEST|COOKIE)/ nocase
    condition:
        $a
}

rule A360_PHP_Create_Function_Request
{
    meta:
        description = "create_function fed with HTTP request input"
        severity = "critical"
        remediation = "surgical"
        family = "webshell"
    strings:
        $a = /create_function\s*\([^;]{0,200}\$_(POST|GET|REQUEST|COOKIE)/ nocase
    condition:
        $a
}

rule A360_PHP_Remote_Include
{
    meta:
        description = "include/require from a remote HTTP(S) URL"
        severity = "high"
        remediation = "review"
        family = "backdoor"
    strings:
        $a = /(include|require)(_once)?\s*\(?\s*["']https?:\/\// nocase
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

rule A360_PHP_Cloaking_Redirect
{
    meta:
        description = "External redirect conditioned on client identity (cloaking)"
        severity = "high"
        remediation = "review"
        family = "redirector"
    strings:
        // Cloaking: decide según IP, país o user-agent del visitante...
        $client = /_SERVER\s*\[\s*['"](REMOTE_ADDR|HTTP_USER_AGENT|HTTP_REFERER|HTTP_X_FORWARDED_FOR|HTTP_CF_IPCOUNTRY|HTTP_CF_CONNECTING_IP)['"]\s*\]/ nocase
        // ...y manda a otro dominio.
        $location = /header\s*\(\s*['"]\s*Location\s*:\s*https?:\/\// nocase
    condition:
        $client and $location
}

rule A360_PHP_Static_Command_Execution
{
    meta:
        description = "OS command execution with a hardcoded shell command"
        severity = "high"
        remediation = "review"
        family = "webshell"
    strings:
        // Comandos típicos de reconocimiento/exfiltración en una webshell.
        // Se exige el nombre completo del comando: exec('git ...') no dispara.
        $cmd = /(system|shell_exec|passthru|popen|proc_open|exec)\s*\(\s*['"](id|whoami|uname|wget|curl|chmod|chown|rm|cat|nc|bash|sh|powershell)(\s|['"])/ nocase
    condition:
        $cmd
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
        // La magia de imagen debe estar al inicio y PHP después: un .php normal
        // que menciona "GIF89a" en su código no es un webshell camuflado.
        ($php or $php_short) and not ($php at 0) and not ($php_short at 0)
        and (($gif at 0) or ($jpeg at 0) or ($png at 0))
}
