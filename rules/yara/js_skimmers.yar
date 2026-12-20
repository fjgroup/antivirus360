/*
 * Antivirus360 - JavaScript skimmers / injected scripts
 */

rule A360_JS_Packer_Eval
{
    meta:
        description = "Dean Edwards style packed JavaScript"
        severity = "high"
        remediation = "review"
        family = "js_packer"
    strings:
        $a = "eval(function(p,a,c,k,e,"
        $b = "eval(function(p, a, c, k, e,"
    condition:
        any of them
}

rule A360_JS_Atob_Eval
{
    meta:
        description = "eval of a base64 string"
        severity = "critical"
        remediation = "review"
        family = "js_skimmer"
    strings:
        $a = /eval\s*\(\s*(window\.)?atob\s*\(/ nocase
        $b = /eval\s*\(\s*unescape\s*\(/ nocase
    condition:
        any of them
}

rule A360_JS_Long_FromCharCode
{
    meta:
        description = "Long String.fromCharCode payload"
        severity = "high"
        remediation = "review"
        family = "js_obfuscation"
    strings:
        $a = /String\.fromCharCode\s*\(\s*[0-9x, ]{60,}/
    condition:
        $a
}

rule A360_JS_Eval_Decode_Chain
{
    meta:
        description = "eval of decoded JavaScript string"
        severity = "critical"
        remediation = "review"
        family = "js_skimmer"
    strings:
        $a = /eval\s*\(\s*(decodeURIComponent|decodeURI|escape)\s*\(/ nocase
    condition:
        $a
}

rule A360_JS_Cloaking_Redirect
{
    meta:
        description = "User-agent conditional redirect to an external site (cloaking)"
        severity = "high"
        remediation = "review"
        family = "js_redirector"
    strings:
        $ua = /navigator\.(userAgent|platform|languages)/ nocase
        $bot = /\b(Googlebot|bingbot|YandexBot|Baiduspider|bot|crawler|spider)\b/ nocase
        // Asignación real a location (no una constante llamada DEFAULT_LOCATION).
        $loc = /\b(window\.)?location(\.href)?\s*=\s*['"]https?:\/\// nocase
    condition:
        $loc and ($ua or $bot)
}

rule A360_JS_Eval_FromCharCode
{
    meta:
        description = "eval of a String.fromCharCode payload"
        severity = "high"
        remediation = "review"
        family = "js_obfuscation"
    strings:
        $a = /eval\s*\(\s*String\.fromCharCode\s*\(/ nocase
    condition:
        $a
}

rule A360_JS_Crypto_Miner
{
    meta:
        description = "Browser cryptominer indicators"
        severity = "high"
        remediation = "review"
        family = "cryptominer"
    strings:
        $ch = "CoinHive" nocase
        $wm = "webminepool" nocase
        $cp = "crypto-loot" nocase
        $cn = "cryptonight" nocase
        $worker = "new Worker" nocase
    condition:
        any of ($ch, $wm, $cp) or ($cn and $worker)
}

rule A360_JS_Crypto_Skimmer
{
    meta:
        description = "Card skimmer indicators"
        severity = "critical"
        remediation = "review"
        family = "magecart"
    strings:
        $a = "card_number" nocase
        $b = "cc_number" nocase
        $c = "cvc" nocase
        $d = "cvv" nocase
        $e = "ccnum" nocase
        $exfil_img = /new\s+Image\s*\(\s*\)\.src\s*=/ nocase
        $exfil_net = /(navigator\.sendBeacon\s*\(|fetch\s*\(|XMLHttpRequest)/ nocase
    condition:
        ($exfil_img or $exfil_net) and any of ($a, $b, $c, $d, $e)
}

rule A360_JS_Remote_Script_Inject_Obfuscated
{
    meta:
        description = "Obfuscated dynamic external script injection"
        severity = "high"
        remediation = "review"
        family = "magecart"
    strings:
        $create = /createElement\s*\(\s*['"]script['"]\s*\)/ nocase
        $obf = /(atob\s*\(|String\.fromCharCode\s*\(|unescape\s*\()/ nocase
        $append = /(appendChild|insertBefore|head\.append)/ nocase
    condition:
        $create and $obf and $append
}

rule A360_JS_WebSocket_Keylogger_Skimmer
{
    meta:
        description = "WebSocket exfiltration paired with password or payment input listeners"
        severity = "critical"
        remediation = "review"
        family = "magecart"
    strings:
        $ws = /new\s+WebSocket\s*\(\s*['"]wss?:\/\// nocase
        $field = /(input\[type=['"]password['"]|card_number|cc_number|cvv|cvc)/ nocase
        $send = /\.send\s*\(/ nocase
    condition:
        $ws and $field and $send
}

