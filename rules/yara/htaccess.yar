/*
 * Antivirus360 - .htaccess and web server config injections
 */

rule A360_Htaccess_Php_Injection
{
    meta:
        description = "PHP execution forced or auto_prepend in .htaccess"
        severity = "high"
        remediation = "surgical"
        family = "htaccess"
    strings:
        $prepend = /auto_(prepend|append)_file/ nocase
        $addtype = /AddType\s+application\/x-httpd-php/ nocase
        $handler = /AddHandler\s+application\/x-httpd-php/ nocase
        $sethandler = /SetHandler\s+application\/x-httpd-php/ nocase
    condition:
        any of them
}

rule A360_Htaccess_External_Redirect
{
    meta:
        description = "Conditional redirect to an external host"
        severity = "medium"
        remediation = "review"
        family = "htaccess"
    strings:
        $rule = /RewriteRule\s+.*https?:\/\// nocase
        $cond = /RewriteCond\s+%\{HTTP_REFERER\}/ nocase
    condition:
        $rule and $cond
}

rule A360_Htaccess_SEO_Cloaking
{
    meta:
        description = "Search-engine crawler conditional external redirect (SEO cloaking)"
        severity = "high"
        remediation = "surgical"
        family = "htaccess_cloaking"
    strings:
        $ua = /RewriteCond\s+%\{HTTP_USER_AGENT\}[^\n]*(googlebot|bingbot|yandex|baiduspider|slurp)/ nocase
        $rule = /RewriteRule\s+[^\n]*https?:\/\// nocase
    condition:
        $ua and $rule
}

rule A360_Htaccess_PhpValue_Prepend
{
    meta:
        description = "Explicit php_value auto_prepend_file directive in .htaccess"
        severity = "high"
        remediation = "surgical"
        family = "htaccess"
    strings:
        $a = /php_value\s+auto_(prepend|append)_file\s+/ nocase
    condition:
        $a
}

