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
