// Phylax payload signature pack (YARA)
// Scanned escalation-only on suspicious request/response bodies, or in flow-end/all-http modes.

rule phylax_webshell_php
{
    meta:
        description = "PHP webshell upload or code injection"
        severity = "high"
    strings:
        $open = "<?php" nocase
        $eval1 = "eval($_POST" nocase
        $eval2 = "eval($_GET" nocase
        $eval3 = "eval($_REQUEST" nocase
        $b64 = "base64_decode($_POST" nocase
        $sh = "shell_exec($_" nocase
        $sys = "system($_" nocase
        $pass = "passthru($_" nocase
        $assert = "assert($_" nocase
    condition:
        $open and any of ($eval*, $b64, $sh, $sys, $pass, $assert)
}

rule phylax_log4shell_jndi
{
    meta:
        description = "Log4Shell JNDI lookup payload"
        severity = "critical"
    strings:
        $a = "${jndi:ldap://" nocase
        $b = "${jndi:rmi://" nocase
        $c = "${jndi:dns://" nocase
        $d = "${jndi:" nocase
    condition:
        any of them
}

rule phylax_sqli_payload
{
    meta:
        description = "SQL injection payload marker"
        severity = "high"
    strings:
        $a = "union select" nocase
        $b = "information_schema" nocase
        $c = "xp_cmdshell" nocase
        $d = "benchmark(" nocase
        $e = "sleep(" nocase
        $f = "' or '1'='1" nocase
    condition:
        any of them
}

rule phylax_xxe_payload
{
    meta:
        description = "XML external entity payload"
        severity = "high"
    strings:
        $a = "<!DOCTYPE" nocase
        $b = "<!ENTITY" nocase
        $c = "SYSTEM \"file://" nocase
        $d = "SYSTEM \"php://" nocase
    condition:
        $a and any of ($b, $c, $d)
}

rule phylax_reverse_shell
{
    meta:
        description = "Reverse shell command pattern"
        severity = "high"
    strings:
        $a = "/dev/tcp/"
        $b = "nc -e "
        $c = "bash -i >&"
        $d = "mkfifo /tmp/"
        $e = "python -c 'import socket"
    condition:
        any of them
}

rule phylax_deserialization
{
    meta:
        description = "Java/PHP/Python deserialization payload marker"
        severity = "high"
    strings:
        $a = "rO0AB" nocase
        $b = "O:8:\"stdClass\":" nocase
        $c = "__reduce__"
        $d = "ysoserial"
        $e = "java.util.PriorityQueue" nocase
    condition:
        any of them
}

rule phylax_webshell_filename
{
    meta:
        description = "Multipart upload of executable web file"
        severity = "high"
    strings:
        $php = "filename=\"" nocase
        $ext1 = ".php\"" nocase
        $ext2 = ".phtml\"" nocase
        $ext3 = ".jsp\"" nocase
        $ext4 = ".aspx\"" nocase
    condition:
        $php and any of ($ext*)
}
