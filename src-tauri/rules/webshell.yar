rule PHPWebShell {
    meta:
        description = "Detects common PHP web shell patterns"
        severity = "critical"
        mitre_technique = "T1505.003"
    strings:
        $cmd = "system(" nocase
        $exec = "exec(" nocase
        $shell = "shell_exec(" nocase
        $pass = "passthru(" nocase
        $eval = "eval(" nocase
        $assert = "assert(" nocase
    condition:
        2 of ($cmd, $exec, $shell, $pass) or ($eval or $assert)
}

rule ASPWebShell {
    meta:
        description = "Detects ASP web shell patterns"
        severity = "critical"
    strings:
        $run = "WScript.Shell" nocase
        $run2 = "Shell.Application" nocase
        $cmd = "cmd.exe" nocase
        $eval = "Eval(" nocase
        $exe = "Execute(" nocase
    condition:
        2 of them
}

rule JSPWebShell {
    meta:
        description = "Detects JSP web shell patterns"
        severity = "critical"
    strings:
        $run = "Runtime.getRuntime().exec" nocase
        $proc = "ProcessBuilder" nocase
        $cmd = "cmd.exe" nocase
    condition:
        any of them
}
