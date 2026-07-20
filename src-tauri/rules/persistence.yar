rule RegistryRunKey {
    meta:
        description = "Detects modification of Run registry keys (persistence)"
        severity = "high"
        mitre_technique = "T1547.001"
    strings:
        $r1 = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run" nocase
        $r2 = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce" nocase
    condition:
        any of them
}

rule ScheduledTask {
    meta:
        description = "Detects scheduled task creation (persistence)"
        severity = "high"
        mitre_technique = "T1053.005"
    strings:
        $sch = "schtasks" nocase
        $cre = "/create" nocase
        $tn = "/tn" nocase
        $tr = "/tr" nocase
    condition:
        all of them
}

rule StartupFolder {
    meta:
        description = "Detects writes to startup folders (persistence)"
        severity = "medium"
        mitre_technique = "T1547.001"
    strings:
        $sf1 = "\\Startup\\" nocase
        $sf2 = "\\Microsoft\\Windows\\Start Menu\\Programs\\Startup" nocase
    condition:
        any of them
}

rule ServiceInstall {
    meta:
        description = "Detects new service installation (persistence)"
        severity = "high"
        mitre_technique = "T1543.003"
    strings:
        $sc = "sc.exe" nocase
        $cre = "create" nocase
        $bin = "binpath" nocase
    condition:
        all of them
}
