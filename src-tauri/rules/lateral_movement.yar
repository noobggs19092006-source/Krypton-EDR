rule PSExec {
    meta:
        description = "Detects PsExec execution (lateral movement)"
        severity = "high"
        mitre_technique = "T1021.002"
    strings:
        $psexec = "psexec" nocase
        $accept = "-accepteula" nocase
        $remote = "\\\\" nocase
    condition:
        all of them
}

rule WinRMUsage {
    meta:
        description = "Detects WinRM usage (lateral movement)"
        severity = "medium"
        mitre_technique = "T1021.006"
    strings:
        $wr = "winrm" nocase
        $cmd = "invoke-command" nocase
    condition:
        all of them
}

rule RDPConnection {
    meta:
        description = "Detects outgoing RDP connections"
        severity = "medium"
        mitre_technique = "T1021.001"
    strings:
        $rdp = "mstsc.exe" nocase
        $addr = "/v:" nocase
        $admin = "/admin" nocase
    condition:
        all of them
}

rule SMBEnumeration {
    meta:
        description = "Detects SMB share enumeration"
        severity = "medium"
        mitre_technique = "T1135"
    strings:
        $net = "net.exe" nocase
        $view = "view" nocase
        $share = "\\\\" nocase
    condition:
        all of them
}
