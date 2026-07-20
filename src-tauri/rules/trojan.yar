rule ProcessInjection {
    meta:
        description = "Detects classic process injection API calls"
        severity = "critical"
        mitre_technique = "T1055"
    strings:
        $cr = "CreateRemoteThread" nocase
        $wp = "WriteProcessMemory" nocase
        $va = "VirtualAllocEx" nocase
        $np = "NtCreateThreadEx" nocase
    condition:
        2 of them
}

rule TrojanBehavior {
    meta:
        description = "Detects common trojan behaviors"
        severity = "high"
    strings:
        $keylog = "SetWindowsHookEx" nocase
        $clip = "GetClipboardData" nocase
        $persist = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run" nocase
        $hide = "kernel32.dll" nocase
    condition:
        2 of them
}
