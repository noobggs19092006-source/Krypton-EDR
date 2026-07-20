rule MimikatzDetect {
    meta:
        description = "Detects Mimikatz credential dumping tool"
        severity = "critical"
        mitre_technique = "T1003.001"
    strings:
        $s1 = "mimikatz" nocase
        $s2 = "sekurlsa" nocase
        $s3 = "logonpasswords" nocase
        $s4 = "wdigest" nocase
    condition:
        any of them
}

rule LSASSAccess {
    meta:
        description = "Detects processes opening LSASS.exe (credential theft)"
        severity = "critical"
        mitre_technique = "T1003.001"
    strings:
        $proc = "lsass.exe" nocase
        $open = "OpenProcess" nocase
        $read = "ReadProcessMemory" nocase
    condition:
        all of them
}

rule KeyloggerDetect {
    meta:
        description = "Detects keylogging API patterns"
        severity = "high"
        mitre_technique = "T1056.001"
    strings:
        $hook = "SetWindowsHookEx" nocase
        $key = "WH_KEYBOARD" nocase
        $ll = "WH_KEYBOARD_LL" nocase
        $get = "GetAsyncKeyState" nocase
    condition:
        2 of them
}
