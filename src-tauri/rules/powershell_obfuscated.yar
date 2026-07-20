rule PowerShellEncoded {
    meta:
        description = "Detects encoded PowerShell commands"
        severity = "high"
        mitre_technique = "T1059.001"
    strings:
        $enc = "-enc" nocase
        $enc64 = "-EncodedCommand" nocase
        $b64 = /[A-Za-z0-9+]{100,}={0,2}/ 
    condition:
        ($enc or $enc64) and $b64
}

rule PowerShellDownloadCradle {
    meta:
        description = "Detects PowerShell download cradles"
        severity = "critical"
        mitre_technique = "T1105"
    strings:
        $wc = "System.Net.WebClient" nocase
        $dl = ".DownloadString(" nocase
        $iex = "IEX(" nocase
        $inv = "Invoke-Expression" nocase
    condition:
        2 of them
}

rule PowerShellReflection {
    meta:
        description = "Detects reflective code loading in PowerShell"
        severity = "high"
        mitre_technique = "T1620"
    strings:
        $refl = "Reflection.Assembly" nocase
        $load = ".Load(" nocase
        $mem = "System.Byte" nocase
    condition:
        all of them
}
