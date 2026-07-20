rule VSSAdminDeletion {
    meta:
        description = "Detects Volume Shadow Copy deletion via vssadmin"
        severity = "critical"
        mitre_technique = "T1490"
    strings:
        $cmd1 = "vssadmin" nocase
        $cmd2 = "delete" nocase
        $cmd3 = "shadows" nocase
    condition:
        all of them
}

rule WMICShadowCopyDelete {
    meta:
        description = "Detects shadow copy deletion via WMIC"
        severity = "critical"
        mitre_technique = "T1490"
    strings:
        $wmic = "wmic" nocase
        $sc = "shadowcopy" nocase
        $del = "delete" nocase
    condition:
        all of them
}

rule RansomwareExtension {
    meta:
        description = "Detects files with known ransomware extensions"
        severity = "high"
    strings:
        $ext1 = ".encrypted"
        $ext2 = ".locked"
        $ext3 = ".crypto"
        $ext4 = ".wncry"
        $ext5 = ".ryuk"
        $ext6 = ".phobos"
        $ext7 = ".wana"
        $ext8 = ".petya"
        $ext9 = ".cryptolocker"
    condition:
        any of them
}

rule MassEncryption {
    meta:
        description = "Detects rapid creation of encrypted files (possible ransomware)"
        severity = "high"
    strings:
        $enc = /\.(encrypted|locked|crypto|ryuk|wncry)$/ nocase
    condition:
        #enc > 5
}
