rule CoinMinerProcess {
    meta:
        description = "Detects known cryptocurrency miner process names"
        severity = "high"
        mitre_technique = "T1496"
    strings:
        $p1 = "xmrig.exe" nocase
        $p2 = "minerd.exe" nocase
        $p3 = "ccminer.exe" nocase
        $p4 = "ethminer.exe" nocase
        $p5 = "claymore.exe" nocase
        $p6 = "sgminer.exe" nocase
        $p7 = "cpuminer.exe" nocase
        $p8 = "nicehash.exe" nocase
        $p9 = "nheqminer.exe" nocase
    condition:
        any of them
}

rule CoinMinerPool {
    meta:
        description = "Detects connections to known mining pools"
        severity = "high"
        mitre_technique = "T1496"
    strings:
        $pool1 = "pool.minexmr.com" nocase
        $pool2 = "xmrpool.eu" nocase
        $pool3 = "supportxmr.com" nocase
        $pool4 = "ethash.pool" nocase
        $pool5 = "ethermine.org" nocase
        $pool6 = /pool\d+\.minexmr\.com/ nocase
    condition:
        any of them
}
