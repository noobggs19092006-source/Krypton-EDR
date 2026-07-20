rule C2Beacon {
    meta:
        description = "Detects potential C2 beaconing patterns"
        severity = "high"
        mitre_technique = "T1071.001"
    strings:
        $url = /https?:\/\/\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}:\d{2,5}\/[a-z0-9_]+\.(php|aspx|jsp)/ nocase
        $poll = /\/poll\?id=/ nocase
        $gate = /\/gate\.php/ nocase
    condition:
        any of them
}

rule SuspiciousDomain {
    meta:
        description = "Detects connections to suspicious TLDs and patterns"
        severity = "medium"
        mitre_technique = "T1568"
    strings:
        $dyn = /https?:\/\/[a-z0-9]+\.(xyz|top|club|gq|ml|tk|cf|ga)\// nocase
        $ip = /https?:\/\/\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\/[a-z]/ nocase
    condition:
        any of them
}

rule DNSTunneling {
    meta:
        description = "Detects potential DNS tunneling via long subdomains"
        severity = "high"
        mitre_technique = "T1572"
    strings:
        $long = /[a-z0-9]{50,}\.[a-z0-9]+\.[a-z]+/ nocase
        $base64 = /[A-Za-z0-9+]{40,}\.[a-z0-9-]+\.[a-z]+/ nocase
    condition:
        any of them
}
