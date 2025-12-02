rule NimRAT_C2Beacon {
    meta:
        description = "Détecte le module beacon C2 de NimRAT"
        author = "Blue Team"
        date = "2025-12-02"
        severity = "critical"
        attack = "MITRE ATT&CK T1071.001"

    strings:
        $s1 = "NIMRAT - C2 Beacon Module" ascii
        $s2 = "/beacon" ascii
        $s3 = "/result" ascii
        $json1 = "agent_id" ascii
        $json2 = "hostname" ascii
        $json3 = "timestamp" ascii
        $func1 = "sendBeacon" ascii
        $func2 = "executeCommand" ascii
        $func3 = "gatherSystemInfo" ascii
        $nim = "@mnimgc.nim" ascii

    condition:
        uint16(0) == 0x5A4D and
        (any of ($s*) or (all of ($json*) and any of ($func*)) or (3 of ($func*) and $nim))
}
