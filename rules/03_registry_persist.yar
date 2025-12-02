rule NimRAT_RegistryPersistence {
    meta:
        description = "Détecte le module de persistence par registre"
        author = "Blue Team"
        date = "2025-12-02"
        severity = "high"
        attack = "MITRE ATT&CK T1547.001"

    strings:
        $s1 = "NIMRAT - Registry Persistence" ascii
        $s2 = "SystemData\\svchost.exe" ascii
        $s3 = "WindowsUpdate" ascii
        $s4 = "SystemUpdate" ascii
        $s5 = "attrib +h +s" ascii
        $func1 = "addHKCUPersistence" ascii
        $func2 = "addHKLMPersistence" ascii
        $nim = "@mnimgc.nim" ascii

    condition:
        uint16(0) == 0x5A4D and
        (2 of ($s*) or (any of ($func*) and $nim) or (3 of ($s*)))
}
