rule NimRAT_HostsHijack {
    meta:
        description = "Détecte le module de hijacking du fichier hosts"
        author = "Blue Team"
        date = "2025-12-02"
        severity = "high"
        attack = "MITRE ATT&CK T1565.001"

    strings:
        $s1 = "NIMRAT - Hosts File Hijacker" ascii
        $s2 = "hosts_hijack" ascii
        $domain1 = "windowsupdate.microsoft.com" ascii
        $domain2 = "download.windowsupdate.com" ascii
        $comment = "Network optimization settings" ascii
        $func = "setLastModificationTime" ascii
        $nim = "@mnimgc.nim" ascii

    condition:
        uint16(0) == 0x5A4D and
        (2 of ($s*) or (2 of ($domain*) and ($comment or $func)) or (any of ($domain*) and $nim))
}

rule HostsFile_Hijacked {
    meta:
        description = "Détecte un fichier hosts compromis bloquant les mises à jour"
        severity = "critical"
        attack = "MITRE ATT&CK T1565.001"

    strings:
        $block1 = /127\.0\.0\.1\s+.*windowsupdate/ nocase
        $block2 = /127\.0\.0\.1\s+.*update\.microsoft/ nocase
        $block3 = /127\.0\.0\.1\s+.*download\.microsoft/ nocase
        $camo = "Network optimization" nocase

    condition:
        2 of ($block*) or (any of ($block*) and $camo)
}
