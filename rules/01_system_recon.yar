rule NimRAT_SystemRecon {
    meta:
        description = "Détecte le module de reconnaissance système NimRAT"
        author = "Blue Team"
        date = "2025-12-02"
        severity = "medium"
        attack = "MITRE ATT&CK T1082"

    strings:
        $s1 = "NIMRAT - System Reconnaissance" ascii
        $s2 = "SYSTEM RECONNAISSANCE REPORT" ascii
        $s3 = "recon_report.txt" ascii
        $cmd1 = "ipconfig /all" ascii
        $cmd2 = "tasklist /NH" ascii
        $nim = "@mnimgc.nim" ascii

    condition:
        uint16(0) == 0x5A4D and (2 of ($s*) or (2 of ($cmd*) and $nim))
}

rule NimRAT_ReconOutput {
    meta:
        description = "Détecte le fichier de rapport de reconnaissance"
        severity = "high"

    strings:
        $h = "SYSTEM RECONNAISSANCE REPORT" ascii
        $s1 = "[+] System Information" ascii
        $s2 = "[+] Network Configuration" ascii

    condition:
        $h and any of ($s*)
}
