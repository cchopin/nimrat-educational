rule NimRAT_AntiVM {
    meta:
        description = "Détecte le module anti-VM de NimRAT"
        author = "Blue Team"
        date = "2025-12-02"
        severity = "medium"
        attack = "MITRE ATT&CK T1497"

    strings:
        $s1 = "NIMRAT - Anti-VM Detection" ascii
        $s2 = "VIRTUAL MACHINE DETECTED" ascii
        $s3 = "avoid analysis" ascii

        $vm1 = "VMware" ascii
        $vm2 = "VirtualBox" ascii
        $vm3 = "VBoxGuest" ascii
        $vm4 = "vmtoolsd.exe" ascii
        $vm5 = "00-0C-29" ascii
        $vm6 = "08-00-27" ascii

        $func1 = "checkWMIC" ascii
        $func2 = "checkRegistry" ascii
        $func3 = "checkProcesses" ascii
        $func4 = "checkMacAddress" ascii
        $nim = "@mnimgc.nim" ascii

    condition:
        uint16(0) == 0x5A4D and
        (any of ($s*) or (4 of ($vm*) and any of ($func*)) or (3 of ($func*) and $nim))
}
