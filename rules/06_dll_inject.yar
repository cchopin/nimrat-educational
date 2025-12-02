rule NimRAT_DLL_Injection {
    meta:
        description = "Détecte le module d'injection DLL de NimRAT"
        author = "Blue Team"
        date = "2025-12-02"
        severity = "critical"
        attack = "MITRE ATT&CK T1055.001"

    strings:
        $s1 = "NIMRAT - DLL Injection" ascii
        $s2 = "dll_inject" ascii

        $api1 = "CreateToolhelp32Snapshot" ascii
        $api2 = "OpenProcess" ascii
        $api3 = "VirtualAllocEx" ascii
        $api4 = "WriteProcessMemory" ascii
        $api5 = "CreateRemoteThread" ascii
        $api6 = "LoadLibraryA" ascii

        $func1 = "findProcessPID" ascii
        $func2 = "injectDLL" ascii
        $nim = "@mnimgc.nim" ascii

    condition:
        uint16(0) == 0x5A4D and
        (any of ($s*) or (5 of ($api*)) or (any of ($func*) and $nim))
}

rule Generic_DLL_Injection {
    meta:
        description = "Détection générique d'injection DLL"
        author = "Blue Team"
        severity = "high"

    strings:
        $api1 = "OpenProcess" ascii wide
        $api2 = "VirtualAllocEx" ascii wide
        $api3 = "WriteProcessMemory" ascii wide
        $api4 = "CreateRemoteThread" ascii wide
        $api5 = "LoadLibrary" ascii wide

    condition:
        uint16(0) == 0x5A4D and all of ($api*)
}
