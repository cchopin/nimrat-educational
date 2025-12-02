# Module 6 : DLL Injection

## Vue d'ensemble

**Fichier**: `src/05_injection/dll_inject.nim`
**Difficulté**: Expert
**MITRE ATT&CK**: T1055.001 (Process Injection - DLL)

### Description

Injection de DLL dans un processus légitime (explorer.exe, svchost.exe) pour:
- Échapper à la détection
- Élever les privilèges
- Contourner les pare-feu applicatifs

**Technique** :
```
1. Énumérer les processus (CreateToolhelp32Snapshot)
2. Ouvrir le processus cible (OpenProcess)
3. Allouer de la mémoire (VirtualAllocEx)
4. Écrire le chemin DLL (WriteProcessMemory)
5. Créer un thread distant (CreateRemoteThread avec LoadLibrary)
```

---

## Utilisation

**Note** : Nécessite droits administrateur et `nimble install winim`

```bash
nim c -d:release src/05_injection/dll_inject.nim
.\dll_inject.exe
```

Le programme demande :
- Nom du processus cible (ex: notepad.exe)
- Chemin de la DLL à injecter

---

## Indicateurs de Compromission (IOCs)

**APIs utilisées (séquence d'injection)** :
```
CreateToolhelp32Snapshot →
Process32First/Next →
OpenProcess (PROCESS_ALL_ACCESS) →
VirtualAllocEx →
WriteProcessMemory →
CreateRemoteThread (LoadLibraryA)
```

**Comportement** :
- Handles vers processus critiques (explorer.exe, svchost.exe)
- Allocation mémoire dans processus distant
- Thread non légitime créé
- DLL chargée depuis emplacement suspect (`\Temp\`, `\AppData\`)

---

## Détection YARA

**Fichier** : `rules/06_dll_inject.yar`

```yara
rule NimRAT_DLL_Injection {
    meta:
        description = "Détecte dll_inject.exe"
        severity = "critical"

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
```

### Utilisation

```bash
# Scanner le système
yara -r rules/06_dll_inject.yar C:\

# Scanner un processus spécifique (nécessite extraction)
# Dumper la mémoire avec Process Hacker puis scanner
yara rules/06_dll_inject.yar memory_dump.dmp
```

### Script de détection

```powershell
# Vérifier les DLL chargées depuis emplacements suspects
$processes = Get-Process

foreach ($proc in $processes) {
    try {
        $modules = $proc.Modules | Where-Object {
            $_.FileName -match "\\Temp\\|\\AppData\\Local\\Temp\\|\\Public\\"
        }

        if ($modules) {
            Write-Host "[!] DLL SUSPECTE dans $($proc.Name):" -ForegroundColor Red
            foreach ($module in $modules) {
                Write-Host "    $($module.FileName)" -ForegroundColor Yellow

                # Scanner avec YARA
                yara rules\06_dll_inject.yar $module.FileName
            }
        }
    } catch {
        # Accès refusé
        continue
    }
}
```

---

## Contre-mesures

### Windows Defender - ASR

```powershell
# Attack Surface Reduction - Bloquer les injections
Add-MpPreference -AttackSurfaceReductionRules_Ids `
    "75668C1F-73B5-4CF0-BB93-3ECF5CB7CC84" `
    -AttackSurfaceReductionRules_Actions Enabled
```

### Exploit Protection

```powershell
# Activer DEP (Data Execution Prevention)
Set-ProcessMitigation -System -Enable DEP

# Activer ASLR
Set-ProcessMitigation -System -Enable ForceRelocateImages
```

### AppLocker - Bloquer DLL depuis Temp

**GPO** :
```
Computer Configuration > Windows Settings > Security Settings >
Application Control Policies > AppLocker > DLL Rules

Nouvelle règle :
- Type : Chemin
- Action : Bloquer
- Chemin : C:\Users\*\AppData\Local\Temp\*.dll
- Utilisateurs : Tous
```

### Permissions fichiers

```powershell
# Bloquer l'exécution de DLL depuis Temp
$tempPath = "$env:LOCALAPPDATA\Temp"
$acl = Get-Acl $tempPath
$rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
    "Users", "ExecuteFile", "Deny"
)
$acl.SetAccessRule($rule)
Set-Acl -Path $tempPath -AclObject $acl
```

---

## Analyse avec Process Hacker

1. Télécharger [Process Hacker](https://processhacker.sourceforge.io/)
2. Exécuter en tant qu'administrateur
3. Trouver le processus suspect (ex: explorer.exe)
4. Double-cliquer → Onglet "Modules"
5. Chercher les DLL chargées depuis emplacements inhabituels
6. Clic-droit sur DLL → "Unload" pour décharger

---

**Référence** : [MITRE ATT&CK T1055.001](https://attack.mitre.org/techniques/T1055/001/)

**⚠️ AVERTISSEMENT CRITIQUE** : L'injection DLL est une technique offensive avancée. Usage autorisé uniquement en environnement de test isolé avec autorisation explicite.
