# Module 3 : Registry Persistence

## Vue d'ensemble

**Fichier**: `src/02_persistence/registry_persist.nim`
**Difficulté**: Intermédiaire
**MITRE ATT&CK**: T1547.001 (Registry Run Keys)

### Description

Établit une persistence en ajoutant des clés de registre dans `Run` keys. Le malware se copie vers un emplacement caché et s'exécute au démarrage.

**Techniques** :
- Copie vers `C:\ProgramData\Microsoft\Windows\SystemData\svchost.exe`
- Noms trompeurs ("WindowsUpdate", "SystemUpdate")
- Attributs cachés (+h +s)
- Double persistence (HKCU + HKLM)

---

## Utilisation

```bash
nim c -d:release src/02_persistence/registry_persist.nim
.\registry_persist.exe
```

**Options** :
1. Install persistence
2. Uninstall persistence
3. Check if installed

---

## Indicateurs de Compromission (IOCs)

**Fichiers** :
- `C:\ProgramData\Microsoft\Windows\SystemData\svchost.exe`
- Attributs : Caché (+h) et Système (+s)

**Clés de registre** :
```
HKCU\Software\Microsoft\Windows\CurrentVersion\Run\WindowsUpdate
HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\SystemUpdate
```

**Noms trompeurs** :
- WindowsUpdate
- SystemUpdate
- SecurityUpdate
- MicrosoftEdgeUpdate

---

## Détection YARA

**Fichier** : `rules/03_registry_persist.yar`

```yara
rule NimRAT_RegistryPersistence {
    meta:
        description = "Détecte registry_persist.exe"
        severity = "high"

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
```

### Utilisation

```bash
# Scanner le système
yara -r rules/03_registry_persist.yar C:\

# Scanner un emplacement spécifique
yara rules/03_registry_persist.yar C:\ProgramData\Microsoft\Windows\SystemData\
```

### Script de détection

```powershell
# Vérifier les Run keys suspectes
$runKeys = @(
    "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run",
    "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"
)

$suspiciousNames = @("WindowsUpdate", "SystemUpdate", "SecurityUpdate",
                     "MicrosoftEdgeUpdate", "ChromeUpdate")

foreach ($key in $runKeys) {
    $values = Get-ItemProperty -Path $key -ErrorAction SilentlyContinue

    foreach ($name in $suspiciousNames) {
        if ($values.PSObject.Properties.Name -contains $name) {
            Write-Host "[!] PERSISTENCE DÉTECTÉE : $key\$name" -ForegroundColor Red
            Write-Host "    Valeur: $($values.$name)" -ForegroundColor Yellow

            # Scanner avec YARA
            yara rules\03_registry_persist.yar $($values.$name)
        }
    }
}

# Vérifier le fichier suspect
$suspPath = "C:\ProgramData\Microsoft\Windows\SystemData\svchost.exe"
if (Test-Path $suspPath) {
    Write-Host "[!] FICHIER MALVEILLANT TROUVÉ : $suspPath" -ForegroundColor Red
    yara rules\03_registry_persist.yar $suspPath
}
```

---

## Contre-mesures

### Bloquer les modifications des Run keys

```powershell
# Permissions en lecture seule pour utilisateurs
$regPath = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"
$acl = Get-Acl $regPath
$rule = New-Object System.Security.AccessControl.RegistryAccessRule(
    "BUILTIN\Users", "SetValue", "Deny"
)
$acl.AddAccessRule($rule)
Set-Acl -Path $regPath -AclObject $acl
```

### GPO - Bloquer AppLocker

```
Computer Configuration > Windows Settings > Security Settings >
Application Control Policies > AppLocker > Executable Rules

Bloquer :
- C:\ProgramData\**\*.exe (sauf chemins approuvés)
```

### Surveillance automatique

```powershell
# Surveiller les modifications de Run keys
$watcher = @{
    Path = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
}

# Créer un script planifié pour vérifier régulièrement
$action = {
    $values = Get-ItemProperty "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
    # Comparer avec baseline et alerter si différent
}
```

---

**Référence** : [MITRE ATT&CK T1547.001](https://attack.mitre.org/techniques/T1547/001/)
