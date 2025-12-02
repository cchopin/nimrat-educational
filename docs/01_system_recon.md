# Module 1 : System Reconnaissance

## Vue d'ensemble

**Fichier**: `src/01_basics/system_recon.nim`
**Difficulté**: Débutant
**MITRE ATT&CK**: T1082 (System Information Discovery)

### Description

Module de collecte d'informations système : hostname, utilisateur, OS, réseau, processus et applications installées.

---

## Utilisation

```bash
# Compilation
nim c -d:release src/01_basics/system_recon.nim

# Exécution
.\system_recon.exe
```

**Sortie** : `C:\Users\Public\recon_report.txt`

---

## Indicateurs de Compromission (IOCs)

**Fichiers** :
- `C:\Users\Public\recon_report.txt`

**Commandes exécutées** :
```
hostname, ipconfig /all, tasklist, wmic os get, reg query HKLM\...\Uninstall
```

---

## Détection YARA

### Installation YARA

```bash
# Windows : https://github.com/VirusTotal/yara/releases
# Linux : sudo apt-get install yara
# macOS : brew install yara
```

### Règle de détection

**Fichier** : `rules/01_system_recon.yar`

```yara
rule NimRAT_SystemRecon {
    meta:
        description = "Détecte system_recon.exe"
        author = "Blue Team"
        severity = "medium"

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
        description = "Détecte le fichier de rapport"

    strings:
        $h = "SYSTEM RECONNAISSANCE REPORT" ascii
        $s1 = "[+] System Information" ascii
        $s2 = "[+] Network Configuration" ascii

    condition:
        $h and any of ($s*)
}
```

### Utilisation

```bash
# Scanner un fichier
yara rules/01_system_recon.yar system_recon.exe

# Scanner un répertoire
yara -r rules/01_system_recon.yar C:\Users\Public\

# Avec détails
yara -s rules/01_system_recon.yar system_recon.exe
```

### Script d'automatisation

```powershell
# Scan automatique
yara -r C:\rules\01_system_recon.yar C:\ | Tee-Object scan.txt

if ((Get-Content scan.txt).Length -gt 0) {
    Write-Host "[!] MENACE DÉTECTÉE !" -ForegroundColor Red
} else {
    Write-Host "[+] Aucune menace" -ForegroundColor Green
}
```

---

## Contre-mesures

### Bloquer l'exécution (AppLocker GPO)

```
GPO > Application Control Policies > AppLocker > Executable Rules
Action: Deny
Path: C:\Users\Public\*
Users: Everyone
```

### Protéger le répertoire Public

```powershell
$acl = Get-Acl "C:\Users\Public"
$rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
    "Users", "ExecuteFile", "Deny"
)
$acl.SetAccessRule($rule)
Set-Acl "C:\Users\Public" $acl
```

---

**Référence** : [MITRE ATT&CK T1082](https://attack.mitre.org/techniques/T1082/)
