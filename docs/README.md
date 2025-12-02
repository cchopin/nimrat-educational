# Documentation NimRAT - Formation Cybersécurité Défensive

## Vue d'ensemble

Documentation complète de chaque module du projet NimRAT éducatif, axée sur la **détection avec YARA** et les contre-mesures pratiques.

Chaque document contient :
-  Description du module
-  Utilisation (tests/formation)
-  Indicateurs de Compromission (IOCs)
-  Détection YARA (avec tutoriel)
-  Contre-mesures (GPO, permissions)

---

## Modules disponibles

### 1. Reconnaissance

| Module | Documentation | Difficulté | MITRE ATT&CK |
|--------|---------------|------------|--------------|
| System Recon | [01_system_recon.md](01_system_recon.md) | Débutant | T1082 |

Collecte d'informations système, réseau, processus et applications.

**IOCs** : `C:\Users\Public\recon_report.txt`, commandes `wmic`, `ipconfig`, `tasklist`

---

### 2. Persistence

| Module | Documentation | Difficulté | MITRE ATT&CK |
|--------|---------------|------------|--------------|
| Hosts Hijack | [02_hosts_hijack.md](02_hosts_hijack.md) | Intermédiaire | T1565.001 |
| Registry Persist | [03_registry_persist.md](03_registry_persist.md) | Intermédiaire | T1547.001 |

**Hosts Hijack** : Modification du fichier hosts pour bloquer les mises à jour
- IOCs : `hosts.backup`, entrées `127.0.0.1 windowsupdate.microsoft.com`

**Registry Persist** : Clés Run pour démarrage automatique
- IOCs : `HKCU\...\Run\WindowsUpdate`, fichier caché `C:\ProgramData\...\svchost.exe`

---

### 3. Evasion

| Module | Documentation | Difficulté | MITRE ATT&CK |
|--------|---------------|------------|--------------|
| Anti-VM | [04_anti_vm.md](04_anti_vm.md) | Intermédiaire | T1497 |

Détection de VMs et sandboxes (5 techniques : WMIC, Registre, Fichiers, Processus, MAC)

**IOCs** : Séquence de commandes `wmic model`, `reg query VBox`, `getmac`

---

### 4. Command & Control

| Module | Documentation | Difficulté | MITRE ATT&CK |
|--------|---------------|------------|--------------|
| Simple Beacon | [05_simple_beacon.md](05_simple_beacon.md) | Avancé | T1071.001 |

Communication périodique avec serveur C2 Flask

**IOCs** : Trafic HTTP POST vers port 8080 (/beacon, /result), intervalle 10s

---

### 5. Injection

| Module | Documentation | Difficulté | MITRE ATT&CK |
|--------|---------------|------------|--------------|
| DLL Injection | [06_dll_inject.md](06_dll_inject.md) | Expert | T1055.001 |

Injection de DLL dans processus légitime

**IOCs** : APIs `CreateRemoteThread`, `VirtualAllocEx`, DLL chargées depuis `\Temp\`

---

## Installation de YARA

### Windows

```powershell
# Télécharger depuis GitHub
# https://github.com/VirusTotal/yara/releases

# Ou avec Chocolatey
choco install yara
```

### Linux

```bash
sudo apt-get install yara
```

### macOS

```bash
brew install yara
```

---

## Utilisation de YARA

### Scanner un fichier

```bash
yara rules/module.yar fichier_suspect.exe
```

### Scanner un répertoire (récursif)

```bash
yara -r rules/module.yar C:\Users\
```

### Afficher les chaînes détectées

```bash
yara -s rules/module.yar fichier_suspect.exe
```

### Scanner tout le système (Windows)

```bash
yara -r rules/module.yar C:\
```

### Sauvegarder les résultats

```bash
yara -r rules/module.yar C:\ > scan_results.txt
```

### Script PowerShell d'automatisation

```powershell
# scan_all.ps1
$rulesDir = "C:\rules"
$scanPath = "C:\"
$outputDir = "C:\scans"

Get-ChildItem $rulesDir -Filter "*.yar" | ForEach-Object {
    $ruleName = $_.BaseName
    $outputFile = "$outputDir\scan_$ruleName_$(Get-Date -Format 'yyyyMMdd_HHmmss').txt"

    Write-Host "[*] Scanning with $ruleName..." -ForegroundColor Cyan
    yara -r $_.FullName $scanPath | Out-File $outputFile

    if ((Get-Content $outputFile).Length -gt 0) {
        Write-Host "[!] THREATS DETECTED!" -ForegroundColor Red
    } else {
        Write-Host "[+] Clean" -ForegroundColor Green
    }
}
```

---

## Organisation des règles YARA

Créer un répertoire `rules/` avec :

```
rules/
├── 01_system_recon.yar
├── 02_hosts_hijack.yar
├── 03_registry_persist.yar
├── 04_anti_vm.yar
├── 05_simple_beacon.yar
├── 06_dll_inject.yar
└── all_rules.yar (include de toutes les règles)
```

**Fichier all_rules.yar** :

```yara
include "01_system_recon.yar"
include "02_hosts_hijack.yar"
include "03_registry_persist.yar"
include "04_anti_vm.yar"
include "05_simple_beacon.yar"
include "06_dll_inject.yar"
```

**Utilisation** :

```bash
yara -r rules/all_rules.yar C:\
```

---

## Contre-mesures principales

### AppLocker (GPO)

Bloquer l'exécution dans :
- `C:\Users\Public\`
- `C:\Users\*\AppData\Local\Temp\`
- `C:\ProgramData\`

```
GPO > Application Control Policies > AppLocker > Executable Rules
Action: Deny
Paths: Ci-dessus
```

### Permissions fichiers

```powershell
# Bloquer exécution dans Public
$acl = Get-Acl "C:\Users\Public"
$rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
    "Users", "ExecuteFile", "Deny"
)
$acl.SetAccessRule($rule)
Set-Acl "C:\Users\Public" $acl
```

### Windows Defender - ASR

```powershell
# Bloquer les injections
Add-MpPreference -AttackSurfaceReductionRules_Ids `
    "75668C1F-73B5-4CF0-BB93-3ECF5CB7CC84" `
    -AttackSurfaceReductionRules_Actions Enabled
```

### Firewall

```powershell
# Bloquer port C2
New-NetFirewallRule -DisplayName "Block C2 8080" `
    -Direction Outbound -LocalPort 8080 -Protocol TCP -Action Block
```

---

## Environnement de lab

```
VM Windows 10/11 (isolée)
├─ Nim compiler installé
├─ YARA installé
├─ Python 3 (pour serveur C2)
└─ Process Hacker (analyse processus)

VM Ubuntu (serveur C2)
└─ Flask installé
```

---

## Matrice MITRE ATT&CK

| Technique | ID | Module |
|-----------|----|----|
| System Information Discovery | T1082 | system_recon |
| Stored Data Manipulation | T1565.001 | hosts_hijack |
| Registry Run Keys | T1547.001 | registry_persist |
| Virtualization/Sandbox Evasion | T1497 | anti_vm |
| Application Layer Protocol | T1071.001 | simple_beacon |
| DLL Injection | T1055.001 | dll_inject |

---

## Ressources

### YARA

- [Documentation officielle](https://yara.readthedocs.io/)
- [GitHub YARA](https://github.com/VirusTotal/yara)
- [YARA Rules Repository](https://github.com/Yara-Rules/rules)

### MITRE ATT&CK

- [Framework MITRE ATT&CK](https://attack.mitre.org/)
- [Navigator ATT&CK](https://mitre-attack.github.io/attack-navigator/)

### Outils gratuits

- **YARA** : Scanner de malware
- **Process Hacker** : Analyse de processus
- **Wireshark** : Capture réseau
- **Python** : Serveur C2

---

## Exercices pratiques

1. **Lab 1** : Compiler les modules et les scanner avec YARA
2. **Lab 2** : Créer vos propres règles YARA personnalisées
3. **Lab 3** : Tester les contre-mesures (AppLocker, permissions)
4. **Lab 4** : Déployer le beacon C2 et analyser le trafic
5. **Lab 5** : Analyser une injection DLL avec Process Hacker

---

## Disclaimer

⚠️ **AVERTISSEMENT LÉGAL**

Ce projet est destiné **UNIQUEMENT** à :
- Formation en cybersécurité défensive
- Recherche en sécurité informatique
- Pentesting autorisé
- Environnements de test isolés

**L'utilisation malveillante est ILLÉGALE.**

Les auteurs déclinent toute responsabilité en cas d'usage abusif.
