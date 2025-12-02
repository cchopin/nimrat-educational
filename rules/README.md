# Règles YARA - NimRAT

Ce répertoire contient toutes les règles YARA pour détecter les modules NimRAT.

## Fichiers

- `01_system_recon.yar` - Détection module reconnaissance système
- `02_hosts_hijack.yar` - Détection hijacking fichier hosts
- `03_registry_persist.yar` - Détection persistence registre
- `04_anti_vm.yar` - Détection anti-VM
- `05_simple_beacon.yar` - Détection beacon C2
- `06_dll_inject.yar` - Détection injection DLL
- `all_rules.yar` - Toutes les règles (inclusions)

## Utilisation

### Scanner un fichier

```bash
yara 01_system_recon.yar fichier_suspect.exe
```

### Scanner un répertoire

```bash
yara -r 01_system_recon.yar C:\Users\Public\
```

### Utiliser toutes les règles

```bash
yara -r all_rules.yar C:\
```

### Afficher les détails

```bash
yara -s all_rules.yar fichier_suspect.exe
```

### Sauvegarder les résultats

```bash
yara -r all_rules.yar C:\ > scan_results.txt
```

## Script PowerShell d'automatisation

```powershell
# Créer: scan_nimrat.ps1
$rulesPath = ".\rules\all_rules.yar"
$scanPath = "C:\"
$outputFile = "nimrat_scan_$(Get-Date -Format 'yyyyMMdd_HHmmss').txt"

Write-Host "[*] Scanning with YARA..." -ForegroundColor Cyan
yara -r $rulesPath $scanPath | Out-File $outputFile

if ((Get-Content $outputFile).Length -gt 0) {
    Write-Host "[!] THREATS DETECTED!" -ForegroundColor Red
    Get-Content $outputFile
} else {
    Write-Host "[+] No threats found" -ForegroundColor Green
}
```

**Exécution** :

```powershell
.\scan_nimrat.ps1
```

## Installation YARA

### Windows

Télécharger depuis : https://github.com/VirusTotal/yara/releases

Ou avec Chocolatey :
```powershell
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

## Niveaux de sévérité

- **medium** : Reconnaissance, anti-VM
- **high** : Persistence, hosts hijack
- **critical** : C2 beacon, DLL injection

## Documentation

Voir `docs/README.md` pour la documentation complète de chaque module.
