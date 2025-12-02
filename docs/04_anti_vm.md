# Module 4 : Anti-VM Detection

## Vue d'ensemble

**Fichier**: `src/03_evasion/anti_vm.nim`
**Difficulté**: Intermédiaire
**MITRE ATT&CK**: T1497 (Virtualization/Sandbox Evasion)

### Description

Détecte si le malware s'exécute dans une machine virtuelle ou sandbox pour éviter l'analyse. Utilise 5 techniques de détection.

**Techniques** :
1. WMIC - Vérification modèle matériel
2. Registre - Clés VMware/VirtualBox
3. Fichiers - Drivers VM
4. Processus - vmtoolsd.exe, VBoxService.exe
5. MAC Address - Préfixes 00-0C-29, 08-00-27

---

## Utilisation

```bash
nim c -d:release src/03_evasion/anti_vm.nim
.\anti_vm.exe
```

Le programme effectue 5 checks et affiche un rapport avec niveau de confiance.

---

## Indicateurs de Compromission (IOCs)

**Commandes exécutées** :
```
wmic computersystem get model
tasklist
getmac
reg query "HKLM\...\VBoxGuest"
reg query "HKLM\...\VMware Tools"
```

**Fichiers recherchés** :
```
C:\Windows\System32\drivers\vmmouse.sys
C:\Windows\System32\drivers\VBoxGuest.sys
C:\Program Files\VMware\VMware Tools\
```

**Processus recherchés** :
- vmtoolsd.exe, vmwaretray.exe (VMware)
- VBoxService.exe, VBoxTray.exe (VirtualBox)
- qemu-ga.exe (QEMU)

**Préfixes MAC détectés** :
- 00-05-69, 00-0C-29, 00-1C-14, 00-50-56 (VMware)
- 08-00-27 (VirtualBox)
- 52-54-00 (QEMU/KVM)

---

## Détection YARA

**Fichier** : `rules/04_anti_vm.yar`

```yara
rule NimRAT_AntiVM {
    meta:
        description = "Détecte anti_vm.exe"
        severity = "medium"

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
```

### Utilisation

```bash
# Scanner
yara -r rules/04_anti_vm.yar C:\
```

### Script de détection comportementale

```powershell
# Détecter les séquences de commandes anti-VM
$commands = @("wmic.*model", "reg.*VBox", "reg.*VMware", "getmac")

# Simuler monitoring des commandes récentes
# (nécessite activation de Command Line Logging)

$detected = 0
foreach ($cmd in $commands) {
    # Vérifier si commande exécutée récemment
    # (exemple simplifié)
    $detected++
}

if ($detected -ge 3) {
    Write-Host "[!] COMPORTEMENT ANTI-VM DÉTECTÉ !" -ForegroundColor Red
}
```

---

## Contre-mesures

### Camoufler la VM (pour analyse malware)

```powershell
# Supprimer les drivers VM
Remove-Item "C:\Windows\System32\drivers\vmmouse.sys" -Force -ErrorAction SilentlyContinue
Remove-Item "C:\Windows\System32\drivers\VBoxGuest.sys" -Force -ErrorAction SilentlyContinue

# Arrêter les services VM
Stop-Service "VMTools" -ErrorAction SilentlyContinue
Stop-Service "VBoxService" -ErrorAction SilentlyContinue

# Nettoyer le registre
Remove-Item "HKLM:\SOFTWARE\VMware, Inc." -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item "HKLM:\SYSTEM\CurrentControlSet\Services\VBoxGuest" -Force -ErrorAction SilentlyContinue
```

**Note** : Pour un camouflage complet :
- Modifier le MAC de la carte réseau dans les paramètres VM
- Utiliser des outils comme Pafish Checker pour tester
- Configurer un BIOS/DMI réaliste dans les paramètres VM

### Honeypots

```powershell
# Créer des fichiers honeypot
$honeyFiles = @(
    "C:\Program Files\VMware\VMware Tools\fake.dll",
    "C:\Windows\System32\drivers\VBoxGuest.sys"
)

foreach ($file in $honeyFiles) {
    $null | Out-File -FilePath $file -Force

    # Alert si accédé
    # (nécessite auditing activé)
}
```

---

**Référence** : [MITRE ATT&CK T1497](https://attack.mitre.org/techniques/T1497/)
