# Module 2 : Hosts File Hijacker

## Vue d'ensemble

**Fichier**: `src/02_persistence/hosts_hijack.nim`
**Difficulté**: Intermédiaire
**MITRE ATT&CK**: T1565.001 (Stored Data Manipulation)

### Description

Modifie le fichier `hosts` pour bloquer l'accès aux sites de mise à jour Windows et antivirus en les redirigeant vers `127.0.0.1`.

**Techniques** :
- Modification du fichier hosts
- Camouflage avec commentaires
- Anti-forensics (modification timestamp)

---

## Utilisation

```bash
nim c -d:release src/02_persistence/hosts_hijack.nim
.\hosts_hijack.exe
```

**Options** :
1. Hijack hosts file
2. Restore hosts file
3. Display hosts file

---

## Indicateurs de Compromission (IOCs)

**Fichiers** :
- `C:\Windows\System32\drivers\etc\hosts` (modifié)
- `C:\Windows\System32\drivers\etc\hosts.backup`

**Contenu suspect dans hosts** :
```
127.0.0.1  windowsupdate.microsoft.com
127.0.0.1  update.microsoft.com
127.0.0.1  download.windowsupdate.com
```

**Commentaires de camouflage** :
```
# Network optimization settings
# Enhanced DNS resolution
```

---

## Détection YARA

**Fichier** : `rules/02_hosts_hijack.yar`

```yara
rule NimRAT_HostsHijack {
    meta:
        description = "Détecte hosts_hijack.exe"
        severity = "high"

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
        description = "Détecte un fichier hosts compromis"
        severity = "critical"

    strings:
        $block1 = /127\.0\.0\.1\s+.*windowsupdate/ nocase
        $block2 = /127\.0\.0\.1\s+.*update\.microsoft/ nocase
        $block3 = /127\.0\.0\.1\s+.*download\.microsoft/ nocase
        $camo = "Network optimization" nocase

    condition:
        2 of ($block*) or (any of ($block*) and $camo)
}
```

### Utilisation

```bash
# Scanner le binaire
yara rules/02_hosts_hijack.yar C:\

# Vérifier le fichier hosts
yara rules/02_hosts_hijack.yar C:\Windows\System32\drivers\etc\hosts
```

### Script de vérification

```powershell
# Vérifier l'intégrité du fichier hosts
$hostsPath = "$env:SystemRoot\System32\drivers\etc\hosts"
$content = Get-Content $hostsPath

$suspicious = $content | Where-Object {
    $_ -match "127\.0\.0\.1.*windowsupdate" -or
    $_ -match "127\.0\.0\.1.*update\.microsoft"
}

if ($suspicious) {
    Write-Host "[!] HOSTS FILE COMPROMIS !" -ForegroundColor Red
    $suspicious | ForEach-Object { Write-Host "    $_" -ForegroundColor Yellow }

    # Scanner avec YARA
    yara rules\02_hosts_hijack.yar $hostsPath
} else {
    Write-Host "[+] Hosts file OK" -ForegroundColor Green
}
```

---

## Contre-mesures

### Protection du fichier hosts

```powershell
# Lecture seule
$hostsPath = "$env:SystemRoot\System32\drivers\etc\hosts"
Set-ItemProperty -Path $hostsPath -Name IsReadOnly -Value $true

# Permissions strictes
$acl = Get-Acl $hostsPath
$rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
    "BUILTIN\Users", "Write,Delete", "Deny"
)
$acl.AddAccessRule($rule)
Set-Acl -Path $hostsPath -AclObject $acl
```

### GPO

```
Computer Configuration > Windows Settings > Security Settings > File System
Add: C:\Windows\System32\drivers\etc\hosts
Permissions:
  SYSTEM: Full Control
  Administrators: Read
  Users: Read (deny Write)
```

### Baseline et monitoring

```powershell
# Créer une baseline
$hostsPath = "$env:SystemRoot\System32\drivers\etc\hosts"
$hash = (Get-FileHash $hostsPath -Algorithm SHA256).Hash
$hash | Out-File "$env:ProgramData\hosts_baseline_hash.txt"

# Vérification périodique
$currentHash = (Get-FileHash $hostsPath -Algorithm SHA256).Hash
$baselineHash = Get-Content "$env:ProgramData\hosts_baseline_hash.txt"

if ($currentHash -ne $baselineHash) {
    Write-Host "[!] Hosts file modifié !" -ForegroundColor Red
}
```

---

**Référence** : [MITRE ATT&CK T1565.001](https://attack.mitre.org/techniques/T1565/001/)
