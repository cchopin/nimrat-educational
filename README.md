# NimRAT - Educational Malware Framework

⚠️ **DISCLAIMER LÉGAL**: Ce projet est **strictement éducatif**. 
Il est destiné à l'apprentissage de la cybersécurité offensive et défensive.
**L'utilisation malveillante est ILLÉGALE et contraire à l'éthique.**

## Objectif Pédagogique

Comprendre comment fonctionnent les malwares pour mieux les détecter et s'en protéger.

## Structure Progressive

### Module 1 : Basics (Reconnaissance) ⭐
- `system_recon.nim` - Collecte d'informations système
- **Concepts**: Exécution commandes, variables env, fichiers
- **Difficulté**: Débutant
- **Droits**: Aucun admin requis

### Module 2 : Persistence ⭐⭐
- `registry_persist.nim` - Persistence via registre
- `hosts_hijack.nim` - Modification fichier hosts
- `watchdog.nim` - Surveillance et réparation
- **Concepts**: Registre Windows, fichiers système, boucles
- **Difficulté**: Intermédiaire
- **Droits**: Administrateur requis

### Module 3 : Evasion ⭐⭐⭐
- `anti_vm.nim` - Détection machines virtuelles
- `anti_debug.nim` - Détection débogueurs
- **Concepts**: Détection environnement, techniques anti-analyse
- **Difficulté**: Intermédiaire
- **Droits**: Aucun admin requis

### Module 4 : Network (C2) ⭐⭐⭐⭐
- `simple_beacon.nim` - Communication basique
- `reverse_shell.nim` - Shell interactif distant
- `c2_server.py` - Serveur de contrôle Python
- **Concepts**: Sockets, HTTP, C2, chiffrement
- **Difficulté**: Avancé
- **Droits**: Variable selon actions

### Module 5 : Injection ⭐⭐⭐⭐⭐
- `dll_inject.nim` - Injection DLL
- `shellcode_inject.nim` - Injection shellcode
- **Concepts**: Manipulation processus, mémoire, WinAPI
- **Difficulté**: Expert
- **Droits**: Administrateur requis

## Installation

### Prérequis Mac (développement)

```bash
# Nim
brew install nim

# MinGW (cross-compilation Windows)
brew install mingw-w64

# Vérifier
nim --version
x86_64-w64-mingw32-gcc --version
```

### Prérequis Windows (test)

- VM Windows 11 (UTM/VirtualBox)
- Droits Administrateur pour modules 2,5
- Network isolé (NAT)

## Quick Start

### 1. Compilation

```bash
# Compiler un module spécifique
./build.sh 01_basics system_recon

# Compiler tous les modules d'un coup
./build_all.sh

# Les .exe sont dans builds/
```

### 2. Transfert vers Windows

```bash
# Lancer serveur web
python3 -m http.server 8000

# Dans Windows VM:
# http://192.168.64.1:8000/builds/system_recon.exe
```

### 3. Test en VM

```powershell
# Télécharger
curl http://192.168.64.1:8000/builds/system_recon.exe -OutFile recon.exe

# Exécuter
.\recon.exe

# Modules nécessitant admin:
# Clic droit → "Run as administrator"
```

## Documentation

Documentation détaillée pour chaque module :

- [Module 1 - Reconnaissance](docs/01_basics.md)
- [Module 2 - Persistence](docs/02_persistence.md)
- [Module 3 - Evasion](docs/03_evasion.md)
- [Module 4 - Network C2](docs/04_network.md)
- [Module 5 - Injection](docs/05_injection.md)

## Parcours d'Apprentissage

### Semaine 1 : Fondamentaux
- ✅ Lire docs Module 1
- ✅ Compiler `system_recon.nim`
- ✅ Tester en VM
- ✅ Comprendre collecte d'infos

### Semaine 2 : Persistence
- ✅ Module 2 complet
- ✅ Analyser avec Process Monitor
- ✅ Écrire règles YARA basiques
- ✅ Restaurer snapshot VM

### Semaine 3 : Évasion
- ✅ Module 3 : Anti-VM/Debug
- ✅ Tester dans différents environnements
- ✅ Bypass techniques

### Semaine 4 : Réseau
- ✅ Module 4 : C2 beacon
- ✅ Setup serveur Python
- ✅ Communication chiffrée

### Semaine 5 : Avancé
- ✅ Module 5 : Injection
- ✅ Process hollowing
- ✅ Forensics analysis

## Sécurité et Éthique

### ✅ Utilisations LÉGITIMES

- ✓ VM personnelle (environnement contrôlé)
- ✓ Recherche en sécurité
- ✓ Red team autorisé
- ✓ Formation professionnelle
- ✓ Certification (OSCP, etc.)

### ❌ Utilisations INTERDITES

- ✗ Systèmes sans autorisation écrite
- ✗ Réseaux d'entreprise non autorisés
- ✗ Distribution malveillante
- ✗ Toute activité illégale

**Conséquences légales**: Prison, amendes, casier judiciaire

## Aspect Défensif

Chaque module inclut :

- 🔍 **Détection**: Comment repérer cette technique
- 📜 **Règles YARA**: Signatures de détection
- 📊 **Logs Windows**: Event IDs à surveiller
- 🚨 **IOCs**: Indicateurs de compromission
- 💊 **Mitigation**: Comment se protéger

## Lab Setup Recommandé

```
Mac (Host)
├─ Nim + MinGW
├─ VSCode
└─ Python3

    ↓ (Réseau NAT isolé)

Windows 11 VM (UTM)
├─ Pas d'antivirus (pour tests)
├─ Snapshot "Clean"
├─ Outils: Process Monitor, Wireshark
└─ Restaurer après chaque test
```

## Statistiques Projet

- **Modules**: 5
- **Fichiers sources**: 10+
- **Documentation**: 5+ guides
- **Lignes de code**: ~2000
- **Niveau**: Débutant → Expert

## Ressources Externes

### Apprentissage
- [OffensiveNim GitHub](https://github.com/byt3bl33d3r/OffensiveNim)
- [Malware Unicorn](https://malwareunicorn.org/)
- [Nim Language Docs](https://nim-lang.org/docs)

### Défense
- [MITRE ATT&CK](https://attack.mitre.org/)
- [YARA Rules](https://github.com/Yara-Rules/rules)
- [Sysmon Config](https://github.com/SwiftOnSecurity/sysmon-config)

## Contribution

Ce projet est éducatif. Contributions bienvenues pour :
- Améliorer documentation
- Ajouter techniques de détection
- Corriger bugs
- Ajouter modules éducatifs

## License

MIT License - **Usage éducatif uniquement**

## Avertissement Final

**Ce code peut être détecté comme malveillant par les antivirus.**

C'est NORMAL et INTENTIONNEL - c'est l'objectif pédagogique.

**Ne compilez et n'exécutez QUE dans des environnements de test isolés.**

---

**"With great power comes great responsibility"** 🕷️

*Projet créé à des fins éducatives - Apprenez à attaquer pour mieux défendre*

---

## Modules Avancés Ajoutés

### Module 5 : DLL & Shellcode Injection ⭐⭐⭐⭐⭐

**Fichiers**:
- `src/05_injection/dll_inject.nim` - Injecteur DLL
- `src/05_injection/malware_dll.nim` - DLL malveillante
- `src/05_injection/shellcode_inject.nim` - Injection shellcode

**Compilation DLL**:
```bash
nim c --app:lib -d:release -d:mingw --os:windows \
  --gcc.exe:x86_64-w64-mingw32-gcc \
  --gcc.linkerexe:x86_64-w64-mingw32-gcc \
  -o:builds/malware.dll \
  src/05_injection/malware_dll.nim
```

**Technique**: MITRE T1055.001, T1055.002

---

### Module 6 : UAC Bypass ⭐⭐⭐⭐

**Fichier**: `src/06_privesc/uac_bypass.nim`

Bypass UAC via fodhelper.exe (Windows 10)

**Technique**: MITRE T1548.002

---

## Note Importante

Les modules 5 et 6 nécessitent la bibliothèque **winim**.

Installation:
```bash
nimble install winim
```

