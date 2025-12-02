# Module 1 : System Reconnaissance

## 🎯 Objectif

Apprendre à collecter des informations sur un système cible sans éveiller les soupçons.

## 📖 Concepts Expliqués

### Exécution de commandes système

```nim
execProcess("hostname")
```

Lance une commande comme dans CMD et capture la sortie.

### Variables d'environnement

```nim
getEnv("USERNAME")
```

Récupère des informations système sans commandes.

### Manipulation de fichiers

```nim
writeFile(path, content)
```

Sauvegarde des données collectées.

## 🔨 Compilation

```bash
./build.sh 01_basics system_recon
```

## 🧪 Test

```powershell
# Dans Windows VM
.\system_recon.exe

# Voir le rapport
notepad C:\Users\Public\recon_report.txt
```

## 🛡️ Détection

**IOCs:**
- Fichier: `C:\Users\Public\recon_report.txt`
- Commandes: `hostname`, `ipconfig`, `tasklist`

**Event IDs Windows:**
- 4688 : Process Creation
- 4663 : File Access

**Règle YARA:**

```yara
rule Nim_Recon {
    strings:
        $s1 = "SYSTEM RECONNAISSANCE" ascii
        $s2 = "recon_report.txt" ascii
    condition:
        uint16(0) == 0x5A4D and 2 of them
}
```

## ➡️ Prochaine Étape

Module 2 : Persistence
