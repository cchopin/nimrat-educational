# ============================================================================
# MODULE 1 : SYSTEM RECONNAISSANCE
# ============================================================================
# Description : Collecte d'informations sur le système cible
# Difficulté  : ⭐ Débutant
# Prérequis   : Aucun droit admin nécessaire
# IOCs        : C:\Users\Public\recon.txt, commandes système
# ============================================================================

import os, osproc, strutils, times

# ----------------------------------------------------------------------------
# FONCTION : Collecter les informations de base
# ----------------------------------------------------------------------------
proc gatherBasicInfo(): string =
  ## Collecte hostname, username, OS, date/heure
  
  result = "=" .repeat(60) & "\n"
  result &= "      SYSTEM RECONNAISSANCE REPORT\n"
  result &= "=" .repeat(60) & "\n"
  result &= "Generated: " & $now() & "\n"
  result &= "=" .repeat(60) & "\n\n"
  
  # Hostname
  result &= "[+] System Information\n"
  result &= "    Hostname    : " & execProcess("hostname").strip() & "\n"
  result &= "    Username    : " & getEnv("USERNAME") & "\n"
  result &= "    Computer    : " & getEnv("COMPUTERNAME") & "\n"
  result &= "    OS (Nim)    : " & hostOS & "\n"
  
  # OS détaillé (Windows uniquement)
  when defined(windows):
    try:
      let osInfo = execProcess("wmic os get Caption,Version /value")
      for line in osInfo.splitLines():
        if "Caption" in line or "Version" in line:
          result &= "    " & line.strip() & "\n"
    except:
      discard
  
  result &= "\n"

# ----------------------------------------------------------------------------
# FONCTION : Collecter les informations réseau
# ----------------------------------------------------------------------------
proc gatherNetworkInfo(): string =
  ## Collecte adresses IP, passerelles, DNS
  
  result = "[+] Network Configuration\n"
  
  when defined(windows):
    try:
      let ipconfig = execProcess("ipconfig /all")
      
      # Parser les lignes importantes
      for line in ipconfig.splitLines():
        let cleanLine = line.strip()
        
        # Adresses IPv4
        if "IPv4" in line or "Adresse IPv4" in line:
          result &= "    IP Address  : " & cleanLine.split(":")[^1].strip() & "\n"
        
        # Passerelles
        elif "Gateway" in line or "Passerelle" in line:
          if ":" in line:
            let gateway = cleanLine.split(":")[^1].strip()
            if gateway.len > 0 and gateway != "":
              result &= "    Gateway     : " & gateway & "\n"
        
        # Serveurs DNS
        elif "DNS Servers" in line or "Serveurs DNS" in line:
          if ":" in line:
            result &= "    DNS Server  : " & cleanLine.split(":")[^1].strip() & "\n"
    except:
      result &= "    [Error gathering network info]\n"
  
  result &= "\n"

# ----------------------------------------------------------------------------
# FONCTION : Collecter les processus en cours
# ----------------------------------------------------------------------------
proc gatherProcessInfo(): string =
  ## Liste les processus actifs (top 20)
  
  result = "[+] Running Processes (Top 20)\n"
  
  when defined(windows):
    try:
      let tasklist = execProcess("tasklist /NH")  # No Header
      var count = 0
      
      for line in tasklist.splitLines():
        if count < 20 and line.strip().len > 0:
          # Parser le nom du processus
          let parts = line.split()
          if parts.len > 0:
            result &= "    " & parts[0] & "\n"
            count += 1
    except:
      result &= "    [Error gathering process info]\n"
  
  result &= "\n"

# ----------------------------------------------------------------------------
# FONCTION : Collecter les logiciels installés
# ----------------------------------------------------------------------------
proc gatherInstalledApps(): string =
  ## Liste un échantillon d'applications installées
  
  result = "[+] Installed Applications (Sample)\n"
  
  when defined(windows):
    try:
      # Via registre Windows
      let regQuery = execProcess(
        "reg query HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall /s | findstr DisplayName"
      )
      
      var count = 0
      for line in regQuery.splitLines():
        if "DisplayName" in line and "REG_SZ" in line and count < 15:
          # Extraire le nom de l'application
          let parts = line.split("REG_SZ")
          if parts.len > 1:
            let appName = parts[1].strip()
            if appName.len > 0 and appName.len < 80:
              result &= "    - " & appName & "\n"
              count += 1
    except:
      result &= "    [Error gathering installed apps]\n"
  
  result &= "\n"

# ----------------------------------------------------------------------------
# FONCTION : Détecter si on est admin
# ----------------------------------------------------------------------------
proc isAdmin(): bool =
  ## Vérifie si le programme a des droits administrateur
  
  when defined(windows):
    try:
      # Tenter d'écrire dans System32
      let testFile = r"C:\Windows\System32\test_admin_check.tmp"
      writeFile(testFile, "test")
      removeFile(testFile)
      return true
    except:
      return false
  else:
    return getuid() == 0

# ----------------------------------------------------------------------------
# FONCTION : Collecter les privilèges
# ----------------------------------------------------------------------------
proc gatherPrivileges(): string =
  ## Indique le niveau de privilèges actuel
  
  result = "[+] Current Privileges\n"
  
  if isAdmin():
    result &= "    Status      : ✓ ADMINISTRATOR\n"
    result &= "    Capabilities: Full system access\n"
  else:
    result &= "    Status      : ✗ Standard User\n"
    result &= "    Capabilities: Limited access\n"
  
  result &= "\n"

# ----------------------------------------------------------------------------
# FONCTION : Sauvegarder le rapport
# ----------------------------------------------------------------------------
proc saveReport(content: string, path: string): bool =
  ## Sauvegarde le rapport dans un fichier
  
  try:
    writeFile(path, content)
    return true
  except Exception as e:
    echo "[-] Failed to save report: ", e.msg
    return false

# ============================================================================
# MAIN : Point d'entrée du programme
# ============================================================================
when isMainModule:
  # Banner
  echo "\n" & "=" .repeat(60)
  echo "  NIMRAT - System Reconnaissance Module"
  echo "  Educational purposes only - v1.0"
  echo "=" .repeat(60) & "\n"
  
  # Collecter toutes les informations
  var fullReport = ""
  
  echo "[*] Gathering basic system information..."
  fullReport &= gatherBasicInfo()
  
  echo "[*] Gathering privilege information..."
  fullReport &= gatherPrivileges()
  
  echo "[*] Gathering network information..."
  fullReport &= gatherNetworkInfo()
  
  echo "[*] Gathering running processes..."
  fullReport &= gatherProcessInfo()
  
  echo "[*] Gathering installed applications..."
  fullReport &= gatherInstalledApps()
  
  # Timestamp de fin
  fullReport &= "=" .repeat(60) & "\n"
  fullReport &= "Report completed at: " & $now() & "\n"
  fullReport &= "=" .repeat(60) & "\n"
  
  # Afficher le rapport complet
  echo "\n" & fullReport
  
  # Sauvegarder dans un fichier
  echo "[*] Saving report..."
  let reportPath = r"C:\Users\Public\recon_report.txt"
  
  if saveReport(fullReport, reportPath):
    echo "[+] Report saved successfully to:"
    echo "    ", reportPath
  else:
    echo "[-] Failed to save report"
  
  echo "\n[+] Reconnaissance complete!"
  echo "[*] Press Enter to exit..."
  discard readLine(stdin)
