/*
 * NimRAT - Toutes les règles YARA
 * Usage: yara -r rules/all_rules.yar C:\
 */

include "01_system_recon.yar"
include "02_hosts_hijack.yar"
include "03_registry_persist.yar"
include "04_anti_vm.yar"
include "05_simple_beacon.yar"
include "06_dll_inject.yar"
