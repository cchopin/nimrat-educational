#!/bin/bash

echo "🔨 Building all NimRAT modules..."
echo ""

MODULES=(
    "01_basics system_recon"
    "02_persistence registry_persist"
    "02_persistence hosts_hijack"
    "03_evasion anti_vm"
    "04_network simple_beacon"
    "05_injection dll_inject"
    "05_injection shellcode_inject"
    "06_privesc uac_bypass"
)

FAILED=0
SUCCESS=0

for module in "${MODULES[@]}"; do
    read -r mod file <<< "$module"
    echo "Building: $file..."
    if ./build.sh "$mod" "$file" > /dev/null 2>&1; then
        echo "  ✅ $file"
        SUCCESS=$((SUCCESS + 1))
    else
        echo "  ❌ $file FAILED"
        FAILED=$((FAILED + 1))
    fi
done

echo ""
echo "===================="
echo "Build Summary:"
echo "  ✅ Success: $SUCCESS"
echo "  ❌ Failed: $FAILED"
echo "===================="
echo ""
echo "⚠️  Note: To build malware.dll:"
echo "  nim c --app:lib -d:release -d:mingw --os:windows \\"
echo "    --gcc.exe:x86_64-w64-mingw32-gcc \\"
echo "    --gcc.linkerexe:x86_64-w64-mingw32-gcc \\"
echo "    -o:builds/malware.dll \\"
echo "    src/05_injection/malware_dll.nim"
