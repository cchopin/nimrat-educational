#!/bin/bash
# Script de compilation individuelle

set -e

MODULE=$1
FILENAME=$2

if [ -z "$MODULE" ] || [ -z "$FILENAME" ]; then
    echo "❌ Usage: ./build.sh <module> <filename>"
    echo ""
    echo "Examples:"
    echo "  ./build.sh 01_basics system_recon"
    echo "  ./build.sh 02_persistence registry_persist"
    echo "  ./build.sh 03_evasion anti_vm"
    exit 1
fi

SOURCE="src/${MODULE}/${FILENAME}.nim"
OUTPUT="builds/${FILENAME}.exe"

if [ ! -f "$SOURCE" ]; then
    echo "❌ File not found: $SOURCE"
    exit 1
fi

echo "🔨 Compiling: $SOURCE"
echo "📦 Output: $OUTPUT"
echo ""

nim c \
  -d:mingw \
  -d:release \
  -d:strip \
  --opt:size \
  --cpu:amd64 \
  --os:windows \
  --gcc.exe:x86_64-w64-mingw32-gcc \
  --gcc.linkerexe:x86_64-w64-mingw32-gcc \
  --out:"$OUTPUT" \
  "$SOURCE"

if [ -f "$OUTPUT" ]; then
    SIZE=$(ls -lh "$OUTPUT" | awk '{print $5}')
    echo ""
    echo "✅ Compilation successful!"
    echo "📊 Size: $SIZE"
    echo "🎯 Ready to test: $OUTPUT"
else
    echo "❌ Compilation failed"
    exit 1
fi
