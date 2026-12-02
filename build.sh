#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

MONTOYA_VERSION="2023.12.1"
LIB="lib/montoya-api-${MONTOYA_VERSION}.jar"
URL="https://repo1.maven.org/maven2/net/portswigger/burp/extensions/montoya-api/${MONTOYA_VERSION}/montoya-api-${MONTOYA_VERSION}.jar"

mkdir -p lib build/classes

if [ ! -f "$LIB" ]; then
  echo "Downloading Montoya API ${MONTOYA_VERSION}..."
  curl -fsSL "$URL" -o "$LIB"
fi

echo "Compiling..."
javac --release 17 -cp "$LIB" -d build/classes src/main/java/ScopeHighlighter.java

echo "Packaging jar..."
jar cf scope-highlighter.jar -C build/classes .

echo "Done: $(pwd)/scope-highlighter.jar"
