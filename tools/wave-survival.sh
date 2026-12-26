#!/bin/bash
# Measures what a Wave still carries after AAC and Opus recompression.
# Run after crypto-jvm.sh. Needs ffmpeg with libopus.
set -euo pipefail
cd "$(dirname "$0")/.."
cp='build/classes:build/test:build/bcprov-jdk15to18-1.80.jar'
javac -cp "$cp" -d build/test crypto-test/WaveSurvival.java
java -Xmx512m -cp "$cp" org.smssecure.smssecure.crypto.WaveSurvival
