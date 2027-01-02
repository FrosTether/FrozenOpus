#!/bin/bash
# FOT2 session vectors. Run after crypto-jvm.sh. Give frost-qore's fot2-peer example to also talk to it live.
set -euo pipefail
cd "$(dirname "$0")/.."
cp='build/classes:build/test:build/bcprov-jdk15to18-1.80.jar'
javac -cp "$cp" -d build/test crypto-test/Fot2Vectors.java
java -Xmx256m -cp "$cp" org.smssecure.smssecure.crypto.Fot2Vectors "$@"
