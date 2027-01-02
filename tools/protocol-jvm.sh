#!/bin/bash
# Run after crypto-jvm.sh, with JDK 21.
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p build/protocol
fetch_jar() {
  local name=build/protocol/$1.jar
  if [[ ! -f $name ]]; then curl --retry 3 -fsSL -o "$name" "$2"; fi
  echo "$3  $name" | sha256sum -c -
}
central=https://repo.maven.apache.org/maven2
fetch_jar signal https://build-artifacts.signal.org/libraries/maven/org/signal/libsignal-client/0.110.0/libsignal-client-0.110.0.jar 00dfa25701212d82dae1e9f42341a856190d9316e36433124dcacedfe28854e8
fetch_jar otr24 "$central/org/jitsi/org.otr4j/0.24/org.otr4j-0.24.jar" fa2364aca426f0270dd1cc728cbcc5ed2e8ad84cd0976ea0fc5ae55e95d9ee1e
fetch_jar kotlin "$central/org/jetbrains/kotlin/kotlin-stdlib/2.3.10/kotlin-stdlib-2.3.10.jar" f61662c6d3a2f8ef5bd34362a02d877772c39f393cd394feb259dfaf7f4d8437
fetch_jar coroutines "$central/org/jetbrains/kotlinx/kotlinx-coroutines-core-jvm/1.10.2/kotlinx-coroutines-core-jvm-1.10.2.jar" 5ca175b38df331fd64155b35cd8cae1251fa9ee369709b36d42e0a288ccce3fd
cp='build/classes:build/test:build/bcprov-jdk15to18-1.80.jar:build/protocol/signal.jar:build/protocol/kotlin.jar:build/protocol/coroutines.jar:build/protocol/otr24.jar'
javac -cp "$cp" -d build/test protocol/src/org/smssecure/smssecure/crypto/*.java protocol/test/ProtocolVectors.java protocol/test/WireProfileVectors.java
java -Xmx512m -cp "$cp" org.smssecure.smssecure.crypto.ProtocolVectors
java -Xmx512m -cp "$cp" org.smssecure.smssecure.crypto.WireProfileVectors
