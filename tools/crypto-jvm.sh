#!/bin/bash
# JVM vectors for staged Frost crypto. Does not build the APK.
# Bouncy Castle is pinned to bcprov-jdk15to18 1.80, the version Frozen Messenger used.
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p build/classes build/test
jar=build/bcprov-jdk15to18-1.80.jar
if [ ! -f "$jar" ]; then
  curl -fsSL -o "$jar" https://repo1.maven.org/maven2/org/bouncycastle/bcprov-jdk15to18/1.80/bcprov-jdk15to18-1.80.jar
fi
echo "380e17ed748c07487e6764e95618abb43cf0cf39bf364cd5dfaff75724e7da11  $jar" | sha256sum -c -
find frost-core/src/org/smssecure/smssecure/crypto frost-staging/src frost-core/src/org/smssecure/smssecure/lock -name '*.java' > build/sources.list
# Android-only lock classes are compiled by the app, not this JVM job.
grep -v '/lock/FrozenLock.java' build/sources.list | grep -v '/lock/FrozenGateActivity.java' | grep -v '/lock/FrozenKeystore.java' > build/jvm-sources.list
javac --release 17 -cp "$jar" -d build/classes @build/jvm-sources.list
javac --release 17 -cp "$jar:build/classes" -d build/test \
  crypto-test/src/org/smssecure/smssecure/crypto/*.java \
  crypto-test/src/org/smssecure/smssecure/lock/FrozenGateVectors.java
java -cp "$jar:build/classes:build/test" org.smssecure.smssecure.crypto.FrostCryptoVectors
java -cp "build/classes:build/test" org.smssecure.smssecure.lock.FrozenGateVectors
java -Xmx512m -cp "$jar:build/classes:build/test" org.smssecure.smssecure.crypto.IdentityBackupVectors
java -Xmx512m -cp "$jar:build/classes:build/test" org.smssecure.smssecure.crypto.WaveVectors
