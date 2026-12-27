
# FrozenOpus: libsignal calls Java by name from native code, otr4j and Bouncy Castle look classes up
# by name, and the emulator runs its protocol checks against the crypto classes in the signed APK.
-dontobfuscate
-keep class org.signal.libsignal.** { *; }
-keep class org.bouncycastle.** { *; }
-keep class net.java.otr4j.** { *; }
-keep class org.smssecure.smssecure.crypto.** { *; }
-keep class kotlin.** { *; }
-dontwarn org.bouncycastle.**
-dontwarn net.java.otr4j.**
-dontwarn javax.naming.**
