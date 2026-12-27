# FroZSine Messenger 35

FroZSine is an independent GPL fork of Fossify Messages. It uses its own package, signer and Wave transport.

- [Messages](https://github.com/FossifyOrg/Messages/tree/4748b160561f3960b884211854e327eeaf98aac0) supplies the SMS and MMS inbox, search, archived conversations, drafts, threads and Android integration.
- [Commons 7.1.4](https://github.com/FossifyOrg/Commons/tree/414e93e11be11317a89189b9e2949a813bf0ea8e) is built from source for the signed distribution. The fork identifies itself in setup and About. Launcher icon aliases use the Kotlin namespace. The Android SMS role, lock and package signature remain separate checks.
- [LibreSignal 3.21.3](https://github.com/LibreSignal/LibreSignal/tree/cc42f085d9b6ee65007ebe863be8c738bede79e7/src/org/thoughtcrime/securesms) informed the transport picker and explicit per-thread selection. The reference commit is the last build fix on master. Its service and dependencies are obsolete. No legacy credentials, registration, service endpoints or crypto code are used.
- FroZSine uses its existing signed Wave setup, libsignal sessions and optional OTR. One-to-one conversations show the current outgoing mode. A long press on Encrypt & send opens mode choices. Switching to plaintext requires confirmation and clears the private draft. A Wave caption alone proves nothing. Never trust a sender until the safety codes match.

Build from the pinned sources with the steps in .github/workflows/release-leet-35.yml. Source archives and patches accompany the ARM64 release. The emulator exercises an incoming text and the mode picker without transmitting carrier messages.
