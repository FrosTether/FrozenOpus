"""Brand the pinned Fossify source without changing its Kotlin namespace.

Also installs the mandatory device-credential gate, Deacon Edition colors,
and redacted notifications. The native wave screen uses the same sources
and Bouncy Castle version as the JVM vectors.
"""
from pathlib import Path
import sys
import re
import shutil
import os

root = Path(sys.argv[1])

gradle = root / "app/build.gradle.kts"
s = gradle.read_text()
old = 'applicationId = project.property("APP_ID").toString()'
assert s.count(old) == 1, "applicationId line moved"
gradle.write_text(s.replace(old, 'applicationId = "tech.finux.frozenopus"', 1))

s = gradle.read_text()
old = "dependencies {\n    implementation(libs.fossify.commons)\n"
new = (
    "dependencies {\n"
    "    implementation(\"androidx.biometric:biometric-ktx:1.4.0-alpha02\")\n"
    "    implementation(libs.fossify.commons)\n"
)
assert s.count(old) == 1, "dependencies block moved"
gradle.write_text(s.replace(old, new, 1))

for p in (root / "app/src/main/res").glob("values*/strings.xml"):
    s = p.read_text()
    s = re.sub(
        r'(<string name="app_launcher_name">)[^<]*(</string>)',
        r"\g<1>FrozenOpus\g<2>",
        s,
    )
    p.write_text(s)

strings = root / "app/src/main/res/values/strings.xml"
s = strings.read_text()
assert s.count("</resources>") == 1
strings.write_text(s.replace(
    "</resources>",
    """    <string name="frozen_gate_title">FrozenOpus is locked</string>
    <string name="frozen_gate_body">Unlock with fingerprint, face, or your device PIN. Messages stay hidden until then.</string>
    <string name="frozen_gate_enroll">This phone has no screen lock. Set a PIN, pattern, or password to use FrozenOpus.</string>
    <string name="frozen_gate_enroll_action">Set screen lock</string>
    <string name="frozen_gate_retry">Unlock</string>
    <string name="frozen_gate_failed">Unlock was not accepted.</string>
    <string name="frozen_gate_keystore">Unlock did not authorize the app key. Try again.</string>
</resources>""",
    1,
))

colors = root / "app/src/main/res/values/colors.xml"
colors.write_text("""<?xml version="1.0" encoding="utf-8"?>
<resources>
    <color name="color_primary">#FF8730</color>
    <color name="color_primary_dark">#FF6A12</color>
    <color name="color_accent">#FF8730</color>
    <color name="default_primary_color">#FF8730</color>
    <color name="default_accent_color">#FF8730</color>
    <color name="default_app_icon_color">#FF8730</color>
    <color name="default_background_color">#FF000000</color>
    <color name="default_text_color">#FFFFFFFF</color>
    <color name="theme_dark_background_color">#FF000000</color>
    <color name="theme_dark_text_color">#FFFFFFFF</color>
    <color name="default_widget_bg_color">#FF000000</color>
    <color name="default_widget_text_color">#FF8730</color>
</resources>
""")

app = root / "app/src/main/kotlin/org/fossify/messages/App.kt"
s = app.read_text()
old = "    override fun onCreate() {\n        super.onCreate()\n"
new = (
    "    override fun onCreate() {\n"
    "        super.onCreate()\n"
    "        org.smssecure.smssecure.lock.FrozenLock.install(this)\n"
)
assert s.count(old) == 1, "App.onCreate moved"
app.write_text(s.replace(old, new, 1))

manifest = root / "app/src/main/AndroidManifest.xml"
s = manifest.read_text()
old = """    <uses-permission
        android:name="android.permission.USE_BIOMETRIC"
        tools:node="remove" />"""
new = """    <uses-permission android:name="android.permission.USE_BIOMETRIC" />"""
assert s.count(old) == 1, "biometric remove-node moved"
s = s.replace(old, new, 1)
old = "    </application>"
assert s.count(old) == 1
s = s.replace(old, """        <activity
            android:name="org.smssecure.smssecure.lock.FrozenGateActivity"
            android:exported="false"
            android:launchMode="singleTop"
            android:theme="@android:style/Theme.DeviceDefault.NoActionBar" />

    </application>""", 1)
manifest.write_text(s)

helper = root / "app/src/main/kotlin/org/fossify/messages/helpers/NotificationHelper.kt"
s = helper.read_text()
old = """            when (context.config.lockScreenVisibilitySetting) {
                LOCK_SCREEN_SENDER_MESSAGE -> {
                    setLargeIcon(largeIcon)
                    setStyle(getMessagesStyle(address, body, notificationId, sender))
                }

                LOCK_SCREEN_SENDER -> {
                    setContentTitle(sender)
                    setLargeIcon(largeIcon)
                    val summaryText = context.getString(R.string.new_message)
                    setStyle(
                        NotificationCompat.BigTextStyle().setSummaryText(summaryText).bigText(body)
                    )
                }
            }"""
new = """            // FrozenOpus: notifications never carry sender, body, or reply text.
            setVisibility(NotificationCompat.VISIBILITY_SECRET)
            setContentTitle(context.getString(R.string.app_launcher_name))
            setContentText(context.getString(R.string.new_message))
            setPublicVersion(
                NotificationCompat.Builder(context, notificationChannelId)
                    .setSmallIcon(R.drawable.ic_messenger)
                    .setContentTitle(context.getString(R.string.app_launcher_name))
                    .setContentText(context.getString(R.string.new_message))
                    .build()
            )"""
assert s.count(old) == 1, "notification visibility block moved"
s = s.replace(old, new, 1)
old = """        if (replyAction != null && context.config.lockScreenVisibilitySetting == LOCK_SCREEN_SENDER_MESSAGE) {
            builder.addAction(replyAction)
        }

"""
assert s.count(old) == 1, "reply action block moved"
s = s.replace(old, "", 1)
s = s.replace("builder.setShortcutInfo(shortcut)\n", "")
old = """        val summaryText =
            String.format(context.getString(R.string.message_sending_error), recipientName)"""
new = """        val summaryText = context.getString(R.string.message_not_sent_short)"""
assert s.count(old) == 1, "send-failure text moved"
s = s.replace(old, new, 1)
helper.write_text(s)

source = Path(__file__).resolve().parent.parent / "frost-core/src"
shutil.copytree(source, root / "app/src/main/java", dirs_exist_ok=True)

# Install the native wave exchange and its pinned lightweight crypto implementation.
def change(path, old, new):
    file = root / path
    data = file.read_text()
    if data.count(old) != 1:
        raise RuntimeError(f"Expected one match in {path} for {old!r}")
    file.write_text(data.replace(old, new))

change("gradle.properties", "VERSION_CODE=27", "VERSION_CODE=39")
change("gradle.properties", "VERSION_NAME=1.10.3", "VERSION_NAME=1.10.15-leet")
change("app/build.gradle.kts", 'archivesName = "messages-$versionCode"',
       'archivesName = "FrozenOpus-$versionCode"')
change("app/build.gradle.kts", "dependencies {\n    implementation(",
       'dependencies {\n    implementation("org.bouncycastle:bcprov-jdk15to18:1.80")\n    implementation(')
shutil.copytree(source.parent / "assets", root / "app/src/main/assets", dirs_exist_ok=True)
protocol = source.parents[1] / "protocol"
shutil.copytree(protocol / "src", root / "app/src/main/java", dirs_exist_ok=True)
shutil.copytree(protocol / "notices", root / "app/src/main/assets/protocol-notices", dirs_exist_ok=True)
change("settings.gradle.kts", "        mavenLocal()", """        exclusiveContent {
            forRepository {
                maven { url = uri("https://build-artifacts.signal.org/libraries/maven/") }
            }
            filter { includeGroup("org.signal") }
        }
        mavenLocal()""")
change("app/build.gradle.kts", "    compileOptions {", """    packaging {
        resources.excludes += setOf("libsignal_jni*.dylib", "signal_jni*.dll",
            "libsignal_jni*.so", "META-INF/versions/9/OSGI-INF/MANIFEST.MF")
        jniLibs.excludes += "**/libsignal_jni_testing.so"
    }
    compileOptions {
        isCoreLibraryDesugaringEnabled = true""")
change("app/build.gradle.kts", "dependencies {\n    implementation(", """dependencies {
    coreLibraryDesugaring("com.android.tools:desugar_jdk_libs:2.1.5")
    implementation("org.signal:libsignal-client:0.110.0")
    implementation("org.signal:libsignal-android:0.110.0")
    implementation("org.jitsi:org.otr4j:0.24")
    implementation(""")
change("app/src/debug/res/values/strings.xml", ">Messages_debug<", ">FrozenOpus<")
shutil.copytree(source.parents[1] / "frost-staging/src", root / "app/src/main/java", dirs_exist_ok=True)
main = "app/src/main/"
change(main + "AndroidManifest.xml", "    </application>", """        <activity
            android:name="org.smssecure.smssecure.drop.SmsStartActivity"
            android:exported="false"
            android:theme="@android:style/Theme.Material.NoActionBar" />
        <activity
            android:name="org.smssecure.smssecure.drop.WaveActivity"
            android:exported="false"
            android:configChanges="orientation|screenSize|keyboardHidden"
            android:theme="@android:style/Theme.Material.NoActionBar" />
        <receiver
            android:name="org.smssecure.smssecure.drop.WaveQuiet"
            android:exported="false">
            <intent-filter>
                <action android:name="android.intent.action.BOOT_COMPLETED" />
                <action android:name="android.intent.action.MY_PACKAGE_REPLACED" />
                <action android:name="android.intent.action.TIME_SET" />
            </intent-filter>
        </receiver>
    </application>""")
change(main + "res/xml/provider_paths.xml", "</paths>",
       '    <cache-path name="frozen_waves" path="waves/"/>\n</paths>')
change(main + "res/values/strings.xml", "</resources>", """    <string name="frozen_wave">Secure session · Wave</string>
    <string name="frozen_sms">SMS/MMS · Unencrypted</string>
</resources>""")
change(main + "res/layout/layout_thread_send_message_holder.xml",
       'android:hint="@string/type_a_message"', 'android:hint="@string/frozen_sms"')
change(main + "res/menu/menu_thread.xml", '    <item\n        android:id="@+id/dial_number"',
       """    <item
        android:id="@+id/frozen_wave"
        android:title="@string/frozen_wave"
        android:icon="@android:drawable/ic_lock_lock"
        android:visible="false"
        app:showAsAction="ifRoom" />
    <item
        android:id="@+id/dial_number" """.rstrip())
thread = main + "kotlin/org/fossify/messages/activities/ThreadActivity.kt"
change(thread, "binding.threadToolbar.menu.apply {", """binding.threadToolbar.menu.apply {
            findItem(R.id.frozen_wave).isVisible =
                waveNumber() != null""")
change(thread, "            R.id.block_number -> blockNumber()", """            R.id.frozen_wave -> {
                showWave()
            }
            R.id.block_number -> blockNumber()""")

# Keep the original Messages inbox. No Wave identity is required to choose the SMS role.
change(main + "kotlin/org/fossify/messages/activities/SplashActivity.kt",
       "        startActivity(Intent(this, MainActivity::class.java))",
       """        if (org.smssecure.smssecure.drop.SmsStartActivity.isDefault(this)) {
            startActivity(Intent(this, MainActivity::class.java))
        } else {
            startActivity(Intent(this, org.smssecure.smssecure.drop.SmsStartActivity::class.java))
        }""")

# An isolated debug install is useful when the first preview's ephemeral signing key is gone.
if "--side-by-side" in sys.argv[2:]:
    change("app/build.gradle.kts", 'applicationIdSuffix = ".debug"', 'applicationIdSuffix = ".wave.debug"')
    change("app/build.gradle.kts", 'archivesName = "FrozenOpus-$versionCode"',
           'archivesName = "FrozenOpus-Wave-$versionCode"')
    change("app/src/debug/res/values/strings.xml", ">FrozenOpus<", ">FrozenOpus Wave<")

change(main + "res/menu/menu_main.xml", '    <item\n        android:id="@+id/show_recycle_bin"',
       """    <item
        android:id="@+id/frozen_wave"
        android:title="@string/frozen_wave"
        app:showAsAction="never" />
    <item
        android:id="@+id/show_recycle_bin" """.rstrip())
change(main + "kotlin/org/fossify/messages/activities/MainActivity.kt",
       "                R.id.show_recycle_bin -> launchRecycleBin()",
       """                R.id.frozen_wave -> startActivity(Intent(this, org.smssecure.smssecure.drop.WaveActivity::class.java))
                R.id.show_recycle_bin -> launchRecycleBin()""")

# Install the private composer and MMS bridge for one-to-one threads.
leet = Path(__file__).resolve().parent / "leet"
shutil.copyfile(leet / "WaveMms.kt", root / main / "kotlin/WaveMms.kt")
change(main + "AndroidManifest.xml", "    <queries>", """    <queries>
        <intent>
            <action android:name="android.provider.Telephony.SMS_DELIVER" />
        </intent>""")
change(main + "AndroidManifest.xml", 'android:allowBackup="true"', 'android:allowBackup="false"')
layout = main + "res/layout/activity_thread.xml"
change(layout, 'app:layout_constraintBottom_toTopOf="@id/message_holder"',
       'app:layout_constraintBottom_toTopOf="@id/frozen_start"')
anchor = '        <include\n            android:id="@+id/message_holder"'
change(layout, anchor, (leet / "composer.xml.inc").read_text() + anchor)
change(thread, "import android.annotation.SuppressLint", """import android.annotation.SuppressLint
import org.smssecure.smssecure.crypto.WaveRoute
import org.smssecure.smssecure.drop.WaveActivity
import org.smssecure.smssecure.drop.WaveTransport
import org.smssecure.smssecure.lock.FrozenGate""")
anchor = "    private fun handleItemClick(any: Any) {"
change(thread, anchor, (leet / "thread.kt.inc").read_text() + anchor)
change(thread, "            any is Message && any.isScheduled ->", """            any is Message && any.isReceivedMessage() &&
                (WaveRoute.control(any.body) || any.body == WaveRoute.MESSAGE || any.body == WaveRoute.OTR) -> showWave(any)
            any is Message && any.isScheduled ->""")
change(thread, "        setupOptionsMenu()", "        bindWaveComposer()\n        setupOptionsMenu()")
change(thread, "                binding.messageHolder.root,", "                binding.frozenBar,\n                binding.messageHolder.root,")
change(thread, "        isActivityVisible = true", """        isActivityVisible = true
        binding.root.post { if (!isDestroyed && isActivityVisible) updateWaveComposer() }""")
change(thread, "        isActivityVisible = false", """        isActivityVisible = false
        plainOverride = null""")
change(thread, "        val archiveAvailable = config.isArchiveAvailable",
       "        updateWaveComposer()\n        val archiveAvailable = config.isArchiveAvailable")
change(thread, "    private fun saveDraftMessage() {", """    private fun saveDraftMessage() {
        if (!allowPlainSend()) return""")
for signature in ["sendMessage()", "sendNormalMessage(text: String, subscriptionId: Int)",
                  "sendScheduledMessage(text: String, subscriptionId: Int)"]:
    line = "    private fun " + signature + " {"
    change(thread, line, line + "\n        if (!allowPlainSend()) { updateWaveComposer(); return }")
change(thread, "            threadSendMessage.setOnLongClickListener {",
       "            threadSendMessage.setOnLongClickListener {\n                if (!allowPlainSend()) return@setOnLongClickListener true")
# Release package is tech.finux.frozenopus, separate from historic ephemeral .debug builds.
if "--leet" in sys.argv[2:]:
    # Restrict only an explicit architecture-specific build. Keep main's
    # existing universal output by default until signed release is reviewed.
    abi = os.environ.get("FROZENOPUS_ABI", "")
    if abi:
        abis = abi.split(",")
        if not set(abis) <= {"arm64-v8a", "armeabi-v7a", "x86_64"}:
            raise RuntimeError("Unsupported explicit APK architecture")
        change("app/build.gradle.kts", "    defaultConfig {", "    defaultConfig {\n        ndk { abiFilters += listOf("
               + ", ".join(f'"{name}"' for name in abis) + ") }")
    if os.environ.get("FROZENOPUS_COMPRESS_JNI") == "1":
        # Smaller downloadable APK; Android extracts native libraries at install.
        # Does not change crypto or claim smaller installed footprint.
        change("app/build.gradle.kts", '        jniLibs.excludes += "**/libsignal_jni_testing.so"',
               '        jniLibs.excludes += "**/libsignal_jni_testing.so"\n        jniLibs.useLegacyPackaging = true')


    for strings in (root / main / "res").glob("values*/strings.xml"):
        strings.write_text(strings.read_text().replace('name="app_launcher_name">FrozenOpus<',
                                                       'name="app_launcher_name">FroZSine Messenger<')
                           .replace('FrozenOpus is locked', 'FroZSine Messenger is locked')
                           .replace('password to use FrozenOpus.', 'password to use FroZSine Messenger.'))
    # libsignal ships over 110 MB of debug symbols per architecture. Gradle strips them only when
    # it is told which installed NDK to use.
    change("app/build.gradle.kts", "    defaultConfig {", """    ndkVersion = File(System.getenv("ANDROID_NDK_HOME")
        ?: error("Set ANDROID_NDK_HOME so libsignal can be stripped")).name
    defaultConfig {""")
    rules = root / "app/proguard-rules.pro"
    rules.write_text(rules.read_text() + (leet / "keep.pro").read_text())

# Decline implicit background sends to protected peers. A plaintext exception is
# valid only in the interactive thread that the user explicitly switched to SMS.
messaging = main + "kotlin/org/fossify/messages/messaging/Messaging.kt"
change(messaging, "    messageId: Long? = null\n) {\n    val settings = getSendMessageSettings()",
       """    messageId: Long? = null,
    plainRecipient: String? = null
) {
    if (addresses.size == 1) {
        val peer = org.smssecure.smssecure.drop.WaveTransport.number(this, addresses.single())
        if (peer.isNotEmpty() && peer != plainRecipient &&
            org.smssecure.smssecure.drop.WaveTransport.protectedThread(this, peer)) {
            toast(msg = "SMS blocked. Open the secure conversation.", length = LENGTH_LONG)
            return
        }
    }
    val settings = getSendMessageSettings()""")
change(thread, "sendMessageCompat(text, addresses, subscriptionId, attachments, messageToResend)",
       "sendMessageCompat(text, addresses, subscriptionId, attachments, messageToResend, plainOverride)")
change(thread, "    private fun launchScheduleSendDialog(originalDateTime: DateTime? = null) {",
       """    private fun launchScheduleSendDialog(originalDateTime: DateTime? = null) {
        val peer = waveNumber()
        if (peer != null && WaveTransport.protectedThread(this, peer)) {
            Toast.makeText(this, "Scheduled SMS is off for secure contacts.", Toast.LENGTH_LONG).show()
            return
        }""")
change(main + "kotlin/org/fossify/messages/receivers/ScheduledMessageReceiver.kt",
       "        val attachments = message.attachment?.attachments ?: emptyList()",
       """        if (addresses.size == 1) {
            val peer = org.smssecure.smssecure.drop.WaveTransport.number(context, addresses.single())
            if (peer.isNotEmpty() && org.smssecure.smssecure.drop.WaveTransport.protectedThread(context, peer)) {
                Handler(Looper.getMainLooper()).post {
                    android.widget.Toast.makeText(context, "Scheduled SMS blocked for a secure contact.",
                        android.widget.Toast.LENGTH_LONG).show()
                }
                return
            }
        }
        val attachments = message.attachment?.attachments ?: emptyList()""")

change(thread, "        participants.add(contact)\n        showSelectedContacts()",
       "        participants.add(contact)\n        updateWaveComposer()\n        showSelectedContacts()")
change(thread, "        showSelectedContacts()\n        updateMessageType()\n    }\n\n    private fun getPhoneNumbersFromIntent",
       "        updateWaveComposer()\n        showSelectedContacts()\n        updateMessageType()\n    }\n\n    private fun getPhoneNumbersFromIntent")

# Count private messages and end closed sessions as they arrive, also while the app is locked.
change(main + "kotlin/org/fossify/messages/receivers/MmsReceiver.kt",
       "        val glideBitmap = try {", """        org.smssecure.smssecure.drop.WaveQuiet.incoming(context, address, mms.body, mms.participants.size,
            mms.attachment?.attachments?.singleOrNull()?.getUri())
        val glideBitmap = try {""")

# Inbox captions identify attachments, never prove sender authenticity.
change(main + "kotlin/org/fossify/messages/adapters/BaseConversationsAdapter.kt",
       "text = smsDraft ?: conversation.snippet", """text = smsDraft ?: when (conversation.snippet) {
                    org.smssecure.smssecure.crypto.WaveRoute.REQUEST -> "Wave request · Review sender"
                    org.smssecure.smssecure.crypto.WaveRoute.REPLY -> "Wave reply · Compare codes"
                    org.smssecure.smssecure.crypto.WaveRoute.MESSAGE -> "Private attachment · Open to verify"
                    org.smssecure.smssecure.crypto.WaveRoute.OTR -> "OTR setup · Open to verify"
                    org.smssecure.smssecure.crypto.WaveRoute.CLOSE -> "Private session closed · Keys destroyed"
                    else -> conversation.snippet
                }""")

# PIN rooms, people and Spots over the Qore relay. --rooms-node=HOST:PORT uses another node, for tests.
import subprocess
subprocess.run([sys.executable, str(Path(__file__).resolve().parent.parent / "rooms/install.py"), str(root),
                *(a.split("=", 1)[1] for a in sys.argv[2:] if a.startswith("--rooms-node="))], check=True)
