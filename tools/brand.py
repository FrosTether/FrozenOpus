"""Brand the pinned Fossify source without changing its Kotlin namespace.

Also installs the mandatory device-credential gate, Deacon Edition colors,
and redacted notifications. Staged PQ/audio sources stay out of the APK
until their JVM vectors pass and Bouncy Castle 1.80 is wired for the app.
"""
from pathlib import Path
import sys
import re
import shutil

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
</resources>
""",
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
