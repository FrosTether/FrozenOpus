"""Build the independent FroZSine distribution from pinned Fossify Commons 7.1.4.
Apply only to the source checkout used by this app. Retain licensing, Android
sideload checks and warnings for unknown packages. No package impersonation.
"""
from pathlib import Path
import sys

commons, messages = map(Path, sys.argv[1:])
src = commons / "commons/src/main/kotlin/org/fossify/commons"

def edit(path, old, new):
    data = path.read_text()
    if data.count(old) != 1:
        raise ValueError(f"Unexpected source in {path}: {old!r}")
    path.write_text(data.replace(old, new))

# 2026-12-27. This distribution has its own identity and its own About notice.
# The upstream prompt tests a package prefix and run count, not an APK signer.
base = src / "activities/BaseSimpleActivity.kt"
for condition in ['!packageName.startsWith("org.fossify.", true)',
                  '!packageName.contains("yfissof".reversed(), true)']:
    edit(base, f"if ({condition}) {{",
         'if (packageName != "tech.finux.frozenopus" && ' + condition + ') {')

# Launcher aliases are Kotlin class names, not the independent applicationId.
styling = src / "extensions/Context-styling.kt"
edit(styling, 'val className = "${appId.removeSuffix(".debug")}.activities.SplashActivity${appIconColorStrings[colorIndex]}"',
     """val namespace = if (appId == "tech.finux.frozenopus") "org.fossify.messages" else appId.removeSuffix(".debug")
    val className = "$namespace.activities.SplashActivity${appIconColorStrings[colorIndex]}"
""".rstrip())

# Exclusive local coordinates prevent an accidental fallback to a public build.
edit(messages / "settings.gradle.kts", "        mavenLocal()", """        exclusiveContent {
            forRepository { mavenLocal() }
            filter { includeModule("org.fossify", "commons") }
        }
        mavenLocal()""")
edit(messages / "app/build.gradle.kts", "implementation(libs.fossify.commons)",
     'implementation("org.fossify:commons:7.1.4-frozsine.1")')
main = messages / "app/src/main/kotlin/org/fossify/messages/activities/MainActivity.kt"
edit(main, "appNameId = R.string.app_name,", "appNameId = R.string.app_launcher_name,")
edit(main, "versionName = BuildConfig.VERSION_NAME,",
     'versionName = BuildConfig.VERSION_NAME + " · Independent fork of Fossify Messages",')
print("FroZSine Commons source checks passed")
