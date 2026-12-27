"""Adds PIN rooms to the branded source. Run by tools/brand.py, after the other screens are in place.

Usage: install.py UPSTREAM_FOLDER [HOST:PORT,...]
Release builds have rooms once RELEASE_NODES has an address. The second argument sets the nodes of debug builds.
"""
from pathlib import Path
import re
import shutil
import sys

# Qore relay nodes, HOST:PORT with commas between. While this is empty, released apps show no rooms.
RELEASE_NODES = ""

here = Path(__file__).resolve().parent
root = Path(sys.argv[1])
debug_nodes = sys.argv[2] if len(sys.argv) > 2 else RELEASE_NODES
for nodes in (RELEASE_NODES, debug_nodes):
    if nodes and not re.fullmatch(r"[A-Za-z0-9.-]+:\d+(,[A-Za-z0-9.-]+:\d+)*", nodes):
        raise SystemExit("Nodes are HOST:PORT, with commas between")
main = root / "app/src/main"


def change(path, old, new):
    data = path.read_text()
    if data.count(old) != 1:
        raise RuntimeError(f"Expected one match in {path} for {old!r}")
    path.write_text(data.replace(old, new))


def field(nodes):
    return f'buildConfigField("String", "RELAY_NODES", "\\"{nodes}\\"")\n'


shutil.copytree(here / "src", main / "java", dirs_exist_ok=True)
shutil.copytree(here / "assets", main / "assets", dirs_exist_ok=True)

gradle = root / "app/build.gradle.kts"
change(gradle, "    defaultConfig {\n", "    defaultConfig {\n        " + field(RELEASE_NODES))
change(gradle, "        debug {\n", "        debug {\n            " + field(debug_nodes))
# The SMS app itself never asks for the internet, so only builds with rooms do.
if RELEASE_NODES or debug_nodes:
    change(main / "AndroidManifest.xml", "    <queries>", '    <uses-permission android:name="android.permission.INTERNET" />\n\n    <queries>')
change(main / "AndroidManifest.xml", "    </application>", """        <activity
            android:name="org.smssecure.smssecure.rooms.RoomsActivity"
            android:configChanges="orientation|screenSize|screenLayout|smallestScreenSize|keyboard|keyboardHidden"
            android:exported="false"
            android:theme="@android:style/Theme.Material.NoActionBar"
            android:windowSoftInputMode="adjustResize" />

    </application>""")
change(main / "res/values/strings.xml", "</resources>", '    <string name="frozen_rooms">Rooms</string>\n</resources>')

# In the inbox menu, and on the first screen for people who haven't made this their SMS app.
change(main / "res/menu/menu_main.xml", '    <item\n        android:id="@+id/frozen_wave"', """    <item
        android:id="@+id/frozen_rooms"
        android:title="@string/frozen_rooms"
        app:showAsAction="never" />
    <item
        android:id="@+id/frozen_wave" """.rstrip())
activity = main / "kotlin/org/fossify/messages/activities/MainActivity.kt"
change(activity, "                R.id.frozen_wave ->", """                R.id.frozen_rooms -> startActivity(Intent(this, org.smssecure.smssecure.rooms.RoomsActivity::class.java))
                R.id.frozen_wave ->""")
change(activity, "            findItem(R.id.show_recycle_bin).isVisible", """            findItem(R.id.frozen_rooms).isVisible = org.smssecure.smssecure.rooms.RoomsActivity.ready()
            findItem(R.id.show_recycle_bin).isVisible""")
change(main / "java/org/smssecure/smssecure/drop/SmsStartActivity.java",
       '        text(box, "Independent fork of Fossify Messages", 14, Color.LTGRAY);\n',
       """        if (org.smssecure.smssecure.rooms.RoomsActivity.ready()) {
            text(box, "Chat rooms", 21, Color.WHITE);
            text(box, "Make a room with a PIN and invite friends. Rooms use the internet, not SMS.", 16, Color.LTGRAY);
            action(box, "Rooms", false, v -> {
                if (!FrozenGate.needsUnlock()) startActivity(new Intent(this, org.smssecure.smssecure.rooms.RoomsActivity.class));
            });
        }
        text(box, "Independent fork of Fossify Messages", 14, Color.LTGRAY);
""")
with (root / "app/proguard-rules.pro").open("a") as rules:
    rules.write("\n" + (here / "keep.pro").read_text())
