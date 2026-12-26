"""Brand the pinned Fossify source without changing its Kotlin namespace."""
from pathlib import Path
import sys
import re
root = Path(sys.argv[1])
gradle = root / "app/build.gradle.kts"
s = gradle.read_text()
old = 'applicationId = project.property("APP_ID").toString()'
assert s.count(old) == 1
gradle.write_text(s.replace(old, 'applicationId = "tech.finux.frozenopus"'))
for p in (root / "app/src/main/res").glob("values*/strings.xml"):
    s = p.read_text()
    s = re.sub(r'(<string name="app_launcher_name">)[^<]*(</string>)', r'\g<1>FrozenOpus\g<2>', s)
    p.write_text(s)

# Compile the isolated legacy codecs with the new Android foundation.
import shutil
source = Path(__file__).resolve().parent.parent / "frost-core/src"
shutil.copytree(source, root / "app/src/main/java", dirs_exist_ok=True)
