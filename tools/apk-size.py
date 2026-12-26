"""Print what takes the space in an APK; fail when it is over a limit or has unstripped libraries."""
import os
import sys
import zipfile
from collections import Counter

path, limit = sys.argv[1], int(sys.argv[2])
sizes = Counter()
with zipfile.ZipFile(path) as apk:
    for item in apk.infolist():
        parts = item.filename.split("/")
        group = "/".join(parts[:2]) if parts[0] == "lib" else "code" if item.filename.endswith(".dex") else parts[0]
        sizes[group] += item.compress_size
        if item.filename.endswith(".so") and b"\0.debug_info\0" in apk.read(item):
            raise SystemExit(f"{item.filename} still has debug symbols")
total = os.path.getsize(path)
print(f"APK size: {total / 1e6:.1f} MB")
for name, size in sizes.most_common(8):
    print(f"- {name}: {size / 1e6:.1f} MB")
if total > limit:
    raise SystemExit(f"Over the {limit / 1e6:.0f} MB limit")
