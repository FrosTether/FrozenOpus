"""Internal-only Android emulator UI exercise. Never run on a connected phone.
Uses disposable PIN, identity and recovery passphrase on freshly created CI AVD.
"""
import os, re, subprocess, time, xml.etree.ElementTree as ET
PACKAGE="tech.finux.frozenopus"
PIN="284927"  # disposable emulator device credential, never a real user credential
PASSPHRASE="testonly-recovery-identity-8492"
if os.environ.get("GITHUB_ACTIONS")!="true":
    raise SystemExit("Only run on a freshly provisioned GitHub-hosted emulator")

def adb(*args,timeout=30):
    return subprocess.check_output(["adb",*args],timeout=timeout,text=True,stderr=subprocess.STDOUT)
serial=adb("get-serialno").strip()
if not re.fullmatch(r"emulator-\d+",serial):
    raise SystemExit("Refusing non-emulator device")
if adb("shell","getprop","ro.kernel.qemu").strip()!="1":
    raise SystemExit("Refusing non-emulator device")

def shell(*args):return adb("shell",*args)
def dump():
    shell("uiautomator","dump","/sdcard/frost-ui.xml")
    return ET.fromstring(shell("cat","/sdcard/frost-ui.xml"))
def find(root,query):
    for n in root.iter("node"):
        if query(n):return n
    return None
def label(text):
    return lambda n:text.casefold() in (n.get("text","")+" "+n.get("content-desc","")).casefold()
def wait_for(query,seconds=45):
    limit=time.monotonic()+seconds
    while time.monotonic()<limit:
        try:
            n=find(dump(),query)
            if n is not None:return n
        except (subprocess.SubprocessError,ET.ParseError):pass
        time.sleep(1)
    try:
        root=dump()
        # Only collect text/IDs from this disposable emulator, not actual user messages.
        print("UI test visible labels:",[n.get("text") for n in root.iter("node") if n.get("text")],flush=True)
    except Exception:pass
    raise AssertionError("Expected emulator control not found")
def tap(n):
    p=list(map(int,re.findall(r"\d+",n.get("bounds",""))))
    if len(p)!=4 or p[2]<=p[0] or p[3]<=p[1]:raise AssertionError("Invalid node bounds")
    shell("input","tap",str((p[0]+p[2])//2),str((p[1]+p[3])//2))
def click(text,seconds=45):tap(wait_for(label(text),seconds))
def enter(text):shell("input","text",text)
def launch():
    shell("monkey","-p",PACKAGE,"-c","android.intent.category.LAUNCHER","1")
def stop():shell("am","force-stop",PACKAGE)
def unlock():
    # The app must ask the real Android credential gate. Use only the disposable
    # emulator credential and do not grant SMS permissions with adb.
    for _ in range(4):
        try:
            root=dump()
            if find(root,label("Create local identity")) is not None or find(root,label("Back up local identity")) is not None:return
            n=find(root,lambda n:"use pin" in n.get("text","").casefold() or "use screen lock" in n.get("text","").casefold())
            if n is not None:tap(n);time.sleep(2)
            root=dump()
            if find(root,lambda n:n.get("class")=="android.widget.EditText") is not None:
                enter(PIN);shell("input","keyevent","66");time.sleep(2)
            else:
                n=find(root,label("unlock"))
                if n is not None:tap(n);time.sleep(2)
        except (ET.ParseError,subprocess.SubprocessError):pass
    wait_for(label("Back up local identity"),30)

def sms_denied():
    roles=shell("dumpsys","role")
    for line in roles.splitlines():
        if "android.app.role.SMS" in line and PACKAGE in line:raise AssertionError("SMS role selected unexpectedly")
    pkg=shell("dumpsys","package",PACKAGE)
    assert not re.search(r"android.permission.(READ_SMS|SEND_SMS): granted=true",pkg)
def identity():
    # Public fingerprint is rendered at the end of the scrollable view.
    size=shell("wm","size")
    w,h=map(int,re.findall(r"(\d+)x(\d+)",size)[-1])
    for _ in range(6):
        root=dump()
        for n in root.iter("node"):
            text=n.get("text","")
            m=re.search(r"FR-[A-Z2-9]{4}(?:-[A-Z2-9]{4}){3}",text)
            if m:return m.group(0)
        shell("input","swipe",str(w//2),str(int(h*.8)),str(w//2),str(int(h*.25)),"350")
        time.sleep(.7)
    raise AssertionError("No public identity visible after creation")
def scroll_top():
    size=shell("wm","size");w,h=map(int,re.findall(r"(\d+)x(\d+)",size)[-1])
    for _ in range(4):shell("input","swipe",str(w//2),str(int(h*.25)),str(w//2),str(int(h*.8)),"300")
def set_fields(count):
    root=dump()
    edits=[n for n in root.iter("node") if n.get("class")=="android.widget.EditText"]
    if len(edits)!=count:raise AssertionError("Recovery credential fields missing")
    for i in range(count):
        current=[n for n in dump().iter("node") if n.get("class")=="android.widget.EditText"]
        if len(current)!=count:raise AssertionError("Recovery credential input moved")
        tap(current[i]);enter(PASSPHRASE)
    # Only dismiss a visible soft keyboard, not the recovery dialog.
    ime=shell("dumpsys","input_method")
    if re.search(r"mInputShown=true|mIsInputViewShown=true",ime):
        shell("input","keyevent","4")
# The caller has already cold-started with no SMS role. Configure a credential
# on this disposable AVD and restart. This never bypasses the app's secure gate.
stop()
shell("locksettings","set-pin",PIN)
launch();time.sleep(3);unlock()
click("Create local identity")
time.sleep(5)
first=identity()
sms_denied()
stop();launch();time.sleep(3);unlock()
assert identity()==first,"Identity changed after process restart"
print("PASS Android credential gate, create identity with SMS denied, and same public identity after restart.",flush=True)
# Test actual DocumentsUI encrypted export and restore on the disposable emulator.
scroll_top();click("Back up local identity");set_fields(2);click("Encrypt")
# Default DocumentsUI picker, navigate through standard Downloads if needed.
click("Save",35)
time.sleep(4)
files=shell("sh","-c","'find /sdcard/Download /sdcard/Documents -name FrozenOpus-identity.frostchain 2>/dev/null || true'").strip().splitlines()
if len(files)!=1:raise AssertionError("Expected exported backup in Downloads or Documents")
n=int(shell("stat","-c","%s",files[0]).strip())
assert n==84,"Unexpected encrypted backup size"
print("PASS created 84-byte encrypted identity backup via Android DocumentsUI.",flush=True)
stop()
# Fresh-install recovery test, only on disposable CI package.
shell("pm","clear",PACKAGE)
launch();time.sleep(3);unlock()
click("Restore encrypted identity backup")
click("FrozenOpus-identity.frostchain",40)
set_fields(1);click("Restore")
time.sleep(5)
assert identity()==first,"Restored public identity does not match backup"
sms_denied()
print("PASS actual encrypted identity backup restore on clean emulator without SMS role.",flush=True)
