"""Internal-only Android emulator UI exercise. Never run on a connected phone.
Uses disposable PIN, identity and recovery passphrase on freshly created CI AVD.
"""
import os, re, subprocess, time, sys, xml.etree.ElementTree as ET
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
def click_action(text,seconds=45):
    # A title can contain the action word ("Encrypt identity backup"); only
    # tap an exact, enabled interactive control, not its dialog heading.
    want=text.casefold()
    tap(wait_for(lambda n:(n.get("text","").strip().casefold()==want or
        n.get("content-desc","").strip().casefold()==want) and n.get("enabled")=="true"
        and (n.get("clickable")=="true" or n.get("class")=="android.widget.Button"),seconds))
def enter(text):shell("input","text",text)
def launch():
    shell("monkey","-p",PACKAGE,"-c","android.intent.category.LAUNCHER","1")
def stop():shell("am","force-stop",PACKAGE)
def unlock(private=True):
    # The app must ask the real Android credential gate. Use only the disposable
    # emulator credential and do not grant SMS permissions with adb.
    for _ in range(4):
        try:
            root=dump()
            if find(root,lambda n:n.get("resource-id","").endswith("/conversations_fab")) is not None:return
            setup=find(root,label("Private Wave and backups"))
            if setup is not None:
                if private:
                    tap(setup)
                    wait_for(lambda n:label("Create local identity")(n) or label("Back up local identity")(n))
                return
            if any(find(root,label(x)) is not None for x in ("Create local identity","Back up local identity","Request secure session")):return
            n=find(root,lambda n:"use pin" in n.get("text","").casefold() or "use screen lock" in n.get("text","").casefold())
            if n is not None:tap(n);time.sleep(2)
            root=dump()
            if find(root,lambda n:n.get("class")=="android.widget.EditText") is not None:
                enter(PIN);shell("input","keyevent","66");time.sleep(2)
            else:
                n=find(root,label("unlock"))
                if n is not None:tap(n);time.sleep(2)
        except (ET.ParseError,subprocess.SubprocessError):pass
    wait_for(lambda n:label("Back up local identity")(n) or label("Request secure session")(n),30)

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
    expected="Encrypt identity backup" if count==2 else "Restore FroZSine identity"
    wait_for(lambda n:n.get("text","").strip().casefold()==expected.casefold(),60)
    wait_for(lambda n:n.get("class")=="android.widget.EditText",30)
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
if len(sys.argv)==3 and sys.argv[1]=="--upgrade":
    if not sys.argv[2].startswith("/tmp/leet-"):
        raise SystemExit("Expected CI-only signed upgrade APK")
    first=identity()  # previous Leet32 auto-creates its own identity
    sms_denied()
    stop()
    adb("install","-r",sys.argv[2],timeout=180)
    launch();time.sleep(3);unlock()
    assert identity()==first,"Existing Leet identity changed on signed in-place upgrade"
    print("PASS genuine signed in-place upgrade from Leet32 preserved public identity.",flush=True)
else:
    if len(sys.argv)!=1:raise SystemExit("Invalid smoke arguments")
    click("Create local identity")
    time.sleep(5)
    first=identity()
    sms_denied()
stop();launch();time.sleep(3);unlock()
assert identity()==first,"Identity changed after process restart"
folder=shell("pm","path",PACKAGE).split("package:")[1].strip().rsplit("/",1)[0]
# adb may not read the compiled-code folder, so du reports the APK and unpacked libraries only.
print("Installed APK and libraries in MB:",shell("du -sm "+folder+" 2>/dev/null || true").split()[0],flush=True)
print("PASS Android credential gate and same public identity after restart with SMS denied.",flush=True)
# Test actual DocumentsUI encrypted export and restore on the disposable emulator.
scroll_top();click("Back up local identity");set_fields(2);click_action("Encrypt")
# Default DocumentsUI picker, navigate through standard Downloads if needed.
click_action("Save",45)
time.sleep(4)
files=shell("find /sdcard/Download /sdcard/Documents -name FrozenOpus-identity.frostchain 2>/dev/null || true").strip().splitlines()
if len(files)!=1:raise AssertionError("Expected exported backup in Downloads or Documents")
n=int(shell("stat","-c","%s",files[0]).strip())
assert n==84,"Unexpected encrypted backup size"
print("PASS created 84-byte encrypted identity backup via Android DocumentsUI.",flush=True)
stop()
# Fresh-install recovery test, only on disposable CI package.
shell("pm","clear",PACKAGE)
launch();time.sleep(3);unlock()
click("Restore encrypted identity backup")
# ACTION_OPEN_DOCUMENT can return immediately or need an explicit Open action.
tap(wait_for(lambda n:n.get("text","").strip()=="FrozenOpus-identity.frostchain",40))
next_ui=wait_for(lambda n:n.get("text","").strip().casefold()=="restore frozsine identity"
    or (n.get("text","").strip().casefold()=="open" and n.get("clickable")=="true"),60)
if next_ui.get("text","").strip().casefold()=="open":
    tap(next_ui)
set_fields(1);click_action("Restore")
time.sleep(5)
assert identity()==first,"Restored public identity does not match backup"
sms_denied()
print("PASS actual encrypted identity backup restore on clean emulator without SMS role.",flush=True)

# Disposable AVD only. Start without a Wave identity, exercise the real
# Android role chooser and receive an emulator text. Never send a carrier SMS.
stop()
shell("pm","clear",PACKAGE)
launch();time.sleep(3);unlock(private=False)
sms_denied()
click_action("Set as default SMS app")
choice=wait_for(lambda n:n.get("text","").strip().casefold()=="frozsine messenger" and "permissioncontroller" in n.get("package",""),35)
tap(choice)
time.sleep(1)
root=dump()
positive=find(root,lambda n:"permissioncontroller" in n.get("package","") and
    (n.get("resource-id","").endswith("/button1") or n.get("text","").lower() in
     ("set as default","allow","yes","ok")) and n.get("enabled")=="true")
if positive is not None:tap(positive)
print("Android default SMS selection submitted.",flush=True)

def inbox_ready():
    for _ in range(14):
        time.sleep(1)
        root=dump()
        if find(root,label("fake version")) is not None:raise AssertionError("Wrong upstream fork dialog")
        action=find(root,lambda n:"permissioncontroller" in n.get("package","") and
            ("permission_allow" in n.get("resource-id","") or n.get("text","").lower() in ("allow","allow all")))
        if action is not None:
            tap(action);continue
        if find(root,lambda n:n.get("resource-id","").endswith("/conversations_fab")) is not None:return
        if find(root,label("Use PIN")) is not None or find(root,label("Enter PIN")) is not None:
            enter(PIN);shell("input","keyevent","66");continue
        btn=find(root,lambda n:n.get("text","").casefold() in ("ok","got it","continue","close","later","skip","dismiss","understand","i understand"))
        if btn is not None:tap(btn)
    wait_for(lambda n:n.get("resource-id","").endswith("/conversations_fab"),8)
inbox_ready()
assert "MainActivity" in shell("dumpsys","activity","activities")
for perm in ("READ_SMS","SEND_SMS"):
    assert "android.permission."+perm+": granted=true" in shell("dumpsys","package",PACKAGE)
print("PASS default SMS setup from a clean install reached the real inbox without a private identity.",flush=True)
adb("emu","sms","send","+12025550142","FroZSineInboxTest35")
wait_for(label("FroZSineInboxTest35"),60)
stop();launch();time.sleep(3);unlock(private=False)
inbox_ready()
click("FroZSineInboxTest35",45)
print("PASS cold launch with SMS role shows the conversation list and received text.",flush=True)
def by_id(view):return lambda n:n.get("resource-id","").endswith("/"+view)
wait_for(by_id("thread_type_message"))
start=wait_for(by_id("frozen_start"))
assert start.get("enabled")=="true" and label("Unencrypted")(start)
tap(start)
click("Start encrypted session")
wait_for(label("Create local identity"))
wait_for(label("Send a signed 4-second Wave by MMS"))
print("PASS emulator incoming SMS, ordinary text composer and in-thread encrypted session setup.",flush=True)
