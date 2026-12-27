#!/usr/bin/env python3
"""Makes a PIN room on an emulator and chats with a guest on this computer, over a real Qore relay node.

The app must be built with --rooms-node=10.0.2.2:47301, which is this computer as the emulator sees it.
Usage: android-rooms.py APK QORE_RELAY JAVA_CLASSPATH_WITH_RELAYTEST
"""
import re
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET

PIN = "1234"
CODE = r"[2-9A-Z]{4}(-[2-9A-Z]{4}){5}-[2-9A-Z]{2}"
apk, relay, classpath = sys.argv[1:]


def adb(*args, check=True):
    done = subprocess.run(["adb", *args], capture_output=True, text=True, timeout=180)
    if check and done.returncode:
        raise SystemExit(f"adb {' '.join(args)} failed:\n{done.stdout}{done.stderr}")
    return done.stdout.replace("\r", "")


def packages():
    return set(re.findall(r"package:(\S+)", adb("shell", "pm", "list", "packages")))


def nodes():
    # A failed dump must not leave the screen before it in place.
    adb("shell", "rm", "-f", "/sdcard/window.xml")
    adb("shell", "uiautomator", "dump", "/sdcard/window.xml", check=False)
    try:
        return list(ET.fromstring(adb("exec-out", "cat", "/sdcard/window.xml", check=False)).iter("node"))
    except ET.ParseError:
        return []


def words(n):
    return n.get("text", "") + "\n" + n.get("content-desc", "")


def bounds(n):
    return list(map(int, re.findall(r"\d+", n.get("bounds", ""))))


def tap(n):
    left, top, right, bottom = bounds(n)
    adb("shell", "input", "tap", str((left + right) // 2), str((top + bottom) // 2))


def wait_for(fits, what, seconds=60):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        for n in nodes():
            if n.get("package") == PACKAGE and fits(n):
                return n
        time.sleep(.5)
    raise RuntimeError(what)


def named(name):
    return lambda n: name.casefold() in (n.get("text", "").casefold(), n.get("content-desc", "").casefold())


def says(part):
    return lambda n: part in words(n)


def field(n):
    return n.get("class") == "android.widget.EditText"


def fields():
    return [n for n in nodes() if n.get("package") == PACKAGE and field(n)]


def type_into(place, value):
    """Fields go by their order on the screen: a web page's labels aren't always in the dump."""
    end = time.monotonic() + 60
    while len(fields()) <= place:
        if time.monotonic() > end:
            raise RuntimeError(f"No field to type {value} in")
        time.sleep(.5)
    tap(fields()[place])
    time.sleep(1.5)  # the keyboard slides in
    adb("shell", "input", "text", value)
    time.sleep(1)


def unlock_phone():
    """Setting a PIN can lock the emulator at once."""
    for _ in range(10):
        adb("shell", "input", "keyevent", "KEYCODE_WAKEUP")
        if not re.search(r"\bshowing=true", adb("shell", "dumpsys", "window", "policy")):
            return
        adb("shell", "wm", "dismiss-keyguard", check=False)
        time.sleep(2)
        adb("shell", "input", "text", PIN)
        adb("shell", "input", "keyevent", "66")
        time.sleep(2)
    raise RuntimeError("The emulator stayed locked")


def open_rooms(hidden=None):
    """From the launcher through the screen lock to Rooms, as a person does it."""
    unlock_phone()
    adb("shell", "monkey", "-p", PACKAGE, "-c", "android.intent.category.LAUNCHER", "1")
    typed = 0
    for _ in range(60):
        shown = nodes()
        # The emulator's own launcher can hang on a slow computer, and its message then covers the app.
        if any("Pixel Launcher isn't responding" in words(n) for n in shown):
            tap(next(n for n in shown if named("Close app")(n)))
            adb("shell", "monkey", "-p", PACKAGE, "-c", "android.intent.category.LAUNCHER", "1")
            continue
        if hidden and not typed and any(hidden in words(n) for n in shown):
            print("Showed too early:", [(n.get("package"), n.get("class"), words(n)) for n in shown if words(n).strip()])
            raise RuntimeError("Room messages showed before unlocking")
        inside = [n for n in shown if n.get("package") == PACKAGE and n.get("class") == "android.widget.Button" and named("Rooms")(n)]
        if inside:
            if not typed:
                raise RuntimeError("The app opened without asking for the screen lock")
            tap(inside[0])
            return
        if typed and any(n.get("package") == PACKAGE and n.get("scrollable") == "true" for n in shown):
            adb("shell", "input", "swipe", "500", "1500", "500", "700", "400")
        # The question for the PIN belongs to the system, not to the app.
        if typed < 3 and any(n.get("password") == "true" and n.get("package") != PACKAGE for n in shown):
            adb("shell", "input", "text", PIN)
            adb("shell", "input", "keyevent", "66")
            typed += 1
        time.sleep(1)
    raise RuntimeError("The app did not unlock, or has no Rooms button")


def explain():
    """Where things were, to tell a missed tap from a message that got lost."""
    print("Lock:", re.findall(r"\bshowing=\w+", adb("shell", "dumpsys", "window", "policy", check=False)))
    print("Keyboard:", re.findall(r"mInputShown=\w+", adb("shell", "dumpsys", "input_method", check=False)))
    print("Internet:", re.findall(r"permission.INTERNET.*", adb("shell", "dumpsys", "package", PACKAGE, check=False)))
    for n in nodes():
        if words(n).strip() or field(n):
            print(n.get("package"), n.get("class"), n.get("bounds"), repr(n.get("text")), repr(n.get("content-desc")))
    print(adb("logcat", "-d", "-b", "crash", check=False)[-5000:])
    print(adb("logcat", "-d", "-s", "FrozenRooms", "chromium", check=False)[-3000:])


before = packages()
adb("shell", "svc", "power", "stayon", "true")
adb("shell", "locksettings", "set-pin", PIN)
adb("shell", "settings", "put", "secure", "show_ime_with_hard_keyboard", "1")
adb("shell", "settings", "put", "secure", "stylus_handwriting_enabled", "0")
adb("install", apk)
(PACKAGE,) = packages() - before
node = subprocess.Popen([relay, tempfile.mkdtemp() + "/node", "127.0.0.1:47301"], stdout=subprocess.DEVNULL)
try:
    open_rooms()
    tap(wait_for(says("New room"), "The Rooms screen did not open"))
    type_into(0, "Emulator")
    tap(wait_for(named("Next"), "No Next button"))
    wait_for(named("Make room"), "The new room form did not open")
    type_into(0, "Snowroom")
    type_into(1, "4821")
    type_into(2, "4821")
    tap(wait_for(named("Make room"), "No Make room button"))
    code = re.search(CODE, words(wait_for(lambda n: re.search(CODE, words(n)), "No room code"))).group(0)

    guest = subprocess.Popen(["java", "-cp", classpath, "RelayTest", "127.0.0.1:47301", "guest", code, "4821", "over-qore"],
                             stdout=subprocess.PIPE, text=True)
    tap(wait_for(named("Close"), "No Close button"))
    wait_for(says("over-qore"), "The guest did not get in or was not heard", 120)
    type_into(0, "heard-you")
    typed = wait_for(lambda n: field(n) and n.get("text") == "heard-you", "The message box did not take the text", 20)
    keyboard = [n for n in nodes() if "inputmethod" in n.get("package", "")]
    if keyboard and bounds(typed)[3] > min(bounds(n)[1] for n in keyboard if bounds(n)[3] > bounds(n)[1]):
        raise RuntimeError("The keyboard covers the message box")
    tap(wait_for(named("Send"), "No Send button"))
    wait_for(lambda n: "heard-you" in words(n) and not field(n), "Send did not send", 20)
    out, _ = guest.communicate(timeout=150)
    if guest.returncode or "answer: heard-you" not in out:
        raise RuntimeError("The guest got no answer: " + out)

    # What was said is still there after the app restarts, and stays hidden until it is unlocked.
    adb("shell", "am", "force-stop", PACKAGE)
    open_rooms(hidden="over-qore")
    tap(wait_for(says("Snowroom"), "The room is gone after a restart"))
    wait_for(says("over-qore"), "Messages are gone after a restart")
    # Back goes to the rooms list, then out of Rooms.
    adb("shell", "input", "keyevent", "4")
    wait_for(says("New room"), "Back did not return to the rooms list")
    adb("shell", "input", "keyevent", "4")
    wait_for(says("not SMS"), "Back did not leave Rooms")
    if "Process: " + PACKAGE in adb("logcat", "-d", "-b", "crash", check=False):
        raise RuntimeError("The app crashed")
    print("A PIN room on the emulator worked over a real Qore node, both ways and after a restart.")
except BaseException:
    explain()
    raise
finally:
    node.terminate()
