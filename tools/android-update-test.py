#!/usr/bin/env python3
"""Emulator check: a fresh install opens and unlocks, and an update keeps the Wave identity.

usage: android-update-test.py <installed apk> <update signed by the same key>
"""
import re
import subprocess
import sys
import time
import xml.etree.ElementTree as ET

PACKAGE = "tech.finux.frozenopus"
PIN = "1234"


def adb(*args, check=True):
    done = subprocess.run(["adb", *args], capture_output=True, text=True, timeout=180)
    if check and done.returncode:
        raise SystemExit(f"adb {' '.join(args)} failed:\n{done.stdout}{done.stderr}")
    return done.stdout.replace("\r", "")


def screen():
    adb("shell", "uiautomator", "dump", "/sdcard/window.xml", check=False)
    raw = adb("exec-out", "cat", "/sdcard/window.xml", check=False)
    try:
        return list(ET.fromstring(raw).iter("node"))
    except ET.ParseError:
        return []


def texts(nodes):
    return [n.get("text", "") for n in nodes if n.get("text")]


def package_info():
    dump = adb("shell", "dumpsys", "package", PACKAGE)
    code = re.search(r"versionCode=(\d+)", dump).group(1)
    first = re.search(r"firstInstallTime=(.+)", dump).group(1).strip()
    return int(code), first


def fail(why):
    print("\n".join(texts(screen())))
    print(adb("logcat", "-d", "-b", "crash", check=False)[-6000:])
    raise SystemExit(why)


def identity():
    """Open the app from the launcher, unlock it and read the public safety code."""
    adb("shell", "am", "force-stop", PACKAGE)
    found = adb("shell", "cmd", "package", "resolve-activity", "--brief",
                "-a", "android.intent.action.MAIN", "-c", "android.intent.category.LAUNCHER",
                "-p", PACKAGE)
    launcher = [line for line in found.splitlines() if line.startswith(PACKAGE + "/")]
    if not launcher:
        fail("No launcher entry")
    adb("shell", "am", "start", "-W", "-n", launcher[-1])
    typed = 0
    for _ in range(40):
        time.sleep(2)
        nodes = screen()
        shown = texts(nodes)
        if "Secure session" in shown or "Your public address" in shown:
            break
        # The credential prompt belongs to the system, not to the app.
        entry = [n for n in nodes if n.get("password") == "true" and n.get("package") != PACKAGE]
        if entry and typed < 3:
            adb("shell", "input", "text", PIN)
            adb("shell", "input", "keyevent", "66")
            typed += 1
    else:
        fail("The app did not unlock")
    if not typed:
        fail("The app opened without asking for the screen lock")
    for _ in range(15):
        shown = texts(screen())
        if "Your public address" in shown:
            after = shown[shown.index("Your public address") + 1:]
            if after and after[0].count("\n") >= 1:
                return after[0]
        adb("shell", "input", "swipe", "500", "1400", "500", "500", "300")
        time.sleep(1)
    fail("The public address never appeared")


def main(first_apk, next_apk):
    adb("logcat", "-c", check=False)
    adb("shell", "locksettings", "set-pin", PIN)
    adb("install", first_apk)
    old_code, installed = package_info()
    before = identity()
    print(f"Version {old_code} unlocked with identity:\n{before}")
    adb("install", "-r", next_apk)
    new_code, still_installed = package_info()
    if new_code < old_code or still_installed != installed:
        fail("The update did not install in place")
    after = identity()
    if after != before:
        fail(f"The update changed the identity:\n{after}")
    crashes = adb("logcat", "-d", "-b", "crash", check=False)
    if PACKAGE in crashes:
        fail("The app crashed")
    print(f"Updated in place from {old_code} to {new_code}; the identity is unchanged.")
    print("Installed size in MB (app files, then data):")
    adb("root")
    adb("wait-for-device")
    folder = adb("shell", "pm", "path", PACKAGE).split("package:")[1].strip().rsplit("/", 1)[0]
    print(adb("shell", "du", "-sm", folder, f"/data/data/{PACKAGE}"))


main(*sys.argv[1:])
