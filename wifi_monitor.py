#!/usr/bin/env python3
"""Who's on my wifi? Only use this on a network you're allowed to scan.

  python3 wifi_monitor.py scan 192.168.1.0/24
  python3 wifi_monitor.py name AA:BB:CC:DD:EE:FF "Lounge TV"
"""
import html
import json
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

DB = Path(__file__).resolve().parent / "known_devices.json"


def is_randomised(mac):
    """The second-lowest bit of the first byte marks a made-up (local) MAC."""
    return bool(int(mac[:2], 16) & 0b10)


def run_nmap(network):
    """Ask nmap who is there. -oX - prints XML, which is easy to read in code."""
    result = subprocess.run(["sudo", "nmap", "-sn", "-oX", "-", network],
                            stdout=subprocess.PIPE, text=True)
    if result.returncode != 0:
        sys.exit("nmap failed, see the message above.")
    return result.stdout


def parse(xml_text):
    """Group the results by MAC address: {mac: {ips, hostname, vendor}}."""
    devices = {}
    for host in ET.fromstring(xml_text).findall("host"):
        ip = mac = vendor = ""
        for addr in host.findall("address"):
            if addr.get("addrtype") == "mac":
                mac = addr.get("addr").upper()
                vendor = addr.get("vendor", "")
            elif addr.get("addrtype") == "ipv4":
                ip = addr.get("addr")
        if not mac:  # nmap doesn't list a MAC for the laptop it runs on
            continue
        name = host.find("hostnames/hostname")
        hostname = name.get("name") if name is not None else ""
        device = devices.setdefault(mac, {"ips": [], "hostname": "", "vendor": vendor})
        device["ips"].append(ip)
        device["hostname"] = device["hostname"] or hostname
    return devices


def load():
    return json.loads(DB.read_text()) if DB.exists() else {}


def save(known):
    DB.write_text(json.dumps(known, indent=2))


def alert(mac, label, ips):
    """Pop up a desktop notification for a new device."""
    if not shutil.which("notify-send"):
        print("     (no pop-up: install it with sudo apt install libnotify-bin)")
        return
    # Devices choose their own names, so escape them before displaying.
    body = html.escape(f"{label}\n{', '.join(ips)}\n{mac}")
    result = subprocess.run(["notify-send", "--urgency=critical", "--",
                             "New device on your wifi", body])
    if result.returncode != 0:
        print("     (the desktop alert could not be shown)")


def scan(network):
    found = parse(run_nmap(network))
    if not found:
        sys.exit("No other devices found. Check the network range with: ip route")
    known = load()
    first_run = not known
    new = 0
    for mac, d in found.items():
        if first_run:
            known[mac] = d["hostname"] or d["vendor"] or "Unidentified"
        is_new = mac not in known
        new += is_new
        label = known.get(mac) or d["hostname"] or d["vendor"] or "Unidentified"
        notes = []
        if is_randomised(mac):
            notes.append("randomised MAC")
        if len(d["ips"]) > 1:
            notes.append(f"{len(d['ips'])} IPs share this MAC")
        print(f"{'NEW' if is_new else 'ok ':3}  {mac}  {', '.join(d['ips']):16}  {label}"
              + (f"  [{'; '.join(notes)}]" if notes else ""))
        if is_new:
            alert(mac, label, d["ips"])
    if first_run:
        save(known)
        print(f"\nFirst run: saved {len(found)} devices as known.")
    else:
        print(f"\n{len(found)} devices online, {new} new.")


def name_device(mac, label):
    known = load()
    known[mac.upper()] = label
    save(known)
    print(f"Saved {mac.upper()} as {label}")


if __name__ == "__main__":
    args = sys.argv[1:]
    if len(args) == 2 and args[0] == "scan":
        scan(args[1])
    elif len(args) == 3 and args[0] == "name":
        name_device(args[1], args[2])
    else:
        sys.exit(__doc__)
