#!/usr/bin/env python3
"""Who's on my wifi? Only use this on a network you're allowed to scan.

  python3 wifi_monitor.py scan 192.168.1.0/24
  python3 wifi_monitor.py watch 192.168.1.0/24
  python3 wifi_monitor.py name AA:BB:CC:DD:EE:FF "Lounge TV"
"""
import html
import json
import shutil
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from pathlib import Path

DB = Path(__file__).resolve().parent / "known_devices.json"
LOG = DB.with_name("wifi_log.txt")
INTERVAL = 5 * 60  # seconds between scans in watch mode
MAX_MISSES = 3  # scans in a row a device must miss before it counts as gone


def is_randomised(mac):
    """The second-lowest bit of the first byte marks a made-up (local) MAC."""
    return bool(int(mac[:2], 16) & 0b10)


def run_nmap(network):
    """Ask nmap who is there. -oX - prints XML, which is easy to read in code."""
    result = subprocess.run(["sudo", "nmap", "-sn", "-oX", "-", network],
                            stdout=subprocess.PIPE, text=True)
    if result.returncode != 0:
        # An error, not sys.exit: scan stops on it, but watch carries on.
        raise RuntimeError("nmap failed, see the message above.")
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


def label_for(mac, device, known):
    """The best name we have: yours, then the device's own, then its maker."""
    return known.get(mac) or device["hostname"] or device["vendor"] or "Unidentified"


def scan(network):
    try:
        found = parse(run_nmap(network))
    except RuntimeError as error:
        sys.exit(str(error))
    if not found:
        sys.exit("No other devices found. Check the network range with: ip route")
    known = load()
    first_run = not known
    new = 0
    for mac, d in found.items():
        if first_run:
            known[mac] = label_for(mac, d, known)
        is_new = mac not in known
        new += is_new
        label = label_for(mac, d, known)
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


def find_changes(previous, current):
    """Compare two scans and return (joined, left), two sets of MAC addresses.

    previous: set of MACs that were online last time
    current:  set of MACs that are online now

    Check your answer with: python3 -m doctest wifi_monitor.py
    (no output means it passed)

    >>> joined, left = find_changes({"TV", "Phone"}, {"TV", "Laptop"})
    >>> joined
    {'Laptop'}
    >>> left
    {'Phone'}
    """
    joined = current - previous
    left = previous - current
    return joined, left


def log(message):
    """Print a line with the time on it, and add it to the log file."""
    line = f"{time.strftime('%Y-%m-%d %H:%M:%S')}  {message}"
    print(line, flush=True)
    with LOG.open("a", encoding="utf-8") as file:
        file.write(line + "\n")


def watch(network):
    """Scan every INTERVAL seconds and log who joined or left. Ctrl+C stops it."""
    if not load():
        sys.exit("Run a scan first, so I know which devices are yours.")

    online = None  # {mac: details} of who we think is here; None = no scan yet
    missed = {}    # {mac: how many scans in a row it has missed}
    while True:
        try:
            current = parse(run_nmap(network))
        except (RuntimeError, ET.ParseError) as error:
            print(f"Scan failed, will try again: {error}")
            current = {}

        # An empty scan usually means our own wifi dropped, not that everyone
        # left, so skip it. It doesn't count as a miss for anyone.
        if not current:
            print("Nothing found, skipping this scan.")
        else:
            known = load()  # reload, in case you named a device meanwhile
            if online is None:
                unknown = len(set(current) - set(known))
                log(f"STARTED  {len(current)} devices online, {unknown} unknown")
                online = current
            else:
                joined, missing = find_changes(set(online), set(current))
                for mac in sorted(joined):
                    label = label_for(mac, current[mac], known)
                    log(f"JOINED   {label} ({mac})")
                    if mac not in known:
                        alert(mac, label, current[mac]["ips"])
                for mac in current:
                    online[mac] = current[mac]
                    missed.pop(mac, None)  # it answered, so start counting again
                for mac in sorted(missing):
                    missed[mac] = missed.get(mac, 0) + 1
                    if missed[mac] >= MAX_MISSES:
                        log(f"LEFT     {label_for(mac, online[mac], known)} ({mac})")
                        del online[mac], missed[mac]
        time.sleep(INTERVAL)


def name_device(mac, label):
    known = load()
    known[mac.upper()] = label
    save(known)
    print(f"Saved {mac.upper()} as {label}")


if __name__ == "__main__":
    args = sys.argv[1:]
    if len(args) == 2 and args[0] == "scan":
        scan(args[1])
    elif len(args) == 2 and args[0] == "watch":
        try:
            watch(args[1])
        except KeyboardInterrupt:
            print("\nStopped.")
    elif len(args) == 3 and args[0] == "name":
        name_device(args[1], args[2])
    else:
        sys.exit(__doc__)
