# wifi-monitor

A small Python script that finds the devices on your home network, remembers them, and flags new ones.

**Only use this on a network you own or have permission to scan.**

## Requirements

- Linux with `sudo`
- Python 3.7 or newer (no extra packages)
- `notify-send` for desktop alerts (`sudo apt install libnotify-bin`)
- [nmap](https://nmap.org)

## Usage

Find your network range:

```bash
ip route
```

Scan it, using your own range:

```bash
python3 wifi_monitor.py scan 192.168.1.0/24
```

The first scan saves every device it finds as known. Later scans mark unfamiliar devices as `NEW` and show a desktop alert.

Keep scanning every 5 minutes, and log when devices join or leave:

```bash
python3 wifi_monitor.py watch 192.168.1.0/24
```

Run a normal scan at least once first. `watch` prints each change and adds it to `wifi_log.txt`. It runs until you press Ctrl+C, and only while the terminal is open and the computer is awake. An unknown device shows a desktop alert each time it joins.

Name a device, which also marks a new one as known:

```bash
python3 wifi_monitor.py name AA:BB:CC:DD:EE:FF "Lounge TV"
```

## Detailed scan

`wifi_details.py` shows open ports, services, versions and operating system guesses. It probes each device, so only point it at devices you own or have permission to scan.

```bash
python3 wifi_details.py 192.168.1.1
python3 wifi_details.py 192.168.1.0/24 --exclude 192.168.1.3,192.168.1.14
```

Add `--ports 1000` to check more ports, or `--scripts` to run nmap's default scripts.

## How it works

1. `nmap -sn` finds which devices are online, without scanning their ports.
2. The script reads nmap's XML output and groups addresses by MAC.
3. It compares each MAC with `known_devices.json`.

## Limitations

- Phones can change their randomised MAC address and show up as new.
- Sleeping devices may not answer a scan, so `watch` can log them as leaving and rejoining.
- Wifi extenders can make several devices appear to share one MAC.
- The first scan trusts everything it finds, so check that list yourself.
- A MAC address can be faked, so a known MAC doesn't prove a device is genuine.

## Privacy

`known_devices.json` holds real MAC addresses and device names, and `wifi_log.txt` records when those devices were online. Both are listed in `.gitignore` so they stay off GitHub.

## Roadmap

- [x] Desktop notifications
- [ ] Finish `find_changes()`, which `watch` needs
- [x] Automatic scans every few minutes
