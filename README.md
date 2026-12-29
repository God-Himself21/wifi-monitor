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

Name a device, which also marks a new one as known:

```bash
python3 wifi_monitor.py name AA:BB:CC:DD:EE:FF "Lounge TV"
```

## How it works

1. `nmap -sn` finds which devices are online, without scanning their ports.
2. The script reads nmap's XML output and groups addresses by MAC.
3. It compares each MAC with `known_devices.json`.

## Limitations

- Phones can change their randomised MAC address and show up as new.
- Sleeping devices may not answer a scan.
- Wifi extenders can make several devices appear to share one MAC.
- The first scan trusts everything it finds, so check that list yourself.
- A MAC address can be faked, so a known MAC doesn't prove a device is genuine.

## Privacy

`known_devices.json` holds real MAC addresses and device names. It is listed in `.gitignore` so it stays off GitHub.

## Roadmap

- [x] Desktop notifications
- [ ] Automatic scans every few minutes
