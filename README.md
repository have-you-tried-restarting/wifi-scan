# wifi-scan

A desktop app that tells you everything about the wifi you're connected to: how secure it is, every device on it, what your router exposes, what's nearby, how this PC is set up, and how good your internet is. Each problem comes with a plain-language fix.

It runs on your own PC. Nothing is uploaded unless you choose to run the internet tests.

## Start it

**Easiest:** download `wifi-scan.exe` from the Releases page and double-click it. Nothing to install. Windows may show "Windows protected your PC" because the app isn't code-signed: click **More info** > **Run anyway**. The window needs Microsoft Edge WebView2, which Windows 10/11 already include; without it the app opens in your browser instead.

**From source:**

1. Install Python 3.9 or newer from [python.org](https://www.python.org/downloads/) or the Microsoft Store (tick "Add to PATH").
2. Download this repo (green **Code** button > **Download ZIP**) and unzip it.
3. Double-click **Start wifi-scan.bat**.

The app opens in your browser. For its own window instead, run `pip install pywebview` once. That's optional; everything else uses Python's standard library, so there's nothing else to install.

Terminal version: `python app.py --cli` (add `--internet` for the internet tests).

## What it checks

**Your wifi connection**
- Security type (Open, WEP, WPA, WPA2, WPA3, Enterprise), key exchange (PSK, SAE, OWE) and cipher (TKIP, AES, GCMP)
- Strength of the saved wifi password. It's graded on your PC and never shown, stored or sent.
- Signal strength, RSSI, link speed, band, channel and wifi generation (Wi-Fi 4 to 7), with a live signal chart
- Whether your adapter supports WPA3 and frame protection when the network isn't using them
- Saved networks that auto-join without a password (an "evil twin" risk), hidden networks, random hardware address settings

**Devices on the network**
- Every device that answers, found by ping sweep plus the ARP table, so quiet devices show up too
- Names from DNS, mDNS (Apple/Android/Linux), NetBIOS (Windows) and UPnP (TVs, consoles, speakers)
- Maker from the hardware address (optional one-time 3 MB download of IEEE's public list), and spotting phones' private random addresses
- Device type guess: router, phone, PC, TV, Cast device, printer, camera, NAS, smart-home device, console
- About 50 risky ports checked on each device (Telnet, FTP, SMB, RDP, VNC, ADB, open databases, MQTT, RTSP cameras…), with service banners
- New devices since the last scan, your own names for devices, and Wake-on-LAN

**Router**
- Open ports and services, and whether the admin page is HTTPS or plain HTTP
- Admin login style and certificate details
- UPnP: is it on, and **every port it has opened to the internet** and which app opened it
- NAT-PMP / PCP, router model and firmware from UPnP, double NAT and carrier-grade NAT
- A checklist for things only you can check (WPS, firmware, admin password, remote admin…)

**Nearby wifi**
- Every access point in range: signal, channel, band, security, standard, client count and channel load
- Least-crowded channel for 2.4, 5 and 6 GHz
- Evil-twin detection: a network copying your name with weaker security
- Open networks nearby and congestion on your channel

**Network safety**
- ARP spoofing (another device claiming to be the router) and the router's hardware address changing between scans
- Unknown DNS servers, a DHCP server that isn't the router, IPv6 privacy addresses

**This PC**
- Firewall per profile, Public/Private network type, network discovery and file sharing on public networks
- Shared folders, SMBv1, Remote Desktop, antivirus status, web proxy, VPN, hosts file entries, Windows update age
- Every program listening for network connections

**Internet (optional, opt-in)**
- Download/upload speed, latency, jitter and packet loss to the router and the internet
- Public IP, provider and approximate location (blurred with *Hide private details*)
- DNS speed against Cloudflare, Google and Quad9, DNS hijacking of missing sites, DNS tampering, DNSSEC validation
- Captive portals, HTTPS interception, IPv6 reachability, largest packet size (MTU), and a full route trace

**The app**
- A security score (0–100, A–F) with every finding sorted by severity, each with how to fix it
- Network map, history of every scan with score and speed charts
- Dark and light themes, *Hide private details* for screenshots, Ctrl+K command palette, keyboard shortcuts (`S` scan, `/` search)
- Export to JSON or CSV and a printable report

## Privacy

- The app only listens on `127.0.0.1` and uses a random key on every launch, so other devices and websites can't call it.
- Scan history and device names are saved only in `%LOCALAPPDATA%\wifi-scan` on your PC.
- The internet tests contact Cloudflare, ipinfo.io, Google DNS, Quad9 and msftconnecttest.com. The app lists them before you run anything.

## Limits

- **Windows 10/11 only** for now (it reads wifi details from Windows). The labels it reads are English; other display languages show fewer details.
- **Nearby networks need location access on.** Windows hides them unless Settings > Privacy & security > Location is on.
- **Big networks are only partly scanned.** On networks larger than /22, only the 1,024 addresses around your PC are checked.
- **What it can't see:** it can't read router settings that need the router's login (WPS, remote admin, firmware age). The checklist covers those.
- **Some checks work better as administrator** (SMBv1 status, password strength on some PCs).

## Only scan networks you own

Scanning a network you don't own or have permission to test may be illegal where you live.

## Develop

```
python -m unittest
```

Build the .exe (also checks the result for anything that could identify whoever built it):

```
pip install pyinstaller pywebview
python tools/build.py
```

Structure: `netscan/` is the scanner engine (`system.py` reads Windows, `probe.py` does network checks, `dns.py` is a tiny DNS/mDNS/NetBIOS client, `internet.py` runs the opt-in tests, `analysis.py` turns facts into findings, `scanner.py` runs a full scan). `app.py` is the local server and `ui/` is the interface (plain HTML/CSS/JS, no build step).

## License

MIT
