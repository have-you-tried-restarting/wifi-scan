<p align="center"><img src="docs/icon.png" width="88" alt="wifi-scan icon"></p>

<h1 align="center">wifi-scan</h1>

<p align="center"><b>Find out what your wifi isn't telling you.</b><br>
How secure it is, every device on it, what your router leaves open, and how to fix what's wrong.</p>

<p align="center">
  <a href="https://github.com/have-you-tried-restarting/wifi-scan/releases/latest"><img src="https://img.shields.io/github/v/release/have-you-tried-restarting/wifi-scan?style=for-the-badge&color=3B82F6&label=download%20for%20windows" alt="Download for Windows"></a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Windows-10%20%7C%2011-0078D4?style=flat-square&logo=windows&logoColor=white" alt="Windows 10 or 11">
  <img src="https://img.shields.io/badge/admin%20rights-not%20needed-22C55E?style=flat-square" alt="No admin rights needed">
  <img src="https://img.shields.io/badge/uploads-none-22C55E?style=flat-square" alt="Your scan results are never uploaded">
  <img src="https://img.shields.io/badge/Python-3.9%2B-3776AB?style=flat-square&logo=python&logoColor=white" alt="Python 3.9 or newer, only needed to run from source">
  <a href="LICENSE"><img src="https://img.shields.io/badge/licence-MIT-555?style=flat-square" alt="MIT licence"></a>
</p>

<p align="center"><img src="docs/showcase.gif" alt="A tour of wifi-scan with a made-up network: a live scan with a radar that lights up as devices answer and a feed of what it finds; the Overview with a score of 62 out of 100 and a map of ten devices; then the Devices, Router, Nearby wifi and Internet pages" width="900"></p>

<p align="center"><sub>Every picture here shows a made-up network.</sub></p>

<p align="center">
  <b>Score your wifi</b> &nbsp;·&nbsp; <b>See every device</b> &nbsp;·&nbsp; <b>Check your router</b> &nbsp;·&nbsp; <b>Find a clearer channel</b> &nbsp;·&nbsp; <b>Get plain-English fixes</b>
</p>

---

## Quick start

1. Go to the **[latest release](../../releases/latest)**.
2. Download **`wifi-scan.exe`**. There's nothing to install.
3. Double-click it and press **Start scan**.

> [!NOTE]
> **"Windows protected your PC"?** The app isn't code-signed (certificates cost money), so SmartScreen is cautious. Click **More info**, then **Run anyway**. Rather check first? All the code is right here, and you can [run it from source](#run-it-from-source).

> [!IMPORTANT]
> Only scan networks you own or have permission to test. Scanning someone else's may be illegal where you live.

## What's inside

<table>
<tr>
<td width="50%"><img src="docs/screens/overview.png" alt="Overview page with a security score of 62 out of 100, a count of problems by severity and a map of the devices on the network"></td>
<td>

### Overview
One score from 0 to 100, a map of your network, and every problem sorted by how much it matters. Each one says what it means and how to fix it.

</td>
</tr>
<tr>
<td>

### Live scan
Watch it work. Devices pop up on the radar as they answer, next to a running list of what it's finding. You can keep browsing the app while it scans.

</td>
<td width="50%"><img src="docs/screens/scan.png" alt="A scan at 57 percent, with a radar showing ten devices and a feed of the open ports found on each"></td>
</tr>
<tr>
<td width="50%"><img src="docs/screens/devices.png" alt="Devices page listing each device with its type, maker, hardware address and open ports, with a camera's Telnet port flagged in red"></td>
<td>

### Devices
Everything that answers, even devices that ignore pings, with a best guess at what each one is. Checks 47 ports on each and flags the risky ones. **Spots devices that are new since your last scan**, lets you give them names, and can wake them up.

</td>
</tr>
<tr>
<td>

### Router
What your router shows to anyone on the wifi. Is its login page encrypted? **Which ports have apps opened to the internet?** Are you behind two routers? Plus a checklist for the settings only you can check.

</td>
<td width="50%"><img src="docs/screens/router.png" alt="Router page showing an unencrypted admin page, automatic port opening switched on, open ports and a checklist"></td>
</tr>
<tr>
<td width="50%"><img src="docs/screens/nearby.png" alt="Nearby wifi page with bars for how crowded each channel is, the best channel marked, and a list of networks in range"></td>
<td>

### Nearby wifi
Every network in range and the least crowded channel for yours. Warns you if a network is **copying your name with weaker security**, a common trick for stealing passwords.

</td>
</tr>
<tr>
<td>

### Internet
Speed, latency, packet loss and the fastest DNS server for you. Also checks whether something is tampering with your DNS or intercepting HTTPS. These tests only run if you turn them on.

</td>
<td width="50%"><img src="docs/screens/internet.png" alt="Internet page with download and upload speed, connection details, safety checks, latency and DNS speeds"></td>
</tr>
<tr>
<td width="50%"><img src="docs/screens/pc.png" alt="This PC page with firewall, antivirus, network type and VPN status, and the programs listening for connections"></td>
<td>

### This PC
How exposed your own computer is: firewall, antivirus, shared folders, Remote Desktop, old SMBv1 file sharing, and every program listening for connections.

</td>
</tr>
</table>

Also: live signal and response-time charts, wifi password strength, a history of your scans, dark and light themes, optional sounds, a printable report, and JSON or CSV export.

<details>
<summary><b>The full list of checks</b></summary>

**Your connection**
- Security type (Open, WEP, WPA, WPA2, WPA3, Enterprise), key exchange and cipher
- Strength of the saved wifi password. It's graded on your PC and never shown, stored or sent.
- Signal, link speed, band, channel and wifi generation (Wi-Fi 4 to 7)
- Whether your adapter supports WPA3 when the network isn't using it
- Saved networks that join without a password, hidden networks and random hardware addresses

**Devices**
- Found by pinging every address, plus Windows' own address table
- Names from DNS, mDNS (Apple, Android, Linux), NetBIOS (Windows) and UPnP (TVs, consoles, speakers)
- Maker, from IEEE's public list (an optional one-time 3 MB download)
- Risky services: Telnet, FTP, SMB, Remote Desktop, VNC, ADB, open databases, MQTT, camera streams and more

**Router**
- Open ports, HTTP or HTTPS admin page, login style and certificate
- UPnP port forwards and which app opened each one, NAT-PMP, double NAT and carrier-grade NAT

**Network safety**
- ARP spoofing (another device pretending to be the router) and a router hardware address that changed between scans
- Unknown DNS servers, addresses handed out by something other than the router, IPv6 privacy addresses

**This PC**
- Firewall per network type, discovery and sharing on public networks, shared folders, SMBv1, Remote Desktop, antivirus, proxy, VPN, hosts file and Windows update age

**Internet (optional)**
- Speed, latency, jitter and packet loss, public IP, provider and rough location
- DNS speed, DNS hijacking and tampering, DNSSEC, captive portals, HTTPS interception, IPv6, largest packet size and the route to the internet
</details>

## Private by design

| | |
|---|---|
| 🔒 **Your results stay on your PC** | No accounts, ads, analytics or tracking. Scan history lives in `%LOCALAPPDATA%\wifi-scan`. |
| 🌐 **Internet only when you ask** | The internet tests contact Cloudflare, ipinfo.io, Google, Quad9 and Microsoft's connection check, plus DNS lookups for two test names. The app lists them all. The maker list comes from ieee.org. Nothing else goes online. |
| 🔑 **Your wifi password is never shown** | It's graded in memory and not saved, displayed or sent. |
| 🚪 **Nobody else can open it** | The app only listens on your own PC and uses a new random key every time it starts. |
| 👀 **It looks, it doesn't touch** | It never tries passwords, attacks devices or changes router settings. |
| 🙈 **Safe to screenshot** | *Hide private details* blurs names and addresses. |

## FAQ

<details>
<summary><b>The Nearby page is empty.</b></summary>

Windows hides nearby networks from apps unless location is on. Turn it on in **Settings → Privacy & security → Location**, then press **Rescan**.
</details>

<details>
<summary><b>Some details are missing.</b></summary>

The app reads wifi details from Windows' own tools and expects them in English, so other display languages show less. A few checks, such as SMBv1 status, work better as administrator.
</details>

<details>
<summary><b>It didn't find all my devices.</b></summary>

Sleeping phones often don't answer, so wake them and scan again. On networks with more than 1,024 addresses, only the 254 around your PC are checked. Guest networks usually hide devices from each other.
</details>

<details>
<summary><b>It opened in my browser instead of its own window.</b></summary>

The window needs Microsoft Edge WebView2, which Windows 10 and 11 normally include. Without it, the app uses your browser and works the same.
</details>

<details>
<summary><b>Does a good score mean I'm safe?</b></summary>

It means none of these checks found much. The app can't see settings behind your router's login or test for every flaw, so go through the checklist on the Router page too.
</details>

<details>
<summary><b>How do I remove it?</b></summary>

Delete `wifi-scan.exe` and the folder `%LOCALAPPDATA%\wifi-scan`.
</details>

## Run it from source

Needs [Python](https://www.python.org/downloads/) 3.9 or newer and nothing else.

1. Click the green **Code** button, then **Download ZIP**, and unzip it.
2. Double-click **`Start wifi-scan.bat`**. The app opens in your browser.

| Command | What it does |
|---|---|
| `python app.py` | Runs the app (`pip install pywebview` gives it its own window) |
| `python app.py --cli` | Prints a scan in the terminal. Add `--internet` for the internet tests |
| `python -m unittest` | Runs the tests |
| `python tools/build.py` | Builds `dist/wifi-scan.exe` (needs `pip install pyinstaller pywebview`) |
| `python tools/showcase.py` | Re-records the pictures above from made-up data (needs `pip install playwright pillow`) |

`netscan/` is the scanner, `app.py` is the local server and `ui/` is the interface, in plain HTML, CSS and JavaScript.

## Contributing

Bug reports and ideas are very welcome: [open an issue](../../issues/new/choose). See [CONTRIBUTING.md](CONTRIBUTING.md), and [SECURITY.md](SECURITY.md) for reporting a security problem privately.

## Licence

[MIT](LICENSE). Free to use, change and share.

<p align="center"><br>If wifi-scan found something worth fixing, a ⭐ helps other people find it.</p>
