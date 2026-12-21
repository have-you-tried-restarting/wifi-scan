# wifi-scan

A small script that checks the wifi network you're connected to for common weak spots.

- **Wifi security**: tells you whether the network is Open, WEP, WPA, WPA2 or WPA3, and flags a weak TKIP cipher.
- **Devices**: pings every address on your local network (/24) and lists which ones answer.
- **Risky open ports** on each device: FTP, Telnet, unencrypted router admin pages, old Windows file sharing (NetBIOS/SMB), camera streams (RTSP), UPnP, Remote Desktop and VNC.

It's one Python file. It uses only the standard library, so there's nothing to install.

## Use

Windows 10/11 with Python 3.8 or newer:

```
python scan.py
```

Example output:

```
Wifi: MyHomeWifi  [WPA2-Personal / CCMP]
  OK: WPA2 is fine if password is long; WPA3 is better

You: 192.168.1.20   Router: 192.168.1.1   Scanning 192.168.1.0/24 ...
Found 3 devices answering ping.

192.168.1.1 (router):
   ! 80: HTTP admin page - login not encrypted
192.168.1.20 (you): no risky ports
192.168.1.35: no risky ports
```

Run the built-in tests with `python scan.py --selftest`.

## Limits

- **Windows only.** It reads wifi details from `netsh`.
- **Assumes a /24 network**, which is normal for home routers.
- **Misses devices that ignore ping.** Some phones and firewalled PCs don't answer ping, so they won't show up.
- **Doesn't check your wifi password strength, router firmware, WPS, or admin password.** Check those yourself in your router's settings.

## Only scan networks you own

Scanning a network you don't own or don't have permission to test may be illegal where you live. Use this on your own network.

## License

MIT
