# Security policy

## Reporting a problem

If you find a security or privacy problem in wifi-scan, please **don't open a public issue**. Report it privately instead:

1. Go to the [Security tab](https://github.com/have-you-tried-restarting/wifi-scan/security) of this repository.
2. Click **Report a vulnerability** and describe what you found.

Only the maintainer can see these reports. This is a hobby project, so there's no fixed response time, but security reports come first. Only the latest version gets fixes.

Found a weakness in your router or another device? That one goes to whoever makes the device.

## What the app can access

| What | How it's used |
| --- | --- |
| Your saved wifi password | Read from Windows to grade its strength, in memory only. Never shown, saved or sent. |
| Devices on your network | Pinged, checked for open ports and asked for their names. It never tries passwords or exploits. |
| `%LOCALAPPDATA%\wifi-scan` | Scan history, device names and settings, on your PC only. |
| The internet | Only for the optional internet tests and the optional maker list. |

The interface is a web page served on `127.0.0.1` only. Every request needs a random key made at launch, and requests with any other host name are refused.

## Things worth reporting

- Any way another device or website could reach the app or read its results.
- Any way a device's name or reply could run code or commands on the PC doing the scan.
- Anything that sends or saves more than described above.
