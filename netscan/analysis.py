"""Turns raw scan facts into findings (with fixes), a score, device types and channel advice."""
import ipaddress, re
from datetime import date, datetime
from .probe import PORTS

SEV_COST = {"high": 18, "medium": 7, "low": 2, "info": 0, "good": 0}


def finding(fid, sev, area, title, detail, fix=None, ref=None):
    return {"id": fid, "severity": sev, "area": area, "title": title, "detail": detail, "fix": fix, "ref": ref}


def score(findings):
    cost = sum(SEV_COST[f["severity"]] for f in findings)
    value = max(0, 100 - cost)
    grade = "A" if value >= 90 else "B" if value >= 75 else "C" if value >= 60 else "D" if value >= 40 else "F"
    counts = {s: sum(f["severity"] == s for f in findings) for s in SEV_COST}
    words = {"A": "Well protected", "B": "Mostly safe, a few things to fix", "C": "Some real risks",
             "D": "Several serious risks", "F": "Unsafe"}
    return {"value": value, "grade": grade, "summary": words[grade], "counts": counts}


# ---- MAC addresses -------------------------------------------------------------------

def norm_mac(mac):
    h = re.sub(r"[^0-9a-f]", "", (mac or "").lower())
    return ":".join(h[i:i + 2] for i in range(0, 12, 2)) if len(h) == 12 else None


def randomized_mac(mac):
    """Phones and laptops use made-up 'private' addresses: the locally-administered bit is set."""
    m = norm_mac(mac)
    return bool(m) and bool(int(m[:2], 16) & 0x02)


def vendor(mac, oui):
    m = norm_mac(mac)
    if not m:
        return None
    if randomized_mac(m):
        return None  # made-up address: no real maker to look up
    return oui.get(m[:8].replace(":", "").upper()) if oui else None


# ---- device types --------------------------------------------------------------------

TYPE_RULES = [  # (type, label, vendor regex, ports, name regex)
    ("printer", "Printer", r"brother|canon|epson|hewlett|hp inc|kyocera|lexmark|ricoh|xerox", {631, 9100, 515}, r"printer|print|epson|brother|canon|hp[a-f0-9]{6}"),
    ("camera", "Camera", r"hikvision|dahua|axis|reolink|wyze|ezviz|amcrest|foscam|uniview|arlo", {554}, r"cam|ipc|nvr|dvr"),
    ("tv", "TV / streamer", r"samsung|lg elec|sony|roku|tcl|hisense|vizio|philips|sharp|panasonic|amazon", {8001, 8002, 7676, 9080}, r"tv|roku|firetv|fire-tv|bravia|shield|chromecast|appletv|apple-tv"),
    ("cast", "Cast device", r"google", {8008, 8009}, r"chromecast|nest|google-home|googlehome"),
    ("speaker", "Speaker", r"sonos|bose|harman|bang", {1400}, r"sonos|echo|homepod|speaker"),
    ("console", "Game console", r"nintendo|sony interactive|microsoft", set(), r"xbox|playstation|ps4|ps5|switch|nintendo"),
    ("nas", "Storage (NAS)", r"synology|qnap|western digital|seagate|asustor|buffalo", {5000, 5001, 548, 2049}, r"nas|diskstation|synology|qnap"),
    ("iot", "Smart-home device", r"espressif|tuya|shelly|sonoff|itead|xiaomi|yeelight|ring|ecobee|nest labs|tp-link|wemo|belkin|lifx|signify|philips lighting|meross|broadlink|aqara|ezviz", {1883, 6668}, r"esp[-_]|tasmota|shelly|tuya|smart|plug|bulb|hue|ring|nest"),
    ("phone", "Phone / tablet", r"apple|samsung|xiaomi|oneplus|oppo|vivo|huawei|motorola|google", {62078, 5555}, r"iphone|ipad|android|galaxy|pixel|phone|oneplus|redmi"),
    ("pc", "Computer", r"intel|dell|lenovo|asus|micro-star|msi|gigabyte|acer|realtek|liteon|azurewave|hon hai", {135, 139, 445, 3389, 22, 5357}, r"desktop|laptop|pc|macbook|imac|workstation|-pc$"),
]


def guess_type(dev, gateway):
    if dev["ip"] == gateway:
        return "router", "Router"
    v, ports, name = (dev.get("vendor") or "").lower(), set(dev.get("ports") or []), (dev.get("hostname") or "").lower()
    upnp = (dev.get("upnp") or {}).get("kind") or ""
    if "MediaRenderer" in upnp or "dial" in upnp:
        return "tv", "TV / streamer"
    if 62078 in ports:
        return "phone", "iPhone / iPad"
    for t, label, vre, tports, nre in TYPE_RULES:
        if (name and re.search(nre, name)) or (ports & tports and t not in ("pc", "phone")):
            return t, label
    for t, label, vre, tports, nre in TYPE_RULES:
        if v and re.search(vre, v):
            return t, label
    if ports & {135, 139, 445}:
        return "pc", "Windows computer"
    if dev.get("randomized"):
        return "phone", "Phone, tablet or laptop"
    return "unknown", "Unknown device"


# ---- wifi ----------------------------------------------------------------------------

def wifi_findings(w, drv, pw, profiles):
    out = []
    auth, cipher = (w.get("auth") or "").upper(), (w.get("cipher") or "").upper() + (w.get("akm_cipher") or "").upper()
    if "OPEN" in auth or auth in ("", "NONE"):
        if "OWE" in (w.get("akm") or "").upper():
            out.append(finding("wifi-owe", "low", "wifi", "Enhanced Open network", "No password, but traffic is still encrypted (OWE). Others can join freely.", "Use a VPN for anything private."))
        else:
            out.append(finding("wifi-open", "high", "wifi", "This wifi has no password or encryption",
                               "Anyone nearby can see unencrypted traffic and join the network.",
                               "On your own network, turn on WPA3 or WPA2 (AES) in the router. On public wifi, use a VPN."))
    elif "WEP" in auth or "WEP" in cipher:
        out.append(finding("wifi-wep", "high", "wifi", "WEP encryption can be cracked in minutes", "WEP has been broken since 2004.",
                           "Switch the router to WPA2-AES or WPA3. Replace the router if it cannot."))
    elif "TKIP" in cipher:
        out.append(finding("wifi-tkip", "medium", "wifi", "Weak TKIP cipher in use", "TKIP is deprecated and slows wifi to 54 Mbit/s.",
                           "Set the router's wifi encryption to AES (CCMP) only."))
    elif auth.startswith("WPA") and "WPA2" not in auth and "WPA3" not in auth:
        out.append(finding("wifi-wpa1", "high", "wifi", "Outdated WPA (version 1) security", "WPA1 has known attacks.", "Switch the router to WPA2-AES or WPA3."))
    elif "WPA3" in auth:
        out.append(finding("wifi-wpa3", "good", "wifi", "WPA3 protection", "The strongest wifi security available today."))
    elif "WPA2" in auth:
        if drv.get("wpa3"):
            out.append(finding("wifi-wpa2", "low", "wifi", "WPA2 in use, but your PC supports WPA3",
                               "WPA2 passwords can be guessed offline if someone captures a login handshake. WPA3 stops that.",
                               "In the router's wifi settings pick WPA3 or 'WPA2/WPA3 mixed'. Older devices still connect in mixed mode."))
        else:
            out.append(finding("wifi-wpa2", "info", "wifi", "WPA2 protection", "Secure enough with a long, unique password."))
    if "ENTERPRISE" in auth or "802.1X" in (w.get("akm") or ""):
        out.append(finding("wifi-ent", "good", "wifi", "Enterprise login (802.1X)", "Each user has their own login. Make sure the server certificate is validated."))
    if pw.get("known"):
        sev = {0: "high", 1: "high", 2: "medium", 3: "good", 4: "good"}[pw["level"]]
        out.append(finding("wifi-password", sev, "wifi", f"Wifi password strength: {pw['label']}",
                           f"{pw['length']} characters, about {pw['bits']} bits of strength. " + " ".join(pw["notes"]),
                           None if sev == "good" else "Use 4+ random words or 14+ mixed characters, then update it on every device. Checked on this PC only; the password is never shown or stored."))
    rssi = w.get("rssi")
    if rssi is not None and rssi < -75:
        out.append(finding("wifi-weak", "low", "wifi", "Weak signal", f"Signal is {rssi} dBm. Expect drops and slow speed.",
                           "Move closer to the router, remove obstacles, or add a mesh node."))
    if w.get("band", "").startswith("2.4") and any(r in (drv.get("radios") or []) for r in ("802.11ac", "802.11ax")):
        out.append(finding("wifi-band", "info", "wifi", "Using 2.4 GHz", "Your PC supports faster 5/6 GHz bands.",
                           "If the router offers 5 GHz, connect to it (often a separate name or 'band steering')."))
    if (w.get("radio") or "") in ("802.11b", "802.11g", "802.11a"):
        out.append(finding("wifi-legacy", "low", "wifi", f"Old wifi standard ({w['radio']})", "Max ~54 Mbit/s and older security.", "Consider a newer router."))
    risky = [p["name"] for p in profiles if p["auto"] and any(a.lower() in ("open", "wep") for a in p["auth"]) and p["name"] != w.get("profile")]
    if risky:
        out.append(finding("wifi-autojoin", "medium", "wifi", f"{len(risky)} open network(s) saved with auto-connect",
                           "An attacker can create a network with the same name and your PC joins it automatically: " + ", ".join(risky[:8]),
                           "Settings > Network & internet > Wi-Fi > Manage known networks: forget them or turn off 'Connect automatically'."))
    if any(p["hidden"] for p in profiles):
        out.append(finding("wifi-hidden", "low", "wifi", "Saved hidden network", "Your PC keeps calling out the hidden network's name everywhere it goes, which can be tracked.",
                           "Hidden networks add no security. Make it visible on the router."))
    cur = next((p for p in profiles if p["name"] == w.get("profile")), None)
    if cur and cur["randomized_mac"].lower().startswith("disabled") and "PUBLIC" not in (w.get("_category") or "").upper():
        out.append(finding("wifi-randmac", "info", "privacy", "Random hardware address is off for this network",
                           "Networks can recognise this PC across visits.", "Settings > Network & internet > Wi-Fi > this network > Random hardware addresses."))
    return out


def channel_advice(nets, my):
    """Least-crowded channel per band, weighting stronger neighbours more."""
    def load(ch, band):
        total = 0
        for n in nets:
            if n.get("band") != band or n.get("bssid") == (my or {}).get("bssid") or not n.get("channel"):
                continue
            w = (n.get("signal") or 0) / 100
            d = abs(n["channel"] - ch)
            total += w * (max(0, 1 - d / 5) if band.startswith("2.4") else (1 if d < 4 else 0))
        return round(total, 2)
    advice = {}
    for band, chans in (("2.4 GHz", [1, 6, 11]), ("5 GHz", [36, 40, 44, 48, 149, 153, 157, 161]), ("6 GHz", [5, 21, 37, 53, 69, 85])):
        if any(n.get("band") == band for n in nets) or (my or {}).get("band") == band:
            loads = {c: load(c, band) for c in chans}
            best = min(loads, key=loads.get)
            advice[band] = {"loads": loads, "best": best}
    return advice


def nearby_findings(nets, my):
    out = []
    if not my:
        return out
    twins = [n for n in nets if n["ssid"] == my["ssid"] and n["bssid"] != (my.get("bssid") or "").lower()]
    for t in twins:
        weaker = (t.get("auth") or "").lower().startswith(("open", "wep")) and not (my.get("auth") or "").lower().startswith("open")
        if weaker:
            out.append(finding(f"twin-{t['bssid']}", "high", "nearby", "Possible fake copy of your network (evil twin)",
                               f"Another access point uses the name '{my['ssid']}' with {t.get('auth')} security ({t['bssid']}, channel {t.get('channel')}).",
                               "If you don't own it, someone may be trying to trick devices into joining. Don't connect to it; consider renaming your network."))
        elif t["bssid"][:8] != (my.get("bssid") or "").lower()[:8] and t["bssid"][3:8] != (my.get("bssid") or "").lower()[3:8]:
            out.append(finding(f"twin-{t['bssid']}", "low", "nearby", "Another access point with your network's name",
                               f"{t['bssid']} on channel {t.get('channel')} ({t.get('signal')}%). Normal for mesh systems and extenders, suspicious otherwise.",
                               "Check it is one of your own access points."))
    same = [n for n in nets if n.get("channel") == my.get("channel") and n["bssid"] != (my.get("bssid") or "").lower() and n["ssid"] != my["ssid"]]
    if len(same) >= 3:
        out.append(finding("channel-crowded", "low", "nearby", f"{len(same)} other networks on your channel ({my.get('channel')})",
                           "Shared channels mean slower, less stable wifi.", "See Nearby for a less crowded channel and set it in the router."))
    mine = next((n for n in nets if n["bssid"] == (my.get("bssid") or "").lower()), None)
    if mine and (mine.get("utilization") or 0) > 60:
        out.append(finding("channel-busy", "low", "nearby", f"Your access point's channel is {mine['utilization']}% busy", "Heavy airtime use slows everyone down.", "Try another channel or band."))
    return out


# ---- addressing, router, devices, PC -------------------------------------------------

def private(ip):
    try:
        return ipaddress.ip_address(ip.split("%")[0]).is_private
    except ValueError:
        return False


def network_findings(net, neighbors, history_gw_mac, gw_mac):
    out = []
    dns = net.get("dns4", [])
    from .internet import PUBLIC_DNS
    odd = [d for d in dns if not private(d) and d not in PUBLIC_DNS]
    if odd:
        out.append(finding("dns-unknown", "medium", "network", "DNS set to an unknown server",
                           f"Your PC asks {', '.join(odd)} to look up websites. A hostile DNS server can send you to fake sites.",
                           "If you didn't set it, change DNS in the router to your provider or a known one (1.1.1.1, 9.9.9.9)."))
    if net.get("dhcp_server") and net.get("gateway") and net["dhcp_server"] != net["gateway"] and private(net["dhcp_server"]):
        out.append(finding("dhcp-other", "low", "network", "Addresses handed out by a device other than the router",
                           f"DHCP server is {net['dhcp_server']}, router is {net['gateway']}. Fine if you run Pi-hole or similar; otherwise it could be a rogue DHCP server.",
                           "Check what device that is."))
    by_mac = {}
    for n in neighbors:
        m = norm_mac(n["mac"])
        if m and not m.startswith(("01:00:5e", "33:33", "ff:ff")):
            by_mac.setdefault(m, []).append(n["ip"])
    gw = net.get("gateway")
    for m, ips in by_mac.items():
        if len(ips) > 1 and gw in ips:
            out.append(finding("arp-spoof", "high", "network", "Possible ARP spoofing (traffic interception)",
                               f"The router's address {gw} shares hardware address {m} with {', '.join(i for i in ips if i != gw)}. Someone may be sitting between you and the router.",
                               "Disconnect, restart the router, and look for unknown devices. Use a VPN until it's resolved."))
    if history_gw_mac and gw_mac and history_gw_mac != gw_mac:
        out.append(finding("gw-changed", "medium", "network", "The router's hardware address changed since the last scan",
                           f"It was {history_gw_mac}, now {gw_mac}. Normal if you replaced the router; otherwise a sign of interception.",
                           "If you didn't change the router, treat this network as unsafe and scan again."))
    if net.get("v6_global") and not net.get("v6_temp"):
        out.append(finding("ipv6-privacy", "low", "privacy", "IPv6 privacy addresses are off", "Websites can track this PC by its fixed IPv6 address.",
                           "Run as admin: netsh interface ipv6 set privacy state=enabled"))
    return out


def router_findings(r):
    out = []
    ports, web = set(r.get("ports") or []), r.get("web") or {}
    if ports & {23}:
        out.append(finding("router-telnet", "high", "router", "Router has Telnet open", "Unencrypted remote login. Common target for botnets.", "Disable Telnet in the router admin page, or update firmware."))
    if ports & {7547}:
        out.append(finding("router-tr069", "medium", "router", "ISP remote management port (TR-069) reachable", "Port 7547 was used by big router worms. Usually managed by your ISP.", "Ask your ISP or update the router firmware."))
    if ports & {21}:
        out.append(finding("router-ftp", "medium", "router", "Router runs an FTP server", "Shared USB storage over an unencrypted protocol.", "Turn off FTP / USB sharing if you don't use it."))
    http_only = [p for p, w in web.items() if w and not w.get("tls")]
    https = [p for p, w in web.items() if w and w.get("tls")]
    if http_only and not https:
        out.append(finding("router-http", "medium", "router", "Router admin page is not encrypted",
                           f"Its login page is on plain HTTP (port {http_only[0]}). Anyone on the wifi can capture the admin password when you log in.",
                           "Turn on HTTPS for the admin page if the router offers it, and use a long admin password."))
    if any((w or {}).get("basic_auth") for w in web.values()):
        out.append(finding("router-basic", "low", "router", "Admin page uses basic browser login", "Old login style that resends the password with every click.", "Update firmware."))
    up = r.get("upnp") or {}
    if up.get("igd"):
        maps = up.get("mappings") or []
        out.append(finding("router-upnp", "medium" if maps else "low", "router", "UPnP port forwarding is on",
                           "Any app or infected device inside can open ports to the internet without asking." + (f" {len(maps)} ports are open that way right now." if maps else ""),
                           "Turn off UPnP in the router unless a console or app needs it."))
        for m in maps:
            out.append(finding(f"upnp-map-{m['protocol']}-{m['external']}", "low", "router", f"Port {m['external']}/{m['protocol']} forwarded to {m['internal_ip']}",
                               f"Opened by: {m.get('description') or 'unknown'}. Reachable from the internet.", "Remove it in the router if you don't recognise it."))
    if (r.get("natpmp") or {}).get("enabled"):
        out.append(finding("router-natpmp", "low", "router", "NAT-PMP / PCP is on", "Like UPnP: devices can open router ports on their own.", "Turn it off if nothing needs it."))
    if (r.get("double_nat")):
        out.append(finding("double-nat", "info", "router", "Double NAT or carrier-grade NAT", r["double_nat"], "Port forwarding and some games/calls may not work; ask your ISP for a public IP or bridge mode."))
    return out


def device_findings(devices, gateway, me):
    out = []
    for d in devices:
        if d["ip"] == me:
            continue
        who = d.get("name") or d.get("hostname") or d.get("vendor") or d["ip"]
        for p in d.get("ports") or []:
            svc, risk, why = PORTS.get(p, (str(p), "info", ""))
            if d["ip"] == gateway and p in (23, 21, 7547, 80, 8080, 443, 53, 1900, 5000, 49152):
                continue  # handled as router findings
            if risk in ("high", "medium"):
                out.append(finding(f"port-{d['ip']}-{p}", risk, "devices", f"{svc} open on {who}", f"{d['ip']}:{p}. {why}",
                                   "Turn the service off on that device or update it. If it's a camera or IoT gadget, change its default password and update firmware.", d["ip"]))
        if d.get("new"):
            out.append(finding(f"new-{d.get('mac') or d['ip']}", "info", "devices", f"New device: {who}", f"First seen this scan at {d['ip']}.", "If you don't recognise it, block it in the router and change the wifi password."))
    unknown = [d for d in devices if d.get("type") == "unknown" and d["ip"] not in (gateway, me)]
    if len(unknown) >= 3:
        out.append(finding("devices-unknown", "info", "devices", f"{len(unknown)} devices could not be identified",
                           "Download the maker list in Devices and give names to the ones you know.", None))
    iot = [d for d in devices if d.get("type") in ("iot", "camera", "tv", "cast", "speaker")]
    if len(iot) >= 2:
        out.append(finding("iot-guest", "low", "devices", f"{len(iot)} smart devices share the network with your computers",
                           "Smart gadgets rarely get security updates. If one is hacked, it can reach your PC and phone.",
                           "Put them on the router's guest or IoT network."))
    return out


def pc_findings(s, category, wifi_open):
    out = []
    fw = {p["name"]: p for p in s.get("firewall") or []}
    cur = fw.get(category if category in ("Public", "Private") else "Domain") or {}
    if cur and not cur.get("enabled"):
        out.append(finding("pc-firewall", "high", "pc", f"Windows Firewall is off for {category} networks", "Other devices can reach every service on this PC.", "Settings > Privacy & security > Windows Security > Firewall: turn it on."))
    elif cur:
        out.append(finding("pc-firewall", "good", "pc", "Windows Firewall is on", f"Active for {category} networks."))
    if category == "Private":
        out.append(finding("pc-private", "high" if wifi_open else "info", "pc", "This network is marked Private (trusted)",
                           "Your PC is discoverable and may share files here." + (" On open wifi that's dangerous." if wifi_open else " Fine on your own home network."),
                           "Settings > Network & internet > Wi-Fi > this network > Public network."))
    for key, label in (("discovery", "Network discovery"), ("sharing", "File and printer sharing")):
        on = [p for p in (s.get(key) or []) if "Public" in p or p == "Any"]
        if on:
            out.append(finding(f"pc-{key}-public", "medium", "pc", f"{label} allowed on Public networks", "Other people on public wifi can see or reach this PC.",
                               "Control Panel > Network and Sharing Center > Advanced sharing settings > Public: turn it off."))
    if s.get("shares"):
        out.append(finding("pc-shares", "low", "pc", f"This PC shares {len(s['shares'])} folder(s)", ", ".join(x["name"] for x in s["shares"]),
                           "Stop sharing folders you don't need: right-click > Properties > Sharing."))
    if s.get("smb1"):
        out.append(finding("pc-smb1", "high", "pc", "Old SMBv1 file sharing is enabled", "SMBv1 was used by WannaCry ransomware.", "Turn Windows features on or off > uncheck SMB 1.0/CIFS."))
    if s.get("rdp") == 0 and "home" not in ((s.get("os") or {}).get("name") or "").lower():
        out.append(finding("pc-rdp", "medium", "pc", "Remote Desktop is on", "Attackers guess passwords on it.", "Settings > System > Remote Desktop: off, unless you need it."))
    d = s.get("defender")
    if d and not d.get("realtime") and not [a for a in s.get("antivirus") or [] if "defender" not in a.lower()]:
        out.append(finding("pc-av", "high", "pc", "Real-time virus protection is off", "No antivirus is watching this PC.", "Windows Security > Virus & threat protection: turn on Real-time protection."))
    if (s.get("proxy") or {}).get("enabled") or (s.get("proxy") or {}).get("pac"):
        p = s["proxy"]
        out.append(finding("pc-proxy", "medium", "pc", "A web proxy is set", f"Your web traffic goes through {p.get('server') or p.get('pac')}. Malware sets proxies to spy on browsing.",
                           "If you didn't set it: Settings > Network & internet > Proxy: turn it off."))
    if s.get("vpn"):
        out.append(finding("pc-vpn", "good", "pc", "A VPN is connected", ", ".join(s["vpn"])))
    if (s.get("hosts") or 0) > 0:
        out.append(finding("pc-hosts", "info", "pc", f"Hosts file has {s['hosts']} custom entries", "These override DNS for some names. Normal for ad blockers and dev tools; malware also uses it.",
                           "Review C:\\Windows\\System32\\drivers\\etc\\hosts."))
    lu = s.get("lastUpdate")
    if lu:
        try:
            age = (date.today() - datetime.strptime(lu, "%Y-%m-%d").date()).days
            if age > 45:
                out.append(finding("pc-updates", "medium", "pc", f"Last Windows update was {age} days ago", "Network attacks often use bugs that updates fix.", "Settings > Windows Update > Check for updates."))
        except ValueError:
            pass
    exposed = [l for l in s.get("listen") or [] if l["addr"] in ("0.0.0.0", "::") and l["port"] in PORTS and PORTS[l["port"]][1] in ("high", "medium") and l["port"] not in (135, 139, 445)]
    for l in exposed:
        out.append(finding(f"pc-listen-{l['port']}", "medium", "pc", f"This PC listens on port {l['port']} ({PORTS[l['port']][0]})",
                           f"Program: {l.get('proc') or 'unknown'}. Reachable from the network unless the firewall blocks it.", "Close the program or block it in the firewall if not needed."))
    return out


def internet_findings(i):
    out = []
    if not i:
        return out
    if i.get("captive") and not i["captive"].get("ok"):
        out.append(finding("net-captive", "medium", "internet", "Web traffic is being redirected", "A captive portal (login page) or a device is changing plain web traffic.", "If this is hotel/café wifi, log in through the portal. At home this is suspicious."))
    for h in i.get("https") or []:
        if h.get("trusted") is False:
            out.append(finding(f"net-mitm-{h['host']}", "high", "internet", "HTTPS connection could not be verified",
                               f"{h['host']}: {h.get('error')}. Issuer: {h.get('issuer')}. Something may be intercepting encrypted traffic.",
                               "Stop using this network for logins. Check for proxy or security software that inspects HTTPS."))
    d = i.get("dns") or {}
    if d.get("nxdomain_hijack"):
        out.append(finding("dns-hijack", "medium", "internet", "DNS answers for websites that don't exist",
                           f"Your DNS returns {', '.join(d.get('nxdomain_answer') or [])} for a made-up name. ISPs do this for ads; it also breaks security tools.", "Switch DNS to 1.1.1.1 or 9.9.9.9 in the router."))
    if d.get("tampered"):
        out.append(finding("dns-tamper", "high", "internet", "DNS gives a wrong answer for a well-known name", "one.one.one.one did not resolve to Cloudflare. DNS may be tampered with.", "Change DNS servers and restart the router."))
    if d.get("dnssec") is False:
        out.append(finding("dns-dnssec", "info", "internet", "Your DNS does not check DNSSEC signatures", "Forged DNS answers would not be caught.", "1.1.1.1, 8.8.8.8 and 9.9.9.9 all validate DNSSEC."))
    lat = (i.get("latency") or {})
    for where, label in (("gateway", "to the router"), ("internet", "to the internet")):
        st = lat.get(where) or {}
        if st.get("loss", 0) >= 5:
            out.append(finding(f"loss-{where}", "low", "internet", f"{st['loss']}% packet loss {label}", "Expect stutter in calls and games.", "Move closer to the router or check cables / the ISP line."))
    rows = [r for r in i.get("route") or [] if r.get("kind")]
    private_hops = [r for r in rows[:4] if r["kind"] == "private"]
    if len(private_hops) >= 2:
        out.append(finding("double-nat-trace", "info", "internet", "Double NAT detected on the route", f"First hops: {', '.join(r['ip'] for r in private_hops)}. Two routers translate addresses.", "Put the ISP modem in bridge mode, or ignore if nothing breaks."))
    if any(r["kind"] == "cgnat" for r in rows[:5]):
        out.append(finding("cgnat", "info", "internet", "Carrier-grade NAT (shared public IP)", "Your ISP shares one public address between customers. Port forwarding won't work.", "Ask the ISP for a public IPv4 or use IPv6."))
    sp = i.get("speed") or {}
    if sp.get("down_mbps") is not None and sp["down_mbps"] < 10:
        out.append(finding("speed-slow", "low", "internet", f"Slow download: {sp['down_mbps']} Mbit/s", "Below what HD video needs.", "Check signal, other users, or your plan."))
    if i.get("identity", {}).get("warp") == "on":
        out.append(finding("warp", "good", "internet", "Cloudflare WARP is on", "Traffic is encrypted to Cloudflare."))
    return out
