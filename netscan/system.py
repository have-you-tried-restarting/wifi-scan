"""Reads Windows network and security state through netsh, PowerShell and the WLAN API.
netsh labels are English; other display languages get fewer details (shortcut: add label maps per locale when someone asks)."""
import ctypes, json, os, re, subprocess, sys, time

WINDOWS = sys.platform == "win32"
NOWIN = 0x08000000 if WINDOWS else 0  # CREATE_NO_WINDOW: no console flashes from the app


def run(cmd, timeout=60):
    try:
        # stdin=DEVNULL: windowless (packaged) apps have no stdin handle and subprocess fails without it
        p = subprocess.run(cmd, capture_output=True, stdin=subprocess.DEVNULL, timeout=timeout, creationflags=NOWIN)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    raw = p.stdout
    for enc in ("utf-8", "mbcs" if WINDOWS else "latin-1", "latin-1"):
        try:
            return raw.decode(enc).replace("\r\n", "\n").replace("\r", "")
        except (UnicodeDecodeError, LookupError):
            pass


def ps_json(script, env=None, timeout=60):
    cmd = ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command",
           "[Console]::OutputEncoding=[Text.Encoding]::UTF8;" + script]
    try:
        p = subprocess.run(cmd, capture_output=True, stdin=subprocess.DEVNULL, timeout=timeout, creationflags=NOWIN,
                           env={**os.environ, **(env or {})})
        return json.loads(p.stdout.decode("utf-8-sig") or "null")
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return None


def kv_blocks(text, starter):
    """netsh prints 'Key : Value' lines; split into blocks that begin with `starter`."""
    blocks, cur = [], None
    for line in text.splitlines():
        m = re.match(r"^\s*([^:]+?)\s*:\s?(.*)$", line)
        if not m:
            continue
        k, v = m.group(1).strip(), m.group(2).strip()
        if k == starter:
            cur = {}
            blocks.append(cur)
        if cur is not None and k not in cur:
            cur[k] = v
    return blocks


def num(s, cast=float):
    m = re.search(r"-?\d+(\.\d+)?", s or "")
    return cast(m.group(0)) if m else None


AKM = {"00-0f-ac:01": "802.1X (Enterprise)", "00-0f-ac:02": "PSK (password)", "00-0f-ac:06": "PSK-SHA256",
       "00-0f-ac:08": "SAE (WPA3)", "00-0f-ac:12": "802.1X Suite-B 192-bit", "00-0f-ac:18": "OWE (Enhanced Open)",
       "00-0f-ac:05": "802.1X-SHA256", "00-0f-ac:03": "Fast transition 802.1X", "00-0f-ac:04": "Fast transition PSK",
       "00-0f-ac:09": "Fast transition SAE"}
CIPHER = {"00-0f-ac:02": "TKIP", "00-0f-ac:04": "CCMP-128 (AES)", "00-0f-ac:08": "GCMP-128", "00-0f-ac:09": "GCMP-256",
          "00-0f-ac:0a": "CCMP-256"}


def wifi_interfaces():
    out = []
    for b in kv_blocks(run(["netsh", "wlan", "show", "interfaces"]), "Name"):
        akm = re.search(r"akm\s*=\s*([0-9a-f:-]+).*cipher\s*=\s*([0-9a-f:-]+)", b.get("Connected Akm-cipher", ""), re.I)
        out.append({
            "name": b.get("Name"), "description": b.get("Description"), "mac": b.get("Physical address"),
            "state": b.get("State"), "ssid": b.get("SSID"), "bssid": b.get("AP BSSID") or b.get("BSSID"),
            "band": b.get("Band"), "channel": num(b.get("Channel"), int), "radio": b.get("Radio type"),
            "auth": b.get("Authentication"), "cipher": b.get("Cipher"), "mode": b.get("Connection mode"),
            "akm": AKM.get(akm.group(1).lower(), akm.group(1)) if akm else None,
            "akm_cipher": CIPHER.get(akm.group(2).lower(), akm.group(2)) if akm else None,
            "rx_mbps": num(b.get("Receive rate (Mbps)")), "tx_mbps": num(b.get("Transmit rate (Mbps)")),
            "signal": num(b.get("Signal"), int), "rssi": num(b.get("Rssi"), int), "profile": b.get("Profile"),
            "network_type": b.get("Network type"),
        })
    return out


def connected_wifi():
    for i in wifi_interfaces():
        if (i["state"] or "").lower() == "connected":
            return i
    return None


def driver():
    t = run(["netsh", "wlan", "show", "drivers"])
    b = (kv_blocks(t, "Interface name") or [{}])[0]
    return {"driver": b.get("Driver"), "vendor": b.get("Vendor"), "version": b.get("Version"), "date": b.get("Date"),
            "radios": b.get("Radio types supported", "").split(),
            "pmf": b.get("802.11w Management Frame Protection supported"),
            "wpa3": "WPA3" in t, "wifi7": "802.11be" in t, "wifi6": "802.11ax" in t}


def nearby_networks():
    """Every access point Windows last saw. Returns (list, error_text)."""
    t = run(["netsh", "wlan", "show", "networks", "mode=bssid"])
    if re.search(r"location", t, re.I) and "SSID" not in t:
        return [], "Windows hides nearby networks until location access is on: Settings > Privacy & security > Location."
    nets, ssid = [], None
    for line in t.splitlines():
        m = re.match(r"^\s*(SSID \d+|BSSID \d+|[^:]+?)\s*:\s?(.*)$", line)
        if not m:
            continue
        k, v = m.group(1).strip(), m.group(2).strip()
        if k.startswith("SSID "):
            ssid = {"ssid": v, "auth": None, "encryption": None}
        elif ssid is None:
            continue
        elif k == "Authentication":
            ssid["auth"] = v
        elif k == "Encryption":
            ssid["encryption"] = v
        elif k.startswith("BSSID "):
            nets.append({**ssid, "bssid": v.lower()})
        elif nets and nets[-1]["ssid"] == ssid["ssid"]:
            ap = nets[-1]
            if k == "Signal": ap["signal"] = num(v, int)
            elif k == "Radio type": ap["radio"] = v
            elif k == "Band": ap["band"] = v
            elif k == "Channel": ap["channel"] = num(v, int)
            elif k == "Connected Stations": ap["stations"] = num(v, int)
            elif k == "Channel Utilization": ap["utilization"] = num(re.sub(r"^\d+\s*", "", v), int)
    return nets, None


def wlan_scan():
    """Ask the wifi card to look for networks now (netsh only shows its cache)."""
    if not WINDOWS:
        return False
    try:
        api = ctypes.windll.wlanapi
        handle, ver = ctypes.c_void_p(), ctypes.c_uint32()
        if api.WlanOpenHandle(2, None, ctypes.byref(ver), ctypes.byref(handle)):
            return False

        class GUID(ctypes.Structure):
            _fields_ = [("d1", ctypes.c_uint32), ("d2", ctypes.c_uint16), ("d3", ctypes.c_uint16), ("d4", ctypes.c_ubyte * 8)]

        class INFO(ctypes.Structure):
            _fields_ = [("guid", GUID), ("desc", ctypes.c_wchar * 256), ("state", ctypes.c_uint32)]

        class LIST(ctypes.Structure):
            _fields_ = [("n", ctypes.c_uint32), ("i", ctypes.c_uint32), ("info", INFO * 1)]

        lst = ctypes.POINTER(LIST)()
        ok = False
        if not api.WlanEnumInterfaces(handle, None, ctypes.byref(lst)):
            arr = ctypes.cast(ctypes.byref(lst.contents.info), ctypes.POINTER(INFO * lst.contents.n)).contents
            for info in arr:
                ok = api.WlanScan(handle, ctypes.byref(info.guid), None, None, None) == 0 or ok
            api.WlanFreeMemory(lst)
        api.WlanCloseHandle(handle, None)
        return ok
    except (OSError, AttributeError, ValueError):
        return False


def wifi_profiles():
    """Saved networks this PC will join. Never reads the passwords."""
    names = re.findall(r"All User Profile\s*:\s*(.+)", run(["netsh", "wlan", "show", "profiles"]))
    out = []
    for n in (x.strip() for x in names):
        t = run(["netsh", "wlan", "show", "profile", f"name={n}"])
        auths = re.findall(r"^\s*Authentication\s*:\s*(.+)$", t, re.M)
        get = lambda k: (re.search(rf"^\s*{k}\s*:\s*(.+)$", t, re.M) or [None, None])[1]
        out.append({"name": n, "auth": sorted(set(a.strip() for a in auths)), "mode": get("Connection mode"),
                    "hidden": (get("Network broadcast") or "").lower().startswith("connect even"),
                    "randomized_mac": (get("MAC Randomization") or "").strip(), "cost": (get("Cost") or "").strip(),
                    "auto": "automatically" in (get("Connection mode") or "").lower()})
    return out


def password_strength(profile, ssid=""):
    """Grades the saved password of the current network on this PC. The password never leaves this function."""
    t = run(["netsh", "wlan", "show", "profile", f"name={profile}", "key=clear"])
    m = re.search(r"^\s*Key Content\s*:\s*(.+)$", t, re.M)
    if not m:
        return {"known": False}
    return grade_password(m.group(1).rstrip("\r"), ssid)


COMMON = {"password", "12345678", "123456789", "1234567890", "qwerty123", "qwertyuiop", "11111111", "00000000",
          "iloveyou", "password1", "admin123", "abcd1234", "87654321", "88888888", "12341234", "letmein1",
          "welcome1", "internet", "wireless", "sunshine", "football", "baseball", "princess", "superman"}


def grade_password(pw, ssid=""):
    import math
    pool = sum(n for cond, n in [(re.search(r"[a-z]", pw), 26), (re.search(r"[A-Z]", pw), 26),
                                 (re.search(r"\d", pw), 10), (re.search(r"[^A-Za-z0-9]", pw), 33)] if cond)
    bits = len(pw) * math.log2(pool or 1)
    notes = []
    if pw.lower() in COMMON or len(set(pw)) <= 3:
        bits, notes = min(bits, 10), notes + ["It is one of the most common passwords."]
    if pw.isdigit():
        bits, notes = min(bits, len(pw) * 2.5), notes + ["Only numbers (often a phone number or date)."]
    if ssid and len(ssid) > 3 and ssid.lower().replace(" ", "") in pw.lower().replace(" ", ""):
        bits, notes = bits * 0.6, notes + ["It contains the wifi name."]
    if re.search(r"(19|20)\d\d", pw):
        bits, notes = bits * 0.85, notes + ["It contains a year."]
    if len(pw) < 12:
        notes.append("Shorter than 12 characters.")
    level = 0 if bits < 35 else 1 if bits < 50 else 2 if bits < 65 else 3 if bits < 80 else 4
    return {"known": True, "level": level, "label": ["Very weak", "Weak", "Fair", "Strong", "Very strong"][level],
            "bits": round(bits), "length": len(pw), "notes": notes}


SNAPSHOT_PS = r"""
$ErrorActionPreference='SilentlyContinue'
$if=$env:WS_IF
$a=Get-NetAdapter -Name $if
$o=[ordered]@{}
$o.adapter=@{mac=$a.MacAddress;speed=$a.LinkSpeed;mtu=$a.MtuSize;driver=$a.DriverVersionString;driverDate="$($a.DriverDate)";index=$a.ifIndex}
$p=Get-NetConnectionProfile -InterfaceAlias $if
$o.profile=@{name=$p.Name;category="$($p.NetworkCategory)";v4="$($p.IPv4Connectivity)";v6="$($p.IPv6Connectivity)"}
$o.addrs=@(Get-NetIPAddress -InterfaceAlias $if | % {@{ip=$_.IPAddress;family="$($_.AddressFamily)";prefix=$_.PrefixLength;origin="$($_.PrefixOrigin)";suffix="$($_.SuffixOrigin)";state="$($_.AddressState)"}})
$o.routes=@(Get-NetRoute -InterfaceAlias $if -DestinationPrefix '0.0.0.0/0','::/0' | % {@{prefix=$_.DestinationPrefix;hop=$_.NextHop;metric=$_.RouteMetric}})
$o.dns=@(Get-DnsClientServerAddress -InterfaceAlias $if | % {@{family="$($_.AddressFamily)";servers=@($_.ServerAddresses)}})
$o.suffix=(Get-DnsClient -InterfaceAlias $if).ConnectionSpecificSuffix
$c=Get-CimInstance Win32_NetworkAdapterConfiguration -Filter "InterfaceIndex=$($a.ifIndex)"
$o.dhcp=@{enabled=$c.DHCPEnabled;server=$c.DHCPServer;obtained="$($c.DHCPLeaseObtained)";expires="$($c.DHCPLeaseExpires)"}
$o.neighbors=@(Get-NetNeighbor -InterfaceAlias $if -AddressFamily IPv4 | ? {$_.State -ne 'Unreachable' -and $_.LinkLayerAddress -and $_.LinkLayerAddress -ne '00-00-00-00-00-00'} | % {@{ip=$_.IPAddress;mac=$_.LinkLayerAddress;state="$($_.State)"}})
$o.firewall=@(Get-NetFirewallProfile | % {@{name="$($_.Name)";enabled=[bool]$_.Enabled;inbound="$($_.DefaultInboundAction)"}})
$procs=@{}; Get-Process | % {$procs[$_.Id]=$_.ProcessName}
$o.listen=@(Get-NetTCPConnection -State Listen | % {@{addr=$_.LocalAddress;port=$_.LocalPort;proc=$procs[[int]$_.OwningProcess];pid=$_.OwningProcess}})
$o.shares=@(Get-SmbShare | ? {-not $_.Special} | % {@{name=$_.Name;path=$_.Path}})
$s=Get-SmbServerConfiguration; $o.smb1=if($s){[bool]$s.EnableSMB1Protocol}else{$null}
$o.rdp=(Get-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server').fDenyTSConnections
$m=Get-MpComputerStatus; $o.defender=if($m){@{on=[bool]$m.AntivirusEnabled;realtime=[bool]$m.RealTimeProtectionEnabled;sigAge=$m.AntivirusSignatureAge}}else{$null}
$av=Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct; $o.antivirus=@($av | % {$_.displayName})
$ie=Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
$o.proxy=@{enabled=[bool]$ie.ProxyEnable;server=$ie.ProxyServer;pac=$ie.AutoConfigURL}
$o.vpn=@(Get-NetAdapter | ? {$_.Status -eq 'Up' -and $_.InterfaceDescription -match 'VPN|TAP-|TUN|WireGuard|Wintun|OpenVPN|Tailscale|ZeroTier|Cisco|Fortinet|PANGP|GlobalProtect|NordLynx|Proton|Mullvad|ExpressVPN'} | % {$_.InterfaceDescription})
$hf="$env:SystemRoot\System32\drivers\etc\hosts"; $o.hosts=@(Get-Content $hf | ? {$_ -match '^\s*[^#\s]'} ).Count
$g=@{}; foreach($grp in '@FirewallAPI.dll,-32752','@FirewallAPI.dll,-28502'){ $g[$grp]=@(Get-NetFirewallRule -Group $grp -Direction Inbound -Enabled True | % {"$($_.Profile)"} | Sort-Object -Unique) }
$o.discovery=$g['@FirewallAPI.dll,-32752']; $o.sharing=$g['@FirewallAPI.dll,-28502']
$os=Get-CimInstance Win32_OperatingSystem; $o.os=@{name=$os.Caption;version=$os.Version;build=$os.BuildNumber}
$h=Get-HotFix | ? InstalledOn | Sort-Object InstalledOn -Descending | Select-Object -First 1; $o.lastUpdate=if($h){$h.InstalledOn.ToString('yyyy-MM-dd')}else{$null}
$o | ConvertTo-Json -Depth 5 -Compress
"""


def snapshot(interface):
    """One PowerShell call for addressing, routes, DNS, DHCP, ARP and this PC's security settings."""
    return ps_json(SNAPSHOT_PS, {"WS_IF": interface}, timeout=90) or {}


def live(interface_name=None):
    w = connected_wifi()
    return {k: w.get(k) for k in ("ssid", "signal", "rssi", "rx_mbps", "tx_mbps", "channel", "band", "bssid")} if w else None
