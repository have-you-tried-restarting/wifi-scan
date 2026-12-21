"""Active checks against devices on the local network: ping, ports, banners, TLS, UPnP, NAT-PMP, Wake-on-LAN."""
import ipaddress, os, re, socket, ssl, statistics, struct, tempfile, time, urllib.request
import xml.etree.ElementTree as ET
from urllib.parse import urljoin
from concurrent.futures import ThreadPoolExecutor, as_completed
from .system import run

# port: (service, risk, why). risk: high | medium | low | info
PORTS = {
    21: ("FTP", "high", "Sends logins and files unencrypted."),
    22: ("SSH", "low", "Remote shell. Fine if the password is strong or keys are used."),
    23: ("Telnet", "high", "Unencrypted remote login, often with factory passwords. A favourite of IoT botnets."),
    25: ("SMTP", "low", "Mail server."),
    53: ("DNS", "info", "Name server. Normal on a router."),
    80: ("HTTP", "medium", "Web page without encryption. Logins here can be read by anyone on the network."),
    81: ("HTTP-alt", "medium", "Web page without encryption, common on cameras."),
    88: ("Kerberos", "info", "Windows domain login."),
    110: ("POP3", "low", "Unencrypted mail."),
    135: ("MS-RPC", "medium", "Windows remote procedure calls."),
    139: ("NetBIOS", "medium", "Old Windows file sharing."),
    143: ("IMAP", "low", "Unencrypted mail."),
    443: ("HTTPS", "info", "Encrypted web page."),
    445: ("SMB", "medium", "Windows file sharing. Keep it patched and never expose it to the internet."),
    515: ("LPD", "low", "Printer."),
    548: ("AFP", "low", "Apple file sharing."),
    554: ("RTSP", "medium", "Camera or media stream. Often viewable without a password."),
    631: ("IPP", "low", "Printer."),
    1080: ("SOCKS", "medium", "Proxy server. An open proxy lets others route traffic through you."),
    1433: ("MSSQL", "medium", "Database server."),
    1883: ("MQTT", "medium", "Smart-home messaging, usually without a password or encryption."),
    1900: ("UPnP", "medium", "Lets devices open router ports on their own."),
    2049: ("NFS", "medium", "Network file share."),
    3306: ("MySQL", "medium", "Database server."),
    3389: ("RDP", "high", "Remote Desktop. A top target for password guessing and ransomware."),
    5000: ("UPnP/HTTP", "low", "Device control page or UPnP."),
    5001: ("HTTPS-alt", "low", "Device admin page (often a NAS)."),
    5353: ("mDNS", "info", "Local name discovery."),
    5357: ("WSD", "low", "Windows device discovery."),
    5432: ("PostgreSQL", "medium", "Database server."),
    5555: ("ADB", "high", "Android Debug Bridge. Anyone on the network can take full control of the device."),
    5900: ("VNC", "high", "Remote screen, often with a weak or no password."),
    6379: ("Redis", "high", "Database with no password by default."),
    7547: ("TR-069", "high", "ISP remote management. Hit by big router worms in the past."),
    8000: ("HTTP-alt", "low", "Web page (often a camera or dev server)."),
    8008: ("Cast", "info", "Chromecast / Google Cast."),
    8009: ("Cast", "info", "Chromecast / Google Cast."),
    8080: ("HTTP-alt", "medium", "Web page without encryption (often an admin page)."),
    8443: ("HTTPS-alt", "low", "Encrypted admin page."),
    8883: ("MQTT-TLS", "low", "Encrypted smart-home messaging."),
    9100: ("JetDirect", "low", "Raw printing. Anyone can print."),
    9200: ("Elasticsearch", "high", "Search database, often with no password."),
    11211: ("Memcached", "medium", "Cache server with no password."),
    27017: ("MongoDB", "high", "Database, often with no password."),
    32400: ("Plex", "info", "Plex media server."),
    49152: ("UPnP", "low", "UPnP device control."),
    62078: ("iOS sync", "info", "iPhone/iPad sync service."),
}
HTTP_PORTS = {80, 81, 5000, 8000, 8008, 8080, 49152}
TLS_PORTS = {443, 5001, 8443}


def ping(ip, timeout_ms=600):
    out = run(["ping", "-n", "1", "-w", str(timeout_ms), ip] if os.name == "nt" else ["ping", "-c", "1", "-W", "1", ip], 5)
    m = re.search(r"time[=<]\s*([\d.]+)\s*ms", out)
    return (float(m.group(1)) if m else 0.5) if "TTL=" in out.upper() else None


def ping_stats(ip, count=10, timeout_ms=1000):
    out = run(["ping", "-n", str(count), "-w", str(timeout_ms), ip], count * 2 + 10)
    times = [float(x) if x else 0.5 for x in re.findall(r"time[=<]\s*([\d.]*)\s*ms", out)]
    return stats(times, count)


def stats(times, sent):
    if not times:
        return {"sent": sent, "received": 0, "loss": 100.0}
    jit = statistics.mean(abs(a - b) for a, b in zip(times, times[1:])) if len(times) > 1 else 0
    return {"sent": sent, "received": len(times), "loss": round(100 * (1 - len(times) / sent), 1),
            "min": round(min(times), 1), "avg": round(statistics.mean(times), 1), "max": round(max(times), 1),
            "jitter": round(jit, 1)}


def tcp_rtt(host, port=443, count=8, timeout=2.0):
    times = []
    for _ in range(count):
        t = time.perf_counter()
        try:
            with socket.create_connection((host, port), timeout):
                times.append((time.perf_counter() - t) * 1000)
        except OSError:
            pass
    return stats(times, count)


def tcp_open(ip, port, timeout=0.6):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        return s.connect_ex((ip, port)) == 0


def open_ports(ip, ports=PORTS, timeout=0.6):
    with ThreadPoolExecutor(24) as ex:
        return [p for p, ok in zip(ports, ex.map(lambda p: tcp_open(ip, p, timeout), ports)) if ok]


def http_probe(ip, port, tls=False, timeout=2.5):
    """Server header and page title of a web interface."""
    try:
        raw = socket.create_connection((ip, port), timeout)
        raw.settimeout(timeout)
        s = _tls_wrap(raw, ip) if tls else raw
        data = b""
        with s:
            s.sendall(f"GET / HTTP/1.0\r\nHost: {ip}\r\nUser-Agent: wifi-scan\r\nConnection: close\r\n\r\n".encode())
            while len(data) < 65536:
                try:
                    chunk = s.recv(8192)
                except OSError:  # keep-alive servers never close; keep what arrived
                    break
                if not chunk:
                    break
                data += chunk
    except OSError:
        return None
    if not data:
        return None
    text = data.decode("utf-8", "replace")
    status = re.match(r"HTTP/\S+\s+(\d+)", text)
    server = re.search(r"^Server:\s*(.+)$", text, re.M | re.I)
    title = re.search(r"<title[^>]*>(.*?)</title>", text, re.S | re.I)
    loc = re.search(r"^Location:\s*(.+)$", text, re.M | re.I)
    auth = re.search(r"^WWW-Authenticate:\s*(\w+)", text, re.M | re.I)
    clean = lambda m: re.sub(r"\s+", " ", m.group(1)).strip()[:120] if m else None
    return {"status": int(status.group(1)) if status else None, "server": clean(server), "title": clean(title),
            "redirect": clean(loc), "basic_auth": bool(auth and auth.group(1).lower() == "basic"),
            "login_form": bool(re.search(r'type=["\']?password', text, re.I))}


def _tls_wrap(sock, host):
    ctx = ssl.create_default_context()
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE  # we inspect the cert ourselves below
    return ctx.wrap_socket(sock, server_hostname=host)


def tls_info(host, port=443, timeout=3, sni=None):
    """Who signed the certificate, when it expires and whether a normal browser would trust it."""
    info = {}
    try:
        with socket.create_connection((host, port), timeout) as raw, _tls_wrap(raw, sni or host) as s:
            der, info["version"], info["cipher"] = s.getpeercert(True), s.version(), (s.cipher() or [None])[0]
    except OSError as e:
        return {"error": str(e)}
    cert = decode_der(der)
    if cert:
        flat = lambda k: {a: b for rdn in cert.get(k, ()) for a, b in rdn}
        info.update(subject=flat("subject").get("commonName"), issuer=flat("issuer").get("organizationName") or flat("issuer").get("commonName"),
                    expires=cert.get("notAfter"), self_signed=cert.get("subject") == cert.get("issuer"))
        try:
            info["days_left"] = int((ssl.cert_time_to_seconds(cert["notAfter"]) - time.time()) // 86400)
        except (KeyError, ValueError):
            pass
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout) as raw, ctx.wrap_socket(raw, server_hostname=sni or host):
            info["trusted"] = True
    except ssl.SSLError as e:
        info["trusted"], info["trust_error"] = False, getattr(e, "verify_message", None) or e.reason
    except OSError:
        info["trusted"] = None
    return info


def decode_der(der):
    # shortcut: uses CPython's private cert decoder (no stdlib public API for unverified certs); swap for `cryptography` if it breaks
    try:
        with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as f:
            f.write(ssl.DER_cert_to_PEM_cert(der))
        return ssl._ssl._test_decode_cert(f.name)
    except (AttributeError, ssl.SSLError, ValueError, OSError):
        return None
    finally:
        try:
            os.unlink(f.name)
        except (NameError, OSError):
            pass


def banner(ip, port, timeout=2.0):
    """First line a plain-text service says (SSH/FTP/Telnet/SMTP versions)."""
    try:
        with socket.create_connection((ip, port), timeout) as s:
            s.settimeout(timeout)
            data = s.recv(256)
    except OSError:
        return None
    line = re.sub(r"[^\x20-\x7e]+", " ", data.decode("latin-1")).strip()
    return line[:120] or None


def ssdp_discover(local_ip, wait=2.5):
    """UPnP devices announce themselves here: TVs, consoles, speakers, the router itself."""
    msg = ("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: ssdp:all\r\n\r\n").encode()
    found = {}
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP) as s:
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        try:
            s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(local_ip))
            s.bind((local_ip, 0))
        except OSError:
            pass
        s.settimeout(0.3)
        for _ in range(2):
            s.sendto(msg, ("239.255.255.250", 1900))
        end = time.time() + wait
        while time.time() < end:
            try:
                data, (ip, _) = s.recvfrom(4096)
            except OSError:
                continue
            h = dict((k.lower(), v.strip()) for k, v in re.findall(r"^([\w.-]+):[ \t]*(.*)$", data.decode("latin-1"), re.M))
            d = found.setdefault(ip, {"ip": ip, "locations": set(), "server": h.get("server"), "types": set()})
            if h.get("location"):
                d["locations"].add(h["location"])
            if h.get("st"):
                d["types"].add(h["st"])
    for d in found.values():
        d["locations"], d["types"] = sorted(d["locations"]), sorted(d["types"])
    return list(found.values())


def _local_url(url, ip):
    """Only fetch description URLs that point back at the device that answered (trust boundary)."""
    m = re.match(r"^http://([^/:]+)(:\d+)?(/|$)", url or "")
    return bool(m and m.group(1) == ip)


def _get(url, timeout=3, data=None, headers=None, limit=262144):
    req = urllib.request.Request(url, data=data, headers={"User-Agent": "wifi-scan", **(headers or {})})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read(limit)


def strip_ns(tree):
    for el in tree.iter():
        el.tag = el.tag.split("}")[-1]
    return tree


def upnp_describe(ip, location):
    if not _local_url(location, ip):
        return None
    try:
        root = strip_ns(ET.fromstring(_get(location)))
    except (OSError, ET.ParseError, ValueError):
        return None
    dev = root.find("device")
    if dev is None:
        return None
    g = lambda k: (dev.findtext(k) or "").strip() or None
    base = (root.findtext("URLBase") or "").strip() or location
    services = [{"type": svc.findtext("serviceType") or "", "control": urljoin(base, svc.findtext("controlURL") or "")}
                for svc in root.iter("service")]
    return {"name": g("friendlyName"), "maker": g("manufacturer"), "model": g("modelName"), "model_number": g("modelNumber"),
            "description": g("modelDescription"), "serial": None, "kind": g("deviceType"), "services": services, "base": base}


def upnp_soap(url, service, action, args=None, ip=None):
    if ip and not _local_url(url, ip):
        return None
    body = "".join(f"<{k}>{v}</{k}>" for k, v in (args or {}).items())
    env = (f'<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" '
           f's:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body><u:{action} xmlns:u="{service}">{body}'
           f"</u:{action}></s:Body></s:Envelope>").encode()
    try:
        raw = _get(url, data=env, headers={"Content-Type": 'text/xml; charset="utf-8"', "SOAPAction": f'"{service}#{action}"'})
        root = strip_ns(ET.fromstring(raw))
    except (OSError, ET.ParseError, ValueError):
        return None
    resp = root.find(f".//{action}Response")
    return {c.tag: (c.text or "") for c in resp} if resp is not None else None


def upnp_router(ip, info):
    """If the router runs UPnP-IGD: its WAN address and every port forward devices opened on their own."""
    for svc in info.get("services", []):
        if "WANIPConnection" in svc["type"] or "WANPPPConnection" in svc["type"]:
            ext = upnp_soap(svc["control"], svc["type"], "GetExternalIPAddress", ip=ip) or {}
            maps = []
            for i in range(64):
                m = upnp_soap(svc["control"], svc["type"], "GetGenericPortMappingEntry", {"NewPortMappingIndex": i}, ip)
                if not m:
                    break
                maps.append({"external": m.get("NewExternalPort"), "protocol": m.get("NewProtocol"), "internal_ip": m.get("NewInternalClient"),
                             "internal_port": m.get("NewInternalPort"), "enabled": m.get("NewEnabled") in ("1", "true"),
                             "description": m.get("NewPortMappingDescription"), "lease": m.get("NewLeaseDuration")})
            return {"igd": True, "wan_ip": ext.get("NewExternalIPAddress"), "mappings": maps}
    return {"igd": False}


def natpmp(gateway, timeout=1.0):
    """NAT-PMP / PCP (UDP 5351) lets apps open router ports. Returns the WAN IP it reports, or None if off."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        try:
            s.sendto(b"\x00\x00", (gateway, 5351))
            data, _ = s.recvfrom(64)
        except OSError:
            return None
    if len(data) >= 12 and data[1] == 128 and struct.unpack(">H", data[2:4])[0] == 0:
        return {"enabled": True, "wan_ip": socket.inet_ntoa(data[8:12])}
    return {"enabled": True, "wan_ip": None} if data else None


def wake_on_lan(mac, broadcast="255.255.255.255"):
    hexmac = re.sub(r"[^0-9a-fA-F]", "", mac)
    if len(hexmac) != 12:
        raise ValueError("bad MAC address")
    pkt = b"\xff" * 6 + bytes.fromhex(hexmac) * 16
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        for addr in {broadcast, "255.255.255.255"}:
            s.sendto(pkt, (addr, 9))


def sweep(network, exclude=(), workers=96, on_found=None):
    """Ping every address. Devices that ignore ping still land in the ARP table afterwards."""
    hosts = [str(h) for h in network.hosts() if str(h) not in exclude]
    alive = {}
    with ThreadPoolExecutor(workers) as ex:
        futs = {ex.submit(ping, ip): ip for ip in hosts}
        for f in as_completed(futs):
            rtt = f.result()
            if rtt is not None:
                alive[futs[f]] = rtt
                if on_found:
                    on_found(futs[f], rtt)
    return alive


def mtu_probe(host="1.1.1.1"):
    """Largest packet that gets through without splitting (binary search with don't-fragment pings)."""
    ok = lambda size: "TTL=" in run(["ping", "-n", "1", "-w", "1000", "-f", "-l", str(size), host], 5).upper()
    if not ok(548):
        return None
    lo, hi = 548, 1472
    while lo < hi:
        mid = (lo + hi + 1) // 2
        lo, hi = (mid, hi) if ok(mid) else (lo, mid - 1)
    return lo + 28


def traceroute(host="1.1.1.1", hops=20):
    out = run(["tracert", "-d", "-h", str(hops), "-w", "700", host], 120)
    rows = []
    for line in out.splitlines():
        m = re.match(r"^\s*(\d+)\s+(.*)$", line)
        if not m:
            continue
        times = [None if t == "*" else float(t.strip("<")) for t in re.findall(r"(<?\d+|\*)\s*(?:ms)?", m.group(2))[:3]]
        ip = re.search(r"(\d+\.\d+\.\d+\.\d+)\s*$", m.group(2).strip())
        addr = ip.group(1) if ip else None
        kind = None
        if addr:
            a = ipaddress.ip_address(addr)
            kind = "cgnat" if a in ipaddress.ip_network("100.64.0.0/10") else "private" if a.is_private else "public"
        rows.append({"hop": int(m.group(1)), "ip": addr, "kind": kind,
                     "ms": [t for t in times if t is not None], "lost": times.count(None)})
    return rows
