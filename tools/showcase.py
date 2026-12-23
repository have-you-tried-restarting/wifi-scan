"""Records docs/showcase.gif and docs/screens/*.png from the real UI with a made-up network. Never scans anything.
    pip install playwright pillow      (uses the Edge that Windows already has)
    python tools/showcase.py"""
import io, json, os, re, shutil, sys, tempfile, threading, time
from concurrent.futures import ThreadPoolExecutor
from datetime import date, datetime, timedelta

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REAL = os.environ.get("LOCALAPPDATA", "")  # only read to check that none of it was recorded
DATA = tempfile.mkdtemp(prefix="wifi-scan-demo-")
os.environ["LOCALAPPDATA"] = DATA  # before importing the app: your own saved scans must never end up in a picture
sys.path.insert(0, ROOT)
import app
from netscan import analysis as A, probe, scanner, store, system
assert store.DIR.startswith(DATA) and app.LAST.startswith(DATA)

SIZE = (1320, 825)
SSID, GW, ME = "Maple House", "192.168.1.1", "192.168.1.20"
NOW = datetime(2026, 1, 15, 12, 0)  # made up too: the real clock would hint at your timezone
mac = lambda n: f"00:00:5e:00:53:{n:02x}"  # block reserved for documentation

WIFI = {"name": "Wi-Fi", "description": "Example Wi-Fi 6E Adapter", "mac": mac(20), "state": "connected", "ssid": SSID, "bssid": mac(1),
        "band": "5 GHz", "channel": 44, "radio": "802.11ax", "auth": "WPA2-Personal", "cipher": "CCMP", "mode": "Auto", "akm": "PSK",
        "akm_cipher": "CCMP", "rx_mbps": 1201.0, "tx_mbps": 1080.0, "signal": 88, "rssi": -51, "profile": SSID, "network_type": "Infrastructure"}
DRIVER = {"driver": "Example Wi-Fi 6E Adapter", "vendor": "Example", "version": "1.0", "date": "2026-10-01", "pmf": "Yes", "wpa3": True, "wifi7": False,
          "wifi6": True, "radios": ["802.11n", "802.11ac", "802.11ax"]}
PASSWORD = {"known": True, "level": 3, "label": "Strong", "bits": 78, "length": 16, "notes": []}
PROFILES = [{"name": n, "auth": [a], "mode": "auto" if auto else "manual", "hidden": False, "randomized_mac": "Enabled", "cost": "Unrestricted", "auto": auto}
            for n, a, auto in ((SSID, "WPA2-Personal", True), ("Corner Cafe Free", "Open", False), ("Grandma", "WPA2-Personal", True))]
NET = {"ip": ME, "prefix": 24, "origin": "Dhcp", "gateway": GW, "gateway6": None, "v6": [], "v6_global": False, "v6_temp": False, "dns4": [GW], "dns6": [],
       "suffix": "home", "dhcp": True, "dhcp_server": GW, "lease_obtained": (NOW - timedelta(hours=3)).isoformat(),
       "lease_expires": (NOW + timedelta(hours=21)).isoformat(), "category": "Private", "v4_conn": "Internet", "v6_conn": "NoTraffic"}
# last number of the address, hostname, maker, open ports, ping ms, random address?, new?
DEVICES = [(1, "router.home", "Example Networks", [53, 80, 1900], 1.2, False, False), (20, "study-pc", "Intel", [135, 445], None, False, False),
           (23, "living-room-tv", "Samsung", [8001, 8002], 4.1, False, False), (31, "iphone", None, [62078], 22.0, True, False),
           (32, "pixel-9", None, [], 35.0, True, False), (40, "printer-upstairs", "Brother", [631, 9100], 6.3, False, False),
           (52, "front-door-camera", "Reolink", [23], 8.8, False, False), (60, "diskstation", "Synology", [22, 5000], 1.9, False, False),
           (71, "kitchen-speaker", "Sonos", [1400], 5.2, False, False), (84, "smart-plug", "Espressif", [], 14.0, False, True)]
AIR = [(SSID, "WPA2-Personal", 1, 88, "5 GHz", 44, 7, 21), (SSID, "WPA2-Personal", 2, 91, "2.4 GHz", 6, 4, 38), ("Willow Lane", "WPA3-Personal", 101, 62, "5 GHz", 44, 5, 30),
       ("Willow Lane", "WPA2-Personal", 102, 58, "2.4 GHz", 6, 3, 44), ("BlueDoor", "WPA2-Personal", 103, 47, "5 GHz", 36, 2, 18),
       ("BlueDoor", "WPA2-Personal", 104, 52, "2.4 GHz", 11, 2, 35), ("Attic Studio", "WPA3-Personal", 105, 39, "5 GHz", 149, 1, 9),
       ("Corner Cafe Free", "Open", 106, 28, "2.4 GHz", 1, 9, 61), ("No. 12", "WPA2-Personal", 107, 34, "2.4 GHz", 3, 2, 40)]
INTERNET = {
    "identity": {"ip": "203.0.113.42", "country": "Exampleland", "colo": "EXA", "warp": "off", "tls": "TLSv1.3", "http": "http/2", "isp": "Example Fibre",
                 "city": "Sampleton", "region": "Demo County", "hostname": None},
    "ipv6": True, "captive": {"ok": True, "status": 200}, "mtu": 1500, "speed": {"down_mbps": 412.6, "up_mbps": 98.3},
    "latency": {k: {"sent": 20, "received": 20, "loss": 0.0, "min": a, "avg": b, "max": c, "jitter": j} for k, a, b, c, j in
                (("gateway", 1.0, 1.6, 3.0, 0.4), ("internet", 9.0, 11.4, 16.0, 1.3))},
    "dns": {"resolvers": [{"server": s, "name": n, "ms": ms, "system": own} for s, n, ms, own in
                          ((GW, "Your router", 14.2, True), ("1.1.1.1", "Cloudflare", 9.8, False), ("8.8.8.8", "Google", 13.1, False), ("9.9.9.9", "Quad9", 17.5, False))],
            "nxdomain_hijack": False, "nxdomain_answer": [], "dnssec": True, "tampered": False},
    "https": [{"host": h, "issuer": "Example CA", "trusted": True, "error": None, "tls": "TLSv1.3"} for h in ("www.cloudflare.com", "www.google.com", "www.microsoft.com")],
    "route": [{"hop": i, "ip": ip, "kind": k, "ms": [ms, ms + .4, ms + .2], "lost": 0} for i, ip, k, ms in
              ((1, GW, "private", 1.2), (2, "198.51.100.1", "public", 5.4), (3, "198.51.100.77", "public", 8.1), (4, "203.0.113.9", "public", 10.2), (5, "1.1.1.1", "public", 11.0))]}
PC = {"firewall": [{"name": n, "inbound": "Block", "enabled": True} for n in ("Domain", "Private", "Public")],
      "listen": [{"port": 445, "proc": "System", "addr": "0.0.0.0", "pid": 4}, {"port": 5353, "proc": "msedge", "addr": "0.0.0.0", "pid": 4242}],
      "shares": [], "smb1": False, "rdp": 1, "defender": {"sigAge": 0, "on": True, "realtime": True}, "antivirus": ["Windows Defender"],
      "proxy": {"pac": None, "server": None, "enabled": False}, "vpn": [], "hosts": 0, "discovery": [], "sharing": [],
      "os": {"name": "Microsoft Windows 11 Pro", "version": "10.0.22631", "build": "22631"}, "lastUpdate": (NOW - timedelta(days=6)).strftime("%Y-%m-%d"),
      "adapter": {"driver": "1.0", "mac": mac(20), "driverDate": "2026-10-01", "mtu": 1500, "index": 7, "speed": "1.2 Gbps"}}


def device(n, host, maker, ports, rtt, rnd, new):
    ip = f"192.168.1.{n}"
    d = {"ip": ip, "mac": ("02" + mac(n)[2:]) if rnd else mac(n), "vendor": maker, "randomized": rnd, "hostname": host,
         "names": {"dns": host, "mdns": None, "netbios": None, "workgroup": None, "upnp": None}, "ports": ports, "banners": {}, "rtt": rtt, "upnp": None,
         "name": None, "first_seen": (NOW - timedelta(days=0 if new else 40)).isoformat(), "new": new, "me": ip == ME, "gateway": ip == GW}
    d["type"], d["type_label"] = ("pc", "This PC") if d["me"] else A.guess_type(d, GW)
    return d


def fake_scan(include_internet=False, rep=None):
    """Same stages, events and result shape as scanner.full, with invented facts. The findings and score are the real rules."""
    t0, wait = time.time(), time.sleep
    devs = [device(*d) for d in DEVICES]
    rep.stage("wifi", 2, "Asking Windows about the wifi link"); wait(.5)
    rep.event("Connected with WPA2-Personal on 5 GHz, channel 44, signal 88%")
    rep.stage("pc", 8, "Reading addresses, DNS, firewall, sharing and antivirus"); wait(.5)
    rep.event("Windows Firewall is on for Private networks", "good")
    rep.stage("sweep", 18, "Pinging all 254 addresses on 192.168.1.0/24")
    rep.counts.update(devices=1, addresses=254)
    for d in devs:
        if d["rtt"]:
            wait(.27); rep.add("devices"); rep.event(f"{d['ip']} answered in {d['rtt']:g} ms", "found", ip=d["ip"])
    rep.stage("ports", 35, f"Checking {len(probe.PORTS)} ports and the names of {len(devs)} devices")
    rep.counts.update(checked=0, ports=0, to_check=len(devs))
    for i, d in enumerate(devs, 1):
        wait(.22); rep.add("checked"); rep.add("ports", len(d["ports"]))
        risky = not d["me"] and any(probe.PORTS.get(p, ("", "info"))[1] in ("high", "medium") for p in d["ports"])
        rep.event(f"{d['ip']} ({d['hostname']}): {len(d['ports'])} open port{'' if len(d['ports']) == 1 else 's'}", "warn" if risky else "found", ip=d["ip"])
        rep.progress(35 + 2.7 * i, f"Checked {i} of {len(devs)} devices")
    rep.stage("upnp", 64, "2 devices announced themselves over UPnP"); wait(.4)
    rep.stage("router", 72, "Looking at the router's admin page and port forwarding"); wait(.5)
    rep.event("Admin page on port 80 uses plain HTTP (not encrypted) with a login form", "warn")
    rep.event("UPnP port forwarding is ON, 1 port forwarded", "warn")
    rep.stage("nearby", 82, "Reading what the wifi card heard"); wait(.5)
    nets = [{"ssid": s, "auth": a, "encryption": "None" if a == "Open" else "CCMP", "bssid": mac(b), "signal": sig, "radio": "802.11ax" if band == "5 GHz" else "802.11n",
             "band": band, "channel": ch, "stations": st, "utilization": ut} for s, a, b, sig, band, ch, st, ut in AIR]
    rep.counts["networks"] = len(nets)
    rep.event(f"Heard {len(nets)} access points", "found")
    if include_internet:
        rep.stage("internet", 88, "Measuring download and upload speed"); wait(.8)
        rep.event("Speed: 412.6 Mbit/s down, 98.3 Mbit/s up", "found")
    rep.stage("score", 96, "Turning what we found into a score"); wait(.4)
    router = {"ip": GW, "ports": [53, 80, 1900], "mac": mac(1), "vendor": "Example Networks", "natpmp": None, "wan_ip": "203.0.113.42",
              "web": {"80": {"status": 200, "server": None, "title": "Router login", "redirect": None, "basic_auth": False, "login_form": True, "tls": False}},
              "model": {"name": "Example Router", "maker": "Example Networks", "model": "AX3000", "model_number": None, "description": None},
              "upnp": {"igd": True, "wan_ip": "203.0.113.42", "mappings": [{"protocol": "UDP", "external": 3074, "internal": 3074, "internal_port": 3074, "internal_ip": ME, "description": "Game chat"}]}}
    inet = INTERNET if include_internet else None
    finds = (A.wifi_findings(WIFI, DRIVER, PASSWORD, PROFILES) + A.nearby_findings(nets, WIFI) + A.network_findings(NET, [], mac(1), mac(1)) + A.router_findings(router)
             + A.device_findings(devs, GW, ME) + A.pc_findings(PC, "Private", False) + A.internet_findings(inet))
    finds.sort(key=lambda f: ("high", "medium", "low", "info", "good").index(f["severity"]))
    sc = A.score(finds)
    rep.event(f"Score {sc['value']}/100 ({sc['grade']})", "good" if sc["value"] >= 75 else "warn")
    rep.finish()
    store.update(lambda d: d["history"].append({"time": NOW.isoformat(), "ssid": SSID, "score": sc["value"], "grade": sc["grade"], "devices": len(devs),
                 "high": sc["counts"]["high"], "medium": sc["counts"]["medium"], "down": 412.6, "latency": 11.4}))
    return {"time": NOW.isoformat(), "took": round(time.time() - t0, 1), "wifi": WIFI, "driver": DRIVER, "password": PASSWORD, "profiles": PROFILES, "net": NET,
            "range": "192.168.1.0/24", "devices": devs, "router": router, "nearby": {"networks": nets, "error": None, "advice": A.channel_advice(nets, WIFI)},
            "pc": PC, "internet": inet, "findings": finds, "score": sc, "oui_loaded": True}


def fake_live(interface_name=None):
    s = 86 + int(time.time() * 1.7) % 5
    return {k: WIFI[k] for k in ("ssid", "rx_mbps", "tx_mbps", "channel", "band", "bssid")} | {"signal": s, "rssi": s - 139}


def blocked(*a, **k):
    raise RuntimeError("the showcase must not touch the real network")


class DemoDate(date):
    @classmethod
    def today(cls):
        return NOW.date()


def serve():
    A.date = DemoDate
    store._oui = {"000000": "Example"}  # counts as "maker list downloaded"
    scanner.full, system.live = fake_scan, fake_live
    probe.ping = lambda *a, **k: 1.6
    for mod, name in ((system, "run"), (system, "connected_wifi"), (system, "nearby_networks"), (system, "wlan_scan"), (store, "download_oui"), (probe, "wake_on_lan")):
        assert hasattr(mod, name), name
        setattr(mod, name, blocked)
    store.update(lambda d: (d["settings"].update(theme="dark", sound=False, internet=True), d["history"].extend(
        {"time": (NOW - timedelta(days=30 - 5 * i)).isoformat(), "ssid": SSID, "score": s, "grade": "D", "devices": 8 + i % 3, "high": 1, "medium": 5, "down": 380 + 9 * i, "latency": 13 - i / 3}
        for i, s in enumerate((41, 43, 48, 48, 50, 57)))))
    srv = app.ThreadingHTTPServer(("127.0.0.1", 0), app.Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return f"http://127.0.0.1:{srv.server_port}/#t={app.TOKEN}"


def check_private(shown):
    """Stops if anything from your own saved scans, or this PC's names, is in what was shown."""
    real, common = set(), {SSID.lower(), GW, "wi-fi", "1.1.1.1", "cloudflare", "google", "quad9"}  # same words on every PC
    keys = {"ssid", "bssid", "mac", "ip", "hostname", "name", "names", "gateway", "gateway_mac", "dhcp_server", "isp", "city", "region", "country", "wan_ip",
            "profile", "suffix", "dns", "mdns", "netbios", "workgroup", "upnp", "model"}

    def walk(x, key=""):
        if isinstance(x, dict):
            for k, v in x.items():
                walk(v, k)
        elif isinstance(x, list):
            for v in x:
                walk(v, key)
        elif isinstance(x, str) and key in keys and len(x) > 3:
            real.add(x.lower())
    for name in ("last.json", "data.json"):
        try:
            with open(os.path.join(REAL, "wifi-scan", name), encoding="utf-8") as f:
                d = json.load(f)
        except (OSError, ValueError):
            continue
        for k in ("wifi", "net", "devices", "router", "nearby", "internet", "profiles", "history"):
            walk(d.get(k), "")
        for ssid, n in (d.get("networks") or {}).items():
            real.add(ssid.lower()); real.update(k.lower() for k in n["devices"]); walk(n)
    real.update(v.lower() for v in (os.environ.get("USERNAME"), os.environ.get("COMPUTERNAME")) if v)
    hits = [r for r in real - common if re.search(r"(?<![\w.:-])" + re.escape(r) + r"(?![\w.:-])", shown.lower())]
    print(f"Privacy check: {len(real)} real names and addresses compared, {len(hits)} found in the recording")
    if hits:
        sys.exit("Real data in the recording, don't publish it: " + ", ".join(sorted(hits)))


def record(url):
    from PIL import Image
    from playwright.sync_api import sync_playwright
    frames, text, shots = [], [], os.path.join(ROOT, "docs", "screens")
    os.makedirs(shots, exist_ok=True)
    with sync_playwright() as p:
        b = p.chromium.launch(channel="msedge")
        page = b.new_page(viewport={"width": SIZE[0], "height": SIZE[1]}, locale="en-US", timezone_id="UTC")
        page.clock.set_fixed_time("2026-01-15T12:00:00Z")
        errors = []
        page.on("pageerror", lambda e: errors.append(str(e)))

        def film(seconds):
            end = time.time() + seconds
            while time.time() < end:
                frames.append((time.time(), page.screenshot(type="png")))
                page.wait_for_timeout(35)

        page.goto(url)
        page.wait_for_timeout(1200)
        page.keyboard.press("s")
        film(5.5)
        page.screenshot(path=os.path.join(shots, "scan.png"))
        while any(j["state"] == "running" for j in app.JOBS.values()):
            film(.3)
        film(3.5)
        for route, secs in (("devices", 2.2), ("router", 2), ("nearby", 2.4), ("internet", 2.6)):
            page.evaluate("r => { location.hash = '/' + r }", route)
            film(secs)
        for route in ("overview", "devices", "router", "nearby", "internet", "pc"):  # stills, once the "Scan finished" message is gone
            page.evaluate("r => { location.hash = '/' + r }", route)
            page.wait_for_timeout(1500)
            page.screenshot(path=os.path.join(shots, route + ".png"))
            text.append(page.content())
        b.close()
    check_private("\n".join(text) + open(app.LAST, encoding="utf-8").read())
    if errors:
        sys.exit("The page threw errors:\n" + "\n".join(errors))
    h = round(900 * SIZE[1] / SIZE[0])
    pool = ThreadPoolExecutor()
    imgs = list(pool.map(lambda f: Image.open(io.BytesIO(f[1])).convert("RGB").resize((900, h), Image.LANCZOS), frames))
    sheet = Image.new("RGB", (900, h * 8))  # one palette for the whole film, or colours flicker between frames
    for i in range(8):
        sheet.paste(imgs[i * (len(imgs) - 1) // 7], (0, h * i))
    raw = sheet.resize((450, h * 4), Image.NEAREST).tobytes()
    vivid = [px for px in zip(raw[::3], raw[1::3], raw[2::3]) if max(px) > 90 and max(px) - min(px) > 80]
    strip = Image.new("RGB", (len(vivid), 1))  # a third of the colours go to small bright spots, which the dark background would drown out
    strip.putdata(vivid)
    pal = Image.new("P", (1, 1))
    pal.putpalette((sheet.quantize(176, dither=Image.Dither.NONE).getpalette()[:528] + strip.quantize(80, method=Image.Quantize.MAXCOVERAGE).getpalette()[:240]))
    imgs = list(pool.map(lambda im: im.quantize(palette=pal, dither=Image.Dither.NONE), imgs))
    times = [t for t, _ in frames]
    gaps = [max(20, round((b - a) * 100) * 10) for a, b in zip(times, times[1:])] + [1500]
    out = os.path.join(ROOT, "docs", "showcase.gif")
    imgs[0].save(out, save_all=True, append_images=imgs[1:], duration=gaps, loop=0, optimize=True, disposal=1)
    print(f"{out}: {len(imgs)} frames, {sum(gaps) / 1000:.0f} s, {os.path.getsize(out) / 1e6:.1f} MB")


if __name__ == "__main__":
    url = serve()
    if "--serve" in sys.argv:  # just look around in a browser
        print(url, DATA, flush=True)
        threading.Event().wait()
    try:
        record(url)
    finally:
        if "--keep" not in sys.argv:
            shutil.rmtree(DATA, ignore_errors=True)
        else:
            print(DATA)
