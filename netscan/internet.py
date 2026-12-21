"""Checks that need the internet. Only run when the user opts in; every outside host used is listed in SERVICES."""
import random, socket, ssl, string, time, urllib.request, json
from . import dns, probe

SERVICES = [
    ("Cloudflare (1.1.1.1, speed.cloudflare.com)", "public IP, country, speed test, latency, DNS timing"),
    ("ipinfo.io", "your internet provider's name"),
    ("Google DNS (8.8.8.8) and Quad9 (9.9.9.9)", "DNS speed comparison"),
    ("msftconnecttest.com", "captive portal / tampering check, the same one Windows uses"),
    ("www.cloudflare.com, www.google.com", "HTTPS interception check"),
    ("example.com, dnssec-failed.org", "DNS hijack and DNSSEC checks"),
]
PUBLIC_DNS = {"1.1.1.1": "Cloudflare", "1.0.0.1": "Cloudflare", "8.8.8.8": "Google", "8.8.4.4": "Google",
              "9.9.9.9": "Quad9", "149.112.112.112": "Quad9", "208.67.222.222": "OpenDNS", "208.67.220.220": "OpenDNS",
              "94.140.14.14": "AdGuard", "94.140.15.15": "AdGuard", "76.76.2.0": "Control D", "185.228.168.9": "CleanBrowsing"}
UA = {"User-Agent": "wifi-scan"}


def _get(url, timeout=8, limit=1 << 20, data=None, headers=None):
    req = urllib.request.Request(url, data=data, headers={**UA, **(headers or {})})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.status, r.read(limit)


def identity():
    out = {}
    try:
        _, body = _get("https://www.cloudflare.com/cdn-cgi/trace")
        kv = dict(l.split("=", 1) for l in body.decode().splitlines() if "=" in l)
        out.update(ip=kv.get("ip"), country=kv.get("loc"), colo=kv.get("colo"), warp=kv.get("warp"),
                   tls=kv.get("tls"), http=kv.get("http"))
    except (OSError, ValueError) as e:
        out["error"] = str(e)
    try:
        _, body = _get("https://ipinfo.io/json")
        j = json.loads(body)
        out.update(isp=j.get("org"), city=j.get("city"), region=j.get("region"), hostname=j.get("hostname"))
    except (OSError, ValueError):
        pass
    return out


def ipv6_internet():
    try:
        with socket.create_connection(("2606:4700:4700::1111", 443), 3):
            return True
    except OSError:
        return False


def speed(seconds=8):
    """Download and upload speed in Mbit/s against Cloudflare's speed test servers."""
    res = {}
    t0, got = time.perf_counter(), 0
    try:
        while time.perf_counter() - t0 < seconds and got < 200_000_000:
            req = urllib.request.Request("https://speed.cloudflare.com/__down?bytes=25000000", headers=UA)
            with urllib.request.urlopen(req, timeout=15) as r:
                while time.perf_counter() - t0 < seconds:
                    chunk = r.read(262144)
                    if not chunk:
                        break
                    got += len(chunk)
        res["down_mbps"] = round(got * 8 / (time.perf_counter() - t0) / 1e6, 1)
    except OSError as e:
        res["down_error"] = str(e)
    payload, t0, sent = random.randbytes(5_000_000), time.perf_counter(), 0
    try:
        while time.perf_counter() - t0 < seconds / 2 and sent < 50_000_000:
            _get("https://speed.cloudflare.com/__up", 20, data=payload, headers={"Content-Type": "application/octet-stream"})
            sent += len(payload)
        res["up_mbps"] = round(sent * 8 / (time.perf_counter() - t0) / 1e6, 1)
    except OSError as e:
        res["up_error"] = str(e)
    return res


def dns_tests(system_servers):
    rand = "".join(random.choices(string.ascii_lowercase + string.digits, k=16))
    sysdns = next((s for s in system_servers if ":" not in s), None)
    out = {"resolvers": []}
    for server in ([sysdns] if sysdns else []) + ["1.1.1.1", "8.8.8.8", "9.9.9.9"]:
        times = [r["ms"] for r in (dns.query(server, f"{random.randint(1, 10**6)}.example.com") for _ in range(3)) if "ms" in r]
        times += [r["ms"] for r in (dns.query(server, "www.google.com") for _ in range(3)) if "ms" in r]
        out["resolvers"].append({"server": server, "name": "Your network's DNS" if server == sysdns else PUBLIC_DNS.get(server, server),
                                 "ms": round(sorted(times)[len(times) // 2], 1) if times else None, "system": server == sysdns})
    if sysdns:
        nx = dns.query(sysdns, f"{rand}.example.com")
        ctrl = dns.query("1.1.1.1", f"{rand}.example.com")  # control: a wildcard domain would answer here too
        out["nxdomain_hijack"] = bool([a for a in nx.get("answers", []) if a["type"] == "A"]) and not ctrl.get("answers")
        out["nxdomain_answer"] = [a["data"] for a in nx.get("answers", [])][:3]
        bad = dns.query(sysdns, "dnssec-failed.org", timeout=4)
        out["dnssec"] = bad.get("rcode") == 2 if "rcode" in bad else None
        # same name through Cloudflare directly; a different answer for a stable name hints at DNS tampering
        a = {x["data"] for x in dns.query(sysdns, "one.one.one.one").get("answers", []) if x["type"] == "A"}
        out["tampered"] = bool(a) and not a & {"1.1.1.1", "1.0.0.1"}
    return out


def captive_portal():
    try:
        status, body = _get("http://www.msftconnecttest.com/connecttest.txt", 6, 4096)
        return {"ok": body.strip() == b"Microsoft Connect Test", "status": status}
    except OSError as e:
        return {"ok": False, "error": str(e)}


def https_interception():
    out = []
    for host in ("www.cloudflare.com", "www.google.com"):
        info = probe.tls_info(host, 443)
        out.append({"host": host, "issuer": info.get("issuer"), "trusted": info.get("trusted"),
                    "error": info.get("trust_error") or info.get("error"), "tls": info.get("version")})
    return out


def run_all(gateway, system_servers, progress=lambda m: None, event=lambda text, kind="info", **k: None):
    res = {}
    progress("Finding your public address and provider")
    res["identity"] = identity()
    res["ipv6"] = ipv6_internet()
    idn = res["identity"]
    event(f"Reached the internet via {idn.get('isp') or 'your provider'}" if not idn.get("error") else "Couldn't look up your public address", "good" if not idn.get("error") else "warn")
    event(f"IPv6 internet {'works' if res['ipv6'] else 'is not available'}")
    progress("Measuring latency and packet loss")
    res["latency"] = {"gateway": probe.ping_stats(gateway, 10) if gateway else None,
                      "internet": probe.tcp_rtt("1.1.1.1", 443, 10)}
    li = res["latency"]["internet"]
    event(f"Internet latency {li.get('avg', '–')} ms, jitter {li.get('jitter', '–')} ms, {li['loss']}% loss", "good" if li["loss"] == 0 else "warn")
    progress("Timing DNS servers and checking for DNS hijacking")
    res["dns"] = dns_tests(system_servers)
    d = res["dns"]
    fastest = min((r for r in d["resolvers"] if r["ms"] is not None), key=lambda r: r["ms"], default=None)
    if fastest:
        event(f"Fastest DNS: {fastest['name']} ({fastest['ms']} ms)", "found")
    event("DNS hijacks missing sites" if d.get("nxdomain_hijack") else "DNS answers honestly for missing sites", "warn" if d.get("nxdomain_hijack") else "good")
    progress("Checking for captive portals and HTTPS interception")
    res["captive"] = captive_portal()
    res["https"] = https_interception()
    clean = all(h.get("trusted") is not False for h in res["https"])
    event("HTTPS is not intercepted" if clean else "HTTPS certificates could not be verified", "good" if clean else "warn")
    progress("Measuring download and upload speed (about 15 seconds)")
    res["speed"] = speed()
    sp = res["speed"]
    fmt = lambda k: f"{sp[k + '_mbps']} Mbit/s {k}" if sp.get(k + "_mbps") is not None else f"{k}load test failed" + (" (speed server is busy, try later)" if "429" in str(sp.get(k + "_error")) else "")
    event(f"Speed: {fmt('down')}, {fmt('up')}", "found" if sp.get("down_mbps") is not None else "warn")
    progress("Finding the largest packet size (MTU)")
    res["mtu"] = probe.mtu_probe("1.1.1.1")
    event(f"Largest packet: {res['mtu']} bytes" if res["mtu"] else "Couldn't measure packet size")
    progress("Tracing the route to the internet")
    res["route"] = probe.traceroute("1.1.1.1", 15)
    event(f"Route to the internet: {len(res['route'])} hops", "found")
    return res
