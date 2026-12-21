"""Runs a full scan and returns one result dict the UI renders."""
import ipaddress, time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from . import analysis as A, dns, internet, probe, store, system


class NotConnected(Exception):
    pass


STAGES = [("wifi", "Reading the wifi connection"), ("pc", "Checking this PC's settings"), ("sweep", "Finding devices"),
          ("ports", "Checking ports and names"), ("upnp", "Asking smart devices who they are"), ("router", "Inspecting the router"),
          ("nearby", "Listening for nearby networks"), ("internet", "Testing the internet connection"), ("score", "Scoring")]


class Reporter:
    """Live scan state the UI polls: stage states with timings, counters and a feed of what was found."""

    def __init__(self, include_internet=True, on_change=None, stages=None):
        """stages: ids to show (default: all, minus internet unless included)."""
        keep = (lambda i: i in stages) if stages is not None else (lambda i: include_internet or i != "internet")
        self.stages = [{"id": i, "label": l, "state": "pending", "detail": "", "started": None, "ended": None}
                       for i, l in STAGES if keep(i)]
        self.events, self.counts, self.pct, self.msg = [], {}, 0, "Starting"
        self.on_change = on_change or (lambda r: None)
        self._t0 = time.time()

    def _now(self):
        return round(time.time() - self._t0, 1)

    def stage(self, sid, pct, msg):
        for s in self.stages:
            if s["state"] == "active" and s["id"] != sid:
                s["state"], s["ended"] = "done", self._now()
            if s["id"] == sid and s["state"] != "active":
                s["state"], s["started"] = "active", self._now()
        self.detail(sid, msg)
        self.pct, self.msg = pct, msg
        self.on_change(self)

    def detail(self, sid, msg):
        for s in self.stages:
            if s["id"] == sid:
                s["detail"] = msg

    def event(self, text, kind="info", **extra):
        """kind: info | found | warn | good. extra: ip (puts a dot on the radar)."""
        self.events.append({"t": self._now(), "kind": kind, "text": text, **extra})
        del self.events[:-400]

    def add(self, key, n=1):
        self.counts[key] = self.counts.get(key, 0) + n

    def progress(self, pct, msg):  # for helpers that only report a message
        self.pct, self.msg = pct, msg
        active = next((s for s in self.stages if s["state"] == "active"), None)
        if active:
            active["detail"] = msg
        self.on_change(self)

    def finish(self):
        for s in self.stages:
            if s["state"] == "active":
                s["state"], s["ended"] = "done", self._now()
        self.pct, self.msg = 100, "Done"

    def state(self):
        return {"stages": self.stages, "events": self.events, "counts": self.counts, "pct": self.pct, "msg": self.msg, "elapsed": self._now()}


def addressing(snap):
    addrs, routes = snap.get("addrs") or [], snap.get("routes") or []
    v4 = next((a for a in addrs if a["family"] == "IPv4"), {})
    v6 = [a for a in addrs if a["family"] == "IPv6" and not a["ip"].lower().startswith("fe80")]
    fam = lambda d: {"2": "IPv4", "23": "IPv6"}.get(str(d.get("family")), d.get("family"))  # DNS cmdlet reports numbers
    dns4 = [s for d in snap.get("dns") or [] if fam(d) == "IPv4" for s in d.get("servers") or []]
    dns6 = sorted({s for d in snap.get("dns") or [] if fam(d) == "IPv6" for s in d.get("servers") or []})
    dh = snap.get("dhcp") or {}
    return {"ip": v4.get("ip"), "prefix": v4.get("prefix"), "origin": v4.get("origin"),
            "gateway": next((r["hop"] for r in routes if r["prefix"] == "0.0.0.0/0"), None),
            "gateway6": next((r["hop"] for r in routes if r["prefix"] == "::/0"), None),
            "v6": [{"ip": a["ip"], "temporary": a["suffix"] == "Random", "prefix": a["prefix"]} for a in v6],
            "v6_global": bool(v6), "v6_temp": any(a["suffix"] == "Random" for a in v6),
            "dns4": dns4, "dns6": dns6, "suffix": snap.get("suffix"),
            "dhcp": bool(dh.get("enabled")), "dhcp_server": dh.get("server"), "lease_obtained": dh.get("obtained"),
            "lease_expires": dh.get("expires"), "category": (snap.get("profile") or {}).get("category"),
            "v4_conn": (snap.get("profile") or {}).get("v4"), "v6_conn": (snap.get("profile") or {}).get("v6")}


def scan_range(ip, prefix):
    net = ipaddress.ip_network(f"{ip}/{prefix}", strict=False)
    if net.num_addresses > 1024:  # big office/campus nets: only the /24 around us, or a scan takes forever
        return ipaddress.ip_network(f"{ip}/24", strict=False), f"Network is /{prefix}; scanned only the /24 around this PC."
    return net, None


def describe_device(ip, dns_server):
    ports = probe.open_ports(ip)
    name = (dns.ptr(dns_server, ip) if dns_server else None)
    mdns_n = dns.mdns_name(ip)
    nb = dns.netbios(ip) if {139, 445} & set(ports) or not (name or mdns_n) else None
    banners = {p: probe.banner(ip, p) for p in ports if p in (21, 22, 23, 25, 110, 143, 1883)}
    return {"ports": ports, "dns_name": name, "mdns_name": mdns_n, "netbios": nb,
            "banners": {str(k): v for k, v in banners.items() if v}}


def full(include_internet=False, rep=None):
    rep = rep or Reporter(include_internet)
    t0 = time.time()
    rep.stage("wifi", 2, "Asking Windows about the wifi link")
    w = system.connected_wifi()
    if not w:
        raise NotConnected("This PC isn't connected to a wifi network.")
    rep.event(f"Connected with {w.get('auth')} on {w.get('band')}, channel {w.get('channel')}, signal {w.get('signal')}%", "good" if "WPA3" in (w.get("auth") or "") else "info")
    rep.event(f"Link speed {w.get('rx_mbps'):g} Mbit/s down, {w.get('tx_mbps'):g} up ({w.get('radio')})" if w.get("rx_mbps") else "Link speed unknown")
    system.wlan_scan()  # fresh nearby list ready by the time we read it
    with ThreadPoolExecutor(4) as ex:
        f_drv, f_prof = ex.submit(system.driver), ex.submit(system.wifi_profiles)
        f_pw = ex.submit(system.password_strength, w["profile"], w["ssid"]) if w.get("profile") else None
        rep.stage("pc", 6, "Reading addresses, DNS, firewall, sharing and antivirus")
        snap = system.snapshot(w["name"])
        drv, profiles = f_drv.result(), f_prof.result()
        pw = f_pw.result() if f_pw else {"known": False}
    net = addressing(snap)
    w["_category"] = net["category"]
    me, gw = net["ip"], net["gateway"]
    if not me:
        raise NotConnected("Connected to wifi but no IPv4 address yet. Try again in a few seconds.")
    rep.event(f"This PC is {me}/{net['prefix']}, router is {gw}")
    fw = next((f for f in snap.get("firewall") or [] if f["name"] == net["category"]), None)
    if fw:
        rep.event(f"Windows Firewall is {'on' if fw['enabled'] else 'OFF'} for {net['category']} networks", "good" if fw["enabled"] else "warn")
    rep.event(f"{len(profiles)} saved wifi networks, {len(snap.get('listen') or [])} programs listening for connections")
    if pw.get("known"):
        rep.event(f"Wifi password strength: {pw['label']}", "good" if pw["level"] >= 3 else "warn")

    rng, rng_note = scan_range(me, net["prefix"] or 24)
    rep.stage("sweep", 18, f"Pinging all {rng.num_addresses - 2} addresses on {rng}")
    rep.counts.update(devices=1, addresses=rng.num_addresses - 2)

    def found(ip, rtt):
        rep.add("devices")
        rep.event(f"{ip} answered in {rtt:g} ms" + (" (router)" if ip == gw else ""), "found", ip=ip)
        rep.on_change(rep)
    alive = probe.sweep(rng, exclude={me}, on_found=found)
    neighbors = system.ps_json("Get-NetNeighbor -InterfaceAlias $env:WS_IF -AddressFamily IPv4 | ? {$_.State -ne 'Unreachable' -and $_.LinkLayerAddress -and $_.LinkLayerAddress -ne '00-00-00-00-00-00'} | % {@{ip=$_.IPAddress;mac=$_.LinkLayerAddress}} | ConvertTo-Json -Compress", {"WS_IF": w["name"]}) or []
    neighbors = [neighbors] if isinstance(neighbors, dict) else neighbors
    macs = {n["ip"]: A.norm_mac(n["mac"]) for n in neighbors}
    ips = sorted({ip for ip in list(alive) + list(macs) if ipaddress.ip_address(ip) in rng and ip not in (str(rng.network_address), str(rng.broadcast_address))} | {me},
                 key=ipaddress.ip_address)
    for ip in ips:
        if ip not in alive and ip != me:
            rep.add("devices")
            rep.event(f"{ip} ignores ping but is on the network (seen in the address table)", "found", ip=ip)

    rep.stage("ports", 35, f"Checking {len(probe.PORTS)} ports and the names of {len(ips)} devices")
    rep.counts.update(checked=0, ports=0, to_check=len(ips))
    dns_server = gw if gw else (net["dns4"] or [None])[0]

    def describe(ip):
        d = describe_device(ip, dns_server)
        rep.add("checked")
        rep.add("ports", len(d["ports"]))
        name = d["mdns_name"] or d["dns_name"] or (d["netbios"] or {}).get("name")
        risky = [p for p in d["ports"] if probe.PORTS.get(p, ("", "info"))[1] in ("high", "medium")]
        names = ", ".join(probe.PORTS.get(p, (str(p),))[0] for p in d["ports"][:5])
        who = f"{ip}" + (f" ({name})" if name else "")
        rep.event(f"{who}: {len(d['ports'])} open port{'s' if len(d['ports']) != 1 else ''}" + (f": {names}" if names else ""),
                  "warn" if risky and ip != me else "found" if d["ports"] else "info", ip=ip)
        rep.progress(35 + 27 * rep.counts["checked"] / max(1, len(ips)), f"Checked {rep.counts['checked']} of {len(ips)} devices")
        return d
    with ThreadPoolExecutor(10) as ex:
        f_ssdp = ex.submit(probe.ssdp_discover, me)
        details = dict(zip(ips, ex.map(describe, ips)))
        ssdp = f_ssdp.result()

    rep.stage("upnp", 62, f"{len(ssdp)} device{'s' if len(ssdp) != 1 else ''} announced {'themselves' if len(ssdp) != 1 else 'itself'} over UPnP")
    upnp = {}
    for d in ssdp:
        for loc in d["locations"][:3]:
            info = probe.upnp_describe(d["ip"], loc)
            if info and (d["ip"] not in upnp or any("WAN" in s["type"] for s in info["services"])):
                upnp[d["ip"]] = {**info, "server": d["server"]}
        if d["ip"] in upnp:
            u = upnp[d["ip"]]
            rep.event(f"{d['ip']} is {u.get('name') or 'a UPnP device'}" + (f" ({' '.join(x for x in (u.get('maker'), u.get('model')) if x)})" if u.get("maker") or u.get("model") else ""), "found", ip=d["ip"])
    if not ssdp:
        rep.event("No devices answered UPnP discovery")

    data = store.load()
    known = store.network(data, w["ssid"])
    oui = store.oui()
    now = datetime.now().isoformat(timespec="seconds")
    devices = []
    for ip in ips:
        d = details[ip]
        mac = A.norm_mac(snap.get("adapter", {}).get("mac")) if ip == me else macs.get(ip)
        k = known["devices"].get(mac or ip, {})
        up = upnp.get(ip)
        dev = {"ip": ip, "mac": mac, "vendor": A.vendor(mac, oui), "randomized": A.randomized_mac(mac),
               "hostname": d["mdns_name"] or d["dns_name"] or (d["netbios"] or {}).get("name") or (up or {}).get("name"),
               "names": {"dns": d["dns_name"], "mdns": d["mdns_name"], "netbios": (d["netbios"] or {}).get("name"),
                         "workgroup": (d["netbios"] or {}).get("group"), "upnp": (up or {}).get("name")},
               "ports": d["ports"], "banners": d["banners"], "rtt": alive.get(ip),
               "upnp": {k2: up.get(k2) for k2 in ("name", "maker", "model", "model_number", "description", "kind", "server")} if up else None,
               "name": k.get("name"), "first_seen": k.get("first_seen") or now, "new": bool(known["devices"]) and not k,
               "me": ip == me, "gateway": ip == gw}
        dev["type"], dev["type_label"] = A.guess_type(dev, gw)
        if dev["me"]:
            dev["type"], dev["type_label"] = "pc", "This PC"
        devices.append(dev)
        if dev["new"]:
            rep.event(f"New device since last scan: {ip} ({dev['type_label']})", "warn", ip=ip)

    rep.stage("router", 70, f"Looking at the router's admin page and port forwarding ({gw})")
    router = {"ip": gw, "ports": details.get(gw, {}).get("ports", []), "web": {}}
    gw_dev = next((d for d in devices if d["gateway"]), {})
    router["mac"], router["vendor"] = gw_dev.get("mac"), gw_dev.get("vendor")
    for p in router["ports"]:
        if p in probe.HTTP_PORTS or p in probe.TLS_PORTS:
            tls = p in probe.TLS_PORTS
            info = probe.http_probe(gw, p, tls)
            if info:
                info["tls"] = tls
                if tls:
                    info["cert"] = probe.tls_info(gw, p)
                router["web"][str(p)] = info
    up = upnp.get(gw)
    router["model"] = {k: up.get(k) for k in ("name", "maker", "model", "model_number", "description")} if up else None
    router["upnp"] = probe.upnp_router(gw, up) if up else {"igd": False}
    router["natpmp"] = probe.natpmp(gw) if gw else None
    wan = (router["upnp"] or {}).get("wan_ip") or (router["natpmp"] or {}).get("wan_ip")
    if wan:
        a = ipaddress.ip_address(wan)
        if a in ipaddress.ip_network("100.64.0.0/10"):
            router["double_nat"] = f"The router's internet address {wan} is a carrier-grade NAT address."
        elif a.is_private:
            router["double_nat"] = f"The router's internet address {wan} is private, so there's another router in front of it."
    router["wan_ip"] = wan
    for p, wv in router["web"].items():
        rep.event(f"Admin page on port {p} uses {'HTTPS' if wv['tls'] else 'plain HTTP (not encrypted)'}" + (" with a login form" if wv.get("login_form") else ""), "good" if wv["tls"] else "warn")
    rep.event(f"UPnP port forwarding is {'ON, ' + str(len(router['upnp'].get('mappings') or [])) + ' ports forwarded' if router['upnp'].get('igd') else 'off or hidden'}",
              "warn" if router["upnp"].get("igd") else "good")
    rep.event(f"NAT-PMP is {'on' if (router['natpmp'] or {}).get('enabled') else 'off'}", "info" if (router["natpmp"] or {}).get("enabled") else "good")
    if router.get("double_nat"):
        rep.event(router["double_nat"], "info")

    rep.stage("nearby", 78, "Reading what the wifi card heard")
    nets, near_err = system.nearby_networks()
    my_ap = {**w, "bssid": (w.get("bssid") or "").lower()}
    nearby = {"networks": nets, "error": near_err, "advice": A.channel_advice(nets, my_ap)}
    rep.counts["networks"] = len(nets)
    if near_err:
        rep.event(near_err, "warn")
    else:
        bands = sorted({n.get("band") for n in nets if n.get("band")})
        rep.event(f"Heard {len(nets)} access points ({len({n['ssid'] for n in nets})} names) on {', '.join(bands) or 'no bands'}", "found")
        opens = [n for n in nets if (n.get("auth") or "").lower().startswith("open")]
        if opens:
            rep.event(f"{len(opens)} open network(s) nearby", "warn")
        best = (nearby["advice"].get(w.get("band")) or {}).get("best")
        if best:
            rep.event(f"Least crowded {w.get('band')} channel: {best} (you're on {w.get('channel')})", "good" if best == w.get("channel") else "info")

    inet = None
    if include_internet:
        rep.stage("internet", 84, "Contacting Cloudflare, ipinfo.io and public DNS")
        inet = internet.run_all(gw, net["dns4"], lambda m: rep.progress(min(95, rep.pct + 1.5), m), rep.event)

    rep.stage("score", 96, "Turning what we found into a score")
    findings = (A.wifi_findings(w, drv, pw, profiles) + A.nearby_findings(nets, my_ap)
                + A.network_findings(net, neighbors, known.get("gateway_mac"), router["mac"])
                + A.router_findings(router) + A.device_findings(devices, gw, me)
                + A.pc_findings(snap, net["category"], "OPEN" in (w.get("auth") or "").upper())
                + A.internet_findings(inet))
    if rng_note:
        findings.append(A.finding("range", "info", "devices", "Only part of the network was scanned", rng_note))
    order = {"high": 0, "medium": 1, "low": 2, "info": 3, "good": 4}
    findings.sort(key=lambda f: order[f["severity"]])
    sc = A.score(findings)

    def remember(data):
        kn = store.network(data, w["ssid"])
        for d in devices:
            key = d["mac"] or d["ip"]
            e = kn["devices"].setdefault(key, {"first_seen": now})
            e.update(last_seen=now, ip=d["ip"], hostname=d["hostname"], vendor=d["vendor"], type=d["type_label"])
        if router["mac"]:
            kn["gateway_mac"] = router["mac"]
        data["history"].append({"time": now, "ssid": w["ssid"], "score": sc["value"], "grade": sc["grade"],
                                "devices": len(devices), "high": sc["counts"]["high"], "medium": sc["counts"]["medium"],
                                "down": ((inet or {}).get("speed") or {}).get("down_mbps"),
                                "latency": (((inet or {}).get("latency") or {}).get("internet") or {}).get("avg")})
        data["history"] = data["history"][-500:]
    store.update(remember)

    w.pop("_category", None)
    issues = sc["counts"]["high"] + sc["counts"]["medium"]
    rep.event(f"Score {sc['value']}/100 ({sc['grade']}): {issues} issue{'s' if issues != 1 else ''} worth fixing", "good" if sc["value"] >= 75 else "warn")
    rep.finish()
    rep.on_change(rep)
    return {"time": now, "took": round(time.time() - t0, 1), "wifi": w, "driver": drv, "password": pw if pw.get("known") else None,
            "profiles": profiles, "net": net, "range": str(rng), "devices": devices, "router": router, "nearby": nearby,
            "pc": {k: snap.get(k) for k in ("firewall", "listen", "shares", "smb1", "rdp", "defender", "antivirus", "proxy", "vpn", "hosts",
                                            "discovery", "sharing", "os", "lastUpdate", "adapter")},
            "internet": inet, "findings": findings, "score": sc, "oui_loaded": bool(oui)}
