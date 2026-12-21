"""Runs a full scan and returns one result dict the UI renders."""
import ipaddress, time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from . import analysis as A, dns, internet, probe, store, system


class NotConnected(Exception):
    pass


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


def full(include_internet=False, progress=lambda pct, msg: None):
    t0 = time.time()
    progress(2, "Reading wifi connection")
    w = system.connected_wifi()
    if not w:
        raise NotConnected("This PC isn't connected to a wifi network.")
    system.wlan_scan()  # fresh nearby list ready by the time we read it
    with ThreadPoolExecutor(4) as ex:
        f_drv, f_prof = ex.submit(system.driver), ex.submit(system.wifi_profiles)
        f_pw = ex.submit(system.password_strength, w["profile"], w["ssid"]) if w.get("profile") else None
        progress(6, "Reading addresses, DNS and this PC's security settings")
        snap = system.snapshot(w["name"])
        drv, profiles = f_drv.result(), f_prof.result()
        pw = f_pw.result() if f_pw else {"known": False}
    net = addressing(snap)
    w["_category"] = net["category"]
    me, gw = net["ip"], net["gateway"]
    if not me:
        raise NotConnected("Connected to wifi but no IPv4 address yet. Try again in a few seconds.")

    progress(18, "Finding devices on the network")
    rng, rng_note = scan_range(me, net["prefix"] or 24)
    alive = probe.sweep(rng, exclude={me})
    neighbors = system.ps_json("Get-NetNeighbor -InterfaceAlias $env:WS_IF -AddressFamily IPv4 | ? {$_.State -ne 'Unreachable' -and $_.LinkLayerAddress -and $_.LinkLayerAddress -ne '00-00-00-00-00-00'} | % {@{ip=$_.IPAddress;mac=$_.LinkLayerAddress}} | ConvertTo-Json -Compress", {"WS_IF": w["name"]}) or []
    neighbors = [neighbors] if isinstance(neighbors, dict) else neighbors
    macs = {n["ip"]: A.norm_mac(n["mac"]) for n in neighbors}
    ips = sorted({ip for ip in list(alive) + list(macs) if ipaddress.ip_address(ip) in rng and ip not in (str(rng.network_address), str(rng.broadcast_address))} | {me},
                 key=ipaddress.ip_address)

    progress(35, f"Checking {len(ips)} devices for open ports and names")
    dns_server = gw if gw else (net["dns4"] or [None])[0]
    with ThreadPoolExecutor(10) as ex:
        f_ssdp = ex.submit(probe.ssdp_discover, me)
        details = dict(zip(ips, ex.map(lambda ip: describe_device(ip, dns_server), ips)))
        ssdp = f_ssdp.result()

    progress(62, "Asking UPnP devices who they are")
    upnp = {}
    for d in ssdp:
        for loc in d["locations"][:3]:
            info = probe.upnp_describe(d["ip"], loc)
            if info and (d["ip"] not in upnp or any("WAN" in s["type"] for s in info["services"])):
                upnp[d["ip"]] = {**info, "server": d["server"]}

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

    progress(70, "Checking the router")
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

    progress(78, "Looking at nearby wifi networks")
    nets, near_err = system.nearby_networks()
    my_ap = {**w, "bssid": (w.get("bssid") or "").lower()}
    nearby = {"networks": nets, "error": near_err, "advice": A.channel_advice(nets, my_ap)}

    inet = None
    if include_internet:
        inet = internet.run_all(gw, net["dns4"], lambda m: progress(84, m))

    progress(96, "Scoring")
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
    progress(100, "Done")
    return {"time": now, "took": round(time.time() - t0, 1), "wifi": w, "driver": drv, "password": pw if pw.get("known") else None,
            "profiles": profiles, "net": net, "range": str(rng), "devices": devices, "router": router, "nearby": nearby,
            "pc": {k: snap.get(k) for k in ("firewall", "listen", "shares", "smb1", "rdp", "defender", "antivirus", "proxy", "vpn", "hosts",
                                            "discovery", "sharing", "os", "lastUpdate", "adapter")},
            "internet": inet, "findings": findings, "score": sc, "oui_loaded": bool(oui)}
