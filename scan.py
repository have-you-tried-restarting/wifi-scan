"""Scan the wifi you are on for common weak spots. Windows, stdlib only.
Usage: python scan.py          (scan)
       python scan.py --selftest
Only scan networks you own or may test."""
import ipaddress, re, socket, subprocess, sys
from concurrent.futures import ThreadPoolExecutor

RISKY_PORTS = {
    21: "FTP - sends passwords in plain text",
    23: "Telnet - plain text remote login, often default passwords",
    80: "HTTP admin page - login not encrypted",
    139: "NetBIOS - old Windows file sharing",
    445: "SMB file sharing - worm target if exposed/unpatched",
    554: "RTSP - camera stream, often no password",
    1900: "UPnP - devices can open router ports by themselves",
    3389: "Remote Desktop open",
    5900: "VNC remote screen, often weak password",
    8080: "HTTP alt admin page",
}

def run(cmd):
    return subprocess.run(cmd, capture_output=True, text=True, errors="ignore").stdout

def field(text, name):
    m = re.search(rf"^\s*{name}\s*:\s*(.+)$", text, re.M)
    return m.group(1).strip() if m else ""

def grade_wifi(auth, cipher):
    a, c = auth.upper(), cipher.upper()
    if "OPEN" in a or not a: return "BAD", "Open network: anyone nearby can read traffic"
    if "WEP" in a or "WEP" in c: return "BAD", "WEP is cracked in minutes - switch to WPA2/WPA3"
    if "TKIP" in c: return "WARN", "TKIP cipher is weak - set router to AES/CCMP"
    if "WPA3" in a: return "GOOD", "WPA3 - strongest home option"
    if "WPA2" in a: return "OK", "WPA2 is fine if password is long; WPA3 is better"
    return "WARN", f"Old or unknown security: {auth}"

def local_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.connect(("10.255.255.255", 1))  # no packet sent, just picks the route
    ip = s.getsockname()[0]; s.close()
    return ip

def gateway(route_text, me):
    # default route rows: 0.0.0.0  0.0.0.0  <gateway>  <interface ip>  <metric>
    for gw, iface in re.findall(r"0\.0\.0\.0\s+0\.0\.0\.0\s+(\S+)\s+(\S+)", route_text):
        if iface == me: return gw
    return "?"

def ping(ip):
    return ip if "TTL=" in run(["ping", "-n", "1", "-w", "400", ip]) else None

def open_ports(ip):
    found = []
    for port, why in RISKY_PORTS.items():
        with socket.socket() as s:
            s.settimeout(0.5)
            if s.connect_ex((ip, port)) == 0: found.append((port, why))
    return ip, found

def main():
    wl = run(["netsh", "wlan", "show", "interfaces"])
    if field(wl, "State") != "connected": sys.exit("Not connected to wifi.")
    auth, cipher = field(wl, "Authentication"), field(wl, "Cipher")
    level, msg = grade_wifi(auth, cipher)
    print(f"Wifi: {field(wl, 'SSID')}  [{auth} / {cipher}]\n  {level}: {msg}\n")

    me = local_ip()
    gw = gateway(run(["route", "print", "-4", "0.0.0.0"]), me)
    # shortcut: assumes /24 subnet, fine for home routers; read real mask if scanning bigger nets
    net = ipaddress.ip_network(f"{me}/24", strict=False)
    print(f"You: {me}   Router: {gw}   Scanning {net} ...")
    with ThreadPoolExecutor(64) as ex:
        hosts = sorted(filter(None, ex.map(ping, map(str, net.hosts()))), key=ipaddress.ip_address)
    print(f"Found {len(hosts)} devices answering ping.\n")

    issues = 0
    with ThreadPoolExecutor(32) as ex:
        for ip, found in ex.map(open_ports, hosts):
            tag = " (router)" if ip == gw else " (you)" if ip == me else ""
            print(f"{ip}{tag}: " + ("no risky ports" if not found else ""))
            for port, why in found:
                issues += 1
                print(f"   ! {port}: {why}")
    print(f"\n{issues} risky open ports. Also check by hand: router firmware updated, "
          "default admin password changed, WPS off, guest network for smart devices.")

def selftest():
    sample = "    State                  : connected\n    Authentication         : WPA2-Personal\n"
    assert field(sample, "Authentication") == "WPA2-Personal"
    assert field(sample, "Cipher") == ""
    assert grade_wifi("Open", "None")[0] == "BAD"
    assert grade_wifi("WEP", "WEP")[0] == "BAD"
    assert grade_wifi("WPA2-Personal", "TKIP")[0] == "WARN"
    assert grade_wifi("WPA2-Personal", "CCMP")[0] == "OK"
    assert grade_wifi("WPA3-Personal", "GCMP-256")[0] == "GOOD"
    routes = ("          0.0.0.0          0.0.0.0      10.0.0.1      10.0.0.5     50\n"
              "          0.0.0.0          0.0.0.0  192.168.1.1  192.168.1.20     35\n")
    assert gateway(routes, "192.168.1.20") == "192.168.1.1"
    assert gateway(routes, "172.16.0.2") == "?"
    print("selftest ok")

if __name__ == "__main__":
    selftest() if "--selftest" in sys.argv else main()
