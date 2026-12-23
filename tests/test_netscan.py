"""Offline tests: parsers and judgments run against sample command output. Run: python -m unittest"""
import struct, unittest
from unittest import mock
import app
from netscan import analysis as A, dns, probe, system, scanner

INTERFACES = """
There is 1 interface on the system:

    Name                   : Wi-Fi
    Description            : Example Wireless Adapter
    Physical address       : 00:1b:21:aa:bb:01
    State                  : connected
    SSID                   : HomeNet
    AP BSSID               : aa:bb:cc:00:00:01
    Band                   : 5 GHz
    Channel                : 149
    Connected Akm-cipher   : [ akm = 00-0f-ac:08, cipher =  00-0f-ac:04 ]
    Radio type             : 802.11ax
    Authentication         : WPA3-Personal
    Cipher                 : CCMP
    Connection mode        : Profile
    Receive rate (Mbps)    : 702
    Transmit rate (Mbps)   : 866.7
    Signal                 : 88%
    Rssi                   : -49
    Profile                : HomeNet
"""

NETWORKS = """
Interface name : Wi-Fi
There are 2 networks currently visible.

SSID 1 : HomeNet
    Network type            : Infrastructure
    Authentication          : WPA3-Personal
    Encryption              : CCMP
    BSSID 1                 : aa:bb:cc:00:00:01
         Signal             : 92%
         Radio type         : 802.11ax
         Band               : 5 GHz
         Channel            : 149
         Bss Load:
             Connected Stations:         5
             Channel Utilization:        18 (7 %)
    BSSID 2                 : 11:22:33:00:00:09
         Signal             : 60%
         Band               : 5 GHz
         Channel            : 36

SSID 2 : Cafe
    Network type            : Infrastructure
    Authentication          : Open
    Encryption              : None
    BSSID 1                 : de:ad:be:ef:00:01
         Signal             : 40%
         Band               : 2.4 GHz
         Channel            : 6
"""

TRACERT = """
Tracing route to 1.1.1.1 over a maximum of 15 hops

  1    <1 ms    <1 ms     1 ms  192.168.1.1
  2     8 ms     7 ms     9 ms  100.64.0.1
  3     *        *        *     Request timed out.
  4    12 ms    11 ms    10 ms  1.1.1.1

Trace complete.
"""


class Parsers(unittest.TestCase):
    def test_interfaces(self):
        with mock.patch.object(system, "run", return_value=INTERFACES):
            w = system.connected_wifi()
        self.assertEqual((w["ssid"], w["channel"], w["rssi"], w["signal"]), ("HomeNet", 149, -49, 88))
        self.assertEqual(w["akm"], "SAE (WPA3)")
        self.assertEqual(w["akm_cipher"], "CCMP-128 (AES)")
        self.assertEqual(w["tx_mbps"], 866.7)

    def test_nearby(self):
        with mock.patch.object(system, "run", return_value=NETWORKS):
            nets, err = system.nearby_networks()
        self.assertIsNone(err)
        self.assertEqual([n["bssid"] for n in nets], ["aa:bb:cc:00:00:01", "11:22:33:00:00:09", "de:ad:be:ef:00:01"])
        self.assertEqual(nets[0]["utilization"], 7)
        self.assertEqual(nets[0]["stations"], 5)
        self.assertEqual(nets[2]["auth"], "Open")

    def test_location_blocked(self):
        with mock.patch.object(system, "run", return_value="Network shell commands need location permission to access WLAN information."):
            nets, err = system.nearby_networks()
        self.assertEqual(nets, [])
        self.assertIn("location", err.lower())

    def test_traceroute(self):
        with mock.patch.object(probe, "run", return_value=TRACERT):
            hops = probe.traceroute()
        self.assertEqual([h["kind"] for h in hops], ["private", "cgnat", None, "public"])
        self.assertEqual(hops[2]["lost"], 3)
        self.assertEqual(hops[0]["ms"], [1.0, 1.0, 1.0])

    def test_ping_stats(self):
        out = "Reply from 1.1.1.1: bytes=32 time=10ms TTL=57\nReply from 1.1.1.1: bytes=32 time=14ms TTL=57\nRequest timed out.\n"
        with mock.patch.object(probe, "run", return_value=out):
            st = probe.ping_stats("1.1.1.1", 3)
        self.assertEqual((st["received"], st["avg"], st["jitter"]), (2, 12.0, 4.0))
        self.assertAlmostEqual(st["loss"], 33.3)

    def test_addressing_numeric_family(self):
        snap = {"addrs": [{"ip": "192.168.1.20", "family": "IPv4", "prefix": 24, "suffix": "Dhcp"},
                          {"ip": "2001:db8::5", "family": "IPv6", "prefix": 64, "suffix": "Random"}],
                "routes": [{"prefix": "0.0.0.0/0", "hop": "192.168.1.1"}],
                "dns": [{"family": 2, "servers": ["192.168.1.1"]}, {"family": "23", "servers": ["fe80::1"]}]}
        n = scanner.addressing(snap)
        self.assertEqual((n["gateway"], n["dns4"], n["dns6"], n["v6_temp"]), ("192.168.1.1", ["192.168.1.1"], ["fe80::1"], True))


class DNS(unittest.TestCase):
    def test_roundtrip_with_compression(self):
        qid, q = dns.build_query("example.com", 1, qid=7)
        # answer: pointer to offset 12 (the question name), type A, class IN, ttl, 4 bytes
        ans = struct.pack(">HHIH", 1, 1, 60, 4) + bytes([93, 184, 216, 34])
        soa = b"\xc0\x0c" + struct.pack(">HHIH", 6, 1, 60, 2) + b"\x00\x00"
        resp = bytearray(q)
        resp[2:4] = struct.pack(">H", 0x8180)
        resp[6:8] = struct.pack(">H", 1)   # 1 answer
        resp[8:10] = struct.pack(">H", 1)  # 1 authority (must not count as an answer)
        resp += b"\xc0\x0c" + ans + soa
        r = dns.parse_response(bytes(resp))
        self.assertEqual(r["id"], 7)
        self.assertEqual(r["answers"], [{"name": "example.com", "type": "A", "data": "93.184.216.34"}])

    def test_garbage(self):
        with self.assertRaises(ValueError):
            dns.parse_response(b"\x00\x01")


class Judgments(unittest.TestCase):
    def test_password(self):
        self.assertLessEqual(system.grade_password("password")["level"], 1)
        self.assertLessEqual(system.grade_password("0412345678")["level"], 1)
        self.assertIn("It contains the wifi name.", system.grade_password("HomeNet2024!", "HomeNet")["notes"])
        self.assertGreaterEqual(system.grade_password("correct-horse-battery-staple-91")["level"], 3)

    def test_mac(self):
        self.assertEqual(A.norm_mac("00-1B-21-AA-BB-CC"), "00:1b:21:aa:bb:cc")
        self.assertTrue(A.randomized_mac("da:11:22:33:44:55"))
        self.assertFalse(A.randomized_mac("00:1b:21:aa:bb:cc"))
        self.assertIsNone(A.vendor("da:11:22:33:44:55", {"DA1122": "X"}))
        self.assertEqual(A.vendor("00:1b:21:aa:bb:cc", {"001B21": "Intel"}), "Intel")

    def test_score(self):
        s = A.score([A.finding("a", "high", "wifi", "t", "d"), A.finding("b", "medium", "wifi", "t", "d"), A.finding("c", "good", "wifi", "t", "d")])
        self.assertEqual((s["value"], s["grade"]), (75, "B"))
        self.assertEqual(A.score([])["grade"], "A")

    def test_wifi_findings(self):
        ids = lambda w, drv={}: {f["id"] for f in A.wifi_findings(w, drv, {"known": False}, [])}
        self.assertIn("wifi-open", ids({"auth": "Open", "cipher": "None"}))
        self.assertIn("wifi-wep", ids({"auth": "WEP", "cipher": "WEP"}))
        self.assertIn("wifi-tkip", ids({"auth": "WPA2-Personal", "cipher": "TKIP"}))
        self.assertIn("wifi-wpa3", ids({"auth": "WPA3-Personal", "cipher": "CCMP"}))
        self.assertEqual(A.wifi_findings({"auth": "WPA2-Personal", "cipher": "CCMP"}, {"wpa3": True}, {"known": False}, [])[0]["severity"], "low")

    def test_evil_twin(self):
        my = {"ssid": "HomeNet", "bssid": "aa:bb:cc:00:00:01", "auth": "WPA2-Personal", "channel": 149}
        nets = [{"ssid": "HomeNet", "bssid": "de:ad:be:ef:00:02", "auth": "Open", "channel": 6}]
        self.assertEqual(A.nearby_findings(nets, my)[0]["severity"], "high")

    def test_channel_advice(self):
        nets = [{"ssid": "x", "bssid": "1", "band": "2.4 GHz", "channel": 6, "signal": 90},
                {"ssid": "y", "bssid": "2", "band": "2.4 GHz", "channel": 1, "signal": 80}]
        self.assertEqual(A.channel_advice(nets, None)["2.4 GHz"]["best"], 11)

    def test_arp_spoof(self):
        neigh = [{"ip": "192.168.1.1", "mac": "aa-aa-aa-aa-aa-aa"}, {"ip": "192.168.1.66", "mac": "aa-aa-aa-aa-aa-aa"}]
        f = A.network_findings({"gateway": "192.168.1.1", "dns4": []}, neigh, None, None)
        self.assertEqual(f[0]["id"], "arp-spoof")

    def test_device_types(self):
        self.assertEqual(A.guess_type({"ip": "1", "ports": [62078]}, "x")[0], "phone")
        self.assertEqual(A.guess_type({"ip": "1", "ports": [631, 9100]}, "x")[0], "printer")
        self.assertEqual(A.guess_type({"ip": "1", "ports": [], "vendor": "Espressif Inc."}, "x")[0], "iot")
        self.assertEqual(A.guess_type({"ip": "x", "ports": []}, "x")[0], "router")

    def test_router_findings(self):
        r = {"ports": [23, 80], "web": {"80": {"tls": False}}, "upnp": {"igd": True, "mappings": [{"external": "8080", "protocol": "TCP", "internal_ip": "192.168.1.5", "description": "app"}]}}
        ids = {f["id"] for f in A.router_findings(r)}
        self.assertTrue({"router-telnet", "router-http", "router-upnp", "upnp-map-TCP-8080"} <= ids)


class Cli(unittest.TestCase):
    def test_cli_hands_the_scanner_a_reporter(self):
        def full(inet, rep):
            rep.stage("wifi", 2, "x")
            raise scanner.NotConnected("no wifi")
        with mock.patch.object(scanner, "full", full), mock.patch("builtins.print"), self.assertRaisesRegex(SystemExit, "no wifi"):
            app.cli(False)


class Safety(unittest.TestCase):
    def test_upnp_only_fetches_the_answering_device(self):
        self.assertTrue(probe._local_url("http://192.168.1.9:9080", "192.168.1.9"))
        self.assertTrue(probe._local_url("http://192.168.1.9:9080/desc.xml", "192.168.1.9"))
        self.assertFalse(probe._local_url("http://evil.example/desc.xml", "192.168.1.9"))
        self.assertFalse(probe._local_url("file:///c:/windows", "192.168.1.9"))

    def test_wol_rejects_bad_mac(self):
        with self.assertRaises(ValueError):
            probe.wake_on_lan("not-a-mac")


if __name__ == "__main__":
    unittest.main()
