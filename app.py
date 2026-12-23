"""wifi-scan: start the app.
    python app.py           open the app (own window if pywebview is installed, otherwise your browser)
    python app.py --cli     print a scan in the terminal
    python app.py --cli --internet   ...including internet tests
Only scan networks you own or have permission to test."""
import ipaddress, json, mimetypes, os, re, secrets, sys, threading, time, uuid, webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from netscan import analysis, internet, probe, scanner, store, system

VERSION = "2.0.0"
BASE = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))  # _MEIPASS: unpacked bundle when run as .exe
UI = os.path.join(BASE, "ui")
LAST = os.path.join(store.DIR, "last.json")
TOKEN = secrets.token_urlsafe(24)
JOBS, JOB_LOCK = {}, threading.Lock()
MAC_RE = re.compile(r"^[0-9a-fA-F]{2}([:-]?[0-9a-fA-F]{2}){5}$")


def load_last():
    try:
        with open(LAST, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def save_last(res):
    os.makedirs(store.DIR, exist_ok=True)
    tmp = LAST + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(res, f)
    os.replace(tmp, LAST)


def start_job(kind, fn, rep=None):
    """fn(rep) runs in a thread; the UI polls /api/job/<id> for rep's live state and finally the result."""
    with JOB_LOCK:
        busy = next((j for j in JOBS.values() if j["kind"] == kind and j["state"] == "running"), None)
        if busy:
            return busy["id"]
        jid = uuid.uuid4().hex[:12]
        rep = rep or scanner.Reporter(stages=[])
        JOBS[jid] = {"id": jid, "kind": kind, "state": "running", "result": None, "error": None, "rep": rep}
    job = JOBS[jid]

    def work():
        try:
            job["result"] = fn(rep)
            job["state"] = "done"
        except scanner.NotConnected as e:
            job["state"], job["error"] = "error", str(e)
        except Exception as e:  # surface, never crash the server
            job["state"], job["error"] = "error", f"{type(e).__name__}: {e}"
    threading.Thread(target=work, daemon=True).start()
    return jid


def job_view(job, since):
    st = job["rep"].state()
    return {"id": job["id"], "kind": job["kind"], "state": job["state"], "error": job["error"],
            "result": job["result"] if job["state"] == "done" else None, **st,
            "events": st["events"][since:], "event_total": len(st["events"])}


def run_scan(include_internet):
    def fn(rep):
        res = scanner.full(include_internet, rep)
        save_last(res)
        return res
    return fn


def run_internet(rep):
    last = load_last()
    if not last:
        raise scanner.NotConnected("Run a scan first.")
    rep.stage("internet", 5, "Contacting Cloudflare, ipinfo.io and public DNS")
    inet = internet.run_all(last["net"]["gateway"], last["net"]["dns4"], lambda m: rep.progress(min(95, rep.pct + 12), m), rep.event)
    rep.stage("score", 97, "Updating the score")
    last["internet"] = inet
    keep = [f for f in last["findings"] if f["area"] != "internet"]
    order = {"high": 0, "medium": 1, "low": 2, "info": 3, "good": 4}
    last["findings"] = sorted(keep + analysis.internet_findings(inet), key=lambda f: order[f["severity"]])
    last["score"] = analysis.score(last["findings"])
    save_last(last)
    rep.event(f"Score now {last['score']['value']}/100 ({last['score']['grade']})", "good")
    rep.finish()
    return last


class Handler(BaseHTTPRequestHandler):
    server_version = "wifi-scan"

    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype="application/json"):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(data)

    def _guard(self):
        # trust boundary: only our own page, on our own address, with this launch's token
        host = self.headers.get("Host", "")
        if host not in (f"127.0.0.1:{self.server.server_port}", f"localhost:{self.server.server_port}"):
            self._send(403, {"error": "bad host"})
            return False
        if not secrets.compare_digest(self.headers.get("X-Token", ""), TOKEN):
            self._send(403, {"error": "bad token"})
            return False
        return True

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n > 65536:
            raise ValueError("too big")
        return json.loads(self.rfile.read(n) or b"{}")

    def do_GET(self):
        path = urlparse(self.path).path
        if not path.startswith("/api/"):
            return self._static(path)
        if not self._guard():
            return
        if path == "/api/state":
            data = store.load()
            last = load_last()
            names = data["networks"].get((last or {}).get("wifi", {}).get("ssid") or "", {}).get("devices", {})
            return self._send(200, {"version": VERSION, "last": last, "history": data["history"][-200:], "checklist": data["checklist"],
                                    "settings": data["settings"], "names": {k: v.get("name") for k, v in names.items() if v.get("name")},
                                    "services": internet.SERVICES, "oui": bool(store.oui()), "windows": system.WINDOWS})
        if path.startswith("/api/job/"):
            job = JOBS.get(path.rsplit("/", 1)[-1])
            since = int((parse_qs(urlparse(self.path).query).get("since") or ["0"])[0] or 0)
            return self._send(200, job_view(job, max(0, since))) if job else self._send(404, {"error": "no such job"})
        if path == "/api/live":
            live = system.live()
            last = load_last()
            gw = (last or {}).get("net", {}).get("gateway")
            if live and gw:
                live["gateway_ms"] = probe.ping(gw, 800)
            return self._send(200, {"live": live, "t": time.time()})
        self._send(404, {"error": "not found"})

    def do_POST(self):
        path = urlparse(self.path).path
        if not self._guard():
            return
        try:
            body = self._body()
        except ValueError:
            return self._send(400, {"error": "bad request"})
        if path == "/api/scan":
            return self._send(200, {"job": start_job("scan", run_scan(bool(body.get("internet"))), scanner.Reporter(bool(body.get("internet"))))})
        if path == "/api/internet":
            return self._send(200, {"job": start_job("internet", run_internet, scanner.Reporter(stages=["internet", "score"]))})
        if path == "/api/oui":
            return self._send(200, {"job": start_job("oui", lambda p: {"count": store.download_oui()})})
        if path == "/api/nearby":
            system.wlan_scan()
            time.sleep(4)
            nets, err = system.nearby_networks()
            last = load_last() or {}
            my = {**(last.get("wifi") or {}), "bssid": ((last.get("wifi") or {}).get("bssid") or "").lower()}
            res = {"networks": nets, "error": err, "advice": analysis.channel_advice(nets, my)}
            if last:
                last["nearby"] = res
                save_last(last)
            return self._send(200, res)
        if path == "/api/rename":
            key, name = str(body.get("key", ""))[:64], str(body.get("name", "")).strip()[:60]
            ssid = ((load_last() or {}).get("wifi") or {}).get("ssid")
            if not key or not ssid:
                return self._send(400, {"error": "nothing to rename"})
            store.update(lambda d: store.network(d, ssid)["devices"].setdefault(key, {}).update(name=name or None))
            last = load_last()
            for dev in (last or {}).get("devices", []):
                if (dev.get("mac") or dev["ip"]) == key:
                    dev["name"] = name or None
            if last:
                save_last(last)
            return self._send(200, {"ok": True})
        if path == "/api/checklist":
            key = str(body.get("key", ""))[:64]
            store.update(lambda d: d["checklist"].__setitem__(key, bool(body.get("done"))))
            return self._send(200, {"ok": True})
        if path == "/api/settings":
            allowed = {k: body[k] for k in ("theme", "internet", "hide", "density", "sound") if k in body and isinstance(body[k], (str, bool))}
            store.update(lambda d: d["settings"].update(allowed))
            return self._send(200, {"ok": True})
        if path == "/api/wol":
            mac = str(body.get("mac", ""))
            if not MAC_RE.match(mac):
                return self._send(400, {"error": "That isn't a valid hardware address."})
            last = load_last() or {}
            rng = last.get("range")
            bcast = str(ipaddress.ip_network(rng).broadcast_address) if rng else "255.255.255.255"
            probe.wake_on_lan(mac, bcast)
            return self._send(200, {"ok": True})
        if path == "/api/quit":
            self._send(200, {"ok": True})
            threading.Timer(0.3, lambda: os._exit(0)).start()
            return
        if path == "/api/clear-history":
            store.update(lambda d: d.__setitem__("history", []))
            return self._send(200, {"ok": True})
        self._send(404, {"error": "not found"})

    def _static(self, path):
        rel = "index.html" if path in ("", "/") else path.lstrip("/")
        full = os.path.normpath(os.path.join(UI, rel))
        if not full.startswith(UI + os.sep) or not os.path.isfile(full):  # no ../ escapes
            return self._send(404, b"not found", "text/plain")
        with open(full, "rb") as f:
            data = f.read()
        ctype = mimetypes.guess_type(full)[0] or "application/octet-stream"
        self._send(200, data, ctype + ("; charset=utf-8" if ctype.startswith(("text/", "application/javascript")) else ""))


def cli(include_internet):
    def progress(pct, msg):
        print(f"\r[{pct:3d}%] {msg:<60}", end="", flush=True)
    try:
        r = scanner.full(include_internet, scanner.Reporter(include_internet, lambda rep: progress(int(rep.pct), rep.msg)))
    except scanner.NotConnected as e:
        sys.exit(f"\n{e}")
    print(f"\n\n{r['wifi']['ssid']}  [{r['wifi']['auth']} / {r['wifi']['cipher']}]  signal {r['wifi']['signal']}%")
    print(f"Score {r['score']['value']}/100 ({r['score']['grade']}): {r['score']['summary']}\n")
    for f in r["findings"]:
        print(f"[{f['severity'].upper():6}] {f['title']}\n         {f['detail']}" + (f"\n    Fix: {f['fix']}" if f.get("fix") else ""))
    print(f"\nDevices ({len(r['devices'])}):")
    for d in r["devices"]:
        print(f"  {d['ip']:<16} {d['type_label']:<24} {d.get('name') or (d.get('upnp') or {}).get('name') or d.get('hostname') or d.get('vendor') or ''}  ports: {d['ports'] or '-'}")


def main():
    if "--cli" in sys.argv:
        return cli("--internet" in sys.argv)
    if not system.WINDOWS:
        print("Note: wifi details need Windows for now; other checks may be limited.")
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    url = f"http://127.0.0.1:{srv.server_port}/#t={TOKEN}"
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        import webview  # optional: pip install pywebview for a native window
        webview.create_window("wifi-scan", url, width=1320, height=860, min_size=(900, 600), background_color="#020617")
        webview.start()
    except Exception:  # no pywebview, or no WebView2 runtime on this PC: fall back to the browser
        print(f"wifi-scan is running. If your browser didn't open, go to:\n  {url}\nClose this window (or press Quit in the app) to quit.")
        webbrowser.open(url)
        try:
            while True:
                time.sleep(3600)
        except KeyboardInterrupt:
            pass
    srv.shutdown()


if __name__ == "__main__":
    main()
