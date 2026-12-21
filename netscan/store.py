"""Local-only memory: device names, first-seen dates, scan history, checklist. Lives in the user's app-data folder, never sent anywhere."""
import csv, io, json, os, threading, urllib.request

DIR = os.path.join(os.environ.get("LOCALAPPDATA") or os.path.expanduser("~/.local/share"), "wifi-scan")
FILE = os.path.join(DIR, "data.json")
OUI_FILE = os.path.join(DIR, "oui.json")
OUI_URL = "https://standards-oui.ieee.org/oui/oui.csv"
_lock = threading.RLock()


def load():
    try:
        with open(FILE, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        data = {}
    data.setdefault("networks", {})
    data.setdefault("history", [])
    data.setdefault("checklist", {})
    data.setdefault("settings", {})
    return data


def save(data):
    os.makedirs(DIR, exist_ok=True)
    tmp = FILE + ".tmp"
    with _lock:
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=1)
        os.replace(tmp, FILE)  # atomic: a crash mid-write never corrupts the old file


def update(fn):
    with _lock:  # held across load-change-save so two updates can't overwrite each other
        data = load()
        fn(data)
        save(data)
    return data


def network(data, ssid):
    return data["networks"].setdefault(ssid or "(unknown)", {"devices": {}, "gateway_mac": None})


_oui = None


def oui():
    global _oui
    if _oui is None:
        try:
            with open(OUI_FILE, encoding="utf-8") as f:
                _oui = json.load(f)
        except (OSError, ValueError):
            _oui = {}
    return _oui


def download_oui():
    """IEEE's public list of who made which network chip (about 3 MB, downloaded once)."""
    global _oui
    req = urllib.request.Request(OUI_URL, headers={"User-Agent": "Mozilla/5.0 wifi-scan"})
    with urllib.request.urlopen(req, timeout=60) as r:
        text = r.read(20 << 20).decode("utf-8", "replace")
    table = {row[1].strip().upper(): row[2].strip() for row in csv.reader(io.StringIO(text)) if len(row) > 2 and len(row[1].strip()) == 6}
    if len(table) < 1000:
        raise ValueError("maker list looked wrong, try again later")
    os.makedirs(DIR, exist_ok=True)
    with open(OUI_FILE, "w", encoding="utf-8") as f:
        json.dump(table, f, separators=(",", ":"))
    _oui = table
    return len(table)
