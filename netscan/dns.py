"""Tiny DNS client (unicast DNS, mDNS and NetBIOS name queries) so we can ask a chosen server directly."""
import random, socket, struct, time

TYPES = {1: "A", 5: "CNAME", 12: "PTR", 16: "TXT", 28: "AAAA"}


def build_query(name, qtype=1, qclass=1, rd=True, qid=None):
    qid = random.randint(0, 0xFFFF) if qid is None else qid
    head = struct.pack(">HHHHHH", qid, 0x0100 if rd else 0, 1, 0, 0, 0)
    body = b"".join(bytes([len(p)]) + p.encode("idna") for p in name.strip(".").split(".") if p) + b"\x00"
    return qid, head + body + struct.pack(">HH", qtype, qclass)


def _name(data, off, depth=0):
    labels = []
    while True:
        if off >= len(data) or depth > 20:
            raise ValueError("bad name")
        n = data[off]
        if n == 0:
            return ".".join(labels), off + 1
        if n & 0xC0 == 0xC0:  # compression pointer
            ptr = struct.unpack(">H", data[off:off + 2])[0] & 0x3FFF
            rest, _ = _name(data, ptr, depth + 1)
            labels.append(rest)
            return ".".join(x for x in labels if x), off + 2
        labels.append(data[off + 1:off + 1 + n].decode("utf-8", "replace"))
        off += 1 + n


def parse_response(data):
    """Returns {id, rcode, answers:[{name,type,data}]}. Raises ValueError on garbage."""
    if len(data) < 12:
        raise ValueError("short")
    qid, flags, qd, an, ns, ar = struct.unpack(">HHHHHH", data[:12])
    off = 12
    for _ in range(qd):
        _, off = _name(data, off)
        off += 4
    answers = []
    for i in range(an + ns + ar):
        name, off = _name(data, off)
        rtype, _, _, rdlen = struct.unpack(">HHIH", data[off:off + 10])
        off += 10
        rd = data[off:off + rdlen]
        if rtype == 1 and rdlen == 4:
            val = socket.inet_ntoa(rd)
        elif rtype == 28 and rdlen == 16:
            val = socket.inet_ntop(socket.AF_INET6, rd)
        elif rtype in (5, 12):
            val, _ = _name(data, off)
        elif rtype == 16:
            val = rd[1:1 + rd[0]].decode("utf-8", "replace") if rd else ""
        else:
            val = rd.hex()
        if i < an:  # authority/additional records (SOA etc.) are not answers
            answers.append({"name": name, "type": TYPES.get(rtype, rtype), "data": val})
        off += rdlen
    return {"id": qid, "rcode": flags & 0xF, "answers": answers}


def query(server, name, qtype=1, timeout=1.5, port=53, rd=True):
    """Ask one server. Returns {rcode, answers, ms} or {error}."""
    qid, pkt = build_query(name, qtype, rd=rd)
    fam = socket.AF_INET6 if ":" in server else socket.AF_INET
    with socket.socket(fam, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        t = time.perf_counter()
        try:
            s.sendto(pkt, (server.split("%")[0], port))
            while True:
                data, _ = s.recvfrom(4096)
                res = parse_response(data)
                if res["id"] == qid or port == 5353:
                    res["ms"] = round((time.perf_counter() - t) * 1000, 1)
                    return res
        except (OSError, ValueError) as e:
            return {"error": str(e) or type(e).__name__}


def reverse_name(ip):
    return ".".join(reversed(ip.split("."))) + ".in-addr.arpa"


def ptr(server, ip, timeout=1.0):
    r = query(server, reverse_name(ip), 12, timeout)
    names = [a["data"] for a in r.get("answers", []) if a["type"] == "PTR"]
    return names[0].rstrip(".") if names else None


def mdns_name(ip, timeout=0.8):
    """Ask the device itself over unicast mDNS (Apple, Android, Linux, printers answer)."""
    r = query(ip, reverse_name(ip), 12, timeout, port=5353, rd=False)
    names = [a["data"] for a in r.get("answers", []) if a["type"] == "PTR"]
    return names[0].rstrip(".") if names else None


NBSTAT = struct.pack(">HHHHHH", 0x1337, 0, 1, 0, 0, 0) + b"\x20" + b"CK" + b"A" * 30 + b"\x00" + struct.pack(">HH", 0x21, 1)


def netbios(ip, timeout=0.8):
    """Windows/Samba name + workgroup via NetBIOS node status (UDP 137)."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        try:
            s.sendto(NBSTAT, (ip, 137))
            data, _ = s.recvfrom(2048)
        except OSError:
            return None
    try:
        count = data[56]
        name = group = None
        for i in range(count):
            e = data[57 + i * 18:57 + (i + 1) * 18]
            label, suffix, flags = e[:15].decode("ascii", "replace").strip(), e[15], e[16]
            if suffix == 0 and not flags & 0x80 and not name:
                name = label
            elif suffix == 0 and flags & 0x80 and not group:
                group = label
        return {"name": name, "group": group} if name else None
    except IndexError:
        return None
