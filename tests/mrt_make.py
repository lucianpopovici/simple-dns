"""Write small MRT table dumps (RFC 6396 TABLE_DUMP_V2) for the BGP tests."""
import ipaddress
import struct

SEQUENCE, SET = 2, 1


def record(kind, subtype, body, when):
    return struct.pack(">IHHI", when, kind, subtype, len(body)) + body


def attribute(code, value, flags=0x40):
    if len(value) > 255:
        return struct.pack(">BBH", flags | 0x10, code, len(value)) + value
    return struct.pack(">BBB", flags, code, len(value)) + value


def as_path(path):
    """[asn, ...] with a set() inside for an AS_SET."""
    segments, run = [], []
    for item in path:
        if isinstance(item, (set, frozenset)):
            if run:
                segments.append((SEQUENCE, run))
                run = []
            segments.append((SET, sorted(item)))
        else:
            run.append(item)
    if run:
        segments.append((SEQUENCE, run))
    return b"".join(struct.pack(f">BB{len(a)}I", t, len(a), *a) for t, a in segments)


def entry(peer, path, mark=None, path_id=None):
    attrs = attribute(1, b"\0") + attribute(2, as_path(path))
    if mark:
        attrs += attribute(32, struct.pack(">III", mark, 1, 0), 0xC0)
    head = struct.pack(">HI", peer, 0)
    if path_id is not None:
        head += struct.pack(">I", path_id)
    return head + struct.pack(">H", len(attrs)) + attrs


def rib(prefix, entries, sequence=0, when=1700000000, addpath=False):
    net = ipaddress.ip_network(prefix)
    subtype = (2 if net.version == 4 else 4) if not addpath else (8 if net.version == 4 else 10)
    body = struct.pack(">IB", sequence, net.prefixlen)
    body += net.network_address.packed[:(net.prefixlen + 7) // 8]
    body += struct.pack(">H", len(entries)) + b"".join(entries)
    return record(13, subtype, body, when)


def peer_index(when=1700000000):
    body = struct.pack(">IHH", 0x0A000001, 0, 1)
    body += struct.pack(">BI", 2, 0x0A000002) + bytes([192, 0, 2, 1]) + struct.pack(">I", 64496)
    return record(13, 1, body, when)


def table(routes, when=1700000000):
    """routes: {prefix: [path, ...]}, one peer per path; a path may be
    (path, {"mark": asn})."""
    out = [peer_index(when)]
    for n, (prefix, paths) in enumerate(routes.items()):
        entries = []
        for peer, p in enumerate(paths):
            opts = {}
            if isinstance(p, tuple):
                p, opts = p
            entries.append(entry(peer, p, **opts))
        out.append(rib(prefix, entries, n, when))
    return b"".join(out)


def write(path, routes, when=1700000000):
    with open(path, "wb") as f:
        f.write(table(routes, when))
