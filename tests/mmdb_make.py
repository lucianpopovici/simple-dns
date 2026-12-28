"""Write small MaxMind DB files for the location tests (MaxMind DB format 2.0:
a binary search tree with 24-bit records, a data section, metadata)."""
import ipaddress
import os
import struct


class U16(int):
    pass


class U32(int):
    pass


class U64(int):
    pass


def _head(kind, size):
    if kind > 7:
        first, rest = 0, bytes([kind - 7])
    else:
        first, rest = kind << 5, b""
    assert size < 285
    if size < 29:
        return bytes([first | size]) + rest
    return bytes([first | 29]) + rest + bytes([size - 29])


def _encode(v):
    if isinstance(v, dict):
        return _head(7, len(v)) + b"".join(_encode(k) + _encode(x) for k, x in v.items())
    if isinstance(v, list):
        return _head(11, len(v)) + b"".join(map(_encode, v))
    if isinstance(v, str):
        b = v.encode()
        return _head(2, len(b)) + b
    for cls, kind in ((U16, 5), (U32, 6), (U64, 9)):
        if isinstance(v, cls):
            b = int(v).to_bytes(8, "big").lstrip(b"\0")
            return _head(kind, len(b)) + b
    raise TypeError(v)


def write(path, entries, database_type="Test", build_epoch=1700000000):
    """entries: [(cidr, value)]. Replaces path with a new file by renaming."""
    nodes = [[None, None]]  # a child: None, a node index, or ("data", offset)
    data = b""
    # wider prefixes first, so that a narrower one splits them
    for cidr, value in sorted(entries, key=lambda e: ipaddress.ip_network(e[0]).prefixlen):
        net = ipaddress.ip_network(cidr)
        bits = int(net.network_address)
        length = net.prefixlen
        if net.version == 4:  # IPv4 lives under ::/96
            length += 96
        offset = len(data)
        data += _encode(value)
        node = 0
        for i in range(length):
            side = (bits >> (127 - i)) & 1
            if i == length - 1:
                nodes[node][side] = ("data", offset)
            else:
                if not isinstance(nodes[node][side], int):
                    wider = nodes[node][side]  # its data covers both halves
                    nodes.append([wider, wider])
                    nodes[node][side] = len(nodes) - 1
                node = nodes[node][side]
    count = len(nodes)

    def record(child):
        if child is None:
            return count
        if isinstance(child, int):
            return child
        return count + 16 + child[1]

    tree = b"".join(record(c).to_bytes(3, "big") for n in nodes for c in n)
    meta = {"binary_format_major_version": U16(2), "binary_format_minor_version": U16(0),
            "build_epoch": U64(build_epoch), "database_type": database_type,
            "description": {"en": "test data"}, "ip_version": U16(6), "languages": ["en"],
            "node_count": U32(count), "record_size": U16(24)}
    with open(path + ".new", "wb") as f:
        f.write(tree + b"\0" * 16 + data + b"\xab\xcd\xefMaxMind.com" + _encode(meta))
    os.chmod(path + ".new", 0o644)
    os.rename(path + ".new", path)
