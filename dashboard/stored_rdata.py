"""Decode the raw form of a stored record, `ttl|\\#|<hex rdata>|<hex rdata>...`
(CLAUDE.md, "Raw form, any type"), into the text that the other records have.

dnsd keeps records this way when the text form of the type cannot hold them: several SRV,
MX or NAPTR at one name, a TXT of several strings, an unknown SvcParam. For display only:
nothing here is written back. A record that cannot be decoded is shown as RFC 3597 does,
`\\# <length> <hex>`, and never hidden.
"""
import ipaddress
import string

RAW = "\\#|"
_SVC_KEYS = {0: "mandatory", 1: "alpn", 2: "no-default-alpn", 3: "port", 4: "ipv4hint",
             5: "ech", 6: "ipv6hint", 7: "dohpath"}
_PLAIN = set(string.printable.encode()) - set(string.whitespace.encode())


def _text(raw: bytes, special: bytes = b"\\") -> str:
    """Octets as text: \\DDD for what cannot be printed, a backslash before `special`."""
    return "".join("\\" + chr(b) if b in special else
                   chr(b) if b in _PLAIN or b == 0x20 else f"\\{b:03d}" for b in raw)


class _Reader:
    """The fields of one rdata, in order. ValueError if it is too short."""

    def __init__(self, data: bytes):
        self.data, self.pos = data, 0

    def take(self, n: int) -> bytes:
        if self.pos + n > len(self.data):
            raise ValueError("rdata too short")
        self.pos += n
        return self.data[self.pos - n:self.pos]

    def num(self, size: int) -> int:
        return int.from_bytes(self.take(size), "big")

    def rest(self) -> bytes:
        return self.take(len(self.data) - self.pos)

    def chars(self) -> bytes:
        """A character-string (RFC 1035 3.3)."""
        return self.take(self.num(1))

    def name(self) -> str:
        """An uncompressed name, "." for the root."""
        labels, size = [], 1
        while (n := self.num(1)) != 0:
            size += n + 1
            if n > 63 or size > 255:
                raise ValueError("bad name")
            labels.append(_text(self.take(n), b"\\.").replace(" ", "\\032"))
        return ".".join(labels) or "."


def _svcb(r: _Reader) -> str:
    out = [str(r.num(2)), r.name()]
    while r.pos < len(r.data):
        key, val = r.num(2), _Reader(r.take(r.num(2)))
        name, size = _SVC_KEYS.get(key, f"key{key}"), len(val.data)
        if key == 0:
            keys = [val.num(2) for _ in range((size + 1) // 2)]
            text = ",".join(_SVC_KEYS.get(k, f"key{k}") for k in keys)
        elif key == 1:
            ids = []
            while val.pos < size:
                ids.append(_text(val.chars(), b"\\,"))
            text = ",".join(ids)
        elif key == 3:
            text = str(val.num(2))
        elif key in (4, 6):
            step = 4 if key == 4 else 16
            text = ",".join(str(ipaddress.ip_address(val.take(step)))
                            for _ in range(-(-size // step)))
        elif key == 7:
            text = _text(val.rest())
        else:
            text = val.rest().hex()
        if val.pos != size:
            raise ValueError("bad SvcParam")
        out.append(f"{name}={text}" if size else name)
    return " ".join(out)


def _record(rtype: str, r: _Reader) -> str:
    """One record, in the form in which it is typed on the records page. So a backslash in a
    NAPTR regexp stays one backslash: dnsd takes the typed text as it is."""
    if rtype in ("A", "AAAA"):
        return str(ipaddress.ip_address(r.take(4 if rtype == "A" else 16)))
    if rtype in ("NS", "CNAME", "PTR", "DNAME"):
        return r.name()
    if rtype == "MX":
        return f"{r.num(2)}|{r.name()}"
    if rtype == "SRV":
        return f"{r.num(2)}|{r.num(2)}|{r.num(2)}|{r.name()}"
    if rtype == "NAPTR":
        head = [str(r.num(2)), str(r.num(2))] + [_text(r.chars(), b"") for _ in range(3)]
        return "|".join(head + [r.name()])
    if rtype == "TXT":
        parts = [r.chars()]
        while r.pos < len(r.data):
            parts.append(r.chars())
        return " ".join(f'"{_text(p, bytes([0x5c, 0x22]))}"' for p in parts)
    if rtype == "CAA":
        return f"{r.num(1)}|{_text(r.chars(), b'')}|{_text(r.rest(), b'')}"
    if rtype == "URI":
        return f"{r.num(2)}|{r.num(2)}|{_text(r.rest(), b'')}"
    if rtype == "SSHFP":
        return f"{r.num(1)}|{r.num(1)}|{r.rest().hex()}"
    if rtype == "TLSA":
        return f"{r.num(1)}|{r.num(1)}|{r.num(1)}|{r.rest().hex()}"
    if rtype == "DS":
        return f"{r.num(2)},{r.num(1)},{r.num(1)},{r.rest().hex()}"
    if rtype in ("SVCB", "HTTPS"):
        return _svcb(r)
    raise ValueError("no text form")


def decode(rtype: str, value: str) -> list[str] | None:
    """The records in a stored value, one text each. None if it is not in the raw form."""
    ttl, bar, rest = value.partition("|")
    if not bar or not ttl.isdigit() or not rest.startswith(RAW):
        return None
    out = []
    for item in filter(None, rest[len(RAW):].split("|")):
        try:
            data = bytes.fromhex(item)
        except ValueError:
            out.append(f"not hex: {item}")
            continue
        try:
            r = _Reader(data)
            text = _record(rtype.upper(), r)
            if r.pos != len(data):
                raise ValueError("octets left over")
        except ValueError:
            text = f"\\# {len(data)} {data.hex()}".rstrip()
        out.append(text)
    return out
