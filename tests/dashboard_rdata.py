#!/usr/bin/env python3
"""The dashboard shows records that are stored raw (`ttl|\\#|hex|hex`) as text:
dashboard/stored_rdata.py, and the records page with Flask's test client against a real
Valkey (DNS_VALKEY_HOST/PORT, default 127.0.0.1:6379).

Exit 0 = pass, 1 = fail, 77 = skipped (Flask not installed).
"""
import html
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "dashboard"))
from stored_rdata import decode  # noqa: E402

fails = 0


def check(got, want, msg):
    global fails
    ok = got == want
    fails += not ok
    print(("  ok    " if ok else "  FAIL  ") + msg + ("" if ok else f": {got!r}, want {want!r}"))


def name(n):
    return b"".join(bytes([len(x)]) + x for x in n.encode().split(b".")) + b"\0"


def s(*parts):
    return b"".join(bytes([len(p)]) + p for p in parts)


def raw(*rdatas):
    return "300|\\#|" + "|".join(r.hex() for r in rdatas)


def u16(*n):
    return b"".join(x.to_bytes(2, "big") for x in n)


SRV = raw(u16(10, 5, 5060) + name("a.x.test"), u16(20, 5, 5060) + name("b.x.test"))
SRV_TEXT = ["10|5|5060|a.x.test", "20|5|5060|b.x.test"]
SVC = u16(1) + b"\0" + u16(1, 6) + s(b"h2", b"h3") + u16(3, 2, 443) + \
    u16(4, 8) + bytes([192, 0, 2, 1, 192, 0, 2, 2]) + u16(6, 16) + bytes(15) + b"\1" + \
    u16(900, 2) + b"\xab\xcd"
for rtype, value, want, msg in [
    ("SRV", SRV, SRV_TEXT, "two SRV"),
    ("MX", raw(u16(10) + name("mx.x.test"), u16(0) + b"\0"), ["10|mx.x.test", "0|."],
     "MX, and a null MX"),
    ("NAPTR", raw(u16(50, 50) + s(b"s", b"SIP+D2T", b"") + name("_sip._tcp.x.test"),
                  u16(100, 10) + s(b"", b"SIP+D2U", b"") + name("n.x.test"),
                  u16(1, 2) + s(b"u", b"E2U+sip", b"!^(a|b)$!sip:\\1@x!") + b"\0"),
     ["50|50|s|SIP+D2T||_sip._tcp.x.test", "100|10||SIP+D2U||n.x.test",
      "1|2|u|E2U+sip|!^(a|b)$!sip:\\1@x!|."], "NAPTR: empty fields, '|' and '\\' in the regexp"),
    ("TXT", raw(s(b"one", b'a "q" \n'), s(b"")), ['"one" "a \\"q\\" \\010"', '""'],
     "TXT of several strings"),
    ("CAA", raw(b"\0" + s(b"issue") + b"ca.test"), ["0|issue|ca.test"], "CAA"),
    ("TLSA", raw(b"\3\1\1\xaa\xbb"), ["3|1|1|aabb"], "TLSA"),
    ("DS", raw(u16(4660) + b"\x0d\2\xaa"), ["4660,13,2,aa"], "DS"),
    ("AAAA", raw(bytes(15) + b"\1"), ["::1"], "AAAA"),
    ("HTTPS", raw(SVC), ["1 . alpn=h2,h3 port=443 ipv4hint=192.0.2.1,192.0.2.2 ipv6hint=::1 "
                         "key900=abcd"], "HTTPS with an unknown SvcParam"),
    ("CNAME", raw(s(b"a.b", b"c d") + b"\0"), ["a\\.b.c\\032d"], "a dot and a space in a label"),
    ("SRV", raw(b"\0\1"), ["\\# 2 0001"], "too short: as RFC 3597"),
    ("A", raw(b"\1\2\3\4\5"), ["\\# 5 0102030405"], "too long: as RFC 3597"),
    ("CNAME", raw(b"\xc0\x0c"), ["\\# 2 c00c"], "a compression pointer is not followed"),
    ("CSYNC", raw(b"\0\0"), ["\\# 2 0000"], "a type without a text form"),
    ("SRV", "300|\\#|zz", ["not hex: zz"], "not hex"),
    ("SRV", "300|\\#|", [], "no record"),
    ("SRV", "300|10|5|5060|a.x.test", None, "the text form is left alone"),
    ("TXT", "\\#|00", None, "a text that only looks like it is left alone"),
]:
    check(decode(rtype, value), want, msg)

try:
    import app as dash  # noqa: E402
    from valkey_client import ValkeyClient  # noqa: E402
except ImportError as e:
    print(f"  SKIP  dashboard deps not installed ({e})")
    sys.exit(1 if fails else 77)

PW = "rdata-test-" + os.urandom(6).hex()
os.environ["DASHBOARD_PASSWORD"] = PW
dash.vk = ValkeyClient(os.getenv("DNS_VALKEY_HOST", "127.0.0.1"),
                       int(os.getenv("DNS_VALKEY_PORT", "6379")), "")
err = dash.configure_auth("")
if err:
    print(f"  FAIL  configure_auth: {err}")
    sys.exit(1)
dash.app.config["TESTING"] = True
KEYS = {"zone:rdata.test:SRV:_sip._tcp.rdata.test": SRV,
        "zone:rdata.test:TXT:evil.rdata.test": raw(s(b"<script>x</script>")),
        "zone:rdata.test:SRV:plain.rdata.test": "300|1|2|3|plain.x.test"}
c = dash.app.test_client()
tok = re.search(r'name="csrf_token" value="([^"]+)"', c.get("/login").get_data(as_text=True))
c.post("/login", data={"username": "admin", "password": PW, "csrf_token": tok.group(1)})
try:
    for k, v in KEYS.items():
        dash.vk.set(k, v)
    page = c.get("/records").get_data(as_text=True)
    shown = html.unescape(page)
    for t in SRV_TEXT:
        check(f"<div>{t}</div>" in shown, True, f"the page shows {t}")
    check("2 stored raw, TTL 300" in shown, True, "the page says that it is stored raw")
    check(">300|1|2|3|plain.x.test<" in shown, True, "the text form is shown as before")
    check("<script>x</script>" in page, False, "a record cannot put HTML into the page")
finally:
    for k in KEYS:
        dash.vk.delete(k)
print("  OK  records in the raw form are shown as text" if not fails else f"  {fails} failed")
sys.exit(1 if fails else 0)
