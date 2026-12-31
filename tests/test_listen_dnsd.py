#!/usr/bin/env python3
"""dnsd on listen addresses (CLAUDE-anycast.md Add 2; `make check-listen-dnsd`).

Every answer is asked from another network namespace and must come from the
address that was asked: that is what a wildcard socket gets wrong for UDP.
"""
import os
import socket
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import netlab  # noqa: E402
from netlab import CLIENT4, NODE4, NODE6, check, closed, tcp, udp  # noqa: E402

DNSD = os.environ.get("DNSD", "./dns_server_debug")
APID = os.environ.get("APID", "./apid_debug")
ZONE = "example.local"
LO_PORT, SVC_PORT, DOT_PORT, HTTP_PORT, FWD_PORT = 5353, 53, 8853, 8053, 5399
FWD_ANSWER = "203.0.113.45"


def main():
    lab = netlab.Lab()
    import dns.message
    import dns.rcode
    import dns.rdatatype
    import dns.update

    def query(name, rdtype="SOA"):
        return dns.message.make_query(name, rdtype).to_wire()

    def soa_from(fn, addr, port, **kw):
        try:
            data, frm = fn(lab, addr, port, query(ZONE), **kw)
            r = dns.message.from_wire(data)
        except (OSError, dns.exception.DNSException) as e:
            return f"{type(e).__name__}: {e}"
        if r.rcode() != dns.rcode.NOERROR or not r.answer:
            return f"rcode {r.rcode()}"
        return socket.inet_ntop(netlab.family(frm), socket.inet_pton(netlab.family(frm), frm))

    def start(env=None, name="dnsd"):
        p = lab.spawn(name, [DNSD], env)
        for _ in range(150):
            if p.poll() is not None:
                break
            try:
                udp(lab, "127.0.0.1", LO_PORT, query(ZONE), client=False)
                return p
            except OSError:
                netlab.time.sleep(0.1)
        check(False, f"{name} starts")
        return p

    listed = " ".join(lab.addrs)
    lab.kv("set", "config:dnsd_listen", ", ".join(lab.addrs))
    lab.kv("set", "config:forward_timeout_ms", "1000")
    lab.kv("set", "config:forwarders", f"127.0.0.1:{FWD_PORT}")
    lab.kv("set", "config:forward_allow", "10.99.0.0/24, 2001:db8:99::/64")
    lab.kv("set", "config:forward_enabled", "1")
    here = os.path.dirname(os.path.abspath(__file__))
    lab.spawn("upstream", [sys.executable, f"{here}/fwd_upstream.py", "127.0.0.1", str(FWD_PORT),
                           FWD_ANSWER, "normal"])

    for workers, batch in ((1, 1), (4, 1), (4, 16)):
        print(f"-- a list, udp_workers {workers}, udp_rx_batch {batch}")
        lab.kv("set", "config:udp_workers", str(workers))
        lab.kv("set", "config:udp_rx_batch", str(batch))
        d = start()
        for a in lab.addrs:
            # several source ports, so that several workers of a group are asked
            got = {soa_from(udp, a, SVC_PORT) for _ in range(12)}
            check(got == {a}, f"UDP {a} answers from {a} (got {got})")
            got = soa_from(tcp, a, SVC_PORT)
            check(got == a, f"TCP {a} (got {got})")
            got = soa_from(tcp, a, DOT_PORT, tls=True)
            check(got == a, f"DoT {a} (got {got})")
            try:
                data, frm = udp(lab, a, SVC_PORT, query("forwarded.example.net", "A"))
                r = dns.message.from_wire(data)
                ans = [x.to_text() for s in r.answer for x in s]
            except OSError as e:
                ans, frm = [str(e)], None
            check(ans == [FWD_ANSWER] and frm == a, f"a forwarded query to {a} (got {ans}, {frm})")
        cards = [NODE4] + ([NODE6] if lab.ipv6 else [])
        for c in cards:
            for port in (SVC_PORT, LO_PORT):
                check(closed(lab, c, port, query(ZONE), False), f"UDP {c}:{port} refuses")
                check(closed(lab, c, port, query(ZONE), True), f"TCP {c}:{port} refuses")
            check(closed(lab, c, DOT_PORT, b"", True), f"DoT {c}:{DOT_PORT} refuses")
        second = lab.spawn("second", [DNSD])
        check(lab.exits(second) == 1, "a second dnsd with the same list exits with status 1")
        second = lab.spawn("second", [DNSD], {"LISTEN_PORT": "5390"})
        check(lab.exits(second) == 1, "and so does one that shares only the service addresses")
        lab.stop(d)

    print("-- PROXY headers, and the client behind apid")
    lab.kv("set", "config:udp_workers", "1")
    lab.kv("set", "config:http_port", str(HTTP_PORT))
    lab.kv("set", "config:http1_port", str(HTTP_PORT))
    d = start()
    q = query(ZONE)
    proxied = (b"\r\n\r\n\x00\r\nQUIT\n" + bytes([0x21, 0x12]) + struct.pack(">H", 12)
               + socket.inet_aton("198.51.100.7") + socket.inet_aton("127.0.0.1")
               + struct.pack(">HH", 40000, LO_PORT) + q)

    def answered(addr, port):
        try:
            data, _ = udp(lab, addr, port, proxied, client=False, src="127.0.0.2")
        except OSError:
            return False
        return data[:2] == q[:2] and len(data) > 12 and data[3] & 0xF == 0

    check(answered("127.0.0.1", LO_PORT), "127.0.0.1 takes a PROXY header from loopback")
    check(not answered(netlab.SVC4[0], SVC_PORT), "a service address does not")

    a = lab.spawn("apid", [APID])
    netlab.time.sleep(2)

    def doh_update(label):
        up = dns.update.Update(ZONE)
        up.replace(f"{label}.{ZONE}.", 60, "TXT", "listen")
        wire = up.to_wire()
        with lab.socket(NODE4, socket.SOCK_STREAM) as s:
            s.connect((NODE4, HTTP_PORT))
            s.sendall(b"POST /dns-query HTTP/1.0\r\nContent-Type: application/dns-message\r\n"
                      + f"Content-Length: {len(wire)}\r\n\r\n".encode() + wire)
            got = b""
            while chunk := s.recv(4096):
                got += chunk
        return dns.rcode.to_text(dns.message.from_wire(got.split(b"\r\n\r\n", 1)[1]).rcode())

    for allow, want in ((CLIENT4, "NOERROR"), (NODE4, "REFUSED")):
        lab.kv("set", "config:update_unsigned_allow", allow)
        netlab.time.sleep(0.7)
        try:
            got = doh_update(f"doh-{want.lower()}")
        except (OSError, IndexError, dns.exception.DNSException) as e:
            got = f"{type(e).__name__}: {e}"
        check(got == want, f"DoH through apid, updates allowed from {allow}: {got}")
    lab.stop(a)
    lab.stop(d)

    print("-- the variable wins over the key, and what is refused")
    lab.kv("set", "config:dnsd_listen", netlab.SVC4[0])
    d = start({"DNS_LISTEN": netlab.SVC4[1]})
    check(soa_from(udp, netlab.SVC4[1], SVC_PORT) == netlab.SVC4[1], "DNS_LISTEN is listened on")
    check(closed(lab, netlab.SVC4[0], SVC_PORT, query(ZONE), False), "the key's address is not")
    lab.stop(d)
    for bad in ("0.0.0.0", "127.0.0.2", "192.0.2.53:53", "ns1.example.local", ","):
        p = lab.spawn("refused", [DNSD], {"DNS_LISTEN": bad})
        check(lab.exits(p) == 1, f"DNS_LISTEN={bad!r}: exits with status 1")
    p = lab.spawn("refused", [DNSD], {"DNS_LISTEN": " ".join(netlab.SVC4), "UDP_WORKERS": "32"})
    check(lab.exits(p) == 1, "32 workers on 3 addresses is more than 64 sockets: status 1")
    lab.kv("set", "config:dnsd_service_port", "70000")
    p = lab.spawn("refused", [DNSD])
    check(lab.exits(p) == 1, "config:dnsd_service_port=70000: exits with status 1")
    lab.kv("set", "config:dnsd_service_port", "5300")
    d = start()
    check(soa_from(udp, netlab.SVC4[0], 5300) == netlab.SVC4[0], "config:dnsd_service_port is used")
    lab.stop(d)

    print("-- no list: the wildcard, as before")
    lab.kv("del", "config:dnsd_listen", "config:dnsd_service_port")
    d = start({"DNS_LISTEN": ""})
    for c in [NODE4] + ([NODE6] if lab.ipv6 else []):
        check(soa_from(udp, c, LO_PORT) == c, f"UDP {c}:{LO_PORT}")
        check(soa_from(tcp, c, LO_PORT) == c, f"TCP {c}:{LO_PORT}")
        check(soa_from(tcp, c, DOT_PORT, tls=True) == c, f"DoT {c}:{DOT_PORT}")
        check(closed(lab, c, SVC_PORT, query(ZONE), False), f"nothing on {c}:{SVC_PORT}")
    lab.stop(d)
    lab.close()


if __name__ == "__main__":
    main()
