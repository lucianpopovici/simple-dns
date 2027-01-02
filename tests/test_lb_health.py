#!/usr/bin/env python3
"""SCTP, ICMP and UDP health checks in dnsd (config:lb_health_targets; make check-lb-probes).

  test_lb_health.py DNSD

Starts its own Valkey; the servers are loopback addresses. Where this host has no SCTP,
or gives us no ping socket, the test is that every address stays served.
"""
import hashlib
import hmac
import os
import re
import socket
import struct
import sys
import threading
import time

import dns.message
import dns.rdatatype
import dns.rrset

import dnssec_keys as K
from dnssec_keys import A, check, until

SCTP, SOL_SCTP, BINDX_ADD = 132, 132, 100
PORT = 13868
DEAD4, DEAD6 = "192.0.2.1", "2001:db8::1"  # documentation addresses: nobody answers


def n(label):
    return label + "." + A


def can(family, kind, proto):
    try:
        socket.socket(family, kind, proto).close()
        return True
    except OSError:
        return False


class Server:
    """Listens on ips[0], and for SCTP on the others too. Counts the connections."""

    def __init__(self, ips, proto=0):
        fam = socket.AF_INET6 if ":" in ips[0] else socket.AF_INET
        self.count, self.open = 0, True
        self.s = socket.socket(fam, socket.SOCK_STREAM, proto)
        self.s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.s.bind((ips[0], PORT))
        for ip in ips[1:]:
            self.s.setsockopt(SOL_SCTP, BINDX_ADD, struct.pack("=H", fam) + struct.pack("!H", PORT) +
                              socket.inet_aton(ip) + bytes(8))
        self.s.listen(16)
        self.s.settimeout(0.2)
        self.t = threading.Thread(target=self.run, daemon=True)
        self.t.start()

    def run(self):
        while self.open:
            try:
                self.s.accept()[0].close()
                self.count += 1
            except OSError:
                pass

    def stop(self):
        self.open = False
        self.t.join()
        self.s.close()


class Udp:
    """answer(request, sender) -> reply or None; the requests are kept."""

    def __init__(self, ip, port, answer):
        self.s = socket.socket(socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_DGRAM)
        self.s.bind((ip, port))
        self.s.settimeout(0.2)
        self.seen, self.answer, self.open, self.error = [], answer, True, None
        self.t = threading.Thread(target=self.run, daemon=True)
        self.t.start()

    def run(self):
        while self.open:
            try:
                q, src = self.s.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                return
            self.seen.append(q)
            try:
                a = self.answer(q, src)
                if a:
                    self.s.sendto(a, src)
            except Exception as e:  # a request we do not understand
                self.error = self.error or repr(e)

    def stop(self):
        self.open = False
        self.t.join()
        self.s.close()


def dns_reply(rcode=0, answer=True, wrong_id=False):
    def f(q, src):
        m = dns.message.from_wire(q)
        assert m.question[0].rdtype == dns.rdatatype.SOA and len(m.question) == 1
        a = dns.message.make_response(m)
        a.set_rcode(rcode)
        if answer and not rcode:
            a.answer.append(dns.rrset.from_text(m.question[0].name, 60, "IN", "SOA", "a. b. 1 2 3 4 5"))
        if wrong_id:
            a.id ^= 1
        return a.to_wire()
    return f


def every_second(f):
    n = [0]

    def g(q, src):
        n[0] += 1
        return f(q, src) if n[0] % 2 == 0 else None
    return g


def sip_reply(status, other=False):
    def f(q, src):
        head, body = q.decode("ascii").split("\r\n\r\n")
        lines = head.split("\r\n")
        h = dict(x.split(": ", 1) for x in lines[1:])
        host = "[%s]" % src[0] if ":" in src[0] else src[0]
        assert re.match(r"OPTIONS sip:\S+:\d+ SIP/2\.0$", lines[0]) and not body
        assert h["Via"].startswith("SIP/2.0/UDP %s:%d;rport;branch=z9hG4bK" % (host, src[1])), h["Via"]
        assert ";tag=" in h["From"] and ";tag=" not in h["To"] and h["CSeq"] == "1 OPTIONS"
        assert h["Max-Forwards"] == "0" and h["Content-Length"] == "0" and "<sip:" in h["Contact"]
        out = ["SIP/2.0 " + status, "Via: " + h["Via"], "From: " + h["From"], "To: %s;tag=x" % h["To"],
               "Call-ID: " + ("0" * 32 if other else h["Call-ID"]), "CSeq: 1 OPTIONS", "Content-Length: 0"]
        return "\r\n".join(out + ["", ""]).encode()
    return f


def ntp_reply(stratum, leap=0, refid=b"GPS\0", other=False):
    def f(q, src):
        assert len(q) == 48 and q[0] == 0x23 and any(q[40:])
        org = bytes(8) if other else q[40:]
        return bytes([leap << 6 | 4 << 3 | 4, stratum, 6, 0xec]) + bytes(8) + refid + bytes(8) + org + bytes(16)
    return f


def gtp2_reply(kind=2, other=False):
    def f(q, src):
        flags, t, n, seq = q[0], q[1], *struct.unpack("!H", q[2:4]), q[4:7]
        assert (flags, t, n) == (0x40, 1, len(q) - 4) and q[7:] == bytes([0, 3, 0, 1, 0, 0]), q.hex()
        if kind == 3:  # a GTPv1-C node
            return bytes.fromhex("3203000400000000") + bytes(4)
        seq = bytes(3) if other else seq
        return bytes([0x40, kind, 0, 9]) + seq + bytes([0, 3, 0, 1, 0, 7])
    return f


def gtpu_reply(q, src):
    assert q[:8] == bytes.fromhex("3201000400000000") and len(q) == 12, q.hex()
    return bytes.fromhex("3202000600000000") + q[8:10] + bytes(2) + bytes([14, 0])


def pfcp_reply(other=False):
    def f(q, src):
        assert q[:4] == bytes([0x20, 1, 0, 12]) and q[7:12] == bytes([0, 0, 96, 0, 4]) and len(q) == 16, q.hex()
        return bytes([0x20, 2, 0, 12]) + (bytes(3) if other else q[4:7]) + q[7:]
    return f


SECRET = b"a radius secret"


def radius_reply(code, secret=SECRET):
    def f(q, src):
        assert q[0] == 12 and struct.unpack("!H", q[2:4])[0] == len(q)
        i, attrs = 20, {}
        while i < len(q):
            attrs[q[i]] = (i + 2, q[i + 2:i + q[i + 1]])
            i += q[i + 1]
        at, mac = attrs[80]
        if hmac.new(secret, q[:at] + bytes(16) + q[at + 16:], hashlib.md5).digest() != mac:
            return None  # as a server does when the secret is another one
        head = bytes([code, q[1], 0, 20])
        return head + hashlib.md5(head + q[4:20] + secret).digest()
    return f


def quic_reply(other=False):
    def f(q, src):
        assert len(q) == 1200 and q[0] >> 6 == 3 and q[1:5] == bytes.fromhex("1a2a3a4a")
        # what a server that reads on expects of an Initial packet
        assert q[0] == 0xc0 and q[23] == 0 and struct.unpack("!H", q[24:26])[0] == 0x4000 | 1174
        dcid, scid = q[6:6 + q[5]], q[15:15 + q[14]]
        scid = bytes(8) if other else scid
        return bytes([0x80]) + bytes(4) + bytes([8]) + scid + bytes([8]) + dcid + bytes.fromhex("00000001")
    return f


def udp(exe):
    ip = "127.0.1.%d"
    silent = lambda q, src: None
    # name: (target, port, [(server, is it served)])
    cases = {
        "dns": ("dns:15353/dns", 15353, [(dns_reply(), 1), (dns_reply(2), 0), (dns_reply(wrong_id=True), 0),
                                         (dns_reply(answer=False), 0), (every_second(dns_reply()), 1)]),
        "zone": ("zone:15354/dns=other.example", 15354, [(dns_reply(), 1), (silent, 0)]),
        "sip": ("sip/sip", 5060, [(sip_reply("200 OK"), 1), (sip_reply("503 Service Unavailable"), 0),
                                  (sip_reply("483 Too Many Hops"), 1), (sip_reply("200 OK", True), 0),
                                  (sip_reply("100 Trying"), 0)]),
        "ntp": ("ntp:15123/ntp", 15123, [(ntp_reply(2), 1), (ntp_reply(0, 3, b"INIT"), 0), (ntp_reply(2, 3), 0),
                                         (ntp_reply(0, 3, b"RATE"), 1), (ntp_reply(16), 0),
                                         (ntp_reply(2, other=True), 0)]),
        "gtp": ("gtp/gtp", 2123, [(gtp2_reply(), 1), (gtp2_reply(3), 1), (gtp2_reply(other=True), 0), (silent, 0)]),
        "gtp1": ("gtp1/gtp=v1", 2123, [(gtpu_reply, 1), (silent, 0)]),
        "gtpu": ("gtpu:2152/gtp", 2152, [(gtpu_reply, 1), (silent, 0)]),
        "pfcp": ("pfcp/pfcp", 8805, [(pfcp_reply(), 1), (pfcp_reply(True), 0)]),
        "radius": ("radius/radius", 1812, [(radius_reply(2), 1), (radius_reply(5), 1), (radius_reply(3), 0),
                                           (radius_reply(2, b"another"), 0)]),
        "quic": ("quic:15443/QUIC", 15443, [(quic_reply(), 1), (quic_reply(True), 0)]),
    }
    v = K.Valkey(K.VPORT + 1)
    K.running.append(v.proc)
    v.setup(lb_health_enabled=1, lb_health_interval=1, lb_health_timeout_ms=300, lb_health_targets=",".join(
        t.replace(name, n(name), 1) for name, (t, _, _) in cases.items()) + "," + n("sip6") + "/sip")
    servers, want, every, host = {}, {}, {}, 0
    for name, (_, port, each) in cases.items():
        every[name], want[name], servers[name] = [], [], []
        for answer, up in each + [("nobody", 0)]:  # and one address where nothing listens
            host += 1
            every[name].append(ip % host)
            if answer != "nobody":
                servers[name].append(Udp(ip % host, port, answer))
            if up:
                want[name].append(ip % host)
        v("SET", "zone:%s:A:%s" % (A, n(name)), "30|" + "|".join(every[name]))
    v("SET", "zone:%s:A:%s" % (A, n("same")), "30|" + "|".join(every["sip"]))
    six = True
    try:
        servers["sip6"] = [Udp("::1", 5060, sip_reply("200 OK"))]
        v("SET", "zone:%s:AAAA:%s" % (A, n("sip6")), "30|::1|" + DEAD6)
    except OSError:
        six = False
    d = K.Dnsd(exe, os.path.join(v.dir, "dnsd.log"), DNS_VALKEY_PORT=str(v.port),
               **({"DNS_SECCOMP": os.environ["LB_SECCOMP"]} if os.environ.get("LB_SECCOMP") else {}))

    def got(label, t="A"):
        return sorted(i.to_text() for rr in d.ask(n(label), t, do=False).answer for i in rr)

    def served(label, addrs, what, t="A"):
        ok = until(lambda: got(label, t) == sorted(addrs), 30)
        check(ok, what, "" if ok else (got(label, t), sorted(addrs)))

    print("  -- UDP")
    served("dns", want["dns"], "dns: not one that fails, has no answer, or answers something else")
    served("zone", want["zone"], "dns=zone")
    check(want["dns"][1] in got("dns"), "  one lost packet is no outage")
    check(dns.message.from_wire(servers["zone"][0].seen[0]).question[0].name.to_text() == "other.example." and
          dns.message.from_wire(servers["dns"][0].seen[0]).question[0].name.to_text() == A + ".",
          "  asks for that zone, and without one for the name's own")
    served("sip", want["sip"], "sip: any final answer but 503")
    served("same", every["sip"], "  another name keeps the address of a SIP server that is down")
    if six:
        served("sip6", ["::1"], "  IPv6", "AAAA")
    served("ntp", want["ntp"], "ntp: synchronised, or alive and limiting us")
    served("gtp", want["gtp"], "gtp: GTPv2-C, and a node that only has GTPv1-C")
    served("gtp1", want["gtp1"], "gtp=v1")
    served("gtpu", want["gtpu"], "gtp on port 2152: GTP-U")
    served("pfcp", want["pfcp"], "pfcp")
    served("quic", want["quic"], "quic")
    ok = until(lambda: "cannot run radius checks" in d.text(), 15)
    check(ok and got("radius") == sorted(every["radius"]) and not servers["radius"][0].seen,
          "radius without a secret: logged, nothing sent, every address served")
    v("SET", "config:lb_radius_secret", SECRET.decode())
    served("radius", want["radius"], "radius: an accept that the secret proves")
    check(SECRET.decode() not in d.text(), "  and the secret is not in the log")

    before = {k: len(servers[k][0].seen) for k in ("dns", "gtp", "gtpu")}
    time.sleep(12)
    after = {k: len(servers[k][0].seen) - before[k] for k in before}
    check(after["dns"] >= 2 and not after["gtp"] and not after["gtpu"],
          "a GTP path that works is not asked again within a minute", after)
    bad = {k: x.error for k, xs in servers.items() for x in xs if x.error}
    check(not bad, "every request was well formed", bad)
    check(d.alive() and "ERROR: AddressSanitizer" not in d.text() and "runtime error" not in d.text(),
          "dnsd is well")
    if os.environ.get("LB_LOG"):
        print(d.text())
    if os.environ.get("LB_SLOW"):
        servers["gtp"][0].stop()
        served_at = time.time()
        check(until(lambda: want["gtp"][0] not in got("gtp"), 80), "  a GTP node that goes is noticed",
              time.time() - served_at)
    d.stop()
    v.proc.kill()
    for xs in servers.values():
        for x in xs:
            x.stop()


def main(exe):
    v4, v6 = socket.AF_INET, socket.AF_INET6
    sctp, sctp6 = can(v4, socket.SOCK_STREAM, SCTP), can(v6, socket.SOCK_STREAM, SCTP)
    icmp, icmp6 = can(v4, socket.SOCK_DGRAM, 1), can(v6, socket.SOCK_DGRAM, 58)
    records = {
        "A:sc": "127.0.0.11|127.0.0.12", "A:*.wc": "127.0.0.11|127.0.0.12",
        "A:mh": "127.0.0.21|127.0.0.22|127.0.0.23", "A:none": "127.0.0.13|127.0.0.14",
        "A:web": "127.0.0.12|127.0.0.15", "AAAA:sc6": "::1|" + DEAD6,
        "A:ic": "127.0.0.31|" + DEAD4, "A:near": "127.0.0.32|" + DEAD4, "AAAA:ic6": "::1|" + DEAD6,
        "A:both": "127.0.0.41|127.0.0.42|" + DEAD4,
    }
    targets = ["%s:%d/sctp" % (n(x), PORT) for x in ("sc", "*.wc", "mh", "none", "sc6")]
    targets += [n("ic") + "/icmp", n("ic6") + "/ICMP", n("both") + "/icmp", "%s:%d" % (n("both"), PORT)]
    targets += [n("bad4") + "/gtp=v3", n("bad5") + "/sip=x", n("bad6") + "/snmp", n("bad7") + "/prometheus=/x"]
    targets += [n("bad1") + ":1/quick", n("bad2") + "/sctp", n("bad3") + ":1/icmp"]
    v = K.Valkey()
    K.running.append(v.proc)
    v.setup(lb_health_enabled=1, lb_health_interval=1, lb_health_timeout_ms=300,
            lb_health_targets=",".join(targets))
    for k, x in records.items():
        t, owner = k.split(":")
        v("SET", "zone:%s:%s:%s" % (A, t, n(owner)), "30|" + x)

    servers = [Server(["127.0.0.12"]), Server(["127.0.0.41"])]  # TCP
    if sctp:
        servers += [Server(["127.0.0.11"], SCTP)]
        mh = Server(["127.0.0.21", "127.0.0.22"], SCTP)
    if sctp6:
        servers += [Server(["::1"], SCTP)]
    env = {"DNS_SECCOMP": os.environ["LB_SECCOMP"]} if os.environ.get("LB_SECCOMP") else {}
    d = K.Dnsd(exe, os.path.join(v.dir, "dnsd.log"), **env)

    def got(label, t="A"):
        return sorted(i.to_text() for rr in d.ask(n(label), t, do=False).answer for i in rr)

    def served(label, want, what, t="A"):
        ok = until(lambda: got(label, t) == sorted(want), 12)
        check(ok, what, "" if ok else got(label, t))

    def full(k):
        return records[k].split("|")

    until(lambda: "(tcp, port %d) is" % PORT in d.text(), 15)
    print("  -- SCTP")
    if sctp:
        served("sc", ["127.0.0.11"], "only the address with an SCTP listener; TCP on that port is no proof")
        served("x.wc", ["127.0.0.11"], "the same for a name from a wildcard target")
        served("none", full("A:none"), "no address answers: all are served")
        served("web", full("A:web"), "another name keeps an address whose SCTP check fails")
        served("mh", ["127.0.0.21", "127.0.0.22"], "a multihomed server: both its addresses")
        rounds, before = servers[2].count, mh.count
        time.sleep(6)
        rounds, seen = servers[2].count - rounds, mh.count - before
        # sc and *.wc share one probe, so each server sees one association a round
        check(seen >= 2 and abs(seen - rounds) <= 1, "  from one association a round", (seen, rounds))
        mh.stop()
        mh = Server(["127.0.0.22"], SCTP)
        served("mh", ["127.0.0.22"], "its first address is gone: the next one is probed")
        mh.stop()
        served("mh", full("A:mh"), "the server is gone: all are served")
    else:
        print("  SKIP  this kernel has no SCTP")
        check("cannot run IPv4 sctp checks" in d.text(), "no SCTP here: logged")
        for k in ("A:sc", "A:mh"):
            served(k[2:], full(k), "  and every address of %s is served" % k[2:])
    if sctp6:
        served("sc6", ["::1"], "IPv6", "AAAA")

    print("  -- ICMP")
    if icmp:
        served("ic", ["127.0.0.31"], "only the address that answers")
        served("near", ["127.0.0.32"], "a host that is down is down for the other names too")
        served("both", ["127.0.0.41"], "a name listed twice: both checks must pass")
    else:
        print("  SKIP  no ping socket: net.ipv4.ping_group_range")
        check("cannot run IPv4 icmp checks" in d.text(), "no ping socket here: logged")
        served("ic", full("A:ic"), "  and every address is served")
        served("both", ["127.0.0.41"], "  a TCP check of the same name still counts")
    if icmp6:
        served("ic6", ["::1"], "IPv6", "AAAA")

    print("  -- settings")
    text = d.text()
    for name, why in (("bad1", "no such check"), ("bad2", "sctp needs a port"),
                      ("bad3", "icmp takes no port"), ("bad4", "gtp only takes =v1"),
                      ("bad5", "this check takes no argument"),
                      ("bad6", "it needs the name of a profile"), ("bad7", "it needs the name of a profile")):
        line = [x for x in text.splitlines() if "health target '%s" % n(name) in x]
        check(len(line) == 1 and why in line[0], "refused, and logged once: " + why, line)
    check(d.alive() and "ERROR: AddressSanitizer" not in d.text() and "runtime error" not in d.text(),
          "dnsd is well")
    if os.environ.get("LB_LOG"):
        print(d.text())
    d.stop()
    for s in servers:
        s.stop()
    v.proc.kill()
    udp(exe)
    return 1 if K.fails else 0


if __name__ == "__main__":
    try:
        rc = main(sys.argv[1])
    finally:
        for p in K.running:
            p.kill() if p.poll() is None else None
    sys.exit(rc)
