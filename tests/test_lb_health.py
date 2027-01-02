#!/usr/bin/env python3
"""SCTP and ICMP health checks in dnsd (config:lb_health_targets; make check-lb-probes).

  test_lb_health.py DNSD

Starts its own Valkey; the servers are loopback addresses. Where this host has no SCTP,
or gives us no ping socket, the test is that every address stays served.
"""
import os
import socket
import struct
import sys
import threading
import time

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
    targets += [n("bad1") + ":1/udp", n("bad2") + "/sctp", n("bad3") + ":1/icmp"]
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
    for name, why in (("bad1", "must be tcp, sctp or icmp"), ("bad2", "sctp needs a port"),
                      ("bad3", "icmp takes no port")):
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
    return 1 if K.fails else 0


if __name__ == "__main__":
    try:
        rc = main(sys.argv[1])
    finally:
        for p in K.running:
            p.kill() if p.poll() is None else None
    sys.exit(rc)
