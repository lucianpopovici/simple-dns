#!/usr/bin/env python3
"""resolverd, doqd and doh3d on listen addresses (CLAUDE-anycast.md Add 3;
`make check-listen-front`), asked from another network namespace.

resolverd needs nothing but OpenSSL 3. doqd and doh3d need OpenSSL 4 (and doh3d
nghttp3): each is left out, with a SKIP line, where it is not built.
"""
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import netlab  # noqa: E402
from netlab import CLIENT4, NODE4, NODE6, check, closed, tcp, udp  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
DNSD = os.environ.get("DNSD", "./dns_server_debug")
RESOLVERD = os.environ.get("RESOLVERD", "./resolverd_debug")
DOQD = os.environ.get("DOQD", "./doqd_debug")
DOH3D = os.environ.get("DOH3D", "./doh3d_debug")
ADN = "ns1.example.local"
WWW = "www.example.local"
DNS_LO, RES_LO, SVC_PORT, RES_DOT, DOQ_PORT, DOH3_PORT = 5353, 5354, 53, 8854, 8853, 8444


def main():
    lab = netlab.Lab()
    import dns.message
    import dns.rcode

    def query(name=WWW):
        return dns.message.make_query(name, "A").to_wire()

    def ask(fn, addr, port, **kw):
        try:
            data, frm = fn(lab, addr, port, query(), **kw)
            r = dns.message.from_wire(data)
        except (OSError, dns.exception.DNSException) as e:
            return f"{type(e).__name__}: {e}"
        if r.rcode() != dns.rcode.NOERROR or not r.answer:
            return f"rcode {r.rcode()}"
        fam = netlab.family(frm)
        return netlab.socket.inet_ntop(fam, netlab.socket.inet_pton(fam, frm))

    def wait(p, addr, port):
        for _ in range(150):
            if p.poll() is not None:
                return False
            try:
                udp(lab, addr, port, query(), client=False)
                return True
            except OSError:
                netlab.time.sleep(0.1)
        return False

    dot_env = {"DOT_SERVER_ENABLED": "1", "DOT_SERVER_CERT_PEM": f"{lab.tmp}/cert.pem",
               "DOT_SERVER_KEY_PEM": f"{lab.tmp}/key.pem", "DOT_SERVER_ADN": ADN,
               "DOT_SERVER_PORT": str(RES_DOT), "LISTEN_PORT": str(RES_LO),
               "RESOLVERD_ALLOW": "127.0.0.0/8, 10.99.0.0/24, 2001:db8:99::/64"}
    resolverd = [RESOLVERD, "--upstream", f"127.0.0.1:{DNS_LO}", "--no-mdns", "--no-dnssec"]
    cards = [NODE4] + ([NODE6] if lab.ipv6 else [])

    print("-- resolverd on a list")
    d = lab.spawn("dnsd", [DNSD])
    check(wait(d, "127.0.0.1", DNS_LO), "dnsd starts")
    listed = " ".join(lab.addrs)
    r = lab.spawn("resolverd", resolverd, dict(dot_env, RESOLVERD_LISTEN=listed))
    check(wait(r, "127.0.0.1", RES_LO), "resolverd starts")
    for a in lab.addrs:
        check(ask(udp, a, SVC_PORT) == a, f"UDP {a}")
        check(ask(tcp, a, SVC_PORT) == a, f"TCP {a}")
        check(ask(tcp, a, RES_DOT, tls=True) == a, f"DoT {a}")
    for c in cards:
        check(closed(lab, c, SVC_PORT, query(), False), f"UDP {c}:{SVC_PORT} refuses")
        check(closed(lab, c, RES_LO, query(), False), f"UDP {c}:{RES_LO} refuses")
        check(closed(lab, c, RES_LO, query(), True), f"TCP {c}:{RES_LO} refuses")
        check(closed(lab, c, RES_DOT, b"", True), f"DoT {c}:{RES_DOT} refuses")
    second = lab.spawn("second", resolverd, dict(dot_env, RESOLVERD_LISTEN=listed))
    check(lab.exits(second) == 1, "a second resolverd with the same list exits with status 1")
    for bad in ("0.0.0.0", "127.0.0.2", "resolver.example.local"):
        p = lab.spawn("refused", resolverd, dict(dot_env, RESOLVERD_LISTEN=bad))
        check(lab.exits(p) == 1, f"RESOLVERD_LISTEN={bad!r}: exits with status 1")
    lab.stop(r)
    lab.stop(d)

    print("-- dnsd and resolverd both on port 53, each on its own address")
    mine, theirs = netlab.SVC4
    d = lab.spawn("dnsd", [DNSD], {"DNS_LISTEN": mine})
    r = lab.spawn("resolverd", resolverd, dict(dot_env, RESOLVERD_LISTEN=theirs))
    check(wait(d, "127.0.0.1", DNS_LO) and wait(r, "127.0.0.1", RES_LO), "both start")
    check(ask(udp, mine, SVC_PORT) == mine, f"dnsd answers on {mine}:53")
    check(ask(udp, theirs, SVC_PORT) == theirs, f"resolverd answers on {theirs}:53")
    clash = lab.spawn("clash", resolverd, dict(dot_env, RESOLVERD_LISTEN=mine, LISTEN_PORT="5390",
                                               DOT_SERVER_PORT="5391"))
    check(lab.exits(clash) == 1, f"resolverd given dnsd's address {mine} exits with status 1")
    lab.stop(r)
    lab.stop(d)

    print("-- no list: the wildcard, as before")
    d = lab.spawn("dnsd", [DNSD])
    check(wait(d, "127.0.0.1", DNS_LO), "dnsd starts")
    r = lab.spawn("resolverd", resolverd, dot_env)
    check(wait(r, "127.0.0.1", RES_LO), "resolverd starts")
    for c in cards:
        check(ask(udp, c, RES_LO) == c, f"UDP {c}:{RES_LO}")
        check(ask(tcp, c, RES_LO) == c, f"TCP {c}:{RES_LO}")
        check(ask(tcp, c, RES_DOT, tls=True) == c, f"DoT {c}:{RES_DOT}")
    lab.stop(r)
    lab.stop(d)

    quic(lab, resolverd, dot_env, listed)
    lab.close()


def quic(lab, resolverd, dot_env, listed):
    import dns.message

    try:
        import aioquic  # noqa: F401
    except ImportError:
        print("  SKIP  DoQ and DoH3: python3 aioquic not installed")
        return

    def probe(mode, addr, port):
        r = lab.sh(sys.executable, f"{HERE}/quic_listen_probe.py", mode, addr, str(port), ADN, WWW,
                   ns=lab.peer, text=True, timeout=30)
        return r.stdout.strip()

    def wait_probe(p, mode, addr, port):
        for _ in range(20):
            if p.poll() is not None:
                return
            if probe(mode, addr, port).startswith("RCODE"):
                return
            netlab.time.sleep(0.3)

    def answers(mode, port):
        for a in lab.addrs:
            got = probe(mode, a, port)
            check(got == f"RCODE 0 from {a}", f"{mode} {a} (got {got})")
        for c in [NODE4] + ([NODE6] if lab.ipv6 else []):
            got = probe(mode, c, port)
            check(got.startswith("ERROR"), f"{mode} {c}: not listened on")

    if os.access(DOQD, os.X_OK):
        print("-- doqd on a list")
        lab.kv("set", "config:doq_enabled", "1")
        lab.kv("set", "config:doq_port", str(DOQ_PORT))
        lab.kv("set", "config:doq_dns_port", str(DNS_LO))
        lab.kv("set", "config:doqd_listen", ", ".join(lab.addrs))
        # dnsd on a list too: doqd reaches it on 127.0.0.1, and its DoT port is TCP
        d = lab.spawn("dnsd", [DNSD], {"DNS_LISTEN": netlab.SVC4[0]})
        netlab.time.sleep(2)
        q = lab.spawn("doqd", [DOQD])
        wait_probe(q, "doq", lab.addrs[0], DOQ_PORT)
        answers("doq", DOQ_PORT)
        for allow, want in ((CLIENT4, "RCODE 0"), (NODE4, "RCODE 5")):
            lab.kv("set", "config:update_unsigned_allow", allow)
            netlab.time.sleep(0.7)
            got = lab.sh(sys.executable, f"{HERE}/doq_probe.py", "update", netlab.SVC4[0],
                         str(DOQ_PORT), "example.local", f"doq-{want[-1]}", "--src", CLIENT4,
                         ns=lab.peer, text=True, timeout=30).stdout.strip()
            check(got == want, f"DoQ client identity, updates allowed from {allow}: {got}")
        p = lab.spawn("refused", [DOQD], {"DOQD_LISTEN": "0.0.0.0"})
        check(lab.exits(p) == 1, "DOQD_LISTEN=0.0.0.0: exits with status 1")
        p = lab.spawn("second", [DOQD])
        check(lab.exits(p) == 1, "a second doqd with the same list exits with status 1")
        lab.stop(q)
        lab.stop(d)
    else:
        print(f"  SKIP  DoQ: {DOQD} is not built (make doqd_debug, OpenSSL 4)")

    if os.access(DOH3D, os.X_OK):
        print("-- doh3d on a list")
        lab.kv("set", "config:doh3_enabled", "1")
        lab.kv("set", "config:doh3_adn", ADN)
        lab.kv("set", "config:doh3_port", str(DOH3_PORT))
        lab.kv("set", "config:doh3_dns_port", str(RES_LO))
        lab.kv("set", "config:doh3d_listen", ", ".join(lab.addrs))
        d = lab.spawn("dnsd", [DNSD])
        netlab.time.sleep(2)
        r = lab.spawn("resolverd", resolverd, dot_env)
        netlab.time.sleep(2)
        h = lab.spawn("doh3d", [DOH3D])
        wait_probe(h, "doh3", lab.addrs[0], DOH3_PORT)
        answers("doh3", DOH3_PORT)
        p = lab.spawn("refused", [DOH3D], {"DOH3D_LISTEN": "::"})
        check(lab.exits(p) == 1, "DOH3D_LISTEN=::: exits with status 1")
        p = lab.spawn("second", [DOH3D])
        check(lab.exits(p) == 1, "a second doh3d with the same list exits with status 1")
        # the longest list: the event loop holds every listener
        many = [f"198.18.0.{i}" for i in range(1, 17)]
        for a in many:
            lab.sh("ip", "addr", "add", f"{a}/32", "dev", "lo")
        lab.sh("ip", "route", "add", "198.18.0.0/24", "via", NODE4, ns=lab.peer)
        lab.stop(h)
        h = lab.spawn("doh3d16", [DOH3D], {"DOH3D_LISTEN": " ".join(many)})
        wait_probe(h, "doh3", many[0], DOH3_PORT)
        got = probe("doh3", many[15], DOH3_PORT)
        check(got == f"RCODE 0 from {many[15]}", f"16 addresses: the last answers (got {got})")
        netlab.time.sleep(0.5)
        check(h.poll() is None and "Sanitizer" not in lab.log("doh3d16"),
              "16 addresses: no sanitiser report")
        lab.stop(h)
        # apid's https_port is another origin once management has its own address
        lab.kv("del", "config:doh3d_listen")
        lab.kv("set", "config:https_port", str(DOH3_PORT))
        p = lab.spawn("refused", [DOH3D])
        check(lab.exits(p) == 1, "doh3_port = https_port, no management list: status 1")
        lab.kv("set", "config:apid_mgmt_listen", netlab.SVC4[0])
        h = lab.spawn("doh3d-same", [DOH3D])
        netlab.time.sleep(2)
        check(h.poll() is None, "with config:apid_mgmt_listen set, doh3d starts")
        lab.stop(h)
        lab.stop(r)
        lab.stop(d)
    else:
        print(f"  SKIP  DoH3: {DOH3D} is not built (make doh3d_debug, OpenSSL 4 and nghttp3)")


if __name__ == "__main__":
    main()
