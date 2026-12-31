#!/usr/bin/env python3
"""eppd and mdnsd's unicast services on listen addresses (CLAUDE-anycast.md
Add 5; `make check-listen-rest`), asked from another network namespace."""
import os
import socket
import ssl
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import netlab  # noqa: E402
from netlab import NODE4, NODE6, check  # noqa: E402

EPPD = os.environ.get("EPPD", "./eppd_debug")
MDNSD = os.environ.get("MDNSD", "./mdnsd_debug")
EPP_PORT, DP_PORT, PUSH_PORT = 700, 8530, 8531


def main():
    lab = netlab.Lab()
    import dns.message

    t = lab.tmp
    lab.sh("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
           "-nodes", "-days", "2", "-subj", "/CN=registrar", "-keyout", f"{t}/cli.key", "-out",
           f"{t}/cli.pem")
    with open(f"{t}/cli.pem") as f:
        lab.kv("-x", "set", "config:eppd_mtls_ca_pem", input=f.read())
    for k, v in (("config:eppd_enabled", "1"), ("config:eppd_port", str(EPP_PORT)),
                 ("config:mdns_interfaces", "lt0"), ("config:dp_enabled", "1"),
                 ("config:dp_subdomains", "lan.example.local"), ("config:dso_enabled", "1")):
        lab.kv("set", k, v)
    lab.kv("set", "config:mdns_enabled", "1")
    for name, path in (("config:eppd_tls_cert_pem", f"{t}/cert.pem"),
                       ("config:eppd_tls_key_pem", f"{t}/key.pem")):
        with open(path) as f:
            lab.kv("-x", "set", name, input=f.read())

    # Push takes its certificate from cert:current only
    with open(f"{t}/cert.pem") as c, open(f"{t}/key.pem") as k:
        lab.kv("-x", "set", "cert:current", input=c.read() + k.read())

    def over_tls(addr, port, cert=False):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE  # the test is of where it listens
        if cert:
            ctx.load_cert_chain(f"{t}/cli.pem", f"{t}/cli.key")
        s = lab.socket(addr, socket.SOCK_STREAM)
        s.connect((addr, port))
        return ctx.wrap_socket(s)

    def greeting(addr):
        try:
            with over_tls(addr, EPP_PORT, cert=True) as s:
                n = struct.unpack(">I", netlab.recv_exact(s, 4))[0]
                return b"<greeting" in netlab.recv_exact(s, n - 4)
        except OSError:
            return False

    query = dns.message.make_query("printer.lan.example.local", "A").to_wire()

    def proxy(addr):
        try:
            data, frm = netlab.udp(lab, addr, DP_PORT, query)
        except OSError:
            return False
        return frm == addr and data[:2] == query[:2]

    def push(addr):
        try:
            with over_tls(addr, PUSH_PORT):
                return True
        except OSError:
            return False

    services = (("EPP", greeting, EPP_PORT, True), ("Discovery Proxy", proxy, DP_PORT, False),
                ("Push", push, PUSH_PORT, True))
    listed = [netlab.SVC4[0]] + ([netlab.SVC6[0]] if lab.ipv6 else [])
    other = [netlab.SVC4[1], NODE4] + ([netlab.SVC6[1], NODE6] if lab.ipv6 else [])
    cards = [NODE4] + ([NODE6] if lab.ipv6 else [])

    def start(env=None):
        ps = [lab.spawn("eppd", [EPPD], env), lab.spawn("mdnsd", [MDNSD], env)]
        netlab.time.sleep(4)
        return ps

    def stop(ps):
        for p in ps:
            lab.stop(p)

    print("-- with a list")
    lab.kv("set", "config:eppd_listen", ", ".join(listed))
    lab.kv("set", "config:mdnsd_listen", ", ".join(listed))
    ps = start()
    for what, ask, port, stream in services:
        for a in listed:
            check(ask(a), f"{what} answers on {a}")
        for a in other:
            check(netlab.closed(lab, a, port, query, stream), f"{what}: {a} refuses")
    stop(ps)

    print("-- the environment wins")
    ps = start({"EPPD_LISTEN": netlab.SVC4[1], "MDNSD_LISTEN": netlab.SVC4[1]})
    for what, ask, port, stream in services:
        check(ask(netlab.SVC4[1]), f"{what} answers on {netlab.SVC4[1]}")
        check(netlab.closed(lab, netlab.SVC4[0], port, query, stream),
              f"{what}: {netlab.SVC4[0]} refuses")
    stop(ps)

    print("-- a refused list")
    for name, exe, var in (("eppd", EPPD, "EPPD_LISTEN"), ("mdnsd", MDNSD, "MDNSD_LISTEN")):
        p = lab.spawn("refused", [exe], {var: "0.0.0.0"})
        check(lab.exits(p) == 1 and f'{var}: "0.0.0.0" is refused' in lab.log("refused"),
              f"{name} with a wildcard in its list exits with status 1")

    print("-- without a list: the wildcard, IPv4 and IPv6")
    lab.kv("del", "config:eppd_listen", "config:mdnsd_listen")
    ps = start()
    for what, ask, _port, _stream in services:
        for a in cards:
            check(ask(a), f"{what} answers on {a}")
    stop(ps)
    lab.close()


if __name__ == "__main__":
    main()
