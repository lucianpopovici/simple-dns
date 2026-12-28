#!/usr/bin/env python3
"""DDR for DNS over HTTPS (make check-ddr, CLAUDE-DoH3.md Add 5).

  ddr_probe.py RESOLVERD

Starts resolverd against the running Valkey once for each combination of DoT,
HTTP/2 and HTTP/3, asks for _dns.resolver.arpa SVCB, and restores what it
changes.
"""
import os
import subprocess
import sys
import tempfile
import time

import dns.flags
import dns.message
import dns.query
import dns.rcode

PORT = 5419
ADN = "doh.test"
KEYS = ["config:" + k for k in ("doh3_enabled", "doh3_port", "doh3_adn", "doh_backend",
                                "doh_tls_port")]
PATH = 'key7="/dns-query{?dns}"'

failed = False


def check(ok, what):
    global failed
    print("  %s  %s" % ("PASS" if ok else "FAIL", what))
    failed = failed or not ok


def vk(*args):
    cli = "valkey-cli" if subprocess.run(["sh", "-c", "command -v valkey-cli"],
                                         capture_output=True).returncode == 0 else "redis-cli"
    return subprocess.run([cli, "--raw", *args], check=True, capture_output=True,
                          text=True).stdout.rstrip("\n")


def records(answer):
    """[(priority, target, {key: text})] in priority order."""
    out = []
    for rrset in answer:
        for rd in rrset:
            params = {}
            for part in rd.to_text().split()[2:]:
                k, _, v = part.partition("=")
                v = v.strip('"')
                params[{"key7": "dohpath"}.get(k, k)] = v
            out.append((rd.priority, rd.target.to_text(), params))
    return sorted(out, key=lambda r: r[0])


def ask(argv, config, dot, udp_only=False):
    for k in KEYS:
        vk("del", k)
    for k, v in config.items():
        vk("set", "config:" + k, str(v))
    env = dict(os.environ, ASAN_OPTIONS="detect_leaks=0", LISTEN_PORT=str(PORT),
               RESOLVERD_SECCOMP="audit")
    if dot:
        env.update(DOT_SERVER_ENABLED="1", DOT_SERVER_PORT="5420", DOT_SERVER_CERT_PEM=argv[1],
                   DOT_SERVER_KEY_PEM=argv[2], DOT_SERVER_ADN="resolver.test")
    p = subprocess.Popen([argv[0], "--upstream", "127.0.0.1:9", "--no-dnssec"], env=env,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        q = dns.message.make_query("_dns.resolver.arpa", "SVCB")
        for _ in range(50):
            try:
                udp = dns.query.udp(q, "127.0.0.1", port=PORT, timeout=0.2)
                break
            except (OSError, dns.exception.Timeout):
                time.sleep(0.1)
        else:
            raise SystemExit("resolverd did not answer")
        if udp_only:
            return udp, dns.query.tcp(q, "127.0.0.1", port=PORT, timeout=3)
        return records(udp.answer)
    finally:
        p.terminate()
        p.wait(10)


def doh(port, alpn, adn=ADN):
    return (adn + ".", {"alpn": alpn, "port": str(port), "dohpath": "/dns-query{?dns}"})


def make_cert(where):
    """A throwaway certificate for the DoT listener."""
    cert, key = os.path.join(where, "srv.pem"), os.path.join(where, "srv.key")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
                    "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", key, "-out", cert,
                    "-days", "2", "-subj", "/CN=resolver.test", "-addext",
                    "subjectAltName=DNS:resolver.test"], check=True, capture_output=True)
    return cert, key


def main():
    certs = tempfile.TemporaryDirectory()
    argv = [sys.argv[1], *make_cert(certs.name)]
    saved = {k: vk("get", k) for k in KEYS if vk("exists", k) == "1"}
    h3 = {"doh3_adn": ADN, "doh3_enabled": 1, "doh3_port": 443}
    h2 = {"doh3_adn": ADN, "doh_backend": "resolverd", "doh_tls_port": 443}
    other = dict(h2, doh_tls_port=8443)
    dot = ("resolver.test.", {"alpn": "dot", "port": "5420"})
    cases = [
        ("nothing enabled", {}, False, []),
        ("DoT alone", {}, True, [dot]),
        ("HTTP/3 alone", h3, False, [doh(443, "h3")]),
        ("HTTP/3 on its default port", {"doh3_adn": ADN, "doh3_enabled": 1}, False,
         [doh(8444, "h3")]),
        ("HTTP/2 alone", h2, False, [doh(443, "h2")]),
        ("HTTP/2 and HTTP/3 on one port", dict(h3, **h2), False, [doh(443, "h2,h3")]),
        ("HTTP/2 and HTTP/3 on two ports", dict(h3, **other), False,
         [doh(443, "h3"), doh(8443, "h2")]),
        ("DoT and HTTP/3", h3, True, [dot, doh(443, "h3")]),
        ("DoT and HTTP/2", h2, True, [dot, doh(443, "h2")]),
        ("DoT, HTTP/2 and HTTP/3 on one port", dict(h3, **h2), True, [dot, doh(443, "h2,h3")]),
        ("DoT, HTTP/2 and HTTP/3 on two ports", dict(h3, **other), True,
         [dot, doh(443, "h3"), doh(8443, "h2")]),
        ("no h2 while apid answers from dnsd", dict(other, doh_backend="dnsd"), False, []),
        ("no h2 without doh_tls_port", {"doh3_adn": ADN, "doh_backend": "resolverd"}, False, []),
        ("no h3 when doh3d is disabled", dict(h3, doh3_enabled=0), False, []),
        ("nothing without doh3_adn", {"doh3_enabled": 1, "doh_backend": "resolverd",
                                      "doh_tls_port": 443}, False, []),
        ("resolver.arpa is never the target", dict(h3, doh3_adn="resolver.arpa"), False, []),
    ]
    try:
        for name, config, with_dot, want in cases:
            got = ask(argv, config, with_dot)
            ok = ([(t, p) for _, t, p in got] == want
                  and [r[0] for r in got] == list(range(1, len(want) + 1)))
            check(ok, name)
            if not ok:
                print("        got %s" % got)
        adn = ".".join(["a" * 60] * 3) + ".test"
        udp, tcp = ask(argv, dict(h3, doh3_adn=adn, doh_backend="resolverd", doh_tls_port=8443),
                       True, udp_only=True)
        check(bool(udp.flags & dns.flags.TC) and not udp.answer and len(records(tcp.answer)) == 3,
              "an answer over 512 bytes is truncated on UDP and whole over TCP")
    finally:
        for k in KEYS:
            vk("del", k)
        for k, v in saved.items():
            vk("set", k, v)
    print("%s" % ("FAIL" if failed else "  OK  DDR lists exactly the enabled transports"))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
