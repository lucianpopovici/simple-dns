#!/usr/bin/env python3
"""Least loaded first (config:lb_mode=load): the load comes from SNMP agents and from pages
of Prometheus metrics (lb_load.c; make check-lb-load).

  test_lb_load.py DNSD RESOLVERD

Starts its own Valkey, and Net-SNMP agents and web servers on loopback addresses.
"""
import base64
import hashlib
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

import dns.exception
import dns.flags
import dns.message
import dns.query
import dns.rdatatype

import dnssec_keys as K
from dnssec_keys import A, check, until

UDP, WEB = 15161, 19100
CPU = ".1.3.6.1.2.1.25.3.3.1.2"
OTHER = ".1.3.6.1.4.1.8072.9999.9999"
AUTH, PRIV, COMM = "auth-pass-1", "priv-pass-1", "a-community"


def n(label):
    return label + "." + A


def agent(d, ip, cpus, other=None, users=""):
    """snmpd whose CPU table and one more value are ours."""
    home = tempfile.mkdtemp(dir=d)
    with open(home + "/snmpd.conf", "w") as f:
        f.write("agentaddress udp:%s:%d\nrocommunity %s\n" % (ip, UDP, COMM))
        f.write('createUser full SHA-256 "%s" AES "%s"\nrouser full priv\n' % (AUTH, PRIV))
        f.write('createUser old SHA "%s"\nrouser old auth\n' % AUTH)
        f.write('createUser strong SHA-512 "%s" AES "%s"\nrouser strong priv\n' % (AUTH, PRIV))
        for i, x in enumerate(cpus):
            f.write("override -rw %s.%d integer %d\n" % (CPU, 9000 + i, x))
        if other:
            f.write('override -rw %s.1.0 %s\n' % (OTHER, other))
    p = subprocess.Popen(["/usr/sbin/snmpd" if os.path.exists("/usr/sbin/snmpd") else "snmpd", "-f", "-Lf",
                          home + "/log", "-C", "-c", home + "/snmpd.conf", "-I", "-hr_proc,-hrh_proc,-smux",
                          "-p", home + "/pid"],
                         env=dict(os.environ, SNMP_PERSISTENT_DIR=home, MIBS=""))
    K.running.append(p)
    return p


class Web:
    """A page for those with the right Authorization, 401 for others."""

    def __init__(self, ip, page, auth=None, ctx=None, status="200 OK", how="plain", port=WEB):
        self.page, self.auth, self.ctx, self.status, self.how = page, auth, ctx, status, how
        self.open, self.paths, self.hosts, self.refused = True, set(), set(), 0
        self.s = socket.create_server((ip, port))
        self.s.settimeout(0.2)
        threading.Thread(target=self.run, daemon=True).start()

    def run(self):
        while self.open:
            try:
                c = self.s.accept()[0]
            except OSError:
                continue
            threading.Thread(target=self.serve, args=(c,), daemon=True).start()

    def serve(self, c):
        try:
            c.settimeout(3)
            if self.ctx:
                c = self.ctx.wrap_socket(c, server_side=True)
            q = b""
            while b"\r\n\r\n" not in q:
                x = c.recv(4096)
                if not x:
                    return
                q += x
            lines = q.decode().split("\r\n")
            h = dict(x.split(": ", 1) for x in lines[1:] if x)
            self.paths.add(lines[0])
            self.hosts.add(h["Host"])
            status, page = self.status, self.page
            if self.auth and h.get("Authorization") != self.auth:
                status, page, self.refused = "401 Unauthorized", "", self.refused + 1
            out = "HTTP/1.1 %s\r\nContent-Type: text/plain\r\n" % status
            if self.how == "length":
                out += "Content-Length: %d\r\n" % len(page)
            if self.how == "cut":
                out += "Content-Length: %d\r\n" % (len(page) + 10)
            out = (out + "\r\n" + page).encode()
            for i in range(0, len(out), 7 if self.how == "bits" else 65536):
                c.sendall(out[i:i + (7 if self.how == "bits" else 65536)])
            if self.how == "hang":
                time.sleep(3)
            if self.ctx and self.how == "plain":
                c.unwrap()  # the others just close
        except (OSError, ValueError):
            pass
        finally:
            c.close()

    def stop(self):
        self.open = False
        time.sleep(0.3)
        self.s.close()


def node(load, cpus=4):
    lines = ["# TYPE node_cpu_seconds_total counter"]
    lines += ['node_cpu_seconds_total{cpu="%d",mode="%s"} %d.5' % (i, m, i * 9) for i in range(cpus) for m in ("idle", "user")]
    return "\n".join(lines + ["# TYPE node_load1 gauge", "node_load1 %s" % load, "node_load15 99"]) + "\n"


def certs(d):
    def run(*a):
        subprocess.run(["openssl"] + list(a), check=True, cwd=d, capture_output=True)
    for ca in ("ca", "ca2"):
        run("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", ca + ".key", "-out", ca + ".pem", "-days", "2",
            "-subj", "/CN=" + ca, "-addext", "keyUsage=critical,keyCertSign")
    run("req", "-newkey", "rsa:2048", "-nodes", "-keyout", "s.key", "-out", "s.csr", "-subj", "/CN=s")
    with open(d + "/ext", "w") as f:
        f.write("subjectAltName=" + ",".join("DNS:" + n(x) for x in ("tls", "ca2", "sudden")))
    run("x509", "-req", "-in", "s.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-out", "s.pem", "-days", "2", "-extfile", "ext")
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    c.load_cert_chain(d + "/s.pem", d + "/s.key")
    return c, open(d + "/ca.pem").read(), open(d + "/ca2.pem").read()


def ttls(r):
    return {rr.ttl for rr in r.answer if rr.rdtype != dns.rdatatype.RRSIG}


def through_resolverd(exe, v, d, web, ip):
    """Clients of resolverd get dnsd's order too, and a new one when the loads change."""
    print("  -- through resolverd")
    keys = [k for rr in d.ask(A, "DNSKEY").answer if rr.rdtype == dns.rdatatype.DNSKEY for k in rr if k.flags == 257]
    anchors = ",".join("%s=%s" % (A, hashlib.sha256(k.to_wire()).hexdigest()) for k in keys)
    v("SET", "zone:%s:CNAME:%s" % (A, n("alias")), "300|" + n("node"))
    v("SET", "config:lb_load_ttl", "5")
    v("INCR", "config:zone_serial")
    check(until(lambda: ttls(d.ask(n("node"), "A")) == {5}, 20), "the TTL goes no further than lb_load_ttl",
          ttls(d.ask(n("node"), "A")))

    def run(port, *args, **env):
        p = subprocess.Popen([exe, "--upstream", "127.0.0.1:%d" % K.PORT, "--no-mdns"] + list(args), env=dict(
            os.environ, LISTEN_PORT=str(port), DNSSEC_TRUST_ANCHORS=anchors, ASAN_OPTIONS="detect_leaks=0",
            DNS_VALKEY_HOST="127.0.0.1", DNS_VALKEY_PORT=str(K.VPORT), **env),
            stdout=open("%s/resolverd-%d" % (v.dir, port), "wb"), stderr=subprocess.STDOUT)
        K.running.append(p)

        def ask(name, t="A", do=True, tcp=False):
            q = dns.message.make_query(name, t, want_dnssec=do)
            try:
                return (dns.query.tcp if tcp else dns.query.udp)(q, "127.0.0.1", port=port, timeout=4)
            except (OSError, dns.exception.DNSException):
                return None
        until(lambda: ask(A, "SOA"), 15)
        return p, ask

    def ips(r, t=dns.rdatatype.A):
        return [i.to_text() for rr in r.answer if rr.rdtype == t for i in rr] if r else []
    idle = [ip % x for x in (12, 13, 11)]
    procs = []
    for port, args, what in ((K.PORT + 71, ["--no-valkey"], "cache in memory"), (K.PORT + 72, [], "cache in Valkey")):
        p, ask = run(port, *args)
        procs.append(p)
        rs = [ask(n("node"), tcp=i % 2) for i in range(6)]
        check(all(ips(r) == idle for r in rs), what + ": dnsd's order, each time", [ips(r) for r in rs])
        check(all(r.flags & dns.flags.AD for r in rs), "  validated")
        check(all(max(ttls(r)) <= 5 for r in rs), "  for no longer than dnsd says", [ttls(r) for r in rs])
        r = ask(n("alias"))
        check(ips(r) == idle, "  behind a CNAME", ips(r))
    p, again = run(K.PORT + 73)
    procs.append(p)
    check(ips(again(n("node"))) == idle, "a resolverd that starts with what Valkey kept")
    # resolverd makes no AAAA where a validated answer says that there is none
    p, six = run(K.PORT + 74, "--no-valkey", "--no-dnssec", DNS64_PREFIX="64:ff9b::/96", DNS64_ENABLED="1")
    procs.append(p)
    r = ips(six(n("node"), "AAAA", do=False), dns.rdatatype.AAAA)
    check([x.split(":")[-1] for x in r] == ["30c", "30d", "30b"], "DNS64: the same order", r)
    web["node"][1].page = node(4)  # now the busiest
    t0 = time.time()
    ok = until(lambda: ips(ask(n("node")))[:1] == [ip % 13], 29)
    took = time.time() - t0
    check(ok and took < 12, "the load changes: a new order within the TTL and a round, not after 30 s", round(took, 1))
    ok = until(lambda: ips(ask(n("alias")))[:1] == [ip % 13], 12)
    check(ok, "  also behind the CNAME, whose own TTL is 300")
    web["node"][1].page = node(0.4)
    for p in procs:
        p.terminate()
        p.wait()
    text = "".join(open("%s/resolverd-%d" % (v.dir, K.PORT + x), errors="replace").read() for x in (71, 72, 73, 74))
    check("Sanitizer" not in text and "runtime error" not in text, "no sanitizer report from resolverd")
    v("DEL", "config:lb_load_ttl")
    v("INCR", "config:zone_serial")
    check(until(lambda: d.ask(n("node"), "A").answer[0][0].to_text() == ip % 12, 20), "(the load is as before)")


def main(exe, resolverd):
    if not (shutil.which("snmpd") or os.path.exists("/usr/sbin/snmpd")) or not shutil.which("openssl"):
        print("  SKIP  no snmpd or no openssl")
        return 1 if os.environ.get("CHECK_STRICT") == "1" else 0
    v = K.Valkey()
    K.running.append(v.proc)
    ip = "127.0.3.%d"
    basic = "Basic " + base64.b64encode(b"scraper:p:w").decode()
    ctx, ca, ca2 = certs(v.dir)
    agents = [agent(v.dir, ip % 1, (90, 70), 'octet_str "1.50"'), agent(v.dir, ip % 2, (10, 30), 'octet_str "0.25"'),
              agent(v.dir, ip % 3, (55, 45), 'octet_str "3.00"')]
    web = {
        "node": [Web(ip % 11, node(3.6), basic), Web(ip % 12, node(0.4), basic, how="bits"),
                 Web(ip % 13, node(3.6, 16), basic, how="length")],
        "bearer": [Web(ip % 21, "x 9", "Bearer t0k3n"), Web(ip % 22, "x 1", "Bearer t0k3n")],
        "app": [Web(ip % 31, 'busy{pool="a b",q="1,\\"}"} 30 1700000000\nbusy{pool="z"} 99\nsize{pool="a b"} 40\nready 1\n'),
                Web(ip % 32, 'busy{q="",pool="a b"} 10\nbusy{pool="a b"} 10\nsize{pool="a b"} 80\nready 1\n'),
                Web(ip % 33, 'busy{pool="a b"} 1\nsize{pool="a b"} 80\nready 0\n'),
                Web(ip % 34, 'busy{pool="a b"} 1\nsize{pool="a b"} 80\n'),
                Web(ip % 35, "ready 1\n", status="500 Oops"),
                Web(ip % 36, "ready 1\n", how="cut"),
                Web(ip % 37, "#" + "x" * 50000 + "\nready 1\nbusy{pool=\"a b\"} 78\nsize{pool=\"a b\"} 80", how="length")],
        "tls": [Web(ip % 41, "x 5\n", "Bearer t0k3n", ctx), Web(ip % 42, "x 3\n", "Bearer t0k3n", ctx)],
        "sudden": [Web(ip % 43, "x 5\n", "Bearer t0k3n", ctx, how="length"), Web(ip % 44, "x 3\n", "Bearer t0k3n", ctx, how="length")],
        "ca2": [Web(ip % 45, "x 5\n", "Bearer t0k3n", ctx)],
        "badname": [Web(ip % 46, "x 5\n", "Bearer t0k3n", ctx)],
        "denied": [Web(ip % 51, "x 1\nready 1\n", "Bearer other")],
    }
    addrs = {k: [s.s.getsockname()[0] for s in x] for k, x in web.items()}
    addrs["app"].append(ip % 38)  # nobody there
    snmp = ("v3", "v3old", "v3strong", "v2", "oid", "oid0", "wrongauth", "wrongpriv", "nouser", "nocred", "weak", "noprofile")
    addrs.update({k: [ip % 1, ip % 2, ip % 3] for k in snmp})
    addrs["v3"].append(ip % 4)  # no agent there
    addrs["ties"] = [ip % 11, ip % 12, ip % 13]
    profiles = {
        "v3": ("user full", AUTH + "\n" + PRIV), "v3old": ("version 3\nuser old\nauth sha", AUTH),
        "v3strong": ("# comment\n\n  user   strong\n auth sha512 \n", AUTH + "\n" + PRIV),
        "v2": ("version 2c", COMM), "oid": ("version 2c\nload %s\nmax 4" % OTHER, COMM),
        "oid0": ("user full\nload %s.1.0\nmax 4" % OTHER[1:], AUTH + "\n" + PRIV),
        "wrongauth": ("user full", "not-this-one\n" + PRIV), "wrongpriv": ("user full", AUTH + "\nnot-this-one"),
        "nouser": ("user nobody", AUTH), "nocred": ("version 2c", None), "weak": ("user full", AUTH),
        "node": ("tls off\nuser scraper", "p:w"), "ties": ("tls off\nuser scraper\nload const", "p:w"),
        "bearer": ("tls off\nload x\nmax 10", "t0k3n"),
        "app": ('tls off\nauth none\npath /app/metrics?x=1\nload busy{pool="a b"}\nmax size{pool="a b"}\nup ready', None),
        "tls": ("load x\nmax 10", "t0k3n"), "sudden": ("load x\nmax 10", "t0k3n"), "ca2": ("load x\nmax 10", "t0k3n"),
        "badname": ("load x\nmax 10", "t0k3n"),
        "denied": ("tls off\nload x\nup ready", "t0k3n"),
    }
    v.setup(lb_mode="load", lb_health_enabled=1, lb_health_interval=1, lb_health_timeout_ms=700,
            lb_health_targets=",".join("%s:%d/%s=%s" % (n(k), UDP if k in snmp else WEB, "snmp" if k in snmp else
                                                        "prometheus", k) for k in addrs))
    for k, (text, secret) in profiles.items():
        v("SET", "config:lb_probe:" + k, text)
        if secret:
            v("SET", "config:lb_probe_secret:" + k, secret)
        v("SET", "config:lb_probe_ca:" + k, ca2 if k == "ca2" else ca)
    for k, x in addrs.items():
        v("SET", "zone:%s:A:%s" % (A, n(k)), "30|" + "|".join(x))
    env = {"DNS_SECCOMP": os.environ["LB_SECCOMP"]} if os.environ.get("LB_SECCOMP") else {}
    d = K.Dnsd(exe, os.path.join(v.dir, "dnsd.log"), **env)

    def got(label):
        return [i.to_text() for rr in d.ask(n(label), "A", do=False).answer for i in rr]

    def order(label, last, what):
        """The last octets, in this order, three times in a row."""
        w = [ip % x for x in last]
        ok = until(lambda: all(got(label) == w for _ in range(3)), 40, 0.3)
        check(ok, what, "" if ok else (got(label), w))

    def says(label, text, what, turn=True):
        """It is logged, and the addresses are all served, in turn."""
        ok = until(lambda: any(n(label) + " " in x and text in x for x in d.text().splitlines()), 40)
        sets = [got(label) for _ in range(4)]
        check(ok and all(sorted(x) == sorted(addrs[label]) for x in sets) and
              (len(addrs[label]) == 1 or len({x[0] for x in sets}) > 1), what,
              [x for x in d.text().splitlines() if n(label) + " " in x][:3] + sets[:2])

    print("  -- SNMP")
    order("v3", (2, 3, 1, 4), "version 3, SHA-256 and AES: by mean CPU load, and last who does not answer")
    order("v3old", (2, 3, 1), "version 3, SHA-1, not encrypted")
    order("v3strong", (2, 3, 1), "version 3, SHA-512 and AES")
    order("v2", (2, 3, 1), "version 2c")
    order("oid", (2, 1, 3), "load OID and max; a number in a text")
    order("oid0", (2, 1, 3), "the OID of the value itself")
    says("wrongauth", "authentication password", "wrong authentication password: logged, load not known")
    says("wrongpriv", "privacy password", "wrong privacy password: the same")
    says("nouser", "does not know the user", "unknown user")
    says("nocred", "no credentials", "no credentials")
    says("weak", "does not show it to us", "a user that has to encrypt, and no privacy password")
    says("noprofile", "config:lb_probe:noprofile is not set", "no profile")
    print("  -- Prometheus")
    order("node", (12, 13, 11), "node_exporter: load average by CPU; user and password")
    order("bearer", (22, 21), "bearer token; no end of line at the end")
    order("app", (32, 31, 37), "an application's own load, capacity and readiness; who is not ready is left out")
    check(web["app"][0].paths == {"GET /app/metrics?x=1 HTTP/1.0"} and
          web["app"][0].hosts == {"%s:%d" % (n("app"), WEB)}, "  path and Host")
    for x, why in ((33, "ready says so"), (34, "ready is not on the page"), (35, "HTTP status 500"), (36, "no whole page"),
                   (38, "cannot connect")):
        check(any(ip % x + " " in y and why in y for y in d.text().splitlines()), "  logged: " + why)
    order("tls", (42, 41), "TLS, with our own CA")
    order("sudden", (44, 43), "  and a server that closes without a word")
    says("ca2", "TLS: ", "  another CA: not asked")
    says("badname", "TLS: ", "  another name: not asked")
    check(not web["ca2"][0].paths and not web["badname"][0].paths, "  and they never see the token")
    says("denied", "refuses our credentials (401)", "credentials refused: no reason to take the address out")
    through_resolverd(resolverd, v, d, web, ip)
    print("  -- order")
    for s, x in zip(web["node"], (50, 54, 57)):
        s.page += "const %d\n" % x
    time.sleep(4)
    log = d.text().splitlines()
    check(not [x for x in log if n("ties") in x and "answers again" not in x and "not on the page" not in x], "  (their load is known)")
    first = {got("ties")[0] for _ in range(9)}
    check(len(first) == 3, "equally loaded: in turn", first)
    v("SET", "config:lb_load_answers", "1")
    v("SET", "config:lb_probe:v2", "version 2c\nlaod x")  # and a profile with a mistake
    v("INCR", "config:zone_serial")
    d.proc.send_signal(1)
    ok = until(lambda: got("v3") == [ip % 2], 20)
    check(ok, "lb_load_answers 1: only the least loaded", got("v3"))
    ok = until(lambda: "unknown word 'laod'" in d.text() and len(got("v2")) == 3, 20)
    check(ok, "  but all if no load is known; the mistake is logged", got("v2"))
    web["node"][1].page = node(4)
    ok = until(lambda: got("node") == [ip % 13], 20)
    check(ok, "the load changes, and the answer", got("node"))
    v("SET", "config:lb_probe:node", "tls off\nuser scraper\n")
    agents[1].kill()
    ok = until(lambda: got("v3") == [ip % 3], 20)
    check(ok, "an agent stops: its server is asked for last", got("v3"))
    text = d.text()
    check(not [x for x in (AUTH, PRIV, COMM, "t0k3n", "p:w", basic) if x in text], "no credential is in the log")
    check(d.alive() and "ERROR: AddressSanitizer" not in text and "runtime error" not in text, "dnsd is well")
    if os.environ.get("LB_LOG"):
        print(text)
    d.stop()
    for p in agents:
        p.kill()
    v.proc.kill()
    return 1 if K.fails else 0


if __name__ == "__main__":
    try:
        rc = main(sys.argv[1], sys.argv[2])
    finally:
        for p in K.running:
            p.kill() if p.poll() is None else None
    sys.exit(rc)
