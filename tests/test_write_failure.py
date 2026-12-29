#!/usr/bin/env python3
"""A change is answered with success only if it is stored, and stored whole or not at
all (CSA-DATA-001; make check-write-failure).

  test_write_failure.py DIR     DIR holds the *_debug binaries

Valkey is made to refuse writes in three ways: it is a read-only replica, its ACL allows
reading only, it is down. Starts its own Valkey.
"""
import json
import os
import re
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
import urllib.request

import dns.exception
import dns.message
import dns.query
import dns.rcode

import dnssec_keys as K
from dnssec_keys import A, PORT, VPORT, check, until
from h2_probe import H2, make_certs, tls_ctx

HERE = os.path.dirname(os.path.abspath(__file__))
STUB, HTTPS, HTTP, EPP = 18750, 18751, 18752, 18753
REV = "2.0.192.in-addr.arpa"
VOLATILE = ("stats:", "zidx:", "epp:pollseq:")


def refusals(v):
    """(name, start, end) of each way to refuse writes, except being down."""
    return (("a read-only replica", lambda: v("REPLICAOF", "127.0.0.1", "1"),
             lambda: v("REPLICAOF", "NO", "ONE")),
            ("an ACL without writes", lambda: v("ACL", "SETUSER", "default", "resetkeys", "%R~*"),
             lambda: v("ACL", "SETUSER", "default", "allkeys")))


def store(v):
    """Everything in Valkey that a client's change can touch."""
    out = {}
    for k in v("KEYS", "*"):
        if k.startswith(VOLATILE):
            continue
        out[k] = v("LRANGE", k, 0, -1) if v("TYPE", k) == "list" else v("GET", k)
    return out


def start(exe, argv, log, **env):
    e = dict(os.environ, DNS_VALKEY_HOST="127.0.0.1", DNS_VALKEY_PORT=str(VPORT),
             ASAN_OPTIONS="detect_leaks=0", APID_SECCOMP="off", CERTD_SECCOMP="off",
             EPPD_SECCOMP="off", **env)
    p = subprocess.Popen([exe] + argv, stdout=open(log, "ab"), stderr=subprocess.STDOUT, env=e)
    K.running.append(p)
    return p


def port_open(port):
    try:
        socket.create_connection(("127.0.0.1", port), 1).close()
        return True
    except OSError:
        return False


def update(lines, zone=A):
    m = dns.message.from_text("id 7\nopcode UPDATE\n;ZONE\n%s. IN SOA\n;UPDATE\n%s" % (zone, lines))
    try:
        return dns.rcode.to_text(dns.query.tcp(m, "127.0.0.1", port=PORT, timeout=8).rcode())
    except (OSError, EOFError, dns.exception.DNSException) as e:
        return type(e).__name__


def dnsd(v, exe, log, tmp):
    print("  -- dnsd: UPDATE and SRP")
    v.setup(update_unsigned_allow="127.0.0.1", srp_enabled=1, ddns_auto_ptr=1)
    v("SET", "zone_table:" + REV, "ns1.%s|hostmaster.%s|1|3600|900|604800|300|127.0.0.1|" % (A, A))
    d = K.Dnsd(exe, log)
    key = os.path.join(tmp, "srp.key")
    subprocess.run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", key],
                   check=True, capture_output=True)

    def srp(ip):
        r = subprocess.run([sys.executable, HERE + "/srp_client.py", "register", "127.0.0.1", str(PORT),
                            A, key, "dev." + A, ip, "3600", "86400", "prn", "_ipp._tcp", "631", "p=/"],
                           capture_output=True, text=True).stdout.split()
        return dns.rcode.to_text(int(r[1])) if len(r) > 1 else "no answer"

    def ask(name, rdtype="A"):
        return sorted(x.to_text() for s in d.ask(name, rdtype, do=False).answer for x in s)

    h = "h." + A
    changes = {
        "add an address": "%s. 300 IN A 192.0.2.9" % h,
        "delete it": "%s. 0 ANY A" % h,
        "replace it": "%s. 0 ANY A\n%s. 300 IN A 192.0.2.10" % (h, h),
        "add a TXT": '_acme-challenge.%s. 60 IN TXT "x"' % h,
        "delete everything": "%s. 0 ANY ANY" % h,
        "renew the lease": "%s. 300 IN A 192.0.2.1" % h,
    }
    check(update("%s. 300 IN A 192.0.2.1\n%s. 300 IN AAAA 2001:db8::1\n%s. 300 IN MX 5 m.%s." %
                 (h, h, h, A)) == "NOERROR" and srp("192.0.2.50") == "NOERROR" and
          (ask(h), ask(h, "MX"), ask("dev." + A)) == (["192.0.2.1"], ["5 m.%s." % A], ["192.0.2.50"]) and
          until(lambda: ask("1." + REV, "PTR") == [h + "."], 3),
          "works while Valkey takes the changes")
    for how, begin, end in refusals(v):
        before = store(v)
        begin()
        got = {n: update(x) for n, x in changes.items()}
        got["SRP"] = srp("192.0.2.51")
        end()
        check(set(got.values()) == {"SERVFAIL"}, "%s: SERVFAIL for every change" % how, got)
        check(store(v) == before, "  and nothing is stored")
        check(ask(h) == ["192.0.2.1"], "  nor served", ask(h))

    before, serial = store(v), int(v("GET", "config:zone_serial"))
    bad = ("bad1.%s. 300 IN A 192.0.2.7\n%s. 0 ANY A\nx.outside.test. 300 IN A 192.0.2.7" % (A, h))
    v("SET", "config:ddns_allow_suffix", A)
    until(lambda: update(bad) == "REFUSED", 5)
    v("DEL", "config:ddns_allow_suffix")
    now = store(v)
    now.pop("config:ddns_allow_suffix", None)
    check(now == before, "a message with one name outside ddns_allow_suffix changes nothing",
          set(now) ^ set(before))

    # one message, one moment: "delete, then add" is never seen half-done
    seen, stop = set(), threading.Event()

    def reader():
        while not stop.is_set():
            seen.add(len(ask(h)))
    t = threading.Thread(target=reader)
    t.start()
    ok = all(update("%s. 0 ANY A\n%s. 300 IN A 192.0.2.%d" % (h, h, 20 + i % 2)) == "NOERROR"
             for i in range(100))
    stop.set()
    t.join()
    check(ok and seen == {1}, "replacing an address leaves no gap (100 times)", seen)
    steps = [x.split("|")[:2] for x in v("LRANGE", "ixfr:%s:journal" % A, 0, -1)]
    check(int(v("GET", "config:zone_serial")) == serial + 200 and
          all(int(b) == int(a) + 1 for a, b in steps), "every journal entry has its own serial")
    n = 120
    got = update("\n".join("big%d.%s. 300 IN A 192.0.2.3" % (i, A) for i in range(n)))
    check(got == "NOERROR" and len(v("KEYS", "ddns:%s:A:big*" % A)) == n, "a message with %d changes" % n, got)
    m = struct.pack(">H", 29) + bytes.fromhex("0007280000000000000100000171000001000100"
                                              "00003c0004c0000209")
    with socket.create_connection(("127.0.0.1", PORT), 5) as c:
        c.sendall(m)
        r = b""
        while len(r) < 6:  # the length may come in a segment of its own
            x = c.recv(100)
            if not x:
                break
            r += x
        rc = r[5] & 15 if len(r) > 5 else "no answer"
    check(rc == dns.rcode.FORMERR and d.alive(), "a message without a zone is refused")

    v("SHUTDOWN", "NOSAVE")
    got = {n: update(x) for n, x in changes.items()}
    got["SRP"] = srp("192.0.2.52")
    check("NOERROR" not in got.values() and got["add an address"] == "SERVFAIL",
          "Valkey down: no change succeeds", got)
    d.stop()
    return d


def restart(v):
    """Valkey again, after SHUTDOWN."""
    v.proc.wait()
    n = K.Valkey()
    shutil.rmtree(n.dir, ignore_errors=True)
    v.proc = n.proc
    v.__dict__.update({k: x for k, x in n.__dict__.items() if k not in ("dir",)})


class Epp:
    def __init__(self, certs):
        ctx = tls_ctx(certs, client=True, alpn=None)
        ctx.check_hostname = False
        self.s = ctx.wrap_socket(socket.create_connection(("127.0.0.1", EPP), 5))
        self.read()

    def read(self):
        f = self.s.makefile("rb")
        n = struct.unpack(">I", f.read(4))[0]
        return f.read(n - 4).decode()

    def __call__(self, body):
        x = ('<?xml version="1.0"?><epp xmlns="urn:ietf:params:xml:ns:epp-1.0"><command>%s'
             "<clTRID>T-1</clTRID></command></epp>" % body).encode()
        self.s.sendall(struct.pack(">I", len(x) + 4) + x)
        r = self.read()
        return int(re.search(r'code="(\d+)"', r)[1])


def obj(op, kind, inner):
    return '<%s><%s:%s xmlns:%s="urn:ietf:params:xml:ns:%s-1.0">%s</%s:%s></%s>' % (
        op, kind, op, kind, kind, inner, kind, op, op)


def eppd(v, exe, log, certs):
    print("  -- eppd")

    def text(f):
        with open(os.path.join(certs, f)) as x:
            return x.read()
    v.setup(eppd_enabled=1, eppd_port=EPP, eppd_tls_cert_pem=text("srv.pem"),
            eppd_tls_key_pem=text("srv.key"), eppd_mtls_ca_pem=text("ca.pem"))
    v("SET", "config:eppd_registrar_pw:r1", "pw")
    p = start(exe, [], log)
    until(lambda: port_open(EPP), 20)
    c = Epp(certs)
    login = ("<login><clID>r1</clID><pw>pw</pw><options><version>1.0</version><lang>en</lang></options>"
             "<svcs><objURI>urn:ietf:params:xml:ns:domain-1.0</objURI></svcs></login>")
    check(c(login) == 1000, "login")

    def domain(op, name, inner=""):
        return c(obj(op, "domain", "<domain:name>%s.%s</domain:name>%s" % (name, A, inner)))

    def host(op, name, inner=""):
        return c(obj(op, "host", "<host:name>%s.%s</host:name>%s" % (name, A, inner)))
    ns = "<domain:ns><domain:hostObj>ns1.d1.%s</domain:hostObj></domain:ns>" % A
    addr = '<host:addr ip="v4">192.0.2.%d</host:addr>'
    contact = "<contact:id>%s</contact:id><contact:name>N</contact:name><contact:email>a@b.test</contact:email>"
    serial = int(v("GET", "config:zone_serial") or 0)
    got = [c(obj("create", "contact", contact % "C1")), host("create", "ns1.d1", addr % 5),
           domain("create", "d1", ns + "<domain:registrant>C1</domain:registrant>")]
    check(got == [1000] * 3 and v("GET", "zone:%s:NS:d1.%s" % (A, A)) and
          v("GET", "zone:%s:A:ns1.d1.%s" % (A, A)) and int(v("GET", "config:zone_serial")) == serial + 1,
          "create: objects, delegation, glue and serial", got)
    changes = {
        "contact create": lambda: c(obj("create", "contact", contact % "C2")),
        "contact update": lambda: c(obj("update", "contact", "<contact:id>C1</contact:id><chg>"
                                        "<contact:email>n@b.test</contact:email></chg>")),
        "host create": lambda: host("create", "ns2.d1", addr % 6),
        "host update": lambda: host("update", "ns1.d1", "<add>%s</add>" % (addr % 7)),
        "domain create": lambda: domain("create", "d2", ns),
        "domain update": lambda: domain("update", "d1", '<add><domain:status s="clientHold"/></add>'),
        "domain delete": lambda: domain("delete", "d1"),
    }
    for how, begin, end in refusals(v):
        before = store(v)
        begin()
        got = {n: f() for n, f in changes.items()}
        end()
        check(set(got.values()) == {2400}, "%s: 2400 for every command" % how, got)
        check(store(v) == before, "  and nothing is stored")
    check(changes["host update"]() == 1000 and
          v("GET", "zone:%s:A:ns1.d1.%s" % (A, A)).count("|") == 2, "afterwards a change works, glue included")
    check(domain("create", "d1", ns) == 2302, "an existing domain is still refused")

    v("ACL", "SETUSER", "default", "-get")
    fresh = Epp(certs)
    got = [domain("create", "d1", ns), domain("info", "d1")] + [fresh(login) for _ in range(7)]
    v("ACL", "SETUSER", "default", "+get")
    check(set(got) == {2400}, "reads refused: no object is called absent, no login decided", got)
    check(fresh(login) == 1000, "  nor is the registrar locked out for it")
    v("SHUTDOWN", "NOSAVE")
    got = {n: f() for n, f in changes.items()}
    check(set(got.values()) == {2400}, "Valkey down: 2400", got)
    p.terminate()
    p.wait()


def apid(v, exe, log, certs):
    print("  -- apid")
    with open(certs + "/srv.pem") as f, open(certs + "/srv.key") as g, open(certs + "/ca.pem") as h:
        cert, ca = f.read() + g.read(), h.read()
    v.setup(http_port=HTTP, https_port=HTTPS, http1_port=0, mtls_ca_pem=ca, enum_apex=A)
    v("SET", "cert:current", cert)
    v("SET", "zone_table:" + REV, "ns1.%s|hostmaster.%s|1|3600|900|604800|300|127.0.0.1|" % (A, A))
    p = start(exe, [], log)
    until(lambda: port_open(HTTPS), 20)

    def req(method, path, body=""):
        c = H2(HTTPS, tls_ctx(certs, client=True))
        r = c.request(method, path, **(dict(body=body.encode(), ctype="text/plain") if body else {}))
        c.close()
        return r["status"] or 0
    calls = {
        "/update": lambda: req("GET", "/update?hostname=u.%s&ip=192.0.2.7" % A),
        "/delete": lambda: req("GET", "/delete?hostname=u.%s" % A),
        "/zone": lambda: req("POST", "/zone", "name=z.%s&type=A&value=192.0.2.8" % A),
        "/zone DELETE": lambda: req("DELETE", "/zone?name=z.%s&type=A" % A),
        "/config": lambda: req("POST", "/config", "key=nsid&value=x"),
        "/zone/add": lambda: req("POST", "/zone/add", "name=new.test"),
        "/zone/del": lambda: req("POST", "/zone/del", "name=new.test"),
        "/reverse/classless": lambda: req("POST", "/reverse/classless", "cidr=192.0.2.0/30"),
        "/enum/provision": lambda: req("POST", "/enum/provision",
                                       "number=123&service=E2U%2Bsip&regexp=!.*!sip:a@b!"),
    }
    first = {n: f() for n, f in calls.items()}
    check(all(200 <= x < 300 for x in first.values()), "every change works", first)
    for how, begin, end in refusals(v):
        before = store(v)
        begin()
        got = {n: f() for n, f in calls.items()}
        end()
        check(all(x in (502, 503) for x in got.values()), "%s: 503 for every change" % how, got)
        check(store(v) == before, "  and nothing is stored")
    v("SHUTDOWN", "NOSAVE")
    got = {n: f() for n, f in calls.items()}
    check(all(x in (502, 503) for x in got.values()), "Valkey down: 503", got)
    p.terminate()
    p.wait()


def certd(v, exe, dnsd_exe, log, certs):
    print("  -- certd: the DNS-01 challenge")
    d = os.path.dirname(certs) + "/stub"
    os.mkdir(d)
    make_certs(d, san="DNS:localhost,IP:127.0.0.1")
    s = start(sys.executable, [HERE + "/star_stub.py", "127.0.0.1", str(STUB), d + "/srv.pem",
                               d + "/srv.key", d + "/srv.pem", d + "/cli.pem", "300"], log + "-stub")
    until(lambda: port_open(STUB), 10)
    ctx = ssl.create_default_context()
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE

    def orders():
        with urllib.request.urlopen("https://127.0.0.1:%d/__stats" % STUB, context=ctx, timeout=3) as r:
            return json.load(r).get("/chal/1", 0)
    with open(d + "/ca.pem") as f:
        v.setup(acme_domain="www." + A, acme_ca="https://127.0.0.1:%d/dir" % STUB, acme_ca_pem=f.read())
    dd = K.Dnsd(dnsd_exe, log + "-dnsd")
    name = "_acme-challenge.www." + A
    before = int(v("GET", "config:zone_serial"))
    p = start(exe, ["--once"], log)
    check(until(lambda: dd.ask(name, "TXT", do=False).answer, 20, 0.05), "dnsd serves it")
    p.wait(60)
    check("PRIVATE KEY" in (v("GET", "cert:current") or ""), "the certificate is stored")
    check(not dd.ask(name, "TXT", do=False).answer and int(v("GET", "config:zone_serial")) >= before + 2,
          "the challenge is removed, and secondaries hear of both")
    n = orders()
    for k in ["cert:current"] + v("KEYS", "acme:star*"):  # the stub's orders are all STAR orders
        v("DEL", k)
    v("ACL", "SETUSER", "default", "resetkeys", "~config:*", "~acme:*", "~cert:*", "~schema*", "%R~*")
    p = start(exe, ["--once"], log)
    p.wait(60)
    v("ACL", "SETUSER", "default", "allkeys")
    with open(log) as f:
        t = f.read()
        check("cannot publish the DNS-01 TXT record" in t and orders() == n,
              "if it cannot be stored, the CA is not asked to look", (orders(), n))
    s.terminate()
    dd.stop()


def main():
    exe = {n: os.path.abspath(os.path.join(sys.argv[1], n + "_debug"))
           for n in ("dns_server", "certd", "apid", "eppd")}
    v = K.Valkey()
    tmp = v.dir
    lg = os.path.join(tmp, "logs")
    certs = os.path.join(tmp, "certs")
    os.mkdir(lg)
    os.mkdir(certs)
    make_certs(certs, san="DNS:localhost,IP:127.0.0.1")
    try:
        dnsd(v, exe["dns_server"], lg + "/dnsd", tmp)
        restart(v)
        eppd(v, exe["eppd"], lg + "/eppd", certs)
        restart(v)
        apid(v, exe["apid"], lg + "/apid", certs)
        restart(v)
        certd(v, exe["certd"], exe["dns_server"], lg + "/certd", certs)
        for f in os.listdir(lg):
            with open(os.path.join(lg, f), errors="replace") as x:
                t = x.read()
            i = max(t.find("Sanitizer"), t.find("runtime error"))
            check(i < 0, "no sanitizer report in the log of %s" % f, t[max(i - 200, 0):i + 1500])
    finally:
        for p in K.running:
            if p.poll() is None:
                p.kill()
        v.proc.kill()
        shutil.rmtree(tmp, ignore_errors=True)
    print("  OK" if not K.fails else "  %d FAILED" % K.fails)
    sys.exit(1 if K.fails else 0)


if __name__ == "__main__":
    main()
