#!/usr/bin/env python3
"""TSIG on zone transfers against other people's software (RFC 8945 §5.3.1).

  test_tsig_xfr.py DNSD

dnsd serves and pulls signed transfers. dnspython is the reference on both sides;
dig, BIND, Knot DNS and NSD are used too when installed (CHECK_STRICT=1 makes a
missing dig or named an error). dnsd's own two halves agreeing proves nothing:
they once shared the same mistake.

Starts its own Valkey servers, so nothing else is touched.
"""
import base64
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.opcode
import dns.query
import dns.rcode
import dns.rdatatype
import dns.rdtypes.ANY.TSIG
import dns.renderer
import dns.rrset
import dns.tsig
import dns.tsigkeyring

import dnssec_keys as K
from dnssec_keys import A, PORT, check, until

MASTER, VPORT2, PORT2 = 18790, 16391, 18720
SECRET = base64.b64encode(os.urandom(32)).decode()
KEY = "xfr-key."
BIG = 150  # more records than the 99 messages that may go unsigned
strict = os.environ.get("CHECK_STRICT") == "1"
procs = []


def ring(name=KEY, secret=SECRET):
    return dict(keyring=dns.tsigkeyring.from_text({name: secret}), keyname=name,
                keyalgorithm=dns.tsig.HMAC_SHA256)


def fill(v, n):
    for i in range(n):
        v("SET", "zone:%s:A:h%d.%s" % (A, i, A), "300|192.0.2.%d" % (i % 250 + 1))


def lookup(port, name):
    q = dns.message.make_query(name, "A")
    try:
        r = dns.query.udp(q, "127.0.0.1", port=port, timeout=1)
        return [x.address for rs in r.answer if rs.rdtype == 1 for x in rs]
    except (OSError, dns.exception.DNSException):
        return []


# ── dnsd as primary ───────────────────────────────────────────────────────────
def transfer(rdtype="AXFR", serial=0, port=PORT, **kw):
    """(messages, records) of a verified transfer, or the exception."""
    try:
        ms = list(dns.query.xfr("127.0.0.1", A, rdtype, port=port, serial=serial, lifetime=20,
                                relativize=False, **(kw or ring())))
        return ms, sum(len(rs) for m in ms for rs in m.answer)
    except Exception as e:
        return e, 0


def signed_query(name, rdtype, key=KEY, secret=SECRET, tcp=False, payload=1232, do=False, skew=0):
    q = dns.message.make_query(name, rdtype, use_edns=0, payload=payload, want_dnssec=do)
    q.use_tsig(dns.tsigkeyring.from_text({key: secret}), key, algorithm=dns.tsig.HMAC_SHA256)
    if skew:
        real, dns.message.time.time = time.time, lambda: real() + skew
        try:
            wire = q.to_wire()
        finally:
            dns.message.time.time = real
    else:
        wire = q.to_wire()
    if tcp:
        with socket.create_connection(("127.0.0.1", PORT), 3) as s:
            s.sendall(struct.pack(">H", len(wire)) + wire)
            r = read_msg(s)
    else:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(3)
            s.sendto(wire, ("127.0.0.1", PORT))
            r = s.recv(65535)
    return r, q


def outcome(*a, **kw):
    """rcode, or the TSIG error dnspython raises from the reply."""
    r, q = signed_query(*a, **kw)
    try:
        m = dns.message.from_wire(r, keyring=q.keyring, request_mac=q.mac)
        return dns.rcode.to_text(m.rcode()) if m.had_tsig else "unsigned"
    except dns.exception.DNSException as e:
        return type(e).__name__


def read_msg(s):
    def full(n):
        b = b""
        while len(b) < n:
            c = s.recv(n - len(b))
            if not c:
                raise EOFError
            b += c
        return b
    return full(struct.unpack(">H", full(2))[0])


def named(d, body):
    with open(d + "/named.conf", "w") as f:
        f.write('options { directory "%s"; listen-on port %d { 127.0.0.1; }; listen-on-v6 { none; };\n'
                ' pid-file none; session-keyfile none; recursion no; dnssec-validation no;\n'
                ' notify no; };\ncontrols { };\n'
                'key "%s" { algorithm hmac-sha256; secret "%s"; };\n%s' % (d, MASTER, KEY, SECRET, body))
    return ["named", "-g", "-c", d + "/named.conf"]


def knotd(d, zone, extra=""):
    with open(d + "/knot.conf", "w") as f:
        f.write('server:\n  rundir: "%s"\n  listen: 127.0.0.1@%d\nlog:\n  - target: stderr\n'
                '    any: info\ndatabase:\n  storage: "%s"\nkey:\n  - id: %s\n'
                '    algorithm: hmac-sha256\n    secret: "%s"\n%szone:\n  - domain: %s\n'
                '    storage: "%s"\n%s' % (d, MASTER, d, KEY, SECRET, extra, A, d, zone))
    return ["knotd", "-c", d + "/knot.conf"]


def nsd(d):
    with open(d + "/nsd.conf", "w") as f:
        f.write('server:\n  ip-address: 127.0.0.1@%d\n  username: ""\n  pidfile: ""\n'
                '  xfrdfile: "%s/xfrd"\n  zonelistfile: "%s/zones"\n  zonesdir: "%s"\n  xfrdir: "%s"\n'
                'remote-control:\n  control-enable: no\nkey:\n  name: %s\n  algorithm: hmac-sha256\n'
                '  secret: "%s"\nzone:\n  name: %s\n  request-xfr: 127.0.0.1@%d %s\n'
                % (MASTER, d, d, d, d, KEY, SECRET, A, PORT, KEY))
    return ["nsd", "-d", "-c", d + "/nsd.conf"]


def server(tmp, exe, conf):
    """Run another name server on port MASTER; None if it is not installed."""
    if not shutil.which(exe):
        print("  SKIP  %s is not installed" % exe)
        if strict and exe == "named":
            check(False, "named is needed (CHECK_STRICT=1)")
        return None
    d = tempfile.mkdtemp(prefix=exe + "-", dir=tmp)
    os.chmod(d, 0o777)
    cmd = conf(d)
    if exe == "named":  # Debian's AppArmor profile, which goes by path, bars it from /tmp
        cmd[0] = shutil.copy(shutil.which(exe), d)
    p = subprocess.Popen(cmd, stdout=open(d + "/log", "wb"), stderr=subprocess.STDOUT)
    p.log = d + "/log"
    procs.append(p)
    return p


def tail(p):
    with open(p.log, errors="replace") as f:
        return "".join(f.readlines()[-6:])


def end(p):
    p.kill()
    p.wait()


def primary(exe, v, log):
    print("  -- dnsd as primary")
    v.setup(tsig_key_name="Xfr-Key", tsig_secret_b64=SECRET)  # upper case: the MAC uses lower
    d = K.Dnsd(exe, log)
    for n in (0, BIG):
        fill(v, n)
        ms, recs = transfer()
        ok = recs > n
        check(ok, "dnspython verifies an AXFR of %s records" % (recs or "?"), ms)
        check(ok and all(m.had_tsig for m in ms), "  and every message is signed")
    check(transfer(keyring=None)[1] == 0, "an unsigned AXFR is refused")
    check(transfer(**ring(secret=base64.b64encode(b"x" * 32).decode()))[1] == 0,
          "one signed with another secret is refused")
    if shutil.which("dig"):
        o = subprocess.run(["dig", "-y", "hmac-sha256:%s:%s" % (KEY, SECRET), "@127.0.0.1", "-p",
                            str(PORT), A, "AXFR", "+time=5", "+tries=1"], stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, text=True).stdout
        check("XFR size" in o and "verify" not in o and "failed" not in o, "dig verifies it", o[-300:])
    else:
        check(not strict, "dig is needed (CHECK_STRICT=1)")

    def serial():
        return d.ask(A, "SOA").answer[0][0].serial
    first = serial()
    u = dns.message.from_text("id 7\nopcode UPDATE\n;ZONE\n%s. IN SOA\n;UPDATE\n"
                              "new.%s. 300 IN A 192.0.2.77\nnew2.%s. 300 IN A 192.0.2.78" % (A, A, A))
    u.use_tsig(dns.tsigkeyring.from_text({KEY: SECRET}), KEY, algorithm=dns.tsig.HMAC_SHA256)
    try:
        r = dns.query.tcp(u, "127.0.0.1", port=PORT, timeout=5)
        ok = r.had_tsig and r.rcode() == 0 and serial() != first
    except dns.exception.DNSException as e:
        r, ok = e, False
    check(ok, "a signed UPDATE is applied and its reply verifies", r)
    ms, recs = transfer("IXFR", first)
    check(4 <= recs < 20 and all(m.had_tsig for m in ms), "an IXFR of the change verifies", (ms, recs))
    ms, recs = transfer("IXFR", serial())
    check(recs == 1 and ms[0].had_tsig, "so does the reply to an up-to-date IXFR", (ms, recs))

    print("  -- signed queries")
    for tcp in (False, True):
        check(outcome(A, "SOA", tcp=tcp) == "NOERROR" and outcome("nx." + A, "A", tcp=tcp) ==
              "NXDOMAIN", "signed reply over %s" % ("TCP" if tcp else "UDP"))
    check(outcome(A, "SOA", key="other.") == "PeerBadKey", "unknown key: BADKEY",
          outcome(A, "SOA", key="other."))
    r, _ = signed_query(A, "SOA", secret=base64.b64encode(b"x" * 32).decode())
    check(r[3] & 15 == dns.rcode.NOTAUTH and struct.unpack(">H", r[6:8])[0] == 0 and
          r[-4:-2] == b"\0\x10", "wrong secret: NOTAUTH, BADSIG and no data", r)
    check(outcome(A, "SOA", skew=-200) == "NOERROR", "200 s of clock difference is accepted",
          outcome(A, "SOA", skew=-200))
    r, _ = signed_query(A, "SOA", skew=-400)
    check(r[3] & 15 == dns.rcode.NOTAUTH, "400 s is not")
    plain = d.ask(A, "SOA")
    check(plain.rcode() == 0 and not plain.had_tsig and plain.answer, "an unsigned query is answered as before")
    over = []
    for size in range(512, 1233, 24):
        for name, t in ((A, "DNSKEY"), ("nx." + A, "A"), ("www." + A, "A")):
            r, _ = signed_query(name, t, payload=size, do=True)
            if len(r) > size + 60:  # the OPT record itself was never counted
                over.append((size, len(r), t))
    check(not over, "UDP replies leave room for the signature", over[:3])

    print("  -- other secondaries")
    for exe2, conf in (
            ("named", lambda t: named(t, 'server 127.0.0.1 { keys { "%s"; }; };\nzone "%s" { type '
                                      'secondary; file "z"; primaries { 127.0.0.1 port %d; }; };\n'
                                      % (KEY, A, PORT))),
            ("knotd", lambda t: knotd(t, "    master: m\n", "remote:\n  - id: m\n    address: "
                                      "127.0.0.1@%d\n    key: %s\n" % (PORT, KEY))),
            ("nsd", nsd)):
        p = server(v.dir, exe2, conf)
        if p:
            check(until(lambda: lookup(MASTER, "h%d.%s" % (BIG - 1, A)), 20),
                  "%s transfers the zone" % exe2, tail(p))
            end(p)
    check(d.alive(), "dnsd still runs")
    d.stop()


# ── dnsd as secondary ─────────────────────────────────────────────────────────
class Master(threading.Thread):
    """A dnspython primary: `plan` says which messages are signed and what is
    done to the stream."""
    def __init__(self):
        super().__init__(daemon=True)
        self.s = socket.create_server(("127.0.0.1", MASTER))
        self.serial, self.plan, self.served = 100, {}, 0

    def run(self):
        while True:
            try:
                c, _ = self.s.accept()
            except OSError:
                return
            with c:
                c.settimeout(5)
                try:
                    self.serve(c)
                except (OSError, EOFError, dns.exception.DNSException):
                    pass

    def serve(self, c):
        key = dns.tsig.Key(KEY, SECRET, dns.tsig.HMAC_SHA256)
        q = dns.message.from_wire(read_msg(c), keyring={key.name: key})
        if q.question[0].name != dns.name.from_text(A) or not q.had_tsig:
            return
        if q.question[0].rdtype == dns.rdatatype.SOA:
            return
        plan = self.plan
        n = plan.get("records", 3)
        soa = "%s. 300 IN SOA ns1.%s. h.%s. %d 3600 900 604800 300" % (A, A, A, self.serial)
        rrs = [soa] + ["h%d.%s. 300 IN A 10.0.%d.%d" % (i, A, self.serial % 250, i % 250)
                       for i in range(n)] + [soa]
        last = len(rrs) - 1
        signs = plan.get("signed", lambda i, last: True)
        if plan.get("key"):
            key = dns.tsig.Key(plan["key"], SECRET, dns.tsig.HMAC_SHA256)
        if plan.get("secret"):
            key = dns.tsig.Key(KEY, plan["secret"], dns.tsig.HMAC_SHA256)
        ctx, out = None, []
        for i, rr in enumerate(rrs):
            m = dns.message.from_text("id %d\nopcode QUERY\nflags QR AA\n;ANSWER\n%s" % (q.id, rr))
            wire = m.to_wire()
            if signs(i, last):
                now = int(time.time()) + plan.get("skew", 0)
                t = dns.rdtypes.ANY.TSIG.TSIG(255, 250, key.algorithm, 0, 300, b"", q.id, 0, b"")
                t, ctx = dns.tsig.sign(wire, key, t, now, q.mac if i == 0 else None, ctx, True)
                r = dns.renderer.Renderer(q.id, 0x8400)
                r.add_rrset(dns.renderer.ANSWER, m.answer[0])
                r.write_header()
                r._write_tsig(t, key.name)
                wire = r.get_wire()
            elif ctx:
                ctx.update(wire)
            out.append(wire)
        out = plan.get("tamper", lambda o: o)(out)
        self.served += 1
        c.sendall(b"".join(struct.pack(">H", len(w)) + w for w in out))


def secondary(exe, v, log):
    print("  -- dnsd as secondary")
    v.setup(tsig_key_name="xfr-key", tsig_secret_b64=SECRET, zone_role="secondary",
            primary_host="127.0.0.1", primary_port=MASTER, primary_tls=0)
    m = Master()
    m.start()
    d = K.Dnsd(exe, log, wait=False)

    def notify():
        q = dns.message.make_query(A, "SOA")
        q.flags = dns.opcode.to_flags(dns.opcode.NOTIFY) | dns.flags.AA
        q.use_tsig(dns.tsigkeyring.from_text({KEY: SECRET}), KEY, algorithm=dns.tsig.HMAC_SHA256)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as x:
            x.settimeout(5)
            x.sendto(q.to_wire(), ("127.0.0.1", PORT))
            # raises if the reply's signature does not verify
            r = dns.message.from_wire(x.recv(65535), keyring=q.keyring, request_mac=q.mac)
        if r.rcode() or not r.had_tsig:
            raise RuntimeError("NOTIFY: %s" % r)

    def pulled(what, want, **plan):
        m.plan, m.serial, before = plan, m.serial + 1, m.served
        name, addr = "h1." + A, "10.0.%d.1" % (m.serial % 250)
        notify()
        until(lambda: m.served > before, 10)
        time.sleep(0.7)
        got = lookup(PORT, name)
        check(m.served > before and (got == [addr]) == want and got, what, (m.served - before, got, addr))

    check(until(lambda: lookup(PORT, "h1." + A) == ["10.0.100.1"], 20), "first pull, every message signed")
    pulled("every message signed", True)
    pulled("only the first and last signed", True, signed=lambda i, n: i in (0, n))
    pulled("every third signed, 150 records", True, records=150,
           signed=lambda i, n: i % 3 == 0 or i == n)
    pulled("99 unsigned in a row", True, records=99, signed=lambda i, n: i in (0, n))
    pulled("100 unsigned in a row: refused", False, records=100, signed=lambda i, n: i in (0, n))
    pulled("none signed: refused", False, signed=lambda i, n: False)
    pulled("last not signed: refused", False, signed=lambda i, n: i != n)

    def alter(k):
        def f(o):
            w = bytearray(o[k])
            w[w.index(b"\x0a\x00")] = 11  # 10.0.x.y -> 11.0.x.y
            return o[:k] + [bytes(w)] + o[k + 1:]
        return f
    ends = dict(signed=lambda i, n: i in (0, n))
    pulled("a signed message altered: refused", False, tamper=alter(2))
    pulled("an unsigned message altered: refused", False, tamper=alter(2), **ends)
    pulled("a message left out: refused", False, tamper=lambda o: o[:2] + o[3:])
    pulled("an unsigned one left out: refused", False, tamper=lambda o: o[:2] + o[3:], **ends)
    pulled("two swapped: refused", False, tamper=lambda o: [o[0], o[2], o[1]] + o[3:])
    pulled("an unsigned one added: refused", False, tamper=lambda o: o[:2] + [o[1]] + o[2:], **ends)
    pulled("another secret: refused", False, secret=base64.b64encode(b"x" * 32).decode())
    pulled("another key name: refused", False, key="other.")
    pulled("clock 400 s off: refused", False, skew=-400)
    pulled("clock 200 s off", True, skew=-200)
    d.stop()
    m.s.shutdown(socket.SHUT_RDWR)  # wakes accept(), which close() does not
    m.s.close()
    m.join()

    print("  -- other primaries")
    z = ("$TTL 300\n@ IN SOA ns1 h 555 3600 900 604800 300\n@ NS ns1\nns1 A 192.0.2.1\n" +
         "".join("h%d A 10.9.%d.%d\n" % (i, i // 250, i % 250) for i in range(3000)))

    def zone(d):
        with open(d + "/z", "w") as f:
            f.write(z)
    for exe2, conf in (
            ("named", lambda t: zone(t) or named(t, 'zone "%s" { type primary; file "z"; allow-transfer '
                                                 '{ key "%s"; }; };\n' % (A, KEY))),
            ("knotd", lambda t: zone(t) or knotd(t, "    file: z\n    acl: x\n", "acl:\n  - id: x\n"
                                                 "    key: %s\n    action: transfer\n" % KEY))):
        p = server(v.dir, exe2, conf)
        if not p:
            continue
        check(until(lambda: lookup(MASTER, "h1." + A), 10), "%s is up" % exe2, tail(p))
        pull(exe, v, log, exe2, "h2999." + A, "10.9.11.249")
        end(p)


def pull(exe, v, log, who, name, addr, port=MASTER):
    v.setup(tsig_key_name="xfr-key", tsig_secret_b64=SECRET, zone_role="secondary",
            primary_host="127.0.0.1", primary_port=port, primary_tls=0)
    d = K.Dnsd(exe, log, wait=False)
    check(until(lambda: lookup(PORT, name) == [addr], 25), "dnsd transfers the zone from " + who,
          "\n".join(x for x in d.text().splitlines() if "[XFR]" in x)[-300:])
    d.stop()


def main():
    exe = sys.argv[1]
    v = K.Valkey()
    v2 = None
    log = os.path.join(v.dir, "dnsd.log")
    try:
        primary(exe, v, log)
        secondary(exe, v, log)
        v2 = K.Valkey(VPORT2)
        v2.setup(tsig_key_name="xfr-key", tsig_secret_b64=SECRET)
        v2("SET", "config:metrics_port", PORT2 + 1)
        v2("SET", "config:dot_port", PORT2 + 2)
        v2("SET", "config:zone_serial", 50)  # not the serial an empty secondary starts from
        fill(v2, BIG)
        p = K.Dnsd(exe, log + "2", PORT2, PORT2 + 1, DNS_VALKEY_PORT=str(VPORT2))
        pull(exe, v, log, "dnsd", "h%d.%s" % (BIG - 1, A), "192.0.2.%d" % ((BIG - 1) % 250 + 1), PORT2)
        p.stop()
        for f in (log, log + "2"):
            with open(f, errors="replace") as fh:
                t = fh.read()
            check("AddressSanitizer" not in t and "runtime error" not in t, "no sanitizer report", t[-800:])
    finally:
        for p in K.running + procs:
            if p.poll() is None:
                p.kill()
        for x in (v, v2):
            if x:
                x.proc.terminate()
                x.proc.wait()
                shutil.rmtree(x.dir, ignore_errors=True)
    sys.exit(1 if K.fails else 0)


if __name__ == "__main__":
    main()
