#!/usr/bin/env python3
"""resolverd: the AD flag, and anchors that follow the KSKs of a zone (RFC 5011)
(CLAUDE-resolver-ad.md; make check-resolver-ad).

  test_resolver_ad.py DIR     DIR holds resolverd_debug

The upstream is a stub that signs e.test. Needs a Valkey or Redis server.
"""
import hashlib
import os
import pwd
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time

import dns.dnssec
import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.query
import dns.rcode
import dns.rdatatype
import dns.rrset
from cryptography.hazmat.primitives.asymmetric import ec

import dnssec_keys as K
from dnssec_keys import PORT, VPORT, check, until

UP, RES = PORT + 81, PORT + 82
ZONE = dns.name.from_text("e.test.")
DAY = 86400


class Key:
    def __init__(self, flags=257):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.rd = dns.dnssec.make_dnskey(self.key.public_key(), 13, flags)
        self.hash = hashlib.sha256(self.rd.to_wire()).hexdigest()

    def revoked(self):
        k = Key.__new__(Key)
        k.key, k.hash = self.key, self.hash
        k.rd = dns.dnssec.make_dnskey(self.key.public_key(), 13, 257 | 0x80)
        return k


def rr(name, t, *rdata, ttl=300):
    return dns.rrset.from_text(name, ttl, 1, t, *rdata)


class Stub:
    def __init__(self):
        self.zsk = Key(256)
        self.keys, self.signers = [], []
        self.asked, self.down, self.ttl = [], False, 300
        self.s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.s.bind(("127.0.0.1", UP))
        self.t = socket.create_server(("127.0.0.1", UP))
        threading.Thread(target=self.udp, daemon=True).start()
        threading.Thread(target=self.tcp, daemon=True).start()

    def publish(self, *keys, by=None):
        self.keys = list(keys)
        self.signers = list(by or keys)

    def signed(self, x, *keys):
        now = int(time.time())
        out = dns.rrset.RRset(x.name, 1, 46, x.rdtype)
        for k in keys:
            out.add(dns.dnssec.sign(x, k.key, ZONE, k.rd, inception=now - 3600, expiration=now + 20 * DAY), x.ttl)
        return [x, out]

    def udp(self):
        while True:
            data, peer = self.s.recvfrom(4096)
            if not self.down:
                self.s.sendto(self.answer(data), peer)

    def tcp(self):
        while True:
            c, _ = self.t.accept()
            try:
                n = int.from_bytes(c.recv(2), "big")
                if n and not self.down:
                    w = self.answer(c.recv(n))
                    c.sendall(len(w).to_bytes(2, "big") + w)
            except OSError:
                pass
            c.close()

    def answer(self, data):
        q = dns.message.from_wire(data)
        r = dns.message.make_response(q)
        name, t = q.question[0].name.canonicalize(), q.question[0].rdtype
        text, label = name.to_text(), name.labels[0].decode()
        self.asked.append(label)
        if t == dns.rdatatype.DNSKEY and name == ZONE:
            s = dns.rrset.from_rdata_list(ZONE, self.ttl, [k.rd for k in self.keys] + [self.zsk.rd])
            r.answer = self.signed(s, *self.signers)
            return r.to_wire(max_size=65535)

        def add(x, sign=True):
            r.answer += self.signed(x, self.zsk) if sign and x.name.is_subdomain(ZONE) else [x]
        if label.startswith("gone") or (t == dns.rdatatype.AAAA and name.is_subdomain(ZONE)):
            r.set_rcode(3 if label.startswith("gone") else 0)
            soa = rr("e.test.", "SOA", "n. h. 1 2 3 4 300")
            deny = rr("goa.e.test.", "NSEC", "gp.e.test. A") if label.startswith("gone") else rr(text, "NSEC", "\\000.%s A" % text)
            r.authority += self.signed(soa, self.zsk) + self.signed(deny, self.zsk)
            if label.startswith("gone"):
                r.authority += self.signed(rr("e.test.", "NSEC", "a.e.test. SOA NS"), self.zsk)
        elif t == dns.rdatatype.AAAA:
            pass
        elif label == "toother":
            add(rr(text, "CNAME", "www.o.test."))
        elif label == "tosigned":
            add(rr(text, "CNAME", "www.e.test."))
        elif label == "nowhere":
            add(rr(text, "CNAME", "lost.e.test."))
        elif label == "lost":
            r.set_rcode(2)
        elif label == "many":
            add(rr(text, "A", *["10.0.0.%d" % i for i in range(1, 120)]))
        else:
            add(rr(text, "A", "192.0.2.1", ttl=2 if label == "short" else 300))
            if label == "beside":
                r.answer.append(dns.rrset.from_rdata(ZONE, 300, Key(256).rd))
        return r.to_wire(max_size=65535)


stub = None
exe = ""


class Resolver:
    def __init__(self, log, anchors, *args, file=None, **env):
        self.log = log
        e = dict(os.environ, DNSSEC_TRUST_ANCHORS=anchors, ASAN_OPTIONS="detect_leaks=0", LISTEN_PORT=str(RES), **env)
        if file:
            e["DNSSEC_ANCHOR_FILE"] = file
        self.env, self.n = e, 0
        self.p = subprocess.Popen([exe, "--upstream", "127.0.0.1:%d" % UP, "--no-mdns", *(args or ["--no-valkey"])],
                                  env=e, stdout=open(log, "wb"), stderr=subprocess.STDOUT)
        K.running.append(self.p)
        until(self.up, 15)

    def up(self):
        try:
            return self.ask("up.o.test", wait=1)
        except (OSError, dns.exception.DNSException):
            return None

    def ask(self, name, t="A", do=True, ad=False, cd=False, tcp=False, wait=8):
        q = dns.message.make_query(name, t, use_edns=0 if do else False, want_dnssec=do)
        q.flags = dns.flags.RD | (dns.flags.AD if ad else 0) | (dns.flags.CD if cd else 0)
        return (dns.query.tcp if tcp else dns.query.udp)(q, "127.0.0.1", port=RES, timeout=wait)

    def ad(self, name, *a, **k):
        r = self.ask(name, *a, **k)
        return dns.rcode.to_text(r.rcode()), bool(r.flags & dns.flags.AD)

    def fresh(self):
        """A name that is in no cache: are records of the zone accepted now?"""
        self.n += 1
        return self.ad("f%d-%d.e.test" % (self.p.pid, self.n))

    def text(self):
        with open(self.log, errors="replace") as f:
            return f.read()

    def stop(self):
        self.p.terminate()
        self.p.wait()
        t = self.text()
        check("Sanitizer" not in t and "runtime error" not in t, "no sanitizer report", t[-1500:])


def ad_flag(d, k1):
    print("  -- the AD flag")
    stub.publish(k1)
    zone = "e.test=" + k1.hash
    r = Resolver(d + "/ad", zone, DNS64_PREFIX="64:ff9b::/96", DNS64_ENABLED="1")
    yes, no = ("NOERROR", True), ("NOERROR", False)
    for what, got, want in (
            ("a validated answer, DO set", lambda: r.ad("www.e.test"), yes),
            ("  from the cache", lambda: r.ad("www.e.test"), yes),
            ("  AD set in the query", lambda: r.ad("www.e.test", do=False, ad=True), yes),
            ("  neither: no AD", lambda: r.ad("www.e.test", do=False), no),
            ("an unsigned zone", lambda: r.ad("www.o.test"), no),
            ("a name that does not exist", lambda: r.ad("gone.e.test"), ("NXDOMAIN", True)),
            ("  another in the same gap, from the cached proof", lambda: r.ad("gone2.e.test"), ("NXDOMAIN", True)),
            ("no such type", lambda: r.ad("www.e.test", "AAAA"), yes),
            ("a CNAME to a signed name", lambda: r.ad("tosigned.e.test"), yes),
            ("a CNAME to an unsigned name", lambda: r.ad("toother.e.test"), no),
            ("a CNAME whose target cannot be had", lambda: r.ad("nowhere.e.test"), no),
            ("too long for UDP", lambda: r.ad("many.e.test"), no),
            ("  and over TCP", lambda: r.ad("many.e.test", tcp=True), yes)):
        g = got()
        check(g == want, what + ": %s" % ("AD" if want[1] else "no AD"), g)
    m = r.ask("www.e.test", cd=True)
    check(m.flags & dns.flags.CD and not r.ask("www.e.test").flags & dns.flags.CD, "CD is copied from the query")
    g = r.ad("short.e.test")
    check(g == yes, "a record for 2 seconds", g)
    time.sleep(3)
    stub.down = True
    g = r.ad("short.e.test")
    check(g == no, "  after its end, while the upstream is down: no AD", g)
    stub.down = False
    r.stop()
    r = Resolver(d + "/ad2", k1.hash + "," + stub.zsk.hash)
    check(r.ad("www.e.test") == yes, "an anchor without a zone: AD", r.ad("www.e.test"))
    check(r.ad("beside.e.test") == no, "  not with a DNSKEY beside it that nobody signed", r.ad("beside.e.test"))
    r.stop()
    r = Resolver(d + "/ad3", "")
    check(r.ad("www.e.test") == no, "no anchor: no AD")
    r.stop()

    print("  -- AD after a restart, from Valkey")
    v = K.Valkey()
    try:
        policy(d, v, zone)
        va = ("--valkey", "127.0.0.1:%d" % VPORT)
        r = Resolver(d + "/v1", zone, *va)
        for n in ("www.e.test", "www.o.test", "gone.e.test"):
            r.ask(n)
        until(lambda: v("GET", "dnscache:gone.e.test:A"), 5)
        r.stop()

        def again(anchors, log):
            r = Resolver(d + "/" + log, anchors, *va)
            stub.asked.clear()
            got = [r.ad(n) for n in ("www.e.test", "www.o.test", "gone.e.test")]
            asked = sum(x != "e" for x in stub.asked)
            r.stop()
            return got, asked
        g = again(zone, "v2")
        check(g == ([yes, no, ("NXDOMAIN", True)], 0), "kept, without a query", g)
        g = again(zone + ",o.test=" + "ab" * 32, "v3")
        check(g[1] >= 3 and g[0][1][0] == "SERVFAIL", "with other anchors, nothing stored is believed", g)
        g = again("", "v4")
        check(g[0][0] == no, "without anchors: no AD", g)
        x = v("GET", "dnscache:www.e.test:A")
        v("SET", "dnscache:www.e.test:A", x[:x.rindex("|") + 1], "EX", "200")
        g = again(zone, "v5")
        check(g[0][0] == yes and g[1] >= 1, "a record of an older release is looked up again", (x, g))
    finally:
        v.proc.kill()
        shutil.rmtree(v.dir, ignore_errors=True)


def policy(d, v, zone):
    """What the response policy has changed is not what was validated."""
    tool = os.path.join(os.path.dirname(exe), "tools", "policy-test")
    env = dict(os.environ, DNS_VALKEY_HOST="127.0.0.1", DNS_VALKEY_PORT=str(VPORT))
    text = "policy all\n  identify any\n  filter name=many.e.test remove=10.0.0.5/32\n  nodata name=hidden.e.test\n  allow\n"
    o = subprocess.run([tool, "put", "-"], input=text, capture_output=True, text=True, env=env)
    subprocess.run([tool, "activate", o.stdout.split()[-1]], check=True, capture_output=True, env=env)
    v("SET", "config:policy_enabled", "1")
    r = Resolver(d + "/p", zone, "--valkey", "127.0.0.1:%d" % VPORT)
    m = r.ask("many.e.test", tcp=True)
    n = sum(len(s) for s in m.answer if s.rdtype == 1)
    check(n == 118 and not m.flags & dns.flags.AD, "an address removed by the policy: no AD", (n, m.flags))
    check(r.ad("hidden.e.test") == ("NOERROR", False), "a name hidden by it: no AD", r.ad("hidden.e.test"))
    check(r.ad("www.e.test") == ("NOERROR", True), "other names: AD")
    r.stop()
    v("FLUSHALL")


def learn(d, k1):
    print("  -- RFC 5011: a new KSK")
    path = d + "/state/anchors"
    os.mkdir(d + "/state")
    os.chmod(d, 0o755)
    if os.getuid() == 0:  # resolverd drops its privileges
        os.chown(d + "/state", pwd.getpwnam("nobody").pw_uid, -1)
    k2, k3 = Key(), Key()
    zone = "e.test=" + k1.hash

    def state():
        try:
            with open(path) as f:
                return {x.split()[1]: x.split()[2] for x in f if x.startswith("e.test ")}
        except FileNotFoundError:
            return None

    def older(days):
        """As if all in the file had happened earlier."""
        with open(path) as f:
            lines = [x.split() for x in f if not x.startswith("#")]
        with open(path, "w") as f:
            f.write("".join("%s %s %s %d\n" % (z, h, s, int(t) - days * DAY) for z, h, s, t in lines))
    count = [0]

    def run(anchors=zone, file=path):
        count[0] += 1
        return Resolver("%s/l%d" % (d, count[0]), anchors, file=file)
    stub.publish(k1)
    r = run()
    check(until(lambda: state() is not None, 5) and state() == {}, "the file is made at the start", (state(), r.text()))
    check(stat.S_IMODE(os.stat(path).st_mode) == 0o600, "  for its owner only")
    check(r.fresh() == ("NOERROR", True), "the configured KSK works")
    r.stop()
    stub.publish(k1, k2, by=[k1])
    r = run()
    check(until(lambda: state() == {k2.hash: "pending"}, 5), "a second KSK waits", state())
    r.stop()
    stub.publish(k2)
    r = run()
    check(r.fresh()[0] == "SERVFAIL", "  and is not trusted alone before that", r.fresh())
    check(state() == {k2.hash: "pending"}, "  a set without a trusted signature changes nothing", state())
    r.stop()
    older(29)
    stub.publish(k1, k2, by=[k1])
    r = run()
    r.fresh()
    time.sleep(1)
    check(state() == {k2.hash: "pending"}, "after 29 days it still waits", state())
    r.stop()
    older(2)
    r = run()
    check(until(lambda: state() == {k2.hash: "valid"}, 5), "after 31 days it is trusted", state())
    check("Add it to DNSSEC_TRUST_ANCHORS: e.test=" + k2.hash in r.text(), "  the log has the anchor to add", r.text()[-500:])
    r.stop()
    stub.publish(k2)
    r = run()
    check(r.fresh() == ("NOERROR", True), "the old KSK is gone: the learned one works", r.fresh())
    o = subprocess.run([exe, "--upstream", "127.0.0.1:%d" % UP, "--no-mdns", "--no-valkey", "cli.e.test"], env=r.env,
                       capture_output=True, text=True)
    check("DNSSEC: SECURE" in o.stdout, "  on the command line too", o.stdout[:300] + o.stderr[-300:])
    r.stop()
    r = run(file=None)
    check(r.fresh()[0] == "SERVFAIL", "  and not without the file", r.fresh())
    r.stop()

    print("  -- a KSK that goes before it is trusted")
    stub.publish(k2, k3, by=[k2])
    r = run()
    check(until(lambda: state() == {k2.hash: "valid", k3.hash: "pending"}, 5), "the next one waits", state())
    r.stop()
    stub.publish(k2)
    r = run()
    check(until(lambda: state() == {k2.hash: "valid"}, 5), "it is forgotten, and would start again", state())
    r.stop()

    print("  -- a revoked KSK")
    fake = k1.revoked()
    stub.publish(k2, fake, by=[k2])
    r = run()
    r.fresh()
    time.sleep(1)
    check(state() == {k2.hash: "valid"}, "the REVOKE bit without the key's own signature: nothing", state())
    r.stop()
    stub.publish(k2, fake)
    r = run()
    check(until(lambda: state() == {k2.hash: "valid", k1.hash: "revoked"}, 5), "signed by itself: revoked", state())
    check(r.fresh() == ("NOERROR", True), "  the other KSK goes on")
    r.stop()
    stub.publish(k1)
    r = run()
    check(r.fresh()[0] == "SERVFAIL", "  an old set signed by it is refused, also if it is configured", r.fresh())
    r.stop()
    stub.publish(k2, k1, by=[k2])
    r = run()
    r.fresh()
    time.sleep(1)
    check(state() == {k2.hash: "valid", k1.hash: "revoked"}, "  and it cannot be learned again", state())
    r.stop()

    print("  -- the file")
    r = run(anchors="o.test=" + k1.hash)
    check(until(lambda: state() == {}, 5), "a zone that is not configured any more is dropped", state())
    r.stop()
    stub.publish(k1, k2, by=[k1])
    for what, text in (("no hash", "e.test nonsense valid 1\n"), ("an unknown state", "e.test %s good 1\n" % k2.hash),
                       ("more in the line", "e.test %s valid 1 x\n" % k2.hash), ("cut off", "e.test %s val" % k2.hash)):
        with open(path, "w") as f:
            f.write(text)
        r = run()
        with open(path) as f:
            same = f.read() == text
        check(r.fresh() == ("NOERROR", True) and same and "cannot be read" in r.text(),
              "%s: reported, not changed, and the configured KSK works" % what, r.text()[-400:])
        r.stop()
    r = run(file=d + "/nowhere/anchors")
    check(r.fresh() == ("NOERROR", True) and "cannot write" in r.text(), "no such directory: reported", r.text()[-400:])
    r.stop()


def main():
    global stub, exe
    exe = os.path.join(os.path.abspath(sys.argv[1]), "resolverd_debug")
    d = tempfile.mkdtemp(prefix="resad")
    stub, k1 = Stub(), Key()
    try:
        ad_flag(d, k1)
        learn(d, k1)
    finally:
        for p in K.running:
            if p.poll() is None:
                p.kill()
        shutil.rmtree(d, ignore_errors=True)
    print("  OK" if not K.fails else "  %d FAILED" % K.fails)
    sys.exit(1 if K.fails else 0)


if __name__ == "__main__":
    main()
