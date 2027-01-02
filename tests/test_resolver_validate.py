#!/usr/bin/env python3
"""resolverd: the time in signatures, and denials that do not deny what was asked
(CLAUDE-resolver-validate.md; make check-resolver-validate).

  test_resolver_validate.py DIR     DIR holds resolverd_debug and tests/validate_denial

Two parts: a stub upstream that signs, and every denial of zones signed by BIND 9, replayed for
every other question.
"""
import glob
import hashlib
import os
import random
import shutil
import socket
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
import dns.rdata
import dns.rdatatype
import dns.rrset
from cryptography.hazmat.primitives.asymmetric import ec

import dnssec_keys as K
from dnssec_keys import PORT, check, until

UP, RES, BIND = PORT + 51, PORT + 52, PORT + 53
HOUR = 3600


class Stub:
    """Signs what a test puts in `self.answer(qname, qtype)`: (rcode, answer, authority), where
    each RRset comes with the time its signature is valid from and to, or None for unsigned."""

    def __init__(self):
        self.zone = dns.name.from_text("e.test.")
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.dnskey = dns.dnssec.make_dnskey(self.key.public_key(), 13, 256)
        self.anchor = hashlib.sha256(self.dnskey.to_wire()).hexdigest()
        self.asked, self.answer = [], None
        self.s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.s.bind(("127.0.0.1", UP))
        threading.Thread(target=self.run, daemon=True).start()

    def signed(self, rr, when):
        if not when:
            return [rr]
        now = int(time.time())
        s = dns.dnssec.sign(rr, self.key, self.zone, self.dnskey, inception=now + when[0], expiration=now + when[1])
        return [rr, dns.rrset.from_rdata(rr.name, rr.ttl, s)]

    def run(self):
        while True:
            data, peer = self.s.recvfrom(4096)
            q = dns.message.from_wire(data)
            r = dns.message.make_response(q)
            name, t = q.question[0].name.to_text().lower(), q.question[0].rdtype
            self.asked.append(name)
            if t == dns.rdatatype.DNSKEY:
                rcode, an, ns = 0, [(dns.rrset.from_rdata(self.zone, 60, self.dnskey), (-HOUR, HOUR))], []
            else:
                rcode, an, ns = self.answer(name, t)
            r.set_rcode(rcode)
            for section, x in ((r.answer, an), (r.authority, ns)):
                for rr, when in x:
                    section.extend(self.signed(rr, when))
            self.s.sendto(r.to_wire(), peer)


def rr(name, t, *rdata, ttl=300):
    return dns.rrset.from_text(name, ttl, 1, t, *rdata)


def times(exe, log):
    print("  -- the time in a signature")
    stub = Stub()
    ok, old, early = (-HOUR, HOUR), (-2 * HOUR, -HOUR), (HOUR, 2 * HOUR)
    when = {"ok": ok, "old": old, "early": early, "skew": (-HOUR, -60), "short": (-HOUR, 20), "pre": ok}
    soa = rr("e.test.", "SOA", "n. h. 1 2 3 4 300")

    def answer(name, t):
        label = name.split(".")[0]
        if label == "chain":  # a forged CNAME before a true denial
            return 3, [(rr(name, "CNAME", "gone.e.test."), None)], [(soa, ok), (rr("e.test.", "NSEC", "z.e.test. SOA NS"), ok)]
        if label.startswith("no-"):
            w = when[label[3:]]
            return 3, [], [(soa, ok), (rr("e.test.", "NSEC", "z.e.test. SOA NS"), w)]
        if label == "zz":
            return 3, [], [(soa, ok), (rr("e.test.", "NSEC", "z.e.test. SOA NS"), ok)]
        return 0, [(rr(name, "A", "192.0.2.1"), when[label])], []
    stub.answer = answer
    env = dict(os.environ, DNSSEC_TRUST_ANCHORS=stub.anchor, ASAN_OPTIONS="detect_leaks=0", LISTEN_PORT=str(RES))
    p = subprocess.Popen([exe, "--upstream", "127.0.0.1:%d" % UP, "--no-mdns", "--no-valkey"], env=env,
                         stdout=open(log, "wb"), stderr=subprocess.STDOUT)
    K.running.append(p)

    def ask(label, do=True):
        r = dns.query.udp(dns.message.make_query(label + ".e.test.", "A", use_edns=0, want_dnssec=do),
                          "127.0.0.1", port=RES, timeout=5)
        ede = [int(o.code) for o in r.options if o.otype == 15]
        ttl = min([s.ttl for s in r.answer], default=None)
        return dns.rcode.to_text(r.rcode()), ede, ttl

    def up():
        try:
            return ask("ok")
        except (OSError, dns.exception.DNSException):
            return None
    until(up, 15)
    is_ = [("ok", "NOERROR", []), ("skew", "NOERROR", []), ("old", "SERVFAIL", [7]), ("early", "SERVFAIL", [8]),
           ("no-old", "SERVFAIL", [7]), ("no-early", "SERVFAIL", [8])]

    def table(rows):
        for label, rcode, ede in rows:
            got = ask(label)
            check(got[:2] == (rcode, ede), "%s: %s %s" % (label, rcode, ede or ""), got)
    table(is_)
    with open(log, errors="replace") as f:
        t = f.read()
    check("signature EXPIRED for old.e.test" in t, "the log says why", t[-500:])
    got = ask("short")
    check(got[2] is not None and got[2] <= 20, "kept no longer than the signature", got)
    good = answer
    got = subprocess.run([exe, "--upstream", "127.0.0.1:%d" % UP, "--no-mdns", "--no-valkey", "chain.e.test"], env=env,
                         capture_output=True, text=True).stdout
    check("DNSSEC: SECURE" not in got, "a CNAME without a signature before a denial: not SECURE", got[:300])

    print("  -- the early refresh of a cached record")
    pre = {"ttl": 4}

    def prefetched(name, t):
        return 0, [(rr(name, "A", pre.get("addr", "192.0.2.1"), ttl=pre["ttl"]), pre.get("when", ok))], []
    stub.answer = prefetched

    def addr():
        r = dns.query.udp(dns.message.make_query("pre.e.test.", "A"), "127.0.0.1", port=RES, timeout=5)
        return [x.address for s in r.answer for x in s]
    addr()
    pre.update(addr="192.0.2.66", when=old, ttl=300)
    k = stub.asked.count("pre.e.test.")
    seen = set()
    end = time.time() + 6
    while time.time() < end:
        seen.update(addr())
        time.sleep(0.2)
    check(stub.asked.count("pre.e.test.") > k, "it was asked again")
    check("192.0.2.66" not in seen, "an expired record does not get into the cache that way", seen)

    print("  -- denials, whose gap is in the cache afterwards")
    stub.answer = good
    table([("zz", "SERVFAIL", [12]), ("no-ok", "NXDOMAIN", []), ("other", "NXDOMAIN", [])])
    p.terminate()
    p.wait()
    check("Sanitizer" not in t and "runtime error" not in t, "no sanitizer report")


ZONE = """$TTL 300
$ORIGIN w.test.
@ SOA ns h 1 3600 900 604800 300
@ NS ns
@ MX 10 mx
ns A 127.0.0.1
mx A 192.0.2.1
a A 192.0.2.1
b TXT "b"
c CNAME a
g A 192.0.2.1
*.g A 192.0.2.2
h.g A 192.0.2.3
i.j.k A 192.0.2.4
*.j.k MX 5 mx
d DNAME a
s NS ns.s
s DS 4660 13 2 %s
ns.s A 127.0.0.1
u NS ns.u
ns.u A 127.0.0.1
*.v CNAME a
x.y.v A 192.0.2.5
z A 192.0.2.1
""" % ("ab" * 32)
NAMES = ("@ a b c d g s u z aa bb mx k j.k i.j.k l.j.k l.k x.i.j.k h.g q.g p.q.g x.h.g x.a x.d x.y.d x.s ns.s x.u ns.u v y.v x.y.v "
         "w.v w.w.v w.y.v 0 zz ya x.b x.c *.g *.j.k *.v *.k k.k gg *").split()
TYPES = "A TXT MX CNAME DS NS SOA DNAME".split()


def denials(d, tool, mode):
    """Every denial of a real zone, and every other question it is replayed for."""
    print("  -- zones signed by BIND: " + mode)
    b = d + "/" + mode
    os.mkdir(b)
    tools = {x: shutil.which(x) or shutil.which("/usr/sbin/" + x) for x in ("named", "dnssec-signzone", "dnssec-keygen")}
    if not all(tools.values()):
        print("  SKIP  BIND 9 is not installed")
        check(os.environ.get("CHECK_STRICT") != "1", "BIND 9 is there")
        return
    with open(b + "/db", "w") as f:
        f.write(ZONE)
    for a in ([], ["-f", "KSK"]):
        subprocess.run([tools["dnssec-keygen"], "-q", "-a", "13", *a, "w.test"], cwd=b, check=True, capture_output=True)
    keys, anchors, dnskeys = glob.glob(b + "/*.key"), [], []
    with open(b + "/db", "a") as f:
        f.write("".join("$INCLUDE %s\n" % x for x in keys))
    for x in keys:
        with open(x) as f:
            text = [y for y in f if not y.startswith(";")][0].split("DNSKEY", 1)[1]
        rd = dns.rdata.from_text("IN", "DNSKEY", text)
        dnskeys.append(rd)
        anchors.append(hashlib.sha256(rd.to_wire()).hexdigest())
    opt = {"nsec": [], "nsec3": ["-3", "abcd", "-H", "2"], "opt-out": ["-3", "-", "-H", "0", "-A"]}[mode]
    subprocess.run([tools["dnssec-signzone"], "-o", "w.test", *opt, "db"], cwd=b, check=True, capture_output=True)
    with open(b + "/conf", "w") as f:
        f.write('options { directory "%s"; listen-on port %d { 127.0.0.1; }; listen-on-v6 { none; }; recursion no;'
                ' pid-file none; session-keyfile none; minimal-responses yes; };\ncontrols { };\n'
                'zone "w.test" { type primary; file "db.signed"; };\n' % (b, BIND))
    named = shutil.copy(tools["named"], b)  # Debian's AppArmor profile goes by path
    p = subprocess.Popen([named, "-g", "-c", b + "/conf"], stdout=open(b + "/log", "wb"), stderr=subprocess.STDOUT)
    K.running.append(p)

    def ask(name, t):
        q = dns.message.make_query(name, t, want_dnssec=True)
        try:
            return dns.query.tcp(q, "127.0.0.1", port=BIND, timeout=2)
        except (OSError, dns.exception.DNSException):
            return None
    check(until(lambda: ask("a.w.test.", "A"), 10), "named answers")
    dk = dns.rrset.from_rdata_list(dns.name.from_text("w.test."), 300, dnskeys)
    truth, packets = {}, []
    for n in NAMES:
        name = "w.test." if n == "@" else n + ".w.test."
        for t in TYPES:
            r = ask(name, t)
            denied = not r.answer and any(s.rdtype == dns.rdatatype.SOA for s in r.authority)
            truth[name, t] = dns.rcode.to_text(r.rcode()) if denied else None
            if denied:
                packets.append((name, t, r))
    p.kill()
    p.wait()

    def line(name, t, r, nx, extra=()):
        """r as the answer to another question, with either rcode and with the records of others."""
        m = dns.message.make_response(dns.message.make_query(name, t))
        m.set_rcode(3 if nx else 0)
        have = []
        for x in (r, *extra):
            for s in x.authority:
                if (s.name, s.rdtype, s.covers) not in have:
                    have.append((s.name, s.rdtype, s.covers))
                    m.authority.append(s)
        m.additional.append(dk)
        return "%s %d %s\n" % (name, dns.rdatatype.from_text(t), m.to_wire(max_size=65535).hex())

    def run(lines):
        o = subprocess.run([tool, *anchors], input="".join(lines), capture_output=True, text=True,
                           env=dict(os.environ, ASAN_OPTIONS="detect_leaks=0"))
        if o.returncode or o.stderr:
            check(False, "validate_denial", o.stderr[-1500:])
        return o.stdout.split()
    got = run(line(n, t, r, truth[n, t] == "NXDOMAIN") for n, t, r in packets)
    good = ("secure", "insecure") if mode == "opt-out" else ("secure",)
    bad = [(n, t, truth[n, t], g) for (n, t, r), g in zip(packets, got)
           if g not in (good if not (t == "DS" and n == "w.test.") else ("insecure",))]
    check(len(packets) > 150 and len(got) == len(packets) and not bad,
          "%d true denials are all accepted" % len(packets), bad[:8])
    print("        secure: %d" % got.count("secure"))

    # Each distinct denial, for each question, with both rcodes; then mixtures.
    distinct = list({tuple(sorted(s.to_text() for s in r.authority)): r for _, _, r in packets}.values())
    rnd = random.Random(5)
    cases = [(n, t, r, nx, ()) for n, t in truth for r in distinct for nx in (0, 1)]
    cases += [(*rnd.choice(list(truth)), rnd.choice(distinct), rnd.randrange(2), rnd.sample(distinct, 2))
              for _ in range(6000)]
    got = run(line(*c) for c in cases)
    bad = []
    for (n, t, r, nx, more), g in zip(cases, got):
        if g == "bogus" or truth[n, t] == ("NXDOMAIN" if nx else "NOERROR"):
            continue
        if g == "insecure" and (mode == "opt-out" or (t == "DS" and n == "w.test.")):
            continue
        bad.append((n, t, truth[n, t], "said NXDOMAIN" if nx else "said no data", g,
                    sorted({s.name.to_text() for x in (r, *more) for s in x.authority})))
    check(len(got) == len(cases) and not bad, "%d false ones are not" % len(cases), (len(bad), bad[:6]))


def main():
    d = os.path.abspath(sys.argv[1])
    tmp = tempfile.mkdtemp(prefix="resval")
    os.chmod(tmp, 0o755)
    try:
        times(os.path.join(d, "resolverd_debug"), tmp + "/log")
        for mode in ("nsec", "nsec3", "opt-out"):
            denials(tmp, os.path.join(d, "tests/validate_denial"), mode)
    finally:
        for p in K.running:
            if p.poll() is None:
                p.kill()
        shutil.rmtree(tmp, ignore_errors=True)
    print("  OK" if not K.fails else "  %d FAILED" % K.fails)
    sys.exit(1 if K.fails else 0)


if __name__ == "__main__":
    main()
