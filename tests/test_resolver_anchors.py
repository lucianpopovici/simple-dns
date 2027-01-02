#!/usr/bin/env python3
"""resolverd with "<zone>=<hash>" trust anchors: what is not signed does not pass, except in child
zones that are proven to be unsigned (CLAUDE-resolver-anchors.md; make check-resolver-anchors).

  test_resolver_anchors.py DIR     DIR holds resolverd_debug

BIND 9 serves a tree of zones, a relay in front of it lies in several ways, and each question is
asked of a new resolverd. Also `resolverd --flush` (needs a Valkey or Redis server).
"""
import glob
import hashlib
import os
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
import dns.rdata
import dns.rdatatype
import dns.rrset
from cryptography.hazmat.primitives.asymmetric import ec

import dnssec_keys as K
from dnssec_keys import PORT, VPORT, check, until

BIND, UP, RES = PORT + 61, PORT + 62, PORT + 63
HEAD = "$TTL 300\n$ORIGIN %s.\n@ SOA ns h 1 3600 900 604800 300\n@ NS ns\nns A 127.0.0.1\nwww A 192.0.2.1\nwww TXT \"t\"\n"
TOP = """al CNAME www
toun CNAME www.un
togone CNAME gone
*.g A 192.0.2.2
h.g A 192.0.2.3
deep.er A 192.0.2.4
d DNAME ec
big TXT %s
many A 192.0.2.10
""" % " ".join('"%s"' % ("x" * 250) for _ in range(5)) + "".join("many A 192.0.2.%d\n" % i for i in range(11, 71))
# zone: algorithm of its keys, or None; its parent has a DS if it is signed
ZONES = {"t.test": ("13", TOP), "ec.t.test": ("13", ""), "sub.ec.t.test": ("15", ""), "un.t.test": (None, "al CNAME www.t.test.\n"),
         "deep.un.t.test": (None, ""), "rsa.t.test": ("8", ""), "x.y.t.test": ("13", ""), "nods.t.test": ("13", ""),
         "other.test": (None, "tot CNAME www.t.test.\n")}


class Relay:
    def __init__(self):
        self.lie, self.asked = None, 0
        self.s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.s.bind(("127.0.0.1", UP))
        self.t = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.dnskey = dns.dnssec.make_dnskey(self.key.public_key(), 13, 257)
        threading.Thread(target=self.run, daemon=True).start()

    def run(self):
        while True:
            data, peer = self.s.recvfrom(4096)
            q = dns.message.from_wire(data)
            self.asked += 1
            try:
                r = true_answer(q.question[0].name, q.question[0].rdtype)
                m = dns.message.make_response(q)
                m.set_rcode(r.rcode())
                m.answer, m.authority = list(r.answer), list(r.authority)
                if self.lie:
                    self.lie(self, m)
                self.s.sendto(m.to_wire(max_size=65535), peer)
            except Exception as e:  # noqa: BLE001 - a lie not told must not count as refused
                check(False, "the relay", repr(e))

    def sign(self, rr, zone):
        return dns.rrset.from_rdata(rr.name, rr.ttl, dns.dnssec.sign(
            rr, self.key, zone, self.dnskey, inception=int(time.time()) - 99, expiration=int(time.time()) + 9999))


def true_answer(name, t):
    return dns.query.tcp(dns.message.make_query(name, t, want_dnssec=True), "127.0.0.1", port=BIND, timeout=3)


SIGS = (dns.rdatatype.RRSIG, dns.rdatatype.NSEC, dns.rdatatype.NSEC3)


def forge(m):
    """Other addresses, or an address where there is none."""
    name, t = m.question[0].name, m.question[0].rdtype
    if t == dns.rdatatype.A:
        m.set_rcode(0)
        m.answer, m.authority = [dns.rrset.from_text(name, 300, 1, "A", "192.0.2.66")], []


def strip(relay, m):
    forge(m)
    for s in (m.answer, m.authority):
        s[:] = [x for x in s if x.rdtype not in SIGS and x.rdtype != dns.rdatatype.DS]


def deny(relay, m):
    """There is nothing, and no proof."""
    if m.question[0].rdtype == dns.rdatatype.A:
        m.set_rcode(3)
        m.answer = []
        m.authority = [dns.rrset.from_text("t.test.", 300, 1, "SOA", "ns.t.test. h.t.test. 1 2 3 4 300")]


def own_key(relay, m):
    """The data and the DNSKEYs signed with another key."""
    forge(m)
    name, t = m.question[0].name, m.question[0].rdtype
    if t == dns.rdatatype.DNSKEY:
        m.answer = [dns.rrset.from_rdata(name, 300, relay.dnskey)]
    if m.answer and t != dns.rdatatype.DS:
        zone = name if t == dns.rdatatype.DNSKEY else true_zone(name)
        m.answer = [y for x in m.answer if x.rdtype not in SIGS for y in (x, relay.sign(x, zone))]


def true_zone(name):
    name = name.canonicalize()  # resolverd mixes the case
    while name.to_text(omit_final_dot=True) not in ZONES:
        name = name.parent()
    return name


def other_denial(relay, m):
    """Every DS is denied with the true proof for the unsigned un.t.test."""
    if m.question[0].rdtype == dns.rdatatype.DS:
        r = true_answer("un.t.test.", "DS")
        m.set_rcode(0)
        m.answer, m.authority = [], list(r.authority)
    else:
        strip(relay, m)


def child_denial(relay, m):
    """A DS is denied by the child itself: its NSEC has no DS."""
    name = m.question[0].name
    if m.question[0].rdtype == dns.rdatatype.DS and name.canonicalize().to_text(omit_final_dot=True) in ZONES:
        r = true_answer(name, "LOC")
        m.set_rcode(0)
        m.answer, m.authority = [], list(r.authority)
    elif m.question[0].rdtype == dns.rdatatype.A:
        strip(relay, m)


def other_type(relay, m):
    """A true, signed record, but of another type."""
    if m.question[0].rdtype == dns.rdatatype.A:
        m.answer = list(true_answer(m.question[0].name, "TXT").answer)
        m.set_rcode(0)


def crowd(relay, m):
    """The false record hidden behind many others."""
    forge(m)
    if m.question[0].rdtype == dns.rdatatype.A:
        m.answer = [dns.rrset.from_text("n%d.other.test." % i, 300, 1, "A", "192.0.2.9") for i in range(80)] + m.answer


def other_class(relay, m):
    if m.question[0].rdtype == dns.rdatatype.A:
        m.answer = [dns.rrset.from_text(m.question[0].name, 300, 3, "TXT", '"x"')]


def old_keys(relay, m):
    """The signature of the DNSKEYs is over."""
    if m.question[0].rdtype == dns.rdatatype.DNSKEY:
        m.answer = [x for x in m.answer if x.rdtype not in SIGS]


def wildcard(proof):
    def lie(relay, m):
        """The record of *.g for h.g, which has its own."""
        if m.question[0].rdtype == dns.rdatatype.A:
            r = true_answer("zz.g.t.test.", "A")
            m.answer = []
            for x in r.answer:
                m.answer.append(dns.rrset.from_rdata_list(m.question[0].name, x.ttl, list(x)))
            m.authority = list(r.authority) if proof else []
    return lie


def build(d, nsec3):
    tools = {x: shutil.which(x) or shutil.which("/usr/sbin/" + x) for x in ("named", "dnssec-signzone", "dnssec-keygen", "dnssec-dsfromkey")}
    if not all(tools.values()):
        print("  SKIP  BIND 9 is not installed")
        check(os.environ.get("CHECK_STRICT") != "1", "BIND 9 is there")
        return None, None
    os.mkdir(d)
    hashes, ds, conf = {}, {}, ""

    def parent(z):
        p = z.split(".", 1)[1]
        while p not in ZONES and "." in p:
            p = p.split(".", 1)[1]
        return p
    for z in sorted(ZONES, key=lambda x: -x.count(".")):
        alg, more = ZONES[z]
        text = HEAD % z + more
        for c in ZONES:
            if c != z and parent(c) == z:
                text += "%s. NS ns.%s.\nns.%s. A 127.0.0.1\n" % (c, c, c) + (ds.get(c, "") if c != "nods.t.test" else "")
        path = "%s/%s" % (d, z)
        if alg:
            hashes[z] = {}
            for kind, a in (("ZSK", []), ("KSK", ["-f", "KSK"])):
                bits = ["-b", "2048"] if alg == "8" else []
                k = subprocess.run([tools["dnssec-keygen"], "-q", "-a", alg, *bits, *a, z], cwd=d, check=True,
                                   capture_output=True, text=True).stdout.strip()
                text += "$INCLUDE %s.key\n" % k
                with open("%s/%s.key" % (d, k)) as f:
                    rd = [y for y in f if not y.startswith(";")][0].split("DNSKEY", 1)[1]
                hashes[z][kind] = hashlib.sha256(dns.rdata.from_text("IN", "DNSKEY", rd).to_wire()).hexdigest()
                if kind == "KSK":
                    how = ["-a", "SHA-384"] if z == "sub.ec.t.test" else ["-2"]
                    ds[z] = subprocess.run([tools["dnssec-dsfromkey"], *how, k + ".key"], cwd=d, check=True,
                                           capture_output=True, text=True).stdout
        with open(path, "w") as f:
            f.write(text)
        if alg:
            opt = {"nsec": [], "nsec3": ["-3", "ab", "-H", "1"], "opt-out": ["-3", "-", "-H", "0", "-A"]}[nsec3]
            subprocess.run([tools["dnssec-signzone"], "-o", z, *opt, path], cwd=d, check=True, capture_output=True)
            path += ".signed"
        conf += 'zone "%s" { type primary; file "%s"; };\n' % (z, path)
    with open(d + "/conf", "w") as f:
        f.write('options { directory "%s"; listen-on port %d { 127.0.0.1; }; listen-on-v6 { none; }; recursion no;'
                ' pid-file none; session-keyfile none; minimal-responses yes; };\ncontrols { };\n%s' % (d, BIND, conf))
    named = shutil.copy(tools["named"], d)  # Debian's AppArmor profile goes by path
    p = subprocess.Popen([named, "-g", "-c", d + "/conf"], stdout=open(d + "/log", "wb"), stderr=subprocess.STDOUT)
    K.running.append(p)

    def up():
        try:
            return true_answer("www.t.test.", "A").answer
        except (OSError, dns.exception.DNSException):
            return None
    check(until(up, 10), "named answers")
    return p, hashes


HONEST = [  # name, type, status, text in the answer
    ("www.t.test", "A", "SECURE", "192.0.2.1"), ("t.test", "DNSKEY", "SECURE", ""), ("t.test", "SOA", "SECURE", "ns.t.test"),
    ("al.t.test", "A", "SECURE", "192.0.2.1"), ("zz.g.t.test", "A", "SECURE", "192.0.2.2"), ("h.g.t.test", "A", "SECURE", "192.0.2.3"),
    ("big.t.test", "TXT", "SECURE", "xxx"), ("many.t.test", "A", "SECURE", "192.0.2.70"), ("gone.t.test", "A", "SECURE", "NXDOMAIN"),
    ("www.t.test", "MX", "SECURE", "NODATA"), ("togone.t.test", "A", "SECURE", "NXDOMAIN"), ("er.t.test", "A", "SECURE", "NODATA"),
    ("www.d.t.test", "A", "SECURE", "192.0.2.1"), ("www.ec.t.test", "A", "SECURE", "192.0.2.1"), ("gone.ec.t.test", "A", "SECURE", "NXDOMAIN"),
    ("ec.t.test", "DS", "SECURE", ""), ("www.sub.ec.t.test", "A", "SECURE", "192.0.2.1"), ("www.x.y.t.test", "A", "SECURE", "192.0.2.1"),
    ("www.un.t.test", "A", "INSECURE", "192.0.2.1"), ("gone.un.t.test", "A", "INSECURE", "NXDOMAIN"), ("toun.t.test", "A", "INSECURE", "192.0.2.1"),
    ("al.un.t.test", "A", "INSECURE", "192.0.2.1"), ("www.deep.un.t.test", "A", "INSECURE", "192.0.2.1"), ("un.t.test", "NS", "INSECURE", "ns.un"),
    ("www.rsa.t.test", "A", "INSECURE", "192.0.2.1"), ("gone.rsa.t.test", "A", "INSECURE", "NXDOMAIN"), ("www.nods.t.test", "A", "INSECURE", "192.0.2.1"),
    ("www.other.test", "A", "INSECURE", "192.0.2.1"), ("tot.other.test", "A", "INSECURE", "192.0.2.1"), ("un.t.test", "DS", "SECURE", "NODATA"),
]
SIGNED = ["www.t.test", "gone.t.test", "al.t.test", "er.t.test", "www.ec.t.test", "gone.ec.t.test", "www.sub.ec.t.test", "www.x.y.t.test",
          "www.d.t.test"]
UNSIGNED = ["www.un.t.test", "www.deep.un.t.test", "www.rsa.t.test", "www.nods.t.test", "www.other.test"]


def main():
    d = os.path.abspath(sys.argv[1])
    exe = os.path.join(d, "resolverd_debug")
    tmp = tempfile.mkdtemp(prefix="resanc")
    os.chmod(tmp, 0o755)
    relay = Relay()
    anchor = ""

    def ask(name, t="A"):
        o = subprocess.run([exe, "--upstream", "127.0.0.1:%d" % UP, "--no-mdns", "--no-valkey", name, t],
                           env=dict(os.environ, DNSSEC_TRUST_ANCHORS=anchor, ASAN_OPTIONS="detect_leaks=1"),
                           capture_output=True, text=True)
        out = o.stdout.split("── Cache")[0]
        if "Sanitizer" in o.stderr or "runtime error" in o.stderr:
            check(False, "sanitizer: %s" % name, o.stderr[:1500])
        st = out.split("DNSSEC: ")[1].split()[0] if "DNSSEC: " in out else "failed"
        return st, out + o.stderr
    try:
        for mode in ("nsec", "nsec3", "opt-out"):
            print("  -- zones with %s" % mode)
            p, h = build(tmp + "/" + mode, mode)
            if not p:
                return
            relay.lie = None
            for kind in ("KSK", "ZSK"):
                anchor = "t.test=" + h["t.test"][kind]
                if kind == "ZSK" and mode != "nsec":
                    continue
                bad = []
                for name, t, want, text in HONEST:
                    if kind == "ZSK" and t == "DNSKEY":  # signed with the other key only
                        continue
                    st, out = ask(name, t)
                    # opt-out: no proof that there is no unsigned zone, so names that do not exist are not SECURE
                    loose = mode == "opt-out" and (text in ("NXDOMAIN", "NODATA") or "zz" in name) and st == "INSECURE"
                    if (st != want and not loose) or text not in out:
                        bad.append((name, t, st, out[-400:]))
                check(not bad, "%s anchor: %d true answers" % (kind, len(HONEST)), (len(bad), bad[:3]))
            anchor = "T.Test.=" + h["t.test"]["KSK"]
            lies = [("signatures removed", strip), ("another key", own_key), ("no such name, no proof", deny),
                    ("the DS denied with another proof", other_denial), ("the DS denied by the child", child_denial),
                    ("behind 80 other records", crowd), ("no signature of the DNSKEYs", old_keys)]
            for what, lie in lies:
                relay.lie = lie
                got = {n: ask(n) for n in SIGNED}
                # with opt-out, a name that does not exist can be an unsigned zone
                bad = [(n, x[0], x[1][-300:]) for n, x in got.items()
                       if x[0] != "failed" and not (mode == "opt-out" and n.startswith("gone"))]
                check(not bad, "%s: refused" % what, bad[:3])
            relay.lie = None
            relay.lie = strip
            got = {n: ask(n)[0] for n in UNSIGNED if n != "www.other.test"}
            check(set(got.values()) == {"failed"}, "without the proof that a child is unsigned: refused", got)
            check(ask("www.other.test")[0] == "INSECURE", "a zone without an anchor is as before")
            for what, lie, n in (("a record of another type", other_type, "www.t.test"), ("a record of another class", other_class, "www.t.test"),
                                 ("the wildcard for a name that exists", wildcard(False), "h.g.t.test"),
                                 ("  with the proof for another name", wildcard(True), "h.g.t.test")):
                relay.lie = lie
                got = ask(n)
                check(got[0] == "failed", "%s: refused" % what, got[1][-500:])
                if lie is not other_class:
                    anchor, keep = h["t.test"]["KSK"] + "," + h["t.test"]["ZSK"], anchor
                    got = ask(n)
                    check(got[0] == "failed", "  also with an anchor without a zone", got[1][-500:])
                    anchor = keep
            relay.lie = None
            if mode == "nsec":
                more(exe, relay, h, tmp)
            p.kill()
            p.wait()
        flush(exe)
    finally:
        for p in K.running:
            if p.poll() is None:
                p.kill()
        shutil.rmtree(tmp, ignore_errors=True)
        print("  OK" if not K.fails else "  %d FAILED" % K.fails)
    sys.exit(1 if K.fails else 0)


def more(exe, relay, h, tmp):
    print("  -- a running resolverd")
    env = dict(os.environ, ASAN_OPTIONS="detect_leaks=0", LISTEN_PORT=str(RES),
               DNSSEC_TRUST_ANCHORS="t.test=%s,rsa.t.test=%s,nonsense,x=12" % (h["t.test"]["KSK"], h["rsa.t.test"]["KSK"]))
    p = subprocess.Popen([exe, "--upstream", "127.0.0.1:%d" % UP, "--no-mdns", "--no-valkey"], env=env,
                         stdout=open(tmp + "/res", "wb"), stderr=subprocess.STDOUT)
    K.running.append(p)

    def ask(name):
        r = dns.query.udp(dns.message.make_query(name, "A", use_edns=0), "127.0.0.1", port=RES, timeout=8)
        return r.rcode(), [x.address for s in r.answer if s.rdtype == 1 for x in s], [int(o.code) for o in r.options if o.otype == 15]

    def up():
        try:
            return ask("www.other.test")
        except (OSError, dns.exception.DNSException):
            return None
    until(up, 15)
    for n in ("www.t.test", "www.un.t.test", "www.sub.ec.t.test", "www.rsa.t.test"):
        check(ask(n)[:2] == (0, ["192.0.2.1"]), n, ask(n))
    k = relay.asked
    check(ask("ns.un.t.test")[0] == 0 and ask("ns.sub.ec.t.test")[0] == 0 and relay.asked == k + 2,
          "what is known of the zones is not asked again", relay.asked - k)
    relay.lie = strip
    check(ask("ns.t.test") == (2, [], [10]), "EDE 10 if the signature is missing", ask("ns.t.test"))
    relay.lie = None
    check(ask("ns.t.test")[0] == 0, "and then right again")
    with open(tmp + "/res", errors="replace") as f:
        t = f.read()
    check(t.count("trust anchor NOT used") == 2, "bad anchors are reported", t[:600])
    check("Sanitizer" not in t and "runtime error" not in t, "no sanitizer report", t[-1500:])
    p.terminate()
    p.wait()


def flush(exe):
    print("  -- resolverd --flush")
    v = K.Valkey()
    try:
        for a in range(0, 1000, 100):
            v("MSET", *[x for i in range(a, a + 100) for x in ("dnscache:n%d.test:A" % i, "x")])
        v("SET", "zone:keep", "x")
        o = subprocess.run([exe, "--valkey", "127.0.0.1:%d" % VPORT, "--flush"], capture_output=True, text=True,
                           env=dict(os.environ, ASAN_OPTIONS="detect_leaks=1"))
        check(v("KEYS", "*") == ["zone:keep"], "1000 records, and nothing else", len(v("KEYS", "*")))
        check("Flushed 1000 entries" in o.stdout, "it says how many", o.stdout[-300:] + o.stderr[-300:])
    finally:
        v.proc.kill()
        shutil.rmtree(v.dir, ignore_errors=True)


if __name__ == "__main__":
    main()
