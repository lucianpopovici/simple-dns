#!/usr/bin/env python3
"""DNAME (RFC 6672): redirection in dnsd, the checks of apid and UPDATE, and validation and
caching in resolverd (CLAUDE-dname.md; make check-dname).

  test_dname.py DIR     DIR holds the *_debug binaries

Starts its own Valkey, and a relay between resolverd and dnsd that can change answers.
"""
import hashlib
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.parse

import dns.dnssec
import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.query
import dns.rcode
import dns.rdatatype
import dns.rrset
import dns.zone

import dnssec_keys as K
from dnssec_keys import A, PORT, VPORT, check, until
from h2_probe import H2, make_certs, tls_ctx
from test_write_failure import HTTP, HTTPS, port_open, start, update

RELAY, RES = PORT + 40, PORT + 41
L = "a" * 60
V = "inside._view." + A
RECORDS = {
    "DNAME:old": "300|new." + A, "A:old": "300|192.0.2.9", "A:www.new": "60|192.0.2.1",
    "MX:www.new": "60|10|mx." + A, "A:hidden.old": "300|192.0.2.66", "NS:sub.old": "300|ns.x.test",
    "DNAME:ext": "300|example.net", "DNAME:root": "300|.", "DNAME:long": "300|%s.%s.%s.%s" % (L, L, L, A),
    "CNAME:al": "60|www.old." + A, "DNAME:one": "300|two." + A, "DNAME:two": "300|new." + A,
    "DNAME:loop": "300|loop." + A, "DNAME:grow": "300|x.grow." + A,
    "DNAME:tocut": "300|cut." + A, "NS:cut": "300|ns.cut." + A, "A:ns.cut": "300|192.0.2.5",
    "DNAME:under.cut": "300|new." + A, "CNAME:toalias.new": "60|www.new." + A,
    "A:*.wild": "60|192.0.2.7", "DNAME:towild": "300|wild." + A, "DNAME:raw": "300|\\#|036e657700",
    "A:*": "60|192.0.2.99", "CNAME:back.new": "60|back.old." + A,
}


def n(name):
    return dns.name.from_text(name + "." + A if name else A)


def show(r):
    return ["%s %s %s" % (s.name.relativize(dns.name.from_text(A)), dns.rdatatype.to_text(s.rdtype), d)
            for s in r.answer for d in s if s.rdtype != dns.rdatatype.RRSIG]


class Relay:
    """Passes queries on to dnsd. change(query, answer) can return another answer."""

    def __init__(self):
        self.change, self.asked = None, []
        self.s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.s.bind(("127.0.0.1", RELAY))
        threading.Thread(target=self.run, daemon=True).start()

    def run(self):
        while True:
            data, peer = self.s.recvfrom(4096)
            q = dns.message.from_wire(data)
            self.asked.append("%s %s" % (q.question[0].name, dns.rdatatype.to_text(q.question[0].rdtype)))
            try:
                r = dns.query.udp_with_fallback(q, "127.0.0.1", port=PORT, timeout=3)[0]
                r = (self.change and self.change(q, r)) or r
                self.s.sendto(r.to_wire(max_size=65535), peer)  # compresses CNAME targets
            except (OSError, dns.exception.DNSException) as e:
                print("  relay:", repr(e))


def first(v, d):
    """dnsd does not look for DNAMEs while there is none: the first one has to count."""
    print("  -- the first DNAME")
    time.sleep(2)
    for i in range(1, 4):
        check(not show(d.ask("www.f." + A, "A", do=False)), "no DNAME yet")
        v("SET", "zone:%s:DNAME:f.%s" % (A, A), "60|x.test")
        check(until(lambda: len(show(d.ask("www.f." + A, "A", do=False))) == 2, 3), "the first one works at once")
        v("DEL", "zone:%s:DNAME:f.%s" % (A, A))
        until(lambda: not show(d.ask("www.f." + A, "A", do=False)), 3)
        if i == 2:  # dnsd loses its subscriptions, and a change with them
            v("CLIENT", "KILL", "TYPE", "pubsub")


def serve(v, d, exe, lg):
    def ask(name, rtype="A", do=False):
        return d.ask(str(n(name)), rtype, do=do)

    def is_(name, rtype, want, what, rcode="NOERROR"):
        r = ask(name, rtype)
        check(show(r) == want and dns.rcode.to_text(r.rcode()) == rcode, what,
              (dns.rcode.to_text(r.rcode()), show(r)))

    print("  -- dnsd")
    new = "old DNAME new.%s." % A
    is_("www.old", "A", [new, "www.old CNAME www.new.%s." % A, "www.new A 192.0.2.1"], "redirected")
    is_("www.old", "MX", [new, "www.old CNAME www.new.%s." % A, "www.new MX 10 mx.%s." % A], "another type")
    is_("www.old", "CNAME", [new, "www.old CNAME www.new.%s." % A], "a query for the CNAME")
    r = ask("www.old")
    check({s.ttl for s in r.answer if s.rdtype in (5, 39)} == {300}, "the CNAME has the DNAME's TTL")
    is_("old", "A", ["old A 192.0.2.9"], "the name itself is not redirected")
    is_("old", "DNAME", [new], "the DNAME itself")
    is_("old", "TXT", [], "another type there: no data")
    is_("hidden.old", "A", [new, "hidden.old CNAME hidden.new.%s." % A], "a record below it is hidden")
    is_("x.sub.old", "A", [new, "x.sub.old CNAME x.sub.new.%s." % A], "and a delegation below it")
    is_("WWW.OLD", "A", [new, "www.old CNAME www.new.%s." % A, "www.new A 192.0.2.1"], "capitals")
    is_("xold", "A", ["xold A 192.0.2.99"], "a name that only ends alike is not redirected")
    is_("a.b.ext", "A", ["ext DNAME example.net.", "a.b.ext CNAME a.b.example.net."], "to another zone")
    is_("com.root", "A", ["root DNAME .", "com.root CNAME com."], "to the root")
    is_(L + ".long", "A", ["long DNAME %s.%s.%s.%s." % (L, L, L, A)], "too long: YXDOMAIN", "YXDOMAIN")
    is_("al", "A", ["al CNAME www.old.%s." % A, new, "www.old CNAME www.new.%s." % A, "www.new A 192.0.2.1"],
        "a CNAME that leads below it")
    is_("www.one", "A", ["one DNAME two.%s." % A, "www.one CNAME www.two.%s." % A, "two DNAME new.%s." % A,
                         "www.two CNAME www.new.%s." % A, "www.new A 192.0.2.1"], "two in a row")
    is_("toalias.old", "A", [new, "toalias.old CNAME toalias.new.%s." % A,
                             "toalias.new CNAME www.new.%s." % A, "www.new A 192.0.2.1"], "then a CNAME")
    is_("q.towild", "A", ["towild DNAME wild.%s." % A, "q.towild CNAME q.wild.%s." % A, "q.wild A 192.0.2.7"],
        "then a wildcard")
    is_("www.raw", "A", ["raw DNAME new.", "www.raw CNAME www.new."], "stored in the raw form")
    is_("x.tocut", "A", ["tocut DNAME cut.%s." % A, "x.tocut CNAME x.cut.%s." % A], "stops at a delegation")
    r = ask("www.under.cut")
    check(not r.answer and not r.flags & dns.flags.AA and r.authority, "a delegation above it comes first")
    is_("x.loop", "A", ["loop DNAME loop.%s." % A, "x.loop CNAME x.loop.%s." % A], "a loop ends")
    is_("back.old", "A", [new, "back.old CNAME back.new.%s." % A, "back.new CNAME back.old.%s." % A],
        "a loop of a DNAME and a CNAME")
    check(len(show(ask("q.grow"))) in range(3, 12), "a growing name ends", show(ask("q.grow")))
    is_("www.old", "ANY", [new, "www.old CNAME www.new.%s." % A], "ANY")

    print("  -- signatures")
    keys = ask("", "DNSKEY", True)
    keys = {n(""): keys.find_rrset(keys.answer, n(""), 1, 48)}
    r = ask("www.old", "A", True)
    good, sigs = 0, {(s.name, s.covers) for s in r.answer if s.rdtype == 46}
    for s in r.answer:
        if s.rdtype == 46:
            dns.dnssec.validate(r.find_rrset(r.answer, s.name, 1, s.covers), s, keys)
            good += 1
    check(good == 2 and sigs == {(n("old"), 39), (n("www.new"), 1)}, "the DNAME and the A, not the CNAME", sigs)
    r = ask(L + ".long", "A", True)
    check(dns.rcode.to_text(r.rcode()) == "YXDOMAIN" and (n("long"), 39) in
          {(s.name, s.covers) for s in r.answer}, "the DNAME of a YXDOMAIN is signed")
    r = ask("old", "TXT", True)
    check(any(s.rdtype in (47, 50) and " DNAME" in s[0].to_text() for s in r.authority),
          "the denial lists the DNAME")

    print("  -- warnings, changes, views")
    check(until(lambda: "%s: 2 record(s) below the DNAME at old.%s are not served" % (A, A) in d.text(), 10),
          "the log tells of hidden records", re.findall(r".*DNAME.*", d.text()))
    v("SET", "zone:%s:DNAME:later.%s" % (A, A), "60|new." + A)
    check(until(lambda: show(ask("www.later"))[-1:] == ["www.new A 192.0.2.1"], 5), "a new DNAME works at once")
    v("DEL", "zone:%s:DNAME:later.%s" % (A, A))
    check(until(lambda: show(ask("www.later")) == ["www.later A 192.0.2.99"], 5), "and a deleted one is gone")


def views(v, d):
    """The clients of a view have one tree: its names, and the public ones."""
    print("  -- a view")
    v("SET", "zone_table:" + V, "ns1.%s|h.%s|1|3600|900|604800|300||" % (A, A))
    for k, x in (("DNAME:only", "300|new." + A), ("A:old", "300|10.0.0.9"), ("A:www.ext", "300|10.0.0.8")):
        v("SET", "zone:%s:%s.%s" % (V, k, A), x)
    v("SET", "config:policy_enabled", "1")
    env = dict(os.environ, DNS_VALKEY_HOST="127.0.0.1", DNS_VALKEY_PORT=str(VPORT))
    tool = [os.path.abspath(sys.argv[1]) + "/tools/policy-test"]
    p = subprocess.run(tool + ["put", "-"], capture_output=True, text=True, env=env,
                       input="policy in\n  identify net=127.0.0.2\n  view inside\n  default allow\n"
                             "policy all\n  identify any\n  allow\n")
    p = subprocess.run(tool + ["activate", p.stdout.split()[-1]], capture_output=True, text=True, env=env)
    check(p.returncode == 0, "the policy is stored", p.stdout + p.stderr)

    def q(src, name):
        m = dns.message.make_query(n(name), "A")
        return show(dns.query.udp(m, "127.0.0.1", port=PORT, source=src, timeout=3))
    new = "www.new A 192.0.2.1"
    check(until(lambda: q("127.0.0.2", "www.only")[-1:] == [new], 10), "a DNAME of the view", q("127.0.0.2", "www.only"))
    check(q("127.0.0.3", "www.only") == ["www.only A 192.0.2.99"], "  only for its clients")
    check(q("127.0.0.2", "www.old")[-1:] != [new] and q("127.0.0.3", "www.old")[-1:] == [new],
          "a name that the view replaces has no public DNAME", q("127.0.0.2", "www.old"))
    check(q("127.0.0.2", "www.ext")[:1] == ["ext DNAME example.net."],
          "a record of the view below a public DNAME is hidden", q("127.0.0.2", "www.ext"))


def writes(v, d, api):
    print("  -- writes")

    def stored(t, name):
        return v("GET", "zone:%s:%s:%s.%s" % (A, t, name, A))

    check(api("w", "DNAME", "new." + A) == 201 and stored("DNAME", "w") == "300|new." + A, "apid stores a DNAME")
    for what, name, t, val in (("a CNAME beside it", "w", "CNAME", "x.test"), ("a delegation", "w", "NS", "ns.x.test"),
                               ("a DNAME beside a CNAME", "al", "DNAME", "x.test"),
                               ("a DNAME at a delegation", "cut", "DNAME", "x.test"),
                               ("a wildcard", "*.w2", "DNAME", "x.test"), ("a bad target", "w2", "DNAME", "a..b")):
        check(api(name, t, val) == 400 and stored(t, name) is None, "refused: " + what, stored(t, name))
    check(api("w", "A", "192.0.2.3") == 201, "an A beside it is allowed")
    check(api("", "DNAME", "x.test") == 201 and api("", "DNAME", "x.test") == 201, "at the apex, beside its NS")
    check(until(lambda: show(d.ask("any." + A, "A", do=False))[:1] == ["@ DNAME x.test."], 5) and
          d.ask(A, "SOA").answer, "  redirects all but the apex")
    v("DEL", "zone:%s:DNAME:%s" % (A, A))
    check(update("w.%s. 60 IN CNAME x.test." % A) == "NOERROR" and stored("CNAME", "w") is None,
          "UPDATE ignores a CNAME beside it")
    check(update("w3.%s. 60 IN DNAME x.test." % A) == "REFUSED", "UPDATE refuses a DNAME")


def outage(v, d):
    """Without Valkey, a redirected answer that was given before is given again."""
    print("  -- Valkey is away")
    want = show(d.ask("www.old." + A, "A", do=False))
    check(want[-1:] == ["www.new A 192.0.2.1"], "before", want)
    time.sleep(1)
    d.ask("www.old." + A, "A", do=False)
    v.proc.kill()
    v.proc.wait()
    time.sleep(3)
    r = d.ask("www.old." + A, "A", do=False, timeout=5)
    check(show(r) == want, "redirected as before", show(r))
    r = d.ask("hidden.old." + A, "A", do=False, timeout=5)
    check("192.0.2.66" not in str(r), "what it hides stays hidden", show(r))
    r = d.ask("new1.x." + A, "A", do=False, timeout=5)
    check(dns.rcode.to_text(r.rcode()) == "SERVFAIL", "a name not seen before: SERVFAIL", r.rcode())


def resolver(v, d, exe, lg):
    print("  -- resolverd")
    relay = Relay()
    r = d.ask(A, "DNSKEY", tcp=True)
    ta = ",".join(hashlib.sha256(k.to_wire()).hexdigest() for s in r.answer if s.rdtype == 48 for k in s)
    env = dict(os.environ, DNSSEC_TRUST_ANCHORS=ta, ASAN_OPTIONS="detect_leaks=0", LISTEN_PORT=str(RES))
    base = [exe["resolverd"], "--upstream", "127.0.0.1:%d" % RELAY, "--no-mdns"]

    def once(name, rtype="A"):
        p = subprocess.run(base + ["--no-valkey", str(n(name)).rstrip("."), rtype], env=env,
                           capture_output=True, text=True, timeout=30)
        t = p.stdout + p.stderr
        m = re.search(r"DNSSEC: (\w+)", t)
        return "BOGUS" if "BOGUS" in t else m.group(1) if m else t[-300:]

    def dm(name, rtype="A"):
        q = dns.message.make_query(n(name), rtype)
        return dns.query.udp(q, "127.0.0.1", port=RES, timeout=5)

    def daemon(log, *args):
        p = subprocess.Popen(base + list(args), env=env, stdout=open(lg + log, "wb"), stderr=subprocess.STDOUT)
        K.running.append(p)

        def up():
            try:
                return dm("old").answer
            except (OSError, dns.exception.DNSException):
                return None
        until(up, 15)
        return p

    chain = ["old DNAME new.%s." % A, "www.old CNAME www.new.%s." % A, "www.new A 192.0.2.1"]
    check(once("www.old") == "SECURE", "a redirected answer is secure", once("www.old"))
    check(once("al") == "SECURE", "also after a CNAME", once("al"))

    def change_cname(_, r):
        for s in r.answer:
            if s.rdtype == 5 and s.name == n("www.old"):
                i = r.answer.index(s)
                r.answer[i] = dns.rrset.from_text(s.name, s.ttl, 1, 5, "evil.%s." % A)
        r.index = {}
        return r
    relay.change = change_cname
    check(once("www.old") == "BOGUS", "a CNAME that the DNAME does not give is bogus", once("www.old"))

    def replay(q, r):  # a signed denial from the DNAME's own name
        if q.question[0].name != n("www.old"):
            return None
        d2 = d.ask(str(n("old")), "TXT")
        r.answer, r.authority, r.index = [], d2.authority, {}
        r.set_rcode(3)
        return r
    relay.change = replay
    check(once("www.old", "TXT") == "BOGUS", "a denial by the name with the DNAME is bogus", once("www.old", "TXT"))

    def unsigned(_, r):
        r.answer = [s for s in r.answer if s.rdtype != 46]
        r.index = {}
        return r
    relay.change = unsigned
    check(once("www.old") == "INSECURE", "without signatures: insecure", once("www.old"))

    def cut(q, r):  # only what belongs to the name asked
        if q.question[0].name == n("www.old"):
            r.answer = [s for s in r.answer if s.name != n("www.new")]
            r.index = {}
        return r
    relay.change = cut
    check(once("www.old") == "SECURE", "the rest of a chain is looked up", once("www.old"))
    relay.change = None

    p = daemon("-res", "--no-valkey")
    check(show(dm("www.old")) == chain, "the answer, each record once", show(dm("www.old")))
    k = len(relay.asked)
    check(show(dm("www.old")) == chain and len(relay.asked) == k, "the same from the cache", show(dm("www.old")))
    al = ["al CNAME www.old.%s." % A] + chain
    check(show(dm("al")) == al and show(dm("al")) == al, "a CNAME first, twice", show(dm("al")))
    relay.change = cut
    check(show(dm("toalias.old"))[-1] == "www.new A 192.0.2.1" and show(dm("www.one"))[-1] == "www.new A 192.0.2.1",
          "longer chains", show(dm("toalias.old")))
    relay.change = None
    r = dm(L + ".long")
    check(dns.rcode.to_text(r.rcode()) == "YXDOMAIN", "YXDOMAIN is passed on", r.rcode())
    check(len(show(dm("x.loop"))) < 12 and len(show(dm("back.old"))) < 12, "loops end", show(dm("back.old")))
    p.terminate()
    p.wait()
    args = ("--valkey", "127.0.0.1:%d" % VPORT)
    p = daemon("-res2", *args)
    dm("www.old")
    check(until(lambda: v("GET", "dnscache:www.old.%s:A" % A), 5), "stored in Valkey")
    p.terminate()
    p.wait()
    p = daemon("-res3", *args)
    k = len(relay.asked)
    check(show(dm("www.old")) == chain and len(relay.asked) == k, "the same after a restart", show(dm("www.old")))
    v("SET", "dnscache:al.%s:A" % A, "2|0|0|0|4102444800|5:300:5:0361620000|1:300:4:c0000242|")
    check(show(dm("al")) == al, "an entry of an older release is not used", show(dm("al")))
    p.terminate()
    p.wait()


def main():
    exe = {x: os.path.abspath(os.path.join(sys.argv[1], x + "_debug")) for x in ("dns_server", "apid", "resolverd")}
    v = K.Valkey()
    lg, certs = v.dir + "/log", v.dir + "/certs"
    os.mkdir(certs)
    make_certs(certs, san="DNS:localhost,IP:127.0.0.1")
    try:
        with open(certs + "/srv.pem") as f, open(certs + "/srv.key") as g, open(certs + "/ca.pem") as h:
            v.setup(http_port=HTTP, https_port=HTTPS, http1_port=0, mtls_ca_pem=h.read(),
                    update_unsigned_allow="127.0.0.1")
            v("SET", "cert:current", f.read() + g.read())
        v("SET", "config:zone:%s:dnssec_nsec_mode" % A, "nsec")
        v("SET", "config:dnssec_nsec_mode", "nsec")
        d = K.Dnsd(exe["dns_server"], lg + "-dnsd0")
        first(v, d)
        d.stop()
        for key, val in RECORDS.items():
            t, name = key.split(":", 1)
            v("SET", "zone:%s:%s:%s.%s" % (A, t, name, A), val)
        d = K.Dnsd(exe["dns_server"], lg + "-dnsd")
        serve(v, d, exe, lg)
        views(v, d)
        resolver(v, d, exe, lg)
        start(exe["apid"], [], lg + "-apid")
        until(lambda: port_open(HTTPS), 20)

        def api(name, rtype, value):
            c = H2(HTTPS, tls_ctx(certs, client=True))
            q = {"name": str(n(name)).rstrip("."), "type": rtype, "value": value}
            r = c.request("POST", "/zone", body=urllib.parse.urlencode(q).encode(),
                          ctype="application/x-www-form-urlencoded")
            c.close()
            return r["status"]
        writes(v, d, api)
        outage(v, d)
        for f in ("-dnsd0", "-dnsd", "-apid", "-res", "-res2", "-res3"):
            with open(lg + f, errors="replace") as x:
                t = x.read()
            i = max(t.find("Sanitizer"), t.find("runtime error"))
            check(i < 0, "no sanitizer report in the log of %s" % f[1:], t[max(i - 200, 0):i + 1500])
    finally:
        for p in K.running:
            if p.poll() is None:
                p.kill()
        v.proc.kill()
        shutil.rmtree(v.dir, ignore_errors=True)
    print("  OK" if not K.fails else "  %d FAILED" % K.fails)
    sys.exit(1 if K.fails else 0)


if __name__ == "__main__":
    main()
