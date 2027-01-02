#!/usr/bin/env python3
"""resolverd passes on records of every type, whole, and answers from cached denials only if no
wildcard makes the name (CLAUDE-resolver-types.md; make check-resolver-types).

  test_resolver_types.py DIR     DIR holds the *_debug binaries

Starts its own Valkey. The part with wildcards needs named and dnssec-signzone (BIND 9).
"""
import glob
import hashlib
import os
import shutil
import socket
import struct
import subprocess
import sys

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

import dnssec_keys as K
from dnssec_keys import A, PORT, VPORT, check, until
from test_dname import RELAY, RES, Relay

BIND = PORT + 42
TYPES = {  # what the relay answers, whatever dnsd has
    "SRV": ["10 5 5060 Sip1.x.test.", "20 5 5060 sip2.x.test."],
    "NAPTR": ['50 50 "s" "SIPS+D2T" "" _sips._tcp.x.test.', '100 10 "u" "E2U+sip" "!^(.*)$!sip:\\\\1@x!" .'],
    "HTTPS": ['1 . alpn="h2,h3" port="8443" ipv4hint="192.0.2.1"', "0 alias.x.test."],
    "SVCB": ['1 svc.x.test. mandatory="alpn" alpn="dot" key900="abc"'],
    "CAA": ['0 issue "ca.test"', '128 iodef "mailto:a@x.test"'],
    "TLSA": ["3 1 1 " + "cd" * 32], "SSHFP": ["4 2 " + "ab" * 32], "DS": ["4660 13 2 " + "ab" * 32],
    "SOA": ["ns1.x.test. host.x.test. 1 2 3 4 5"], "URI": ['10 1 "https://x.test/"'],
    "LOC": ["52 22 23.000 N 4 53 32.000 E -2.00m 0.00m 10000.00m 10.00m"],
    "TXT": ['"one" "two" "" "a \\"q\\" \\200"', '"' + "x" * 255 + '" "' + "y" * 255 + '"'],
    "RP": ["a.x.test. b.x.test."], "AFSDB": ["1 afs.x.test."], "KX": ["1 kx.x.test."],
    "PX": ["1 a.x.test. b.x.test."], "HINFO": ['"cpu" "os"'], "TYPE65400": ["\\# 3 010203", "\\# 0"],
    "OPENPGPKEY": ["AAECAwQ="], "CSYNC": ["1 3 A NS"], "DNSKEY": ["257 3 13 " + "AAAA" * 21 + "AA=="],
    "PTR": ["Living\\032Room\\.2._ipp.x.test."], "MX": ["0 .", "10 mx.x.test."], "NS": ["ns1.x.test."],
    "A": ["192.0.2.%d" % i for i in range(1, 41)],
}


def n(name):
    return dns.name.from_text(name + "." + A)


def rrs(r, name, rtype):
    """The rdata of the answer in wire form, sorted; names in lower case do not count as changed."""
    s = [x for x in r.answer if x.name == name and x.rdtype == rtype]
    return sorted(d.to_wire().lower() for x in s for d in x)


class Resolver:
    def __init__(self, exe, log, port, anchors, *args, extra=None):
        self.env = dict(os.environ, DNSSEC_TRUST_ANCHORS=anchors, ASAN_OPTIONS="detect_leaks=0",
                        LISTEN_PORT=str(RES), **(extra or {}))
        self.base = [exe, "--upstream", "127.0.0.1:%d" % port, "--no-mdns"]
        self.p = subprocess.Popen(self.base + list(args or ["--no-valkey"]), env=self.env,
                                  stdout=open(log, "wb"), stderr=subprocess.STDOUT)
        K.running.append(self.p)
        until(self.up, 15)

    def up(self):
        try:
            return self.ask(n("www"), "A")
        except (OSError, dns.exception.DNSException):
            return None

    def ask(self, name, rtype, tcp=True, do=False, payload=None):
        q = dns.message.make_query(name, rtype, want_dnssec=do, payload=payload, use_edns=0 if payload or do else False)
        f = dns.query.tcp if tcp else dns.query.udp
        return f(q, "127.0.0.1", port=RES, timeout=6)

    def stop(self):
        self.p.terminate()
        self.p.wait()


def types(v, exe, lg, anchors):
    relay = Relay()

    def fake(q, r):
        qn, t = q.question[0].name, dns.rdatatype.to_text(q.question[0].rdtype)
        label = qn.labels[0].lower()
        if label == b"many":  # 300 addresses
            new = [dns.rrset.from_text_list(qn, 60, 1, "A", ["10.0.%d.%d" % (i // 250, i % 250) for i in range(300)])]
        elif label == b"huge":  # more than resolverd can take with the chain before it
            new = [dns.rrset.from_text_list(qn, 60, 1, "TXT", ['"%03d%s"' % (i, "z" * 250) for i in range(45)])]
        elif label == b"tohuge":
            new = [dns.rrset.from_text(qn, 60, 1, "CNAME", str(n("huge"))),
                   dns.rrset.from_text_list(qn, 60, 1, 65401, ["\\# 250 %s%02x" % ("00" * 249, i) for i in range(40)])]
        elif label.startswith(b"case"):
            new = [dns.rrset.from_text(qn, 60, 1, "MX", "10 mx.%s" % qn)]
        elif label != b"all" or t not in TYPES:
            return None
        else:
            new = [dns.rrset.from_text_list(qn, 60, 1, t, TYPES[t])]
        r.answer, r.authority, r.additional, r.index = new, [], [], {}
        r.set_rcode(0)
        return r
    relay.change = fake
    r = Resolver(exe, lg + "-types", RELAY, anchors)
    print("  -- every type: from upstream, from the cache")

    def passes(res, when):
        for t, want in TYPES.items():
            t = dns.rdatatype.from_text(t)
            want = sorted(dns.rdata.from_text(1, t, x).to_wire().lower() for x in want)
            try:
                got = rrs(res.ask(n("all"), t), n("all"), t)
            except (OSError, dns.exception.DNSException) as e:
                got = repr(e)
            check(got == want, "%s %s" % (dns.rdatatype.to_text(t), when), got)
    passes(r, "first")
    k = len(relay.asked)
    passes(r, "again")
    check(len(relay.asked) == k, "the second time without a query upstream")
    p = r.ask(n("all"), "PTR").answer[0][0].target
    check(p.labels[0] == b"Living Room.2", "a label with a dot and capitals stays whole", p)

    u = [r.ask(n("case%d" % i), "MX").to_text() for i in range(4)]
    check(all("10 mx.case%d.%s" % (i, A) in x for i, x in enumerate(u)), "no mixed case from the query upstream", u[0])

    print("  -- sizes")
    u = r.ask(n("all"), "TXT", tcp=False)
    check(u.flags & dns.flags.TC and not u.answer, "over 512 without EDNS: TC and no records")
    u = r.ask(n("all"), "TXT", tcp=False, payload=1232)
    check(not u.flags & dns.flags.TC and u.answer, "the same fits in 1232")
    u = r.ask(n("many"), "A", tcp=False, payload=4096)
    check(u.flags & dns.flags.TC and not u.answer and u.edns == 0, "300 addresses: TC")
    u = r.ask(n("many"), "A")
    check(len(u.answer[0]) == 300, "  and all of them over TCP", len(u.answer[0]))
    u = r.ask(n("huge"), "TXT")
    check(len(u.answer[0]) == 45, "12 KB over TCP")
    u = r.ask(n("tohuge"), "TXT")
    check(dns.rcode.to_text(u.rcode()) == "SERVFAIL" and not u.answer,
          "more than one answer can hold: SERVFAIL, not a part", u.rcode())

    print("  -- from dnsd, signed")
    u = r.ask(n("_sip._udp"), "SRV")
    check([s.rdtype for s in u.answer] == [33], "without DO: no signatures", u.answer)
    for again in ("", ", from the cache"):
        u = r.ask(n("_sip._udp"), "SRV", do=True)
        k = r.ask(dns.name.from_text(A), "DNSKEY", do=True)
        zone = dns.name.from_text(A)
        try:
            keys = {zone: k.find_rrset(k.answer, zone, 1, 48)}
            s = u.find_rrset(u.answer, n("_sip._udp"), 1, 33)
            sigs = u.find_rrset(u.answer, n("_sip._udp"), 1, 46, 33)
            for x in sigs:
                dns.dnssec.validate_rrsig(s, x, keys)
            ok = len(s) == 2 and len(sigs) == 2
        except (KeyError, dns.exception.DNSException) as e:
            ok = repr(e)
        check(ok is True, "with DO: two SRV of different lengths and valid signatures" + again, ok)
    u = r.ask(n("alias"), "SRV")
    check([s.rdtype for s in u.answer] == [5, 33], "through a CNAME", u.answer)
    out = subprocess.run(r.base + ["--no-valkey", "_sip._udp." + A, "SRV"], env=r.env, capture_output=True, text=True)
    check("SECURE" in out.stdout and "10 5 5060 longer.a.x.test" in out.stdout, "on the command line", out.stdout[-400:])
    r.stop()

    print("  -- a restart")
    args = ("--valkey", "127.0.0.1:%d" % VPORT)
    r = Resolver(exe, lg + "-v1", RELAY, anchors, *args)
    passes(r, "stored")
    until(lambda: v("GET", "dnscache:all.%s:A" % A), 5)
    r.stop()
    r = Resolver(exe, lg + "-v2", RELAY, anchors, *args)
    k = len([x for x in relay.asked if x.lower().startswith("all.")])
    passes(r, "after it")
    check(len([x for x in relay.asked if x.lower().startswith("all.")]) == k, "all from Valkey", relay.asked[-3:])
    key = "dnscache:part.%s:A" % A
    v("SET", key, "3|0|0|0|4102444800|1:300:4:c0000201:|1:300:4:c00002:|")
    u = r.ask(n("part"), "A")
    check(not u.answer, "an entry that is not whole is not used", u.answer)
    key = "dnscache:old.%s:MX" % A
    v("SET", key, "1|0|0|0|4102444800|15:300:7:000a026d78c030:|")
    u = r.ask(n("old"), "MX")
    check(not u.answer, "nor one of an older release with a compressed name", u.answer)
    r.stop()


def wildcards(exe, lg, d):
    """named signs for real: the gaps of its NSEC and NSEC3 records."""
    named, sign, keygen = (shutil.which(x) or shutil.which("/usr/sbin/" + x)
                           for x in ("named", "dnssec-signzone", "dnssec-keygen"))
    if not (named and sign and keygen):
        print("  SKIP  named, dnssec-signzone: the wildcards behind BIND")
        if os.environ.get("CHECK_STRICT") == "1":
            check(False, "BIND 9 is not installed")
        return
    named = shutil.copy(named, d)  # Debian's AppArmor profile goes by path
    for mode in ("nsec", "nsec3"):
        print("  -- cached denials and wildcards: " + mode)
        b = d + "/" + mode
        os.mkdir(b)
        names = ["b.t", "y.t", "k.ent", "plain.p", "z.p"]
        with open(b + "/db", "w") as f:
            f.write("$TTL 300\n$ORIGIN w.test.\n@ SOA ns h 1 3600 900 604800 300\n@ NS ns\nns A 127.0.0.1\n"
                    "www.%s. A 192.0.2.1\n*.t A 192.0.2.99\n" % "w.test" +
                    "".join("%s A 192.0.2.1\n" % x for x in names))
        for a in ([], ["-f", "KSK"]):
            subprocess.run([keygen, "-q", "-a", "13", *a, "w.test"], cwd=b, check=True, capture_output=True)
        keys = glob.glob(b + "/*.key")
        with open(b + "/db", "a") as f:
            f.write("".join("$INCLUDE %s\n" % x for x in keys))
        subprocess.run([sign, "-o", "w.test", *(["-3", "abcd", "-H", "0"] if mode == "nsec3" else []), "db"], cwd=b,
                       check=True, capture_output=True)
        anchors = []
        for x in keys:
            with open(x) as f:
                text = [y for y in f if not y.startswith(";")][0].split("DNSKEY", 1)[1]
            anchors.append(hashlib.sha256(dns.rdata.from_text("IN", "DNSKEY", text).to_wire()).hexdigest())
        with open(b + "/conf", "w") as f:
            f.write('options { directory "%s"; listen-on port %d { 127.0.0.1; }; listen-on-v6 { none; }; recursion no;'
                    ' pid-file none; session-keyfile none; };\ncontrols { };\n'
                    'zone "w.test" { type primary; file "db.signed"; };\n' % (b, BIND))
        p = subprocess.Popen([named, "-g", "-c", b + "/conf"], stdout=open(b + "/log", "wb"), stderr=subprocess.STDOUT)
        K.running.append(p)


        def direct(name):
            try:
                return dns.query.udp(dns.message.make_query(name, "A"), "127.0.0.1", port=BIND, timeout=1)
            except (OSError, dns.exception.DNSException):
                return None
        if not check_up(direct, b):
            continue
        r = Resolver(exe, lg + "-" + mode, BIND, ",".join(anchors))

        def ask(name):
            u = r.ask(dns.name.from_text(name + ".w.test"), "A")
            return dns.rcode.to_text(u.rcode()), [x.to_text() for s in u.answer for x in s]
        # Denials that fill the cache with every gap of the zone
        for i in range(40):
            for under in ("b.t", "p", "y.t", "ent"):
                ask("no%d.%s" % (i, under))
        got = [ask("x%d.t" % i) for i in range(30)]
        check(got == [("NOERROR", ["192.0.2.99"])] * 30, "30 names of a wildcard are answered by it",
              [x for x in got if x[0] != "NOERROR"][:2])
        check(ask("b.t") == ("NOERROR", ["192.0.2.1"]), "a name beside it")
        check(ask("a.x0.t")[1] == ["192.0.2.99"], "two labels below", ask("a.x0.t"))
        check(ask("ent") == ("NOERROR", []), "an empty non-terminal: no data", ask("ent"))
        p.kill()
        p.wait()
        got = [ask("new%d.p" % i)[0] for i in range(30)]
        check(got == ["NXDOMAIN"] * 30, "without upstream, names with no wildcard are still denied",
              (got.count("NXDOMAIN"), got.count("SERVFAIL")))
        check(ask("newer.t")[0] == "SERVFAIL", "  and others are not", ask("newer.t"))
        r.stop()


def check_up(direct, b):
    if until(lambda: direct("b.t.w.test"), 10):
        return True
    with open(b + "/log", errors="replace") as f:
        check(False, "named does not start", f.read()[-600:])
    return False


def bad_rdata(exe, lg):
    """Records that do not hold what their type says."""
    print("  -- malformed records")
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", BIND + 1))
    import threading
    cases = {"srv": (33, b"\0\1"), "loop": (5, b"\xc0\x2a"), "mx": (15, b"\0\1\3ab"), "soa": (6, b"\0\0" + b"\0" * 19),
             "naptr": (35, b"\0\1\0\1\xff"), "ok": (33, b"\0" * 6 + b"\0")}

    def serve():
        while True:
            q, peer = s.recvfrom(4096)
            m = dns.message.from_wire(q)
            t, rd = cases.get(m.question[0].name.labels[0].lower().decode(), (1, b"\1\2\3\4"))
            end = 12 + len(m.question[0].name.to_wire()) + 4
            s.sendto(q[:2] + b"\x85\x80" + struct.pack("!4H", 1, 1, 0, 0) + q[12:end] + b"\xc0\x0c" +
                     struct.pack("!HHIH", t, 1, 60, len(rd)) + rd, peer)
    threading.Thread(target=serve, daemon=True).start()
    r = Resolver(exe, lg + "-bad", BIND + 1, "")
    for c, (t, _) in cases.items():
        u = r.ask(n(c), t)
        want = "NOERROR" if c == "ok" else "SERVFAIL"
        check(dns.rcode.to_text(u.rcode()) == want and bool(u.answer) == (c == "ok"), "%s: %s" % (c, want), u.rcode())
    r.stop()


def main():
    d = os.path.abspath(sys.argv[1])
    exe = os.path.join(d, "resolverd_debug")
    v = K.Valkey()
    lg = v.dir + "/log"
    try:
        v.setup()
        for k, x in (("A:www", "60|192.0.2.1"), ("CNAME:alias", "60|_sip._udp." + A)):
            v("SET", "zone:%s:%s.%s" % (A, k, A), x)
        rd = [dns.rdata.from_text("IN", "SRV", x).to_wire().hex() for x in ("10 5 5060 longer.a.x.test.", "20 5 5060 b.x.test.")]
        v("SET", "zone:%s:SRV:_sip._udp.%s" % (A, A), "60|\\#|" + "|".join(rd))
        s = K.Dnsd(os.path.join(d, "dns_server_debug"), lg + "-dnsd")
        r = s.ask(A, "DNSKEY", tcp=True)
        anchors = ",".join(hashlib.sha256(k.to_wire()).hexdigest() for x in r.answer if x.rdtype == 48 for k in x)
        types(v, exe, lg, anchors)
        bad_rdata(exe, lg)
        wildcards(exe, lg, v.dir)
        for f in glob.glob(lg + "-*"):
            with open(f, errors="replace") as x:
                t = x.read()
            i = max(t.find("Sanitizer"), t.find("runtime error"))
            check(i < 0, "no sanitizer report in the log of %s" % f.rsplit("-", 1)[1], t[max(i - 200, 0):i + 1500])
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
