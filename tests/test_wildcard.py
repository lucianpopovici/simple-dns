#!/usr/bin/env python3
"""RFC 4592 wildcards and RFC 3403 NAPTR (CLAUDE-wildcard-naptr.md), for
`make check-wildcard`. Usage: test_wildcard.py PORT seed|check"""
import subprocess
import sys

import dns.dnssec
import dns.flags
import dns.message
import dns.name
import dns.query
import dns.rcode
import dns.rdatatype

Z = "wild.test"
PORT = int(sys.argv[1])
NP = '10 10 "s" "SIP+D2U" "" _sip._udp.wild.test.'
SEED = {
    "NS:@": f"300|ns1.{Z}", "A:sip": "60|192.0.2.1", "A:*": "60|192.0.2.9",
    "A:*.w": "60|192.0.2.2", "MX:*.w": f"60|10|mx.{Z}", "TXT:*.w": "60|hi",
    "TXT:here.w": "60|x", "TXT:a.ent.w": "60|x",
    "SRV:*.v": f"60|1|1|5060|sip.{Z}", "NAPTR:*.n": f"60|10|10|s|SIP+D2U||_sip._udp.{Z}",
    "CNAME:*.c": f"60|sip.{Z}", "CNAME:into": f"60|foo.w.{Z}", "TXT:a.*.e": "60|x",
    "CNAME:c1": f"60|c2.{Z}", "CNAME:c2": f"60|sip.{Z}", "CNAME:loop": f"60|loop.{Z}",
    "NAPTR:noflags": f"60|100|10||SIP+D2U||next.{Z}", "NAPTR:nosvc": f"60|100|10|s|||next.{Z}",
    "NAPTR:upper": f"60|100|10|S|SIP+D2U||_SIP._UDP.{Z}",
    "NAPTR:toolong": "60|1|1|u|E2U+sip|" + "x" * 300 + "|.",
    "NAPTR:badname": "60|1|1|s|x||" + "y" * 70 + ".test",
}
# (name, type, rcode, records expected in the answer as "type text")
CASES = [
    ("q.w", "A", "NOERROR", ["A 192.0.2.2"]), ("p.q.w", "A", "NOERROR", ["A 192.0.2.2"]),
    ("q.w", "MX", "NOERROR", [f"MX 10 mx.{Z}."]), ("a.b.c.w", "TXT", "NOERROR", ['TXT "hi"']),
    ("q.v", "SRV", "NOERROR", [f"SRV 1 1 5060 sip.{Z}."]), ("q.n", "NAPTR", "NOERROR", ["NAPTR " + NP]),
    ("q.c", "A", "NOERROR", [f"CNAME sip.{Z}.", "A 192.0.2.1"]),
    ("q.c", "CNAME", "NOERROR", [f"CNAME sip.{Z}."]),
    ("into", "A", "NOERROR", [f"CNAME foo.w.{Z}.", "A 192.0.2.2"]),
    ("q.w", "AAAA", "NOERROR", []), ("q.v", "A", "NOERROR", []), ("q.e", "A", "NOERROR", []),
    ("here.w", "A", "NOERROR", []), ("ent.w", "A", "NOERROR", []),
    ("x.here.w", "A", "NXDOMAIN", []), ("y.*.w", "A", "NXDOMAIN", []),
    ("no.such", "A", "NOERROR", ["A 192.0.2.9"]),
    ("c1", "A", "NOERROR", [f"CNAME c2.{Z}.", f"CNAME sip.{Z}.", "A 192.0.2.1"]),
    ("loop", "A", "NOERROR", [f"CNAME loop.{Z}."]),
    ("noflags", "NAPTR", "NOERROR", [f'NAPTR 100 10 "" "SIP+D2U" "" next.{Z}.']),
    ("nosvc", "NAPTR", "NOERROR", [f'NAPTR 100 10 "s" "" "" next.{Z}.']),
    ("toolong", "NAPTR", "NOERROR", []), ("badname", "NAPTR", "NOERROR", []),
]
SIGNED = [("q.w", "A"), ("p.q.w", "MX"), ("*.w", "A"), ("q.n", "NAPTR"), ("upper", "NAPTR"),
          ("noflags", "NAPTR"), ("q.c", "CNAME")]


def ask(name, rtype, do=False):
    m = dns.message.make_query(f"{name}.{Z}" if name != "@" else Z, rtype, want_dnssec=do)
    return dns.query.udp_with_fallback(m, "127.0.0.1", port=PORT, timeout=4)[0]


def seed():
    def put(k, v):
        subprocess.check_call([sys.argv[3], "set", k, v], stdout=subprocess.DEVNULL)
    put(f"zone_table:{Z}", f"ns1.{Z}|hostmaster.{Z}|1|3600|900|604800|300||")
    for k, v in SEED.items():
        t, n = k.split(":", 1)
        put(f"zone:{Z}:{t}:{Z if n == '@' else n + '.' + Z}", v)


def check():
    bad = 0
    for name, rtype, rcode, want in CASES:
        try:
            r = ask(name, rtype)
            got = [f"{dns.rdatatype.to_text(s.rdtype)} {d.to_text()}" for s in r.answer for d in s]
            ok = dns.rcode.to_text(r.rcode()) == rcode and got == want
            got = f"{dns.rcode.to_text(r.rcode())} {got}"
        except Exception as e:  # a malformed answer is a failure, not a crash
            ok, got = False, repr(e)
        bad += not ok
        print(f"  {'PASS' if ok else 'FAIL'}  {name} {rtype}" + ("" if ok else f": {got}"))
    zone = dns.name.from_text(Z)
    r = ask("@", "DNSKEY", True)
    keys = {zone: r.find_rrset(r.answer, zone, 1, 48)}
    for name, rtype in SIGNED:
        n, t = dns.name.from_text(f"{name}.{Z}"), dns.rdatatype.from_text(rtype)
        try:
            r = ask(name, rtype, True)
            sigs = r.find_rrset(r.answer, n, 1, 46, t)
            for s in sigs:
                dns.dnssec.validate_rrsig(r.find_rrset(r.answer, n, 1, t), s, keys)
            ok, why = len(sigs) == 2, f"{len(sigs)} signatures"
        except Exception as e:
            ok, why = False, repr(e)
        bad += not ok
        print(f"  {'PASS' if ok else 'FAIL'}  signed {name} {rtype}" + ("" if ok else f": {why}"))
    r = ask("q.w", "AAAA", True)
    bits = [s[0].to_text() for s in r.authority if s.rdtype in (47, 50)]
    ok = len(bits) == 1 and " A MX TXT RRSIG" in bits[0]
    bad += not ok
    print(f"  {'PASS' if ok else 'FAIL'}  NODATA at a wildcard lists the wildcard's types")
    return bad


if sys.argv[2] == "seed":
    seed()
else:
    sys.exit(1 if check() else 0)
