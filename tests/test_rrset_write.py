#!/usr/bin/env python3
"""Several records at one name, written through apid and UPDATE, served, signed and
transferred (CLAUDE-wildcard-naptr.md Add 2; make check-rrset-write).

  test_rrset_write.py DIR     DIR holds dns_server_debug and apid_debug

Starts its own Valkey.
"""
import os
import shutil
import socket
import struct
import sys
import threading
import urllib.parse

import dns.dnssec
import dns.exception
import dns.name
import dns.query
import dns.rdatatype
import dns.update
import dns.zone

import dnssec_keys as K
from dnssec_keys import A, PORT, check, until
from h2_probe import H2, make_certs, tls_ctx
from test_write_failure import HTTP, HTTPS, port_open, start, update

SRV = ["10 5 5060 a.%s." % A, "20 5 5060 b.%s." % A]
NAPTR = ['50 50 "s" "SIPS+D2T" "" _sips._tcp.%s.' % A, '90 50 "s" "SIP+D2T" "" _sip._tcp.%s.' % A,
         '100 10 "" "SIP+D2U" "" n.%s.' % A, '110 10 "u" "E2U+sip" "!^(a|b)$!sip:x@y!" .']


def signatures(d, name, rtype, count):
    """How many signatures of the set are valid; it has to have `count` records."""
    zone, owner, t = dns.name.from_text(A), dns.name.from_text(name), dns.rdatatype.from_text(rtype)
    keys = d.ask(A, "DNSKEY", tcp=True)
    keys = {zone: keys.find_rrset(keys.answer, zone, 1, dns.rdatatype.DNSKEY)}
    r = d.ask(name, rtype, tcp=True)
    rrs = r.find_rrset(r.answer, owner, 1, t)
    if len(rrs) != count:
        return "%d records" % len(rrs)
    sigs = r.find_rrset(r.answer, owner, 1, dns.rdatatype.RRSIG, t)
    for s in sigs:
        dns.dnssec.validate_rrsig(rrs, s, keys)
    return len(sigs)


def main():
    exe = {n: os.path.abspath(os.path.join(sys.argv[1], n + "_debug")) for n in ("dns_server", "apid")}
    v = K.Valkey()
    lg, certs = v.dir + "/log", v.dir + "/certs"
    os.mkdir(certs)
    make_certs(certs, san="DNS:localhost,IP:127.0.0.1")
    try:
        with open(certs + "/srv.pem") as f, open(certs + "/srv.key") as g, open(certs + "/ca.pem") as h:
            v.setup(http_port=HTTP, https_port=HTTPS, http1_port=0, mtls_ca_pem=h.read(),
                    update_unsigned_allow="127.0.0.1")
            f.seek(0)
            v("SET", "cert:current", f.read() + g.read())
        d = K.Dnsd(exe["dns_server"], lg + "-dnsd")
        start(exe["apid"], [], lg + "-apid")
        until(lambda: port_open(HTTPS), 20)

        def api(name, rtype, *values, **more):
            c = H2(HTTPS, tls_ctx(certs, client=True))
            q = [("name", name + "." + A), ("type", rtype)] + [("value", x) for x in values]
            r = c.request("POST", "/zone", body=urllib.parse.urlencode(q + list(more.items())).encode(),
                          ctype="application/x-www-form-urlencoded")
            c.close()
            return r["status"]

        def ask(name, rtype):
            r = d.ask(name + "." + A, rtype, do=False)
            return sorted(x.to_text() for s in r.answer for x in s)

        def serves(name, rtype, want):
            return until(lambda: ask(name, rtype) == sorted(want), 5)

        def serial():
            return int(v("GET", "config:zone_serial"))

        def stored(name, rtype):
            return v("GET", "zone:%s:%s:%s.%s" % (A, rtype, name, A))

        print("  -- apid")
        n = serial()
        check(api("_sip._udp", "SRV", "10|5|5060|a." + A, "20|5|5060|b.%s." % A) == 201 and
              serves("_sip._udp", "SRV", SRV), "two SRV in one request", ask("_sip._udp", "SRV"))
        check(serial() == n + 1, "  one step of the serial")
        check(api("sip", "NAPTR", "50|50|s|SIPS+D2T||_sips._tcp." + A, "90|50|s|SIP+D2T||_sip._tcp." + A,
                  "100|10||SIP+D2U||n." + A, "110|10|u|E2U+sip|!^(a|b)$!sip:x@y!|.") == 201 and
              serves("sip", "NAPTR", NAPTR), "four NAPTR, with an empty field and '|'", ask("sip", "NAPTR"))
        check(api("one", "SRV", "1|2|3|a." + A) == 201 and stored("one", "SRV") == "300|1|2|3|a." + A,
              "one record keeps the text form", stored("one", "SRV"))
        before = stored("_sip._udp", "SRV")
        for what, rtype, vals in (
                ("the second record is bad", "SRV", ["1|1|1|a." + A, "1|1|x|b." + A]),
                ("a number is too large", "SRV", ["1|1|65536|a." + A]),
                ("a field is missing", "SRV", ["1|1|a." + A]),
                ("a field too many", "SRV", ["1|1|1|a.%s|x" % A]),
                ("33 records", "SRV", ["%d|1|1|a.%s" % (i, A) for i in range(33)]),
                ("a regexp and a replacement", "NAPTR", ["1|1|u|x|!a!b!|a." + A]),
                ("a regexp of 256", "NAPTR", ["1|1|u|x|%s|." % ("x" * 256)]),
                ("a regexp of 5000", "NAPTR", ["1|1|u|x|%s|." % ("x" * 5000)]),
                ("a newline", "NAPTR", ["1|1|u|x|a\nb|."]),
                ("'|' in a TXT", "TXT", ["a|b"]),
                ("two values for A", "A", ["192.0.2.1", "192.0.2.2"])):
            check(api("_sip._udp", rtype, *vals) == 400 and stored("_sip._udp", "SRV") == before and
                  not stored("_sip._udp", "NAPTR"), "refused: " + what)

        print("  -- UPDATE")
        h = "u." + A

        def add(*lines):
            return update("\n".join("%s. 300 IN %s" % (h, x) for x in lines))

        def drop(*lines):
            return update("\n".join("%s. 0 NONE %s" % (h, x) for x in lines))

        check(add("SRV " + SRV[0], "SRV " + SRV[1]) == "NOERROR" and serves("u", "SRV", SRV),
              "two SRV in one message", ask("u", "SRV"))
        check(add("NAPTR " + NAPTR[0]) == "NOERROR" and add("NAPTR " + NAPTR[1]) == "NOERROR" and
              serves("u", "NAPTR", NAPTR[:2]), "NAPTR, one after the other", ask("u", "NAPTR"))
        n = serial()
        check(add("NAPTR " + NAPTR[0]) == "NOERROR" and serial() == n and len(ask("u", "NAPTR")) == 2,
              "a record that is there: no change")
        check(drop("NAPTR " + NAPTR[0]) == "NOERROR" and serves("u", "NAPTR", NAPTR[1:2]), "delete one of two")
        check(drop("NAPTR " + NAPTR[0]) == "NOERROR" and len(ask("u", "NAPTR")) == 1, "  again: no change")
        check(drop("NAPTR " + NAPTR[1]) == "NOERROR" and stored("u", "NAPTR") is None, "  the last one")
        check(add('TXT "one" "two"', 'TXT "x"') == "NOERROR" and serves("u", "TXT", ['"one" "two"', '"x"']),
              "TXT, all strings of it", ask("u", "TXT"))
        check(update("%s. 0 ANY SRV\n%s. 60 IN SRV %s" % (h, h, SRV[1])) == "NOERROR" and
              serves("u", "SRV", SRV[1:]) and stored("u", "SRV").startswith("60|"), "replace a set")
        check(add("A 192.0.2.7") == "NOERROR" and drop("A 192.0.2.8") == "NOERROR" and
              serves("u", "A", ["192.0.2.7"]), "delete another address: no change")
        check(drop("A 192.0.2.7") == "NOERROR" and serves("u", "A", []), "delete the address")
        for t, rd in (("SSHFP", "1 1 " + "ab" * 20), ("PTR", "x.test.")):
            check(add("A 192.0.2.9", "%s %s" % (t, rd)) == "REFUSED" and ask("u", "A") == [],
                  "%s: refused, and nothing of the message is stored" % t)
        check(add("A 192.0.2.9", "DHCID AAIBY2/AuCccgoJbsaxcQc9TUapptP69lOjxfNuVAA2kjEA=") == "NOERROR" and
              serves("u", "A", ["192.0.2.9"]), "DHCID does not stop a lease")
        got = []
        ts = [threading.Thread(target=lambda i=i: got.append(add("TXT t%d" % i))) for i in range(20)]
        update("%s. 0 ANY TXT" % h)
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        check(got == ["NOERROR"] * 20 and serves("u", "TXT", ['"t%d"' % i for i in range(20)]),
              "20 at the same time: none is lost", (got, len(ask("u", "TXT"))))
        check(add(*["TXT m%d" % i for i in range(13)]) == "SERVFAIL" and len(ask("u", "TXT")) == 20,
              "more than 32: nothing is stored")
        w = bytearray(dns.update.Update(A).to_wire())
        w[8:10] = b"\0\1"
        w += dns.name.from_text(h).to_wire() + bytes([0, 33, 0, 1, 0, 0, 0, 60, 0, 8]) + b"\0" * 6 + b"\5a"
        with socket.create_connection(("127.0.0.1", PORT), 5) as s:
            s.sendall(struct.pack("!H", len(w)) + bytes(w))
            s.recv(2)
            r = s.recv(512)
        check(r[3] & 15 == 1, "a cut name: FORMERR", r.hex())

        print("  -- signed, and after a transfer")
        for name, rtype, k in (("sip", "NAPTR", 4), ("_sip._udp", "SRV", 2), ("u", "TXT", 20)):
            try:
                got = signatures(d, name + "." + A, rtype, k)
            except (KeyError, dns.exception.DNSException) as e:
                got = repr(e)
            check(got == 2, "%s %s: both signatures are over the whole set" % (name, rtype), got)
        z = dns.zone.from_xfr(dns.query.xfr("127.0.0.1", A, port=PORT, timeout=8, relativize=False),
                              relativize=False)
        for name, rtype, want in (("sip", "NAPTR", NAPTR), ("_sip._udp", "SRV", SRV)):
            got = sorted(x.to_text() for x in z.find_rdataset(name + "." + A + ".", rtype))
            check(got == sorted(want), "AXFR has all %s" % rtype, got)
        for f in ("-dnsd", "-apid"):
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
