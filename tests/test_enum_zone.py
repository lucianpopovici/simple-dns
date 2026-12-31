#!/usr/bin/env python3
"""ENUM as a zone of its own beside a normal one, in one dnsd (CLAUDE-ENUM.md, "Deployment
topology"; make check-enum-zone).

  test_enum_zone.py DIR     DIR holds dns_server_debug and apid_debug

Starts its own Valkey.
"""
import os
import shutil
import sys
import tempfile

import dns.dnssec
import dns.name
import dns.query
import dns.rcode
import dns.rdatatype
import dns.zone

import dnssec_keys as K
from dnssec_keys import A, PORT, check, until
from h2_probe import H2, make_certs, tls_ctx
from test_write_failure import HTTP, HTTPS, port_open, start

E = "e164.arpa"
NUMBER = "4.3.2.1.5.5.5.0.0.8.1." + E


def signed(d, zone, name, rdtype, section="answer"):
    """Every RRset in the section has a signature by a key of `zone`."""
    apex = dns.name.from_text(zone)
    k = d.ask(zone, "DNSKEY")
    keys = {apex: k.find_rrset(k.answer, apex, 1, dns.rdatatype.DNSKEY)}
    sec = getattr(d.ask(name, rdtype), section)
    sets = [r for r in sec if r.rdtype != dns.rdatatype.RRSIG]
    try:
        for r in sets:
            dns.dnssec.validate(r, next(s for s in sec if s.rdtype == dns.rdatatype.RRSIG and
                                        s.name == r.name and s.covers == r.rdtype), keys)
    except (dns.dnssec.ValidationFailure, StopIteration):
        return False
    return bool(sets)


def transfer(zone):
    return dns.zone.from_xfr(dns.query.xfr("127.0.0.1", zone, port=PORT, lifetime=10, relativize=False),
                             relativize=False, check_origin=False)


def main():
    exe, api = (os.path.abspath(os.path.join(sys.argv[1], n + "_debug")) for n in ("dns_server", "apid"))
    tmp = tempfile.mkdtemp(prefix="enumzone-")
    os.chmod(tmp, 0o755)
    make_certs(tmp, san="DNS:localhost,IP:127.0.0.1")
    v = K.Valkey()
    K.running.append(v.proc)
    try:
        with open(tmp + "/srv.pem") as f, open(tmp + "/srv.key") as g, open(tmp + "/ca.pem") as h:
            cert, ca = f.read() + g.read(), h.read()
        v.setup(http_port=HTTP, https_port=HTTPS, http1_port=0, mtls_ca_pem=ca, enum_apex=E)
        v("SET", "cert:current", cert)
        v("SET", "zone_table:" + E, "ns1.%s|hostmaster.%s|1|3600|900|604800|300|127.0.0.1|" % (A, A))
        v("SET", "zone:%s:NS:%s" % (E, E), "300|ns1." + A)
        d = K.Dnsd(exe, tmp + "/dnsd")
        check(d.answers() and d.ask(E, "SOA").answer, "one dnsd serves %s and %s" % (A, E))
        start(api, [], tmp + "/apid")
        until(lambda: port_open(HTTPS), 20)
        c = H2(HTTPS, tls_ctx(tmp, client=True))
        r = c.request("POST", "/enum/provision",
                      b"number=%2B18005551234&service=E2U%2Bsip&regexp=!%5E.*%24!sip:a@example.com!",
                      "application/x-www-form-urlencoded")
        check(until(lambda: d.ask(NUMBER, "NAPTR").answer, 5), "apid stores a number in that zone", r)
        check(v("GET", "zone:%s:NAPTR:%s" % (E, NUMBER)) is not None, "  and nowhere else",
              v("KEYS", "zone:*:NAPTR:*"))
        check(signed(d, E, NUMBER, "NAPTR"), "the answer validates with the keys of the ENUM zone")
        check(not set(d.tags(A)) & set(d.tags(E)) and d.tags(E), "which are not those of the other zone")
        check(not signed(d, A, NUMBER, "NAPTR"), "  (whose keys do not validate it)")

        # A deep, sparse tree: the names between the apex and a number exist and are empty.
        for name, what in (("5.5.5.0.0.8.1." + E, "an empty name on the way to a number"),
                           ("9.9.9." + E, "a number that is not there")):
            r = d.ask(name, "NAPTR")
            check(r.rcode() == 0 and not r.answer and signed(d, E, name, "NAPTR", "authority"),
                  "%s: a signed denial" % what, r)
        q = lambda n: d.ask(n, "NAPTR", do=False).rcode()
        check((q("5.5.5.0.0.8.1." + E), q("9.9.9." + E)) == (0, 3), "NODATA for the first, NXDOMAIN for the second")

        ours, enum = ({str(n) for n in transfer(z).nodes} for z in (A, E))
        check(NUMBER + "." in enum and not any(n.endswith(E + ".") for n in ours) and
              not any(n.endswith(A + ".") for n in enum), "each zone transfers on its own", (ours, enum))
        d.stop()
    finally:
        for p in K.running:
            if p.poll() is None:
                p.kill()
        shutil.rmtree(tmp, ignore_errors=True)
        shutil.rmtree(v.dir, ignore_errors=True)
    print("  OK" if not K.fails else "  %d FAILED" % K.fails)
    sys.exit(1 if K.fails else 0)


if __name__ == "__main__":
    main()
