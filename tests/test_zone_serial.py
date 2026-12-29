#!/usr/bin/env python3
"""SOA serials: a primary's always moves forward, and a secondary trusts its own
only if a transfer put it there.

  test_zone_serial.py DNSD

Starts its own Valkey servers, so nothing else is touched.
"""
import os
import shutil
import sys

import dns.message
import dns.query

import dnssec_keys as K
from dnssec_keys import A, B, PORT, check, until

VPORT2, PORT2 = 16391, 18720  # the primary of the second half
TABLE = "ns1.%s|hostmaster.%s|%s|3600|900|604800|300|127.0.0.1|"


def soa(zone, port=PORT):
    r = dns.query.udp(dns.message.make_query(zone, "SOA"), "127.0.0.1", port=port, timeout=3)
    return r.answer[0][0].serial if r.answer else None


def addr(name, port=PORT):
    r = dns.query.udp(dns.message.make_query(name, "A"), "127.0.0.1", port=port, timeout=3)
    return [x.address for rs in r.answer if rs.rdtype == 1 for x in rs]


def update(zone, line, port=PORT):
    m = dns.message.from_text("id 7\nopcode UPDATE\n;ZONE\n%s. IN SOA\n;UPDATE\n%s" % (zone, line))
    if dns.query.tcp(m, "127.0.0.1", port=port, timeout=5).rcode():
        sys.exit("UPDATE refused")


def primary(exe, v, log):
    print("  -- primary")
    v.setup(update_unsigned_allow="127.0.0.1")
    v("SET", "zone_table:" + B, TABLE % (B, B, 2026122901))
    d = K.Dnsd(exe, log)
    for z, first in ((A, 1), (B, 2026122901)):
        seen = [soa(z)]
        for i in (1, 2):
            update(z, "n%d.%s. 300 IN A 192.0.2.7" % (i, z))
            seen.append(soa(z))
        check(seen == [first, first + 1, first + 2], "%s: every change moves the serial on" % z, seen)
    v("SET", "zone_table:new.test", TABLE % ("new.test", "new.test", 500))
    until(lambda: v("GET", "config:zone:new.test:serial"), 5)
    v("INCR", "config:zone:new.test:serial")  # what apid and eppd do
    check(until(lambda: soa("new.test") == 501, 5), "a zone added at run time too", soa("new.test"))
    d.stop()
    d = K.Dnsd(exe, log)
    check((soa(A), soa(B)) == (3, 2026122903), "a restart keeps the serials", (soa(A), soa(B)))
    d.stop()

    # the primary zone may have a zone_table entry as well
    v("SET", "zone_table:" + A, TABLE % (A, A, 700))
    v("DEL", "config:zone_serial")
    v("SET", "config:zone:%s:serial" % B, 5)
    d = K.Dnsd(exe, log)
    update(A, "n3.%s. 300 IN A 192.0.2.7" % A)
    check(soa(A) == 701, "with a zone_table entry for config:zone_name as well", soa(A))
    v("SET", "zone_table:x.test", TABLE % ("x.test", "x.test", 1))  # reloads the table
    until(lambda: soa("x.test") == 1, 5)
    check(soa(A) == 701, "  and a reload does not take it back", soa(A))
    check(soa(B) == 5 and "%s: serial 5 is behind the 2026122901" % B in d.text(),
          "a counter behind its zone_table entry is left alone and reported")
    d.stop()


def secondary(exe, v, v2, log):
    print("  -- secondary")
    v2.setup(update_unsigned_allow="127.0.0.1")
    v2("SET", "config:metrics_port", PORT2 + 1)
    v2("SET", "config:dot_port", PORT2 + 2)
    for i in range(20):
        v2("SET", "zone:%s:A:h%d.%s" % (A, i, A), "300|192.0.2.%d" % (i + 1))
    p = K.Dnsd(exe, log + "2", PORT2, PORT2 + 1, DNS_VALKEY_PORT=str(VPORT2))

    def start(fresh=True):
        if fresh:
            v.setup(zone_role="secondary", primary_host="127.0.0.1", primary_port=PORT2,
                    primary_tls=0, soa_refresh=1, soa_retry=1)
        d = K.Dnsd(exe, log, wait=False)
        d.xfr = lambda: [x.split("] [XFR] ")[1] for x in d.text().splitlines() if "[XFR] " + A in x]
        until(d.xfr, 10)
        until(lambda: soa(A) is not None, 10)
        return d

    d = start()
    check(soa(A, PORT2) == 1 and until(lambda: addr("h9." + A), 5) and "AXFR" in d.xfr()[0],
          "an empty one with the primary's serial loads the zone", d.xfr()[:2])
    update(A, "late.%s. 300 IN A 192.0.2.99" % A, PORT2)
    check(until(lambda: addr("late." + A), 8) and addr("h9." + A) and
          any("IXFR" in x for x in d.xfr()), "a later change arrives as an IXFR", d.xfr()[-3:])
    d.stop()
    d = start(fresh=False)
    check("already current at serial 2" in d.xfr()[0], "a restart transfers nothing", d.xfr()[:2])
    d.stop()

    d = start()  # empty again, with serial 1; the primary could send 1 -> 2 as a diff
    check(until(lambda: addr("late." + A), 5) and addr("h9." + A),
          "an empty one behind the primary gets the whole zone, not just the diff", d.xfr()[:2])
    d.stop()
    v("SET", "xfr:%s:serial" % A, "partial")
    v("DEL", "zone:%s:A:h9.%s" % (A, A))
    d = start(fresh=False)
    check(until(lambda: addr("h9." + A), 5) and "AXFR" in d.xfr()[0],
          "an interrupted transfer is done again in full", d.xfr()[:2])

    v("ACL", "SETUSER", "default", "resetkeys", "%R~*", "~xfr:*", "~config:*")
    update(A, "last.%s. 300 IN A 192.0.2.98" % A, PORT2)
    check(until(lambda: any("cannot store" in x for x in d.xfr()), 8) and soa(A) == 2,
          "Valkey refuses the records: the serial is not adopted", (soa(A), d.xfr()[-2:]))
    v("ACL", "SETUSER", "default", "allkeys")
    check(until(lambda: soa(A) == 3 and addr("last." + A), 10) and addr("h9." + A),
          "  and the zone is complete once it accepts them", d.xfr()[-2:])
    d.stop()
    p.stop()


def main():
    exe = sys.argv[1]
    v = K.Valkey()
    v2 = None
    log = os.path.join(v.dir, "dnsd.log")
    try:
        primary(exe, v, log)
        v2 = K.Valkey(VPORT2)
        secondary(exe, v, v2, log)
    finally:
        for p in K.running:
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
