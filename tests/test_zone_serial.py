#!/usr/bin/env python3
"""SOA serials: a primary's always moves forward, and a secondary trusts its own
only if a transfer put it there.

  test_zone_serial.py DNSD

Starts its own Valkey servers, so nothing else is touched.
"""
import os
import shutil
import sys
import threading
import time

import dns.exception
import dns.message
import dns.query
import dns.rcode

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


def journal(exe, v, log):
    """A diff must not jump over a change that another daemon made."""
    print("  -- changes by several daemons")
    v.setup(update_unsigned_allow="127.0.0.1")
    d = K.Dnsd(exe, log)
    for i in range(20):
        v("CLIENT", "KILL", "TYPE", "pubsub")  # dnsd has not heard of the next change yet
        v("SET", "zone:%s:A:api%d.%s" % (A, i, A), "300|192.0.2.1")
        v("INCR", "config:zone_serial")
        update(A, "ddns%d.%s. 300 IN A 192.0.2.7" % (i, A))
    keys = v("KEYS", "*ixfr*")
    steps = [x.split("|")[:2] for k in keys for x in v("LRANGE", k, 0, -1)]
    check(len(steps) == 20 and all(int(t) == int(f) + 1 for f, t in steps),
          "each diff covers its own change only", steps[:3])
    d.stop()


def rcode(name, port=PORT, rdtype="A"):
    try:
        r = dns.query.udp(dns.message.make_query(name, rdtype, use_edns=0), "127.0.0.1", port=port,
                          timeout=3)
    except (OSError, dns.exception.DNSException):  # not up yet
        return "no answer", []
    return dns.rcode.to_text(r.rcode()), [o.code for o in r.options if o.otype == 15]


def unloaded(exe, v, v2, log):
    """A secondary without a copy of a zone has no answers, not negative ones."""
    print("  -- secondary that has not loaded a zone")
    not_ready, new = ("SERVFAIL", [14]), "new.test"
    v.setup(zone_role="secondary", primary_host="127.0.0.1", primary_port=PORT2, primary_tls=0,
            soa_refresh=1, soa_retry=1, zonemd=1)
    for k in v("KEYS", "zone:*"):
        v("DEL", k)
    v("SET", "zone:%s:TLSA:_853._tcp.%s" % (A, A), "300|3|1|1|" + 32 * "ab")  # dnsd's own, not a copy
    d = K.Dnsd(exe, log, wait=False)
    check(until(lambda: "no copy of this zone yet" in d.text(), 10), "the log says so")
    got = [rcode(A, rdtype="SOA"), rcode("h1." + A), rcode("nope." + A)]
    check(got == [not_ready] * 3, "SERVFAIL (not ready) for every name", got)
    try:
        n = len(list(dns.query.xfr("127.0.0.1", A, port=PORT, lifetime=5, relativize=False)))
    except Exception as e:  # refused, in whatever way dnspython reports it
        n = "%s: %s" % (type(e).__name__, e)
    check(not isinstance(n, int), "it does not hand on an empty zone", n)

    v2.setup(update_unsigned_allow="127.0.0.1")
    v2("SET", "config:metrics_port", PORT2 + 1)
    v2("SET", "config:dot_port", PORT2 + 2)
    v2("SET", "zone_table:" + new, TABLE % (new, new, 7))
    v2("SET", "zone:%s:A:h1.%s" % (new, new), "300|192.0.2.1")
    for i in range(400):
        v2("SET", "zone:%s:A:h%d.%s" % (A, i, A), "300|192.0.2.1")
    p = K.Dnsd(exe, log + "2", PORT2, PORT2 + 1, DNS_VALKEY_PORT=str(VPORT2))
    check(until(lambda: addr("h1." + A), 10), "it answers once the primary can be reached")
    check(rcode("nope." + A)[0] == "NXDOMAIN", "  and then says what does not exist")

    seen = set()
    v("SET", "zone_table:" + new, TABLE % (new, new, 7))
    check(until(lambda: seen.add(rcode("h1." + new)[0]) or addr("h1." + new), 10, 0.01),
          "a zone added at run time is loaded at once")
    check("NXDOMAIN" not in seen, "  and never seems empty", seen)

    # a full transfer over a zone in use
    v("SET", "xfr:%s:serial" % A, "partial")
    n = d.text().count("AXFR from")
    seen = set()
    update(A, "again.%s. 300 IN A 192.0.2.9" % A, PORT2)
    until(lambda: seen.add(rcode("h1." + A)[0]) or d.text().count("AXFR from") > n, 10, 0)
    check(seen == {"NOERROR"} and until(lambda: addr("again." + A), 5),
          "a full transfer leaves no gap in the answers", seen)
    v2("DEL", "zone:%s:A:h1.%s" % (A, A))
    v2("INCR", "config:zone_serial")
    check(until(lambda: rcode("h1." + A)[0] == "NXDOMAIN", 10), "  and drops what is gone")

    p.stop()
    d.stop()
    d = K.Dnsd(exe, log)
    check(addr("again." + A) == ["192.0.2.9"], "a restart without the primary answers from the copy")
    d.stop()
    v("DEL", "xfr:%s:serial" % A)
    d = K.Dnsd(exe, log)
    check(addr("again." + A) == ["192.0.2.9"], "  also from one that an older dnsd left")
    d.stop()
    v("SET", "xfr:%s:serial" % A, "loading")
    d = K.Dnsd(exe, log, wait=False)
    check(until(lambda: rcode("again." + A) == not_ready, 10), "  but not from an unfinished first one")
    v("SET", "config:zone_role", "primary")
    check(until(lambda: rcode("again." + A)[0] == "NOERROR", 10), "made the primary, it answers")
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


def went_back(exe, v, v2, log):
    """Valkey lost changes while dnsd runs: the serials are not given out twice."""
    print("  -- a serial that goes back (ADR-007 Add 3)")
    count = {A: "config:zone_serial", B: "config:zone:%s:serial" % B}
    v2.setup(update_unsigned_allow="127.0.0.1", zone_serial=100,
             notify_targets="127.0.0.1:%d" % PORT)
    v2("SET", count[B], 4294967290)  # and across the wrap
    v2("SET", "zone_table:" + B, (TABLE % (B, B, 1)).rstrip("|") + "|127.0.0.1:%d" % PORT)
    v2("SET", "config:metrics_port", PORT2 + 1)
    v2("SET", "config:dot_port", PORT2 + 2)
    p = K.Dnsd(exe, log + "2", PORT2, PORT2 + 1, DNS_VALKEY_PORT=str(VPORT2))
    v.setup(zone_role="secondary", primary_host="127.0.0.1", primary_port=PORT2, primary_tls=0,
            soa_refresh=3600, soa_retry=1)
    d = K.Dnsd(exe, log, wait=False)
    until(lambda: rcode("www." + A)[0] == rcode("www." + B)[0] == "NOERROR", 20)

    def lose(zone, tag, damage, n=4):
        """n changes reach the secondary; Valkey loses them; n others are made at once."""
        name = lambda what, i: "%s-%s%d.%s" % (tag, what, i, zone)
        before = {k: v2("LRANGE", k, 0, -1) if "journal" in k else v2("GET", k)
                  for k in v2("KEYS", "*") if k.startswith(("ixfr:", "ddns:", "config:"))}
        for i in range(n):
            update(zone, "%s. 300 IN A 192.0.2.7" % name("lost", i), PORT2)
        top = soa(zone, PORT2)
        here = until(lambda: soa(zone) == top and addr(name("lost", n - 1)), 10)
        low, stop = [], threading.Event()

        def watch():
            last = top
            while not stop.is_set():
                x = soa(zone, PORT2)
                if x is not None and x != last:
                    if (x - last) & 0x80000000:
                        low.append((last, x))
                    last = x
        t = threading.Thread(target=watch, daemon=True)
        t.start()
        for k in v2("KEYS", "ddns:%s:A:%s-lost*" % (zone, tag)):
            v2("DEL", k)
        jk = "ixfr:%s:journal" % zone
        v2("DEL", jk)
        for x in before.get(jk, []):
            v2("RPUSH", jk, x)
        damage(count[zone], before[count[zone]], top)
        for i in range(n):
            update(zone, "%s. 300 IN A 192.0.2.8" % name("new", i), PORT2)
        ok = until(lambda: all(addr(name("new", i)) and not addr(name("lost", i)) for i in range(n)), 12)
        stop.set()
        t.join()
        now = soa(zone, PORT2)
        check(here and ok and not low and 0 < (now - top) & 0xffffffff < 100, "%s: the secondary has "
              "what the primary has now" % tag, (here, ok, low, top, now, soa(zone), p.text()[-900:]))
        check(int(v2("GET", count[zone])) & 0xffffffff == now, "  and Valkey the same serial",
              (v2("GET", count[zone]), now))

    def back(key, old, top):
        v2("SET", key, old)

    def cut_off(key, old, top):
        v2("CLIENT", "KILL", "TYPE", "pubsub")
        v2("SET", key, old)
    lose(A, "restored", back)
    lose(A, "one-step", lambda key, old, top: v2("SET", key, top - 1))
    lose(A, "same", lambda key, old, top: v2("SET", key, top - 4))
    lose(A, "deleted", lambda key, old, top: v2("DEL", key))
    lose(A, "failover", cut_off)
    lose(B, "wrap", back)
    lose(B, "wrap2", back)
    n = p.text().count("went back to")
    check(n == 7, "each time it is logged, once", n)

    v2("ACL", "SETUSER", "default", "-incrby")
    top = soa(A, PORT2)
    v2("SET", count[A], 5)
    time.sleep(3.5)
    check(soa(A, PORT2) == top and p.text().count("cannot be corrected now") == 1,
          "a Valkey that refuses the correction: the serial stays, one message", soa(A, PORT2))
    v2("ACL", "SETUSER", "default", "+incrby")
    check(until(lambda: soa(A, PORT2) == top + 1, 5), "  corrected as soon as it can be")

    n = p.text().count("went back to")
    v2("DEL", "ixfr:%s:journal" % A)
    first = soa(A, PORT2)

    def many(k):
        for i in range(40):
            if k % 2:
                v2("INCR", count[A]) if k == 1 else p.ask("www." + A, "A")
            else:
                update(A, "many%d-%d.%s. 300 IN A 192.0.2.7" % (k, i, A), PORT2)
    ts = [threading.Thread(target=many, args=(k,)) for k in (1, 2, 3, 4, 6, 8, 10)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    time.sleep(2)
    steps = v2("LRANGE", "ixfr:%s:journal" % A, 0, -1)
    check(p.text().count("went back to") == n and soa(A, PORT2) == first + 240 and len(steps) == 200,
          "simultaneous changes are not taken for it", (soa(A, PORT2) - first, len(steps)))

    mine = soa(A)
    v("SET", count[A], 7)
    time.sleep(2.5)
    check("went back" not in d.text(), "a secondary corrects nothing: its serial is the primary's", mine)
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
        journal(exe, v, log)
        unloaded(exe, v, v2, log)
        went_back(exe, v, v2, log)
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
