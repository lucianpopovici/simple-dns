#!/usr/bin/env python3
"""dnsd's record cache (ADR-005): a repeated query costs no Valkey command, and no
change is ever hidden by the cache.

  test_record_cache.py DNSD

The cache is on by default with a 30 s TTL; every change here must show within a
second, so none of these pass because an entry merely expired. Starts its own
Valkey, so nothing else is touched.
"""
import socket
import sys
import threading
import time
import urllib.request

import dns.exception
import dns.flags
import dns.message
import dns.query
import dns.rcode

import dnssec_keys as K
from dnssec_keys import A, METRICS, PORT, VPORT, check, until

LOG = "/tmp/dnsd_record_cache.log"


def key(owner, rdtype="A", ns="zone"):
    return "%s:%s:%s:%s.%s" % (ns, A, rdtype, owner, A)


def ask(d, owner, rdtype="A"):
    """(rcode, sorted rdata) of owner.<zone>."""
    r = d.ask("%s.%s" % (owner, A), rdtype, do=False)
    return dns.rcode.to_text(r.rcode()), sorted(x.to_text() for rs in r.answer for x in rs)


def soon(d, want, owner, rdtype="A", secs=1):
    return until(lambda: ask(d, owner, rdtype) == want, secs, 0.005)


def update(line):
    m = dns.message.from_text("id 7\nopcode UPDATE\n;ZONE\n%s. IN SOA\n;UPDATE\n%s" % (A, line))
    if dns.query.tcp(m, "127.0.0.1", port=PORT, timeout=5).rcode():
        sys.exit("UPDATE refused")


class Monitor:
    """Commands about these names that Valkey gets while the block runs."""

    def __init__(self, *owners):
        self.names = [":%s.%s" % (o, A) for o in owners]

    def __enter__(self):
        self.s = socket.create_connection(("127.0.0.1", VPORT))
        self.s.sendall(b"MONITOR\r\n")
        assert self.s.recv(5) == b"+OK\r\n"
        return self

    def __exit__(self, *_):
        time.sleep(0.2)
        self.s.settimeout(0.2)
        data = b""
        try:
            while True:
                data += self.s.recv(65536)
        except socket.timeout:
            pass
        self.s.close()
        self.seen = [ln for ln in data.decode(errors="replace").splitlines()
                     if any(n in ln for n in self.names)]


class SlowValkey:
    """A way to Valkey on which some requests, some replies, or the notifications
    can be made slow."""

    def __init__(self, port):
        self.port, self.request, self.reply, self.events, self.secs = port, b"", b"", False, 0.4
        self.ls = socket.create_server(("127.0.0.1", port))
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            c = self.ls.accept()[0]
            u = socket.create_connection(("127.0.0.1", VPORT))
            state = {"sub": False, "slow": False}
            threading.Thread(target=self.pump, args=(c, u, state, True), daemon=True).start()
            threading.Thread(target=self.pump, args=(u, c, state, False), daemon=True).start()

    def pump(self, src, dst, state, asking):
        try:
            while data := src.recv(65536):
                if asking:
                    state["sub"] |= b"PSUBSCRIBE" in data
                    state["slow"] = bool(self.reply) and self.reply in data
                    wait = self.request and self.request in data
                else:
                    wait = state["slow"] or (state["sub"] and self.events)
                if wait:
                    time.sleep(self.secs)
                dst.sendall(data)
        except OSError:
            pass
        for s in (src, dst):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


def subscribed(d, n=1):
    return until(lambda: d.text().count("subscribed to record changes") >= n, 10)


def warm(v, d):
    print("  -- repeated queries")
    v("SET", key("host"), "300|192.0.2.1")
    v("SET", key("deep.er.name"), "300|192.0.2.1")
    v("SET", key("host", "MX"), "300|10|mail." + A)
    time.sleep(0.5)
    qs = [("host", "A"), ("host", "AAAA"), ("host", "MX"), ("host", "TXT"), ("missing", "A"),
          ("a.b.c.missing", "AAAA"), ("er.name", "A")]
    first = [ask(d, *q) for q in qs]
    check([x[0] for x in first] == ["NOERROR"] * 4 + ["NXDOMAIN"] * 2 + ["NOERROR"] and
          [len(x[1]) for x in first] == [1, 0, 1, 0, 0, 0, 0], "answers are right", first)
    with Monitor(*{q[0] for q in qs}) as m:
        again = [ask(d, *q) for q in qs for _ in range(3)]
    check(again == [x for x in first for _ in range(3)], "and the same when repeated")
    check(not m.seen, "without one record command to Valkey", m.seen[:3])
    with urllib.request.urlopen("http://127.0.0.1:%d/metrics" % METRICS, timeout=5) as r:
        text = r.read().decode()
    hits = [ln.split()[1] for ln in text.splitlines()
            if ln.startswith('dns_record_cache_lookups_total{result="hit"}')]
    check(hits and int(hits[0]) > 20 and "dns_record_cache_up 1" in text, "metrics count the hits", hits)


def changes(v, d):
    print("  -- changes made in Valkey (apid, eppd, certd, dashboard)")
    nx, nodata = ("NXDOMAIN", []), ("NOERROR", [])
    v("SET", key("host"), "300|192.0.2.2")
    check(soon(d, ("NOERROR", ["192.0.2.2"]), "host"), "a changed address")
    ask(d, "host", "TXT")
    v("SET", key("host", "TXT"), "300|hello")
    check(soon(d, ("NOERROR", ['"hello"']), "host", "TXT"), "a type added where it was absent")
    ask(d, "host", "AAAA")
    v("SET", key("host", "AAAA"), "300|2001:db8::1")
    check(soon(d, ("NOERROR", ["2001:db8::1"]), "host", "AAAA"), "  and an IPv6 address")
    check(ask(d, "new") == nx and ask(d, "sub.new") == nx, "two names that do not exist")
    v("SET", key("sub.new"), "300|192.0.2.3")
    check(soon(d, ("NOERROR", ["192.0.2.3"]), "sub.new"), "  one is added")
    check(soon(d, nodata, "new"), "  so the name above it exists too")
    v("DEL", key("sub.new"))
    check(soon(d, nx, "sub.new") and soon(d, nx, "new"), "  deleted: both are gone")
    ask(d, "any.wild")
    v("SET", key("*.wild"), "300|192.0.2.4")
    check(soon(d, ("NOERROR", ["192.0.2.4"]), "any.wild"), "a wildcard")
    v("SET", key("any.wild", "TXT"), "300|x")
    check(soon(d, nodata, "any.wild"), "  which a record at the name itself hides")
    ask(d, "www.child")
    v("SET", key("child", "NS"), "300|ns.child." + A)
    check(until(lambda: not d.ask("www.child." + A, "A").flags & dns.flags.AA, 1, 0.005),
          "a delegation above a cached name")
    v("SET", key("lease", ns="ddns"), "192.0.2.5", "PX", "700")
    check(soon(d, ("NOERROR", ["192.0.2.5"]), "lease"), "a lease")
    check(soon(d, nx, "lease", secs=3), "  that ends")
    v("SET", key("reg", ns="srp"), "300|192.0.2.6")
    check(soon(d, ("NOERROR", ["192.0.2.6"]), "reg"), "an SRP registration")
    v("DEL", key("reg", ns="srp"))
    check(soon(d, nx, "reg"), "  that is withdrawn")

    late = []
    for i in range(150):
        update("u.%s. 0 ANY A\nu.%s. 300 IN A 192.0.2.%d" % (A, A, i))
        got = ask(d, "u")
        if got != ("NOERROR", ["192.0.2.%d" % i]):
            late.append((i, got))
    check(not late, "after an UPDATE is answered, the next query sees it (150 times)", late[:3])


def race(v, d):
    print("  -- changes while the name is being read")
    stop, errors = threading.Event(), []

    def reader():
        while not stop.is_set():
            try:
                ask(d, "busy")
            except (OSError, dns.exception.DNSException) as e:
                errors.append(repr(e))

    v("SET", key("busy"), "300|10.0.0.0")
    ts = [threading.Thread(target=reader) for _ in range(6)]
    for t in ts:
        t.start()
    stuck = []
    for i in range(1, 401):
        v("SET", key("busy"), "300|10.0.%d.%d" % (i >> 8, i & 255))
        want = ("NOERROR", ["10.0.%d.%d" % (i >> 8, i & 255)])
        if not soon(d, want, "busy"):
            stuck.append(i)
    stop.set()
    for t in ts:
        t.join()
    check(not stuck and not errors, "no old value stays (400 changes, 6 readers)", stuck or errors[:2])


def subscription(v, d):
    print("  -- the subscription is cut")
    v("SET", key("cut"), "300|192.0.2.10")
    ok = soon(d, ("NOERROR", ["192.0.2.10"]), "cut") and ask(d, "cut2")[0] == "NXDOMAIN"
    n = d.text().count("subscribed to record changes")
    v("CLIENT", "KILL", "TYPE", "pubsub")
    v("SET", key("cut"), "300|192.0.2.11")  # nobody is told
    v("SET", key("cut2"), "300|192.0.2.12")
    check(ok and soon(d, ("NOERROR", ["192.0.2.11"]), "cut", secs=0.5), "changes show meanwhile")
    check(subscribed(d, n + 1), "it comes back")
    check(ask(d, "cut") == ("NOERROR", ["192.0.2.11"]) and ask(d, "cut2") == ("NOERROR", ["192.0.2.12"]),
          "  and nothing from before is left")
    time.sleep(1.5)  # dnsd goes through its name index after a reconnect
    ask(d, "cut")
    with Monitor("cut") as m:
        ask(d, "cut")
    check(not m.seen, "  and the cache is used again", m.seen[:2])


def failures(v, d):
    print("  -- reads that fail")
    v("SET", key("later"), "300|192.0.2.20")
    time.sleep(0.3)
    v("ACL", "SETUSER", "default", "-get")
    got = ask(d, "later")
    v("ACL", "SETUSER", "default", "+get")
    check(got[0] == "SERVFAIL", "a record that Valkey refuses to give is not called absent", got)
    check(ask(d, "later") == ("NOERROR", ["192.0.2.20"]), "  and the failure is not remembered")

    print("  -- turned off while running")
    v("SET", "config:record_cache_ttl", "0")

    def live():
        with Monitor("later") as m:
            ask(d, "later")
        return bool(m.seen)
    check(until(live, 5), "every query reads Valkey again")
    v("DEL", "config:record_cache_ttl")


def refused(v, exe):
    print("  -- Valkey does not allow CONFIG SET, so changes may not be notified")
    d = K.Dnsd(exe, LOG)
    subscribed(d)
    d.stop()
    v("CONFIG", "SET", "notify-keyspace-events", "")
    v("ACL", "SETUSER", "default", "-config")
    d = K.Dnsd(exe, LOG)
    check(until(lambda: "[rcache] off" in d.text(), 10), "the log says that the cache is off")
    v("SET", key("quiet"), "300|192.0.2.30")
    first = ask(d, "quiet")
    v("SET", key("quiet"), "300|192.0.2.31")
    check(first[1] == ["192.0.2.30"] and ask(d, "quiet")[1] == ["192.0.2.31"],
          "and changes show at once")
    d.stop()
    v("ACL", "SETUSER", "default", "+config")


def races(v, exe):
    print("  -- a slow connection to Valkey")
    slow = SlowValkey(VPORT + 5)
    d = K.Dnsd(exe, LOG, DNS_VALKEY_PORT=str(slow.port))
    subscribed(d)
    until(lambda: "live reload active" in d.text(), 10)
    time.sleep(1)

    v("SET", key("old"), "300|192.0.2.40")
    slow.reply = key("old").encode()
    t = threading.Thread(target=ask, args=(d, "old"))
    t.start()
    time.sleep(0.15)  # the old value is on its way
    slow.reply = b""
    v("SET", key("old"), "300|192.0.2.41")
    t.join()
    check(ask(d, "old")[1] == ["192.0.2.41"], "a value read before a change is not kept after it")

    ask(d, "own")
    slow.events = True
    update("own.%s. 300 IN A 192.0.2.42" % A)
    got = ask(d, "own")
    slow.events = False
    check(got[1] == ["192.0.2.42"], "an UPDATE shows before Valkey notifies it", got)

    time.sleep(1)
    slow.request = b"ZADD"
    v("SET", key("x.above"), "300|192.0.2.43")
    time.sleep(0.15)
    ask(d, "above")  # the name index does not have x.above yet
    slow.request = b""
    check(soon(d, ("NOERROR", []), "above"), "an answer from before the name index is updated is not kept")
    d.stop()


def main():
    exe = sys.argv[1]
    v = K.Valkey()
    d = None
    try:
        v.setup(update_unsigned_allow="127.0.0.1")
        d = K.Dnsd(exe, LOG)
        check(subscribed(d), "on by default")
        warm(v, d)
        changes(v, d)
        race(v, d)
        subscription(v, d)
        failures(v, d)
        d.stop()
        check("Sanitizer" not in d.text() and "runtime error" not in d.text(), "no sanitizer report")
        races(v, exe)
        refused(v, exe)
    finally:
        for p in K.running:
            if p.poll() is None:
                p.kill()
        v.proc.kill()
    print("  %s" % ("OK" if not K.fails else "%d check(s) failed" % K.fails))
    sys.exit(1 if K.fails else 0)


if __name__ == "__main__":
    main()
