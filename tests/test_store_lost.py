#!/usr/bin/env python3
"""A Valkey that was emptied is not an empty zone, nor a reason to make new keys
(CSA-KEY-002; make check-store-lost).

  test_store_lost.py DIR     DIR holds the *_debug binaries

Starts its own Valkeys.
"""
import os
import re
import shutil
import sys
import threading
import time
import urllib.request

import dns.edns
import dns.exception
import dns.flags
import dns.rcode

import dnssec_keys as K
from dnssec_keys import A, B, METRICS, PORT, VPORT, check, until
from h2_probe import H2, make_certs, tls_ctx
from test_write_failure import EPP, HTTP, HTTPS, Epp, obj, port_open, restart, start, update

V2, PORT2, METRICS2 = VPORT + 1, PORT + 5, METRICS + 5
ID = "store:id"


def save(v):
    return {k: v("LRANGE", k, 0, -1) if v("TYPE", k) == "list" else v("GET", k)
            for k in v("KEYS", "*") if v("TYPE", k) in ("string", "list")}


def load(v, data):
    """As a restore does it: the id last."""
    for k, x in sorted(data.items(), key=lambda kx: kx[0] == ID):
        if isinstance(x, list):
            v("RPUSH", k, *x)
        else:
            v("SET", k, x)


def metric(port=METRICS):
    with urllib.request.urlopen("http://127.0.0.1:%d/metrics" % port, timeout=3) as r:
        return int(re.search(r"^dns_store_lost (\d)", r.read().decode(), re.M)[1])


def verdict(d, name, rdtype="A"):
    try:
        r = d.ask(name, rdtype, do=False)
    except (OSError, dns.exception.DNSException) as e:
        return type(e).__name__
    return dns.rcode.to_text(r.rcode()) if r.rcode() or r.answer else "NODATA"


def running(v, exe, log, **config):
    v.setup(update_unsigned_allow="127.0.0.1", srp_enabled=1, ddns_sweep_secs=1, srp_sweep_secs=1,
            **config)
    d = K.Dnsd(exe, log)
    sid = v("GET", ID)
    check(re.fullmatch("[0-9a-f]{32}", sid or ""), "a new store gets an id", sid)
    check(update("lease.%s. 300 IN A 192.0.2.77" % A) == "NOERROR", "an UPDATE works")
    until(lambda: verdict(d, "lease." + A) == "NOERROR", 3)
    check(verdict(d, "no.such." + A) == "NXDOMAIN" and verdict(d, "www." + A, "MX") == "NODATA",
          "what is not there is denied")
    tags, data = d.tags(A), save(v)

    seen, stop = {}, threading.Event()

    def client(name, rdtype):
        while not stop.is_set():
            x = verdict(d, name, rdtype)
            seen.setdefault((name, rdtype), set()).add(x)
    ts = [threading.Thread(target=client, args=a, daemon=True) for a in
          (("www." + A, "A"), ("www." + B, "A"), ("lease." + A, "A"), (A, "NS"), (A, "SOA"),
           (A, "DNSKEY"))]
    for t in ts:
        t.start()
    time.sleep(1)
    v("FLUSHALL")
    check(until(lambda: metric() == 1, 3), "FLUSHALL: noticed within 3 s")
    r = d.ask("www." + A, "A", do=False)
    ede = [o for o in r.options if o.otype == dns.edns.OptionType.EDE] if r.edns >= 0 else []
    check(r.rcode() == dns.rcode.SERVFAIL and (not ede or ede[0].code == 14),
          "SERVFAIL for what was there", r.to_text())
    check(verdict(d, "no.such." + A) == "SERVFAIL", "  and for what was not")
    got = update("n.%s. 300 IN A 192.0.2.78" % A)
    check(got == "SERVFAIL", "UPDATE: SERVFAIL", got)
    os.kill(d.proc.pid, 1)  # SIGHUP
    time.sleep(4)  # rollover tick and both sweepers have run
    left = [k for k in v("KEYS", "*") if not k.startswith("stats:")]
    check(not left, "nothing is written, no key is made", left)
    v("SET", ID, "0" * 32)
    time.sleep(1.5)
    check(metric() == 1 and verdict(d, "www." + A) == "SERVFAIL", "another store's id does not count")
    v("DEL", ID)
    load(v, data)
    check(until(lambda: metric() == 0 and verdict(d, "www." + A) == "NOERROR", 10),
          "data restored: it answers again, without a restart")
    stop.set()
    for t in ts:
        t.join()
    check(all(x <= {"NOERROR", "SERVFAIL"} for x in seen.values()),
          "all that time, no client was told that a name or type does not exist", seen)
    check(d.tags(A) == tags, "the keys are the same", (d.tags(A), tags))
    v("SET", "zone:%s:A:later.%s" % (A, A), "300|192.0.2.3")
    check(until(lambda: verdict(d, "later." + A) == "NOERROR", 5) and
          update("n.%s. 300 IN A 192.0.2.78" % A) == "NOERROR", "and changes work")
    return d, sid, tags


def dnsd(v, exe, log):
    print("  -- dnsd, running")
    d, sid, tags = running(v, exe, log + "-1")
    print("  -- the same without the record cache")
    d.stop()
    d, sid, tags = running(v, exe, log + "-1b", record_cache_ttl=0)

    print("  -- Valkey restarts empty")
    data = save(v)
    v("SHUTDOWN", "NOSAVE")
    v.proc.wait()
    time.sleep(1.5)
    check(metric() == 0, "a Valkey that is down is not a lost store")
    restart(v)
    check(until(lambda: metric() == 1, 5) and verdict(d, "www." + A) == "SERVFAIL", "back empty: SERVFAIL")
    time.sleep(3)
    check(not [k for k in v("KEYS", "*") if not k.startswith("stats:")], "nothing is written")
    load(v, data)
    check(until(lambda: verdict(d, "www." + A) == "NOERROR", 40) and d.tags(A) == tags, "restored: it answers")

    print("  -- failover to a replica")
    r = K.Valkey(V2)
    r("REPLICAOF", "127.0.0.1", VPORT)
    until(lambda: r("GET", ID) == sid, 10)
    r("REPLICAOF", "NO", "ONE")
    v("SHUTDOWN", "NOSAVE")
    v.proc.wait()
    r("CONFIG", "SET", "port", VPORT)
    check(until(lambda: verdict(d, "www." + A) == "NOERROR", 10) and "lost its data" not in
          d.text().split("is back")[-1] and metric() == 0, "the replica has the same id")
    d.stop()
    r.proc.kill()
    r.proc.wait()
    shutil.rmtree(r.dir, ignore_errors=True)
    restart(v)

    print("  -- start")
    d = K.Dnsd(exe, log + "-2", DNS_STORE_ID=sid)
    check(d.proc.poll() == 1 and v("DBSIZE") == "0" and "FATAL" in d.text(),
          "DNS_STORE_ID and an empty Valkey: refuses, writes nothing", (d.proc.poll(), v("KEYS", "*")))
    load(v, data)
    d = K.Dnsd(exe, log + "-3", DNS_STORE_ID="f" * 32)
    check(d.proc.poll() == 1 and save(v) == data, "another id: refuses")
    d = K.Dnsd(exe, log + "-4", DNS_STORE_ID=sid)
    check(d.alive() and d.tags(A) == tags, "the right one: starts")
    d.stop()
    v("DEL", ID)
    v("SET", "schema:version", "1.2")
    d = K.Dnsd(exe, log + "-5")
    check(d.alive() and v("GET", ID) not in (None, sid) and d.tags(A) == tags and
          v("GET", "schema:version") == "1.3" and "store:id added" in d.text(),
          "a store from before gets an id and keeps its keys")
    d.stop()


def secondary(v, exe, log):
    print("  -- a secondary of a primary that lost its data")
    s = K.Valkey(V2)
    s.setup(zone_role="secondary", primary_host="127.0.0.1", primary_port=PORT, primary_tls=0,
            soa_refresh=1, soa_retry=1)
    s("SET", "config:metrics_port", METRICS2)
    s("SET", "config:dot_port", PORT2 + 2)
    for k in s("KEYS", "zone:*"):
        s("DEL", k)
    v.setup(notify_targets="127.0.0.1:%d" % PORT2)
    d = K.Dnsd(exe, log + "-primary")
    d2 = K.Dnsd(exe, log + "-secondary", port=PORT2, metrics=METRICS2, DNS_VALKEY_PORT=str(V2))
    check(until(lambda: verdict(d2, "www." + A) == "NOERROR", 20), "it has the zone")
    data = {k: x for k, x in save(s).items() if k.startswith("zone:")}
    v("FLUSHALL")
    until(lambda: metric() == 1, 3)
    try:
        r = d.ask(A, "AXFR", do=False, tcp=True)
        got = dns.rcode.to_text(r.rcode())
    except (OSError, dns.exception.DNSException) as e:
        got = type(e).__name__
    check(got not in ("NOERROR", "Timeout"), "AXFR is refused", got)
    time.sleep(3)
    now = {k: x for k, x in save(s).items() if k.startswith("zone:")}
    check(now == data and verdict(d2, "www." + A) == "NOERROR", "it keeps its copy and answers", now)
    s("FLUSHALL")
    check(until(lambda: metric(METRICS2) == 1, 3) and verdict(d2, "www." + A) == "SERVFAIL",
          "the secondary's own Valkey emptied: SERVFAIL")
    d.stop()
    d2.stop()
    s.proc.kill()
    shutil.rmtree(s.dir, ignore_errors=True)


def others(v, exe, lg, certs):
    print("  -- eppd, apid, certd")

    def text(f):
        with open(os.path.join(certs, f)) as x:
            return x.read()
    v.setup(eppd_enabled=1, eppd_port=EPP, eppd_tls_cert_pem=text("srv.pem"),
            eppd_tls_key_pem=text("srv.key"), eppd_mtls_ca_pem=text("ca.pem"), http_port=HTTP,
            https_port=HTTPS, http1_port=0, mtls_ca_pem=text("ca.pem"), acme_domain="www." + A,
            acme_ca="https://127.0.0.1:1/dir")
    v("SET", "config:eppd_registrar_pw:r1", "pw")
    v("SET", "cert:current", text("srv.pem") + text("srv.key"))
    v("SET", "schema:version", "1.3")
    sid = "a" * 32
    v("SET", ID, sid)
    data = save(v)
    ps = [start(exe["eppd"], [], lg + "/eppd"), start(exe["apid"], [], lg + "/apid", DNS_STORE_ID=sid)]
    until(lambda: port_open(EPP) and port_open(HTTPS), 20)
    c = Epp(certs)
    login = ("<login><clID>r1</clID><pw>pw</pw><options><version>1.0</version><lang>en</lang></options>"
             "<svcs><objURI>urn:ietf:params:xml:ns:domain-1.0</objURI></svcs></login>")

    def domain(op):
        return c(obj(op, "domain", "<domain:name>d1.%s</domain:name>" % A))

    def zone():
        h = H2(HTTPS, tls_ctx(certs, client=True))
        r = h.request("POST", "/zone", body=b"name=z.%s&type=A&value=192.0.2.8" % A.encode(),
                      ctype="text/plain")
        h.close()
        return r["status"]
    got = (c(login), domain("info"), zone())
    check(got == (1000, 2303, 201), "they work", got)
    v("FLUSHALL")
    got = [domain(op) for op in ("info", "check", "create", "delete")] + [Epp(certs)(login)]
    check(set(got) == {2400}, "eppd: 2400, no object is called absent", got)
    check(zone() == 503, "apid: 503")
    check(v("DBSIZE") == "0", "nothing is written", v("KEYS", "*"))
    load(v, data)
    # apid reloads its TLS material as the keys come back: until the client CA is in
    # again it does not know the client, and says 403
    st = []
    until(lambda: st.append(zone()) or st[-1] != 403, 10)
    got = (domain("info"), st[-1])
    check(got == (2303, 201), "restored: they work, the session too", got)
    for p in ps:
        p.terminate()
        p.wait()
    v("FLUSHALL")
    for n, argv in (("eppd", []), ("apid", []), ("certd", ["--once"])):
        p = start(exe[n], argv, lg + "/%s-start" % n, DNS_STORE_ID=sid)
        until(lambda: p.poll() is not None, 20)
        check(p.poll() == 1 and v("DBSIZE") == "0", "%s does not start on an empty store" % n,
              (p.poll(), v("KEYS", "*")))


def main():
    exe = {n: os.path.abspath(os.path.join(sys.argv[1], n + "_debug"))
           for n in ("dns_server", "certd", "apid", "eppd")}
    v = K.Valkey()
    tmp = v.dir
    lg = os.path.join(tmp, "logs")
    certs = os.path.join(tmp, "certs")
    os.mkdir(lg)
    os.mkdir(certs)
    make_certs(certs, san="DNS:localhost,IP:127.0.0.1")
    try:
        dnsd(v, exe["dns_server"], lg + "/dnsd")
        secondary(v, exe["dns_server"], lg + "/dnsd")
        others(v, exe, lg, certs)
        for f in sorted(os.listdir(lg)):
            with open(os.path.join(lg, f), errors="replace") as x:
                t = x.read()
            i = max(t.find("Sanitizer"), t.find("runtime error"))
            check(i < 0, "no sanitizer report in the log of %s" % f, t[max(i - 200, 0):i + 1500])
    finally:
        for p in K.running:
            if p.poll() is None:
                p.kill()
        v.proc.kill()
        shutil.rmtree(tmp, ignore_errors=True)
    print("  OK" if not K.fails else "  %d FAILED" % K.fails)
    sys.exit(1 if K.fails else 0)


if __name__ == "__main__":
    main()
