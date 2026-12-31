#!/usr/bin/env python3
"""A KSK rollover follows the parent's DS, and the parent can act on the CDS
(CLAUDE-ksk-hsm.md Fixes 1 and 2; make check-ksk-ds).

  test_ksk_ds.py DNSD

The parent is played by small servers in here. It changes the DS only by what BIND's
dnssec-cds makes of the CDS; without dnssec-cds, by its own check. Starts its own Valkey.
"""
import os
import random
import shutil
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request

import dns.dnssec
import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdatatype
import dns.rrset

import dnssec_keys as K
from dnssec_keys import A, B, METRICS, check, until

SECRET = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "tools", "dns-secret"))
RD = dns.rdatatype
ZONE = dns.name.from_text(A)
HOLD, TTL = 2, 3


class Parent:
    """A server of the zone `test`: DS of A, over TCP and UDP."""

    def __init__(self, addr="127.0.0.1", port=0):
        self.ds, self.ttl, self.mode, self.ns = [], TTL, "ok", {}
        me = self

        class TCP(socketserver.BaseRequestHandler):
            def handle(self):
                n = int.from_bytes(self.request.recv(2), "big")
                r = me.reply(self.request.recv(n))
                if r:
                    self.request.sendall(len(r).to_bytes(2, "big") + r)

        class UDP(socketserver.BaseRequestHandler):
            def handle(self):
                r = me.reply(self.request[0])
                if r:
                    self.request[1].sendto(r, self.client_address)

        socketserver.ThreadingTCPServer.allow_reuse_address = True
        self.tcp = socketserver.ThreadingTCPServer((addr, port), TCP)
        self.port = self.tcp.server_address[1]
        self.udp = socketserver.ThreadingUDPServer((addr, self.port), UDP)
        for s in (self.tcp, self.udp):
            s.daemon_threads = True
            threading.Thread(target=s.serve_forever, daemon=True).start()

    def reply(self, wire):
        q = dns.message.from_wire(wire)
        name, t = q.question[0].name, q.question[0].rdtype
        r = dns.message.make_response(q)
        r.flags |= dns.flags.AA
        if self.mode == "silent":
            return None
        if self.mode == "servfail":
            r.set_rcode(dns.rcode.SERVFAIL)
        elif self.mode == "referral":
            r.flags &= ~dns.flags.AA
        elif (str(name), t) in self.ns:
            r.answer.append(dns.rrset.from_text_list(name, 60, 1, t, self.ns[str(name), t]))
        elif t == RD.DS and name == ZONE:
            if self.ds:
                r.answer.append(dns.rrset.from_text_list(name, self.ttl, 1, "DS", self.ds))
        elif self.ns:
            r.set_rcode(dns.rcode.NXDOMAIN)
        return r.to_wire()


def ds_check(**env):
    e = dict(os.environ, DNS_VALKEY_HOST="127.0.0.1", DNS_VALKEY_PORT=str(K.VPORT), DNS_SECRETS_FILE="", **env)
    r = subprocess.run([SECRET, "ds-check"], env=e, capture_output=True, text=True, check=False)
    ds_check.out = r.stdout + r.stderr
    return r.returncode


class Timer(threading.Thread):
    def __init__(self):
        super().__init__(daemon=True)
        self.on = True
        self.start()

    def run(self):
        while self.on:
            ds_check()
            time.sleep(0.5)

    def end(self):
        self.on = False
        self.join()


def keyset(d):
    out = []
    for t in ("DNSKEY", "CDS", "CDNSKEY"):
        out += d.ask(A, t, tcp=True).answer
    return out


def new_ds(d, old, tmp):
    """The DS that dnssec-cds, or the check of RFC 7344 section 4.1, makes of the CDS."""
    sets = keyset(d)
    if shutil.which("dnssec-cds"):
        with open(tmp + "/keyset", "w") as f:
            f.write("\n".join(r.to_text() for r in sets) + "\n")
        with open(tmp + "/dsset", "w") as f:
            f.write("".join("%s. %d IN DS %s\n" % (A, TTL, x) for x in old))
        r = subprocess.run(["dnssec-cds", "-a", "SHA-256", "-s", "-86400", "-f", tmp + "/keyset", "-d",
                            tmp + "/dsset", A], capture_output=True, text=True,
                           env={"PATH": os.environ["PATH"]}, check=False)
        if r.returncode:
            return None, r.stderr[-400:]
        words = [line.split("DS", 1)[1].split() for line in r.stdout.splitlines()]
        return [" ".join(w[:3] + ["".join(w[3:]).lower()]) for w in words], ""
    by = {(s.rdtype, s.covers): s for s in sets}
    keys = [k for k in by[RD.DNSKEY, 0] if any(str(dns.dnssec.make_ds(ZONE, k, "SHA256")) == x for x in old)]
    try:
        for t in (RD.DNSKEY, RD.CDS):
            dns.dnssec.validate(by[t, 0], by[RD.RRSIG, t], {ZONE: keys})
    except dns.dnssec.ValidationFailure as e:
        return None, repr(e)
    return [str(x) for x in by[RD.CDS, 0]], ""


class Validator(threading.Thread):
    """Keeps a DS from one of the parents, and DNSKEY, for up to their TTL."""

    def __init__(self, d, parents):
        super().__init__(daemon=True)
        self.d, self.parents, self.on, self.bogus, self.n = d, parents, True, [], 0
        self.start()

    def run(self):
        ds, until_ = [], 0
        while self.on:
            if time.time() > until_:
                ds, until_ = list(random.choice(self.parents).ds), time.time() + TTL * random.uniform(0.5, 1)
            try:
                r = self.d.ask(A, "DNSKEY", tcp=True)
                keys, sigs = r.answer[0], r.answer[1]
                good = [k for k in keys if str(dns.dnssec.make_ds(ZONE, k, "SHA256")) in ds]
                dns.dnssec.validate(keys, sigs, {ZONE: good})
                self.n += 1
            except dns.dnssec.ValidationFailure as e:
                self.bogus.append("%s %r %s" % (time.strftime("%T"), e, [x.split()[0] for x in ds]))
            except (OSError, dns.exception.DNSException):
                pass
            time.sleep(0.05)

    def end(self):
        self.on = False
        self.join()


def waiting():
    with urllib.request.urlopen("http://127.0.0.1:%d/metrics" % METRICS, timeout=5) as r:
        return 'dns_ksk_rollover_waiting_for_ds{zone="%s"} 1' % A in r.read().decode()


def phase(v):
    return (v("GET", "dnssec:%s:ksk_rollover" % A) or "none").split("|")[0]


def stays(v, what, secs=HOLD + 3):
    end = time.time() + secs
    while time.time() < end:
        if phase(v) != what:
            return False
        time.sleep(0.2)
    return True


def resolver(v, p):
    """The parent is found through /etc/resolv.conf: needs a mount namespace and port 53."""
    v("DEL", "config:parent_servers")
    try:
        rs, sv = Parent("127.0.0.53", 53), Parent("127.0.0.54", 53)
    except OSError as e:
        print("  SKIP  finding the parent through the resolver: %s" % e)
        return
    names = {("test.", RD.NS): ["ns.parent.test."], ("ns.parent.test.", RD.A): ["127.0.0.54"]}
    rs.ns, sv.ds = names, p.ds
    f = tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False)
    f.write("nameserver 127.0.0.53\n")
    f.close()
    os.chmod(f.name, 0o644)
    cmd = ["unshare", "-m", "sh", "-c", "mount --bind %s /etc/resolv.conf && exec %s ds-check" % (f.name, SECRET)]
    e = dict(os.environ, DNS_VALKEY_HOST="127.0.0.1", DNS_VALKEY_PORT=str(K.VPORT), DNS_SECRETS_FILE="")
    v("DEL", "parent_ds:" + A)
    r = subprocess.run(cmd, env=e, capture_output=True, text=True, check=False)
    os.unlink(f.name)
    if "ermitted" in r.stderr or "denied" in r.stderr:
        print("  SKIP  finding the parent through the resolver: %s" % r.stderr.strip())
        return
    check("%s: DS at the parent: " % A in r.stdout and all(" %s/" % x.split()[0] in r.stdout for x in p.ds), "the parent is found through the resolver",
          (r.returncode, r.stdout, r.stderr))
    check("%s: no DS at the parent" % B in r.stdout, "  a zone without a DS there", r.stdout)


def main():
    tmp = tempfile.mkdtemp(prefix="kskds-")
    os.chmod(tmp, 0o755)
    v = K.Valkey()
    K.running.append(v.proc)
    try:
        p = [Parent(), Parent()]
        v.setup(ksk_publish_hold=HOLD, ksk_commit_hold=HOLD, ksk_wait_ds=1,
                parent_servers=" ".join("127.0.0.1:%d" % x.port for x in p))
        v("DEL", "zone_table:" + B)
        d = K.Dnsd(os.path.abspath(sys.argv[1]), tmp + "/dnsd")
        first = d.tags(A)
        cds = [str(x) for rs in d.ask(A, "CDS").answer if rs.rdtype == RD.CDS for x in rs]
        by = {rs.covers: {s.key_tag for s in rs} for rs in keyset(d) if rs.rdtype == RD.RRSIG}
        check(by[RD.CDS] == by[RD.CDNSKEY] == by[RD.DNSKEY] == set(first), "CDS and CDNSKEY are signed by the KSKs", by)
        for x in p:
            x.ds = list(cds)
        got, why = new_ds(d, cds, tmp)
        check(got and sorted(got) == sorted(cds), "%s accepts them" %
              ("dnssec-cds" if shutil.which("dnssec-cds") else "the parent"), why)

        print("  -- a parent that does nothing")
        watch = [Validator(d, p) for _ in range(3)]
        v("SET", "config:zone:%s:ksk_rollover_request" % A, "1")
        check(until(lambda: phase(v) == "double", 10), "the rollover starts")
        check(stays(v, "double") and until(lambda: "nobody has looked" in d.text(), 5), "no check of the DS: it waits",
              d.text()[-500:])
        t = Timer()
        check(stays(v, "double"), "the DS is still the old one: it waits")
        check(waiting(), "  and /metrics says so")
        p[0].ds, why = new_ds(d, p[0].ds, tmp)
        check(p[0].ds and len(p[0].ds) == 4, "the parent takes old and new from the CDS", (p[0].ds, why))
        check(stays(v, "double"), "one of its two servers has not got them yet: it waits")
        p[1].mode = "silent"
        p[1].ds = list(p[0].ds)
        check(stays(v, "double"), "a server that does not answer: it waits", ds_check.out)
        for mode in ("servfail", "referral"):
            p[1].mode = mode
            time.sleep(1)
            check(ds_check() == 1 and "gives no answer" in ds_check.out, "  so does one with %s" % mode, ds_check.out)
        check(phase(v) == "double", "  still waiting")
        p[1].mode = "ok"
        check(until(lambda: phase(v) == "retire", 15), "all have it: on to the next phase", d.text()[-500:])
        check(stays(v, "retire"), "the old DS is still there: it waits")
        got, why = new_ds(d, p[0].ds, tmp)
        check(got and len(got) == 2, "the parent takes the new ones alone", (got, why))
        gone = time.time()
        for x in p:
            x.ds = list(got or x.ds)
        check(until(lambda: phase(v) == "none", 20) and time.time() - gone >= TTL,
              "finished, not before the TTL of the old DS is over", time.time() - gone)
        check(until(lambda: not set(first) & set(d.tags(A)), 5), "  with the new KSKs", (first, d.tags(A)))
        time.sleep(TTL + 1)
        for x in watch:
            x.end()
        check(not any(x.bogus for x in watch) and sum(x.n for x in watch) > 100,
              "no validator saw a bogus zone (%d checks)" % sum(x.n for x in watch), [x.bogus[:2] for x in watch])
        check(not waiting(), "/metrics is quiet again")

        print("  -- without the wait (ksk_wait_ds = 0), as before")
        w = Validator(d, p)
        v("SET", "config:zone:%s:ksk_wait_ds" % A, "0")
        v("SET", "config:zone:%s:ksk_rollover_request" % A, "2")
        until(lambda: phase(v) != "none", 10)
        check(until(lambda: phase(v) == "none", 20), "it goes on by time alone")
        time.sleep(2)
        w.end()
        check(w.bogus, "and the zone is bogus: this test can see it")
        v("DEL", "config:zone:%s:ksk_wait_ds" % A)

        print("  -- no DS at the parent at all")
        for x in p:
            x.ds = []
        v("SET", "config:zone:%s:ksk_rollover_request" % A, "3")
        until(lambda: phase(v) != "none", 10)
        check(until(lambda: phase(v) == "none", 25), "nothing to break: time alone decides", d.text()[-500:])
        t.end()
        v("SET", "parent_ds:" + A, "%d|1|1||" % (time.time() - 3700))
        v("SET", "config:zone:%s:ksk_rollover_request" % A, "4")
        until(lambda: phase(v) != "none", 10)
        check(stays(v, "double"), "a check from more than an hour ago does not count")
        v("SET", "parent_ds:" + A, "junk")
        check(stays(v, "double"), "nor does rubbish")
        v("SET", "zone_table:" + B, "ns1.%s|h.%s|1|3600|900|604800|300|127.0.0.1|" % (B, B))
        until(lambda: d.tags(B), 10)
        for x in p:
            x.ds = list(cds)
        resolver(v, p[0])
        v("SET", "config:zone_role", "secondary")
        check(ds_check() == 1 and "secondary" in ds_check.out, "not on a secondary")
        d.stop()
        i = max(d.text().find("Sanitizer"), d.text().find("runtime error"))
        check(i < 0, "no sanitizer report", d.text()[max(i - 200, 0):i + 1500])
    finally:
        for x in K.running:
            if x.poll() is None:
                x.kill()
        shutil.rmtree(tmp, ignore_errors=True)
        shutil.rmtree(v.dir, ignore_errors=True)
    print("  OK" if not K.fails else "  %d FAILED" % K.fails)
    sys.exit(1 if K.fails else 0)


if __name__ == "__main__":
    main()
