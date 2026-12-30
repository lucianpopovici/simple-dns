#!/usr/bin/env python3
"""The secondaries sign with the primary's DNSSEC keys, also during a rollover
(ADR-007 Add 4; make check-key-sync).

  test_key_sync.py DNSD     tools/dns-secret is next to tests/

Validators that cache take the keys from one server and answers from the other, at random.
Starts its own Valkeys.
"""
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request

import dns.dnssec
import dns.exception
import dns.name
import dns.rdatatype

import dnssec_keys as K
from dnssec_keys import A, METRICS, PORT, VPORT, check, until

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
SECRET = os.path.join(ROOT, "tools", "dns-secret")
V2, PORT2, METRICS2 = VPORT + 1, PORT + 5, METRICS + 5
PEER = "127.0.0.1:%d,127.0.0.1:%d" % (V2, PORT2)
HOLD, TTL = 4, 2  # seconds that a phase lasts, and that the validators cache
ZONE = dns.name.from_text(A)
RD = dns.rdatatype


def copy(*args, env=None, port=VPORT, **more):
    e = dict(os.environ, DNS_VALKEY_HOST="127.0.0.1", DNS_VALKEY_PORT=str(port), **more)
    e.update(env or {})
    r = subprocess.run([SECRET, "copy"] + list(args or (PEER,)), env=e, capture_output=True, text=True,
                       timeout=60, check=False)
    copy.out = r.stdout + r.stderr
    return r.returncode


def served(d):
    """(tags of all keys, tags that sign the SOA)"""
    k = [x for rs in d.ask(A, "DNSKEY", tcp=True).answer if rs.rdtype == RD.DNSKEY for x in rs]
    s = [x for rs in d.ask(A, "SOA").answer if rs.rdtype == RD.RRSIG for x in rs]
    return sorted(dns.dnssec.key_id(x) for x in k), sorted(x.key_tag for x in s)


def waiting():
    with urllib.request.urlopen("http://127.0.0.1:%d/metrics" % METRICS, timeout=3) as r:
        m = re.search(r'^dns_rollover_waiting_servers\{zone="%s"\} (\d+)' % A, r.read().decode(), re.M)
    return int(m[1]) if m else 0


class Validator(threading.Thread):
    """A resolver: DS from the parent (which follows the primary's CDS), the rest from any
    server; everything is cached for TTL seconds."""
    stop = False

    def __init__(self, servers):
        super().__init__(daemon=True)
        self.servers, self.cache, self.bogus, self.done = servers, {}, [], 0

    def get(self, name, rdtype, servers):
        k = (name, rdtype)
        if k not in self.cache or self.cache[k][0] < time.time():
            r = random.choice(servers).ask(name, rdtype, tcp=rdtype == "DNSKEY")
            self.cache[k] = (time.time() + TTL * random.uniform(0.5, 1), r)
        return self.cache[k][1]

    def one(self):
        ds = [x for rs in self.get(A, "CDS", self.servers[:1]).answer if rs.rdtype == RD.CDS for x in rs]
        keys = {rs.rdtype: rs for rs in self.get(A, "DNSKEY", self.servers).answer}
        good = [k for k in keys[RD.DNSKEY] for x in ds if k.flags == 257 and
                dns.dnssec.key_id(k) == x.key_tag and
                dns.dnssec.make_ds(ZONE, k, "SHA256").digest == x.digest]
        if not good:
            raise dns.dnssec.ValidationFailure("no key matches the DS")
        dns.dnssec.validate(keys[RD.DNSKEY], keys[RD.RRSIG], {ZONE: good})
        for name, t in (("www." + A, "A"), ("nx." + A, "A"), (A, "SOA")):
            r = self.get(name, t, self.servers)
            sets = r.answer or r.authority
            sigs = {(rs.name, rs.covers): rs for rs in sets if rs.rdtype == RD.RRSIG}
            for rs in sets:
                if rs.rdtype == RD.RRSIG:
                    continue
                if (rs.name, rs.rdtype) not in sigs:
                    raise dns.dnssec.ValidationFailure("%s %s is not signed" % (rs.name, RD.to_text(rs.rdtype)))
                dns.dnssec.validate(rs, sigs[rs.name, rs.rdtype], {ZONE: keys[RD.DNSKEY]})

    def run(self):
        while not self.stop:
            try:
                self.one()
                self.done += 1
            except (dns.dnssec.ValidationFailure, KeyError) as e:
                self.bogus.append("%s %r" % (time.strftime("%T"), e))
            except (OSError, dns.exception.Timeout):
                pass
            time.sleep(0.02)


class Copier(threading.Thread):
    """What the timer does, but as late as it may be."""

    def __init__(self, env):
        super().__init__(daemon=True)
        self.on, self.env = True, env
        self.start()

    def run(self):
        while self.on:
            time.sleep(random.uniform(0.2, 3))
            copy(env=self.env)


def roll(v, d, what, secs=60):
    """Ask for a rollover, and wait for its end."""
    n = d.text().count("complete — active")
    v("SET", "config:zone:%s:%s_rollover_request" % (A, what), int(time.time() * 10) % 10**9)
    return until(lambda: d.text().count("complete — active") > n, secs)


def watched(servers, fn):
    vs = [Validator(servers) for _ in range(4)]
    for x in vs:
        x.start()
    ok = fn()
    time.sleep(TTL + 1)
    for x in vs:
        x.stop = True
    for x in vs:
        x.join()
    return ok, [b for x in vs for b in x.bogus], sum(x.done for x in vs)


def main():
    exe = os.path.abspath(sys.argv[1])
    tmp = tempfile.mkdtemp(prefix="keysync-")
    lg = os.path.join(tmp, "dnsd")
    v, s = K.Valkey(), K.Valkey(V2)
    env = {k: "" for k in ("DNS_SECRETS_FILE",)}
    try:
        holds = {k: HOLD for k in ("rollover_publish_hold", "rollover_commit_hold", "ksk_publish_hold",
                                   "ksk_commit_hold")}
        v.setup(notify_targets="127.0.0.1:%d" % PORT2, **holds)
        s.setup(zone_role="secondary", primary_host="127.0.0.1", primary_port=PORT, primary_tls=0,
                soa_refresh=3600, soa_retry=1)
        s("SET", "config:metrics_port", METRICS2)
        s("SET", "config:dot_port", PORT2 + 2)
        for k in s("KEYS", "zone:*"):
            s("DEL", k)
        d = K.Dnsd(exe, lg + "1")

        def second(n, **more):
            x = K.Dnsd(exe, lg + n, port=PORT2, metrics=METRICS2, DNS_VALKEY_PORT=str(V2), **more)
            until(lambda: x.ask("www." + A, "A").answer, 20)
            return x
        d2 = second("2")

        print("  -- copy")
        check(served(d2) == ([], []), "a secondary makes no keys: it answers unsigned", served(d2))
        check(copy(env=env) == 0 and "%s: keys copied" % A in copy.out and "beta.test" in copy.out,
              "dns-secret copy", copy.out)
        check(served(d2) == served(d) and len(served(d)[0]) == 4, "it signs with the same keys at once",
              (served(d), served(d2)))
        check(copy(env=env) == 0 and copy.out == "", "again: nothing to do, nothing said", copy.out)
        check(copy("127.0.0.1:%d" % VPORT, env=env, port=V2) == 1 and "this is a secondary" in copy.out,
              "not from a secondary", copy.out)
        check(copy("127.0.0.1:%d" % VPORT, env=env) == 1 and "its keys are its own" in copy.out,
              "not into a primary", copy.out)
        ip = (subprocess.run(["hostname", "-I"], capture_output=True, text=True, check=False).stdout.split()
              or [""])[0]
        if re.fullmatch(r"[\d.]+", ip):
            s("CONFIG", "SET", "protected-mode", "no")
            s("CONFIG", "SET", "bind", "127.0.0.1 " + ip)
            there = "%s:%d,127.0.0.1:%d" % (ip, V2, PORT2)
            check(copy(there, env=env) == 1 and "in plaintext" in copy.out, "not in plaintext over a network",
                  copy.out)
            check(copy("--plain", there, env=env) == 0, "  unless told to", copy.out)
        keep = v("GET", "store:id")
        v("DEL", "store:id")
        check(copy(env=env) == 1 and "Nothing copied" in copy.out, "not from an emptied Valkey", copy.out)
        v("SET", "store:id", keep)
        z = "dnssec:%s:zsk" % A
        keep = v("GET", z)
        v("SET", z, "rubbish")
        check(copy(env=env) == 1 and s("GET", z) == keep, "a damaged key is not copied over a good one", copy.out)
        v("SET", z, keep)
        s("ACL", "SETUSER", "default", "resetkeys", "%R~*", "~dnssec:%s:ksk*" % A)
        v("SET", "dnssec:%s:ksk_created" % A, 5)
        v("SET", "dnssec:%s:zsk_created" % A, 5)
        before = {k: s("GET", k) for k in s("KEYS", "dnssec:%s:*" % A)}
        check(copy(env=env) == 1 and {k: s("GET", k) for k in s("KEYS", "dnssec:%s:*" % A)} == before,
              "all of a zone's keys or none", copy.out)
        s("ACL", "SETUSER", "default", "allkeys")
        copy(env=env)

        print("  -- rollovers")
        c = Copier(env)
        for what in ("zsk", "ksk"):
            old = served(d)
            ok, bogus, n = watched([d, d2], lambda w=what: roll(v, d, w))
            check(ok and served(d) != old and until(lambda: served(d) == served(d2), 8), "%s rollover, on both" %
                  what.upper(), d.text()[-600:])
            check(not bogus and n > 100, "  no validator saw a bogus answer (%d checks)" % n, bogus[:3])
        c.on = False
        c.join()

        print("  -- a server that is behind")
        n = d.text().count("commit — now signing")
        v("SET", "config:zone:%s:zsk_rollover_request" % A, 77)
        check(until(lambda: "has other keys" in d.text(), 15) and waiting() == 1,
              "no copy: the rollover waits, and says why", d.text()[-400:])
        copy(env=env)
        st = s("GET", "dnssec:%s:zsk_rollover" % A)
        d2.stop()
        time.sleep(HOLD + 3)
        check(d.text().count("commit — now signing") == n and waiting() == 1, "server down: it still waits")
        check(d.text().count("rollover waits") == 1, "  one message", d.text().count("rollover waits"))
        d2 = second("3")
        time.sleep(1)
        d.stop()
        time.sleep(HOLD + 3)
        check(s("GET", "dnssec:%s:zsk_rollover" % A) == st and "[Rollover]" not in d2.text(),
              "a secondary does not go on by itself", (st, s("GET", "dnssec:%s:zsk_rollover" % A)))
        d = K.Dnsd(exe, lg + "4")
        c = Copier(env)
        check(until(lambda: "complete — active" in d.text(), 40) and waiting() == 0,
              "with both servers back, it is finished", d.text()[-600:])
        c.on = False
        c.join()

        print("  -- without the wait (roll_wait_peers = 0)")
        v("SET", "config:zone:%s:roll_wait_peers" % A, 0)
        ok, bogus, n = watched([d, d2], lambda: roll(v, d, "zsk"))
        check(ok and bogus, "the validators do fail: this test can see it", (ok, n))
        v("DEL", "config:zone:%s:roll_wait_peers" % A)
        copy(env=env)
        check(served(d) == served(d2), "a copy repairs it")

        print("  -- sealed keys")
        keys = os.path.join(tmp, "all.keys")
        with open(os.open(keys, os.O_WRONLY | os.O_CREAT, 0o600), "w") as f:
            for x in ("dnssec", "tls", "acme", "auth", "token"):
                f.write(subprocess.run([SECRET, "keygen", x], capture_output=True, text=True, check=True).stdout)
        d.stop()
        d2.stop()
        d = K.Dnsd(exe, lg + "5", DNS_SECRETS_FILE=keys)
        d2 = second("6", DNS_SECRETS_FILE=keys)

        def enable(port):
            subprocess.run([SECRET, "enable", "--force"], check=True, capture_output=True, env=dict(
                os.environ, DNS_SECRETS_FILE=keys, DNS_VALKEY_HOST="127.0.0.1", DNS_VALKEY_PORT=str(port)))
        enable(VPORT)
        env = {"DNS_SECRETS_FILE": keys}
        check(copy(env=env) == 1 and "encryption is off there" in copy.out, "sealed here only: refused", copy.out)
        enable(V2)
        check(copy(env=env) == 0, "sealed on both sides", copy.out)
        k = "dnssec:%s:ksk" % A
        check(s("GET", k) == v("GET", k) and s("GET", k).startswith("enc:") and served(d) == served(d2),
              "  copied as it is, and it works")
        c = Copier(env)
        ok, bogus, n = watched([d, d2], lambda: roll(v, d, "zsk"))
        c.on = False
        c.join()
        check(ok and not bogus, "  a rollover too", (ok, bogus[:3]))
        d.stop()
        d2.stop()
        for f in sorted(os.listdir(tmp)):
            if not f.startswith("dnsd"):
                continue
            with open(os.path.join(tmp, f), errors="replace") as x:
                text = x.read()
            i = max(text.find("Sanitizer"), text.find("runtime error"))
            check(i < 0, "no sanitizer report in the log of %s" % f, text[max(i - 200, 0):i + 1500])
    finally:
        for p in K.running:
            if p.poll() is None:
                p.kill()
        for x in (v, s):
            x.proc.kill()
            shutil.rmtree(x.dir, ignore_errors=True)
        shutil.rmtree(tmp, ignore_errors=True)
    print("  OK" if not K.fails else "  %d FAILED" % K.fails)
    sys.exit(1 if K.fails else 0)


if __name__ == "__main__":
    main()
