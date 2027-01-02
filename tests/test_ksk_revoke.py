#!/usr/bin/env python3
"""dnsd revokes the KSK that a rollover has replaced (RFC 5011), and resolverd follows
(CLAUDE-ksk-revoke.md; make check-ksk-revoke).

  test_ksk_revoke.py DIR     DIR holds dns_server_debug and resolverd_debug

One whole KSK rollover of a real dnsd, seen by a resolverd that has the old KSK as its anchor.
Its 30 days are made to pass in its file.
"""
import hashlib
import os
import pwd
import shutil
import subprocess
import sys
import time

import dns.dnssec
import dns.exception
import dns.message
import dns.name
import dns.query
import dns.rcode
import dns.rdatatype

import dnssec_keys as K
from dnssec_keys import A, PORT, VPORT, check, until

RES = PORT + 91
ZONE = dns.name.from_text(A)
RD = dns.rdatatype
DAY = 86400


def plain(k):
    """The hash of a DNSKEY as it was before it was revoked."""
    w = bytearray(k.to_wire())
    w[1] &= 0x7F
    return hashlib.sha256(w).hexdigest()


def main():
    d = os.path.abspath(sys.argv[1])
    v = K.Valkey()
    path = v.dir + "/state/anchors"
    os.mkdir(v.dir + "/state")
    os.chmod(v.dir, 0o755 if os.getuid() else 0o1777)
    if os.getuid() == 0:
        os.chown(v.dir + "/state", pwd.getpwnam("nobody").pw_uid, -1)
    try:
        v.setup(ksk_publish_hold=10**6, ksk_commit_hold=0)
        v("SET", "zone:%s:A:www.%s" % (A, A), "300|192.0.2.1")
        s = K.Dnsd(d + "/dns_server_debug", v.dir + "/dnsd")
        run(d, v, s, path)
    finally:
        for p in K.running:
            if p.poll() is None:
                p.kill()
        v.proc.kill()
        shutil.rmtree(v.dir, ignore_errors=True)
    print("  OK" if not K.fails else "  %d FAILED" % K.fails)
    sys.exit(1 if K.fails else 0)


def run(d, v, s, path):
    def keys():
        """{flags: [DNSKEY]}, and the tags that have signed the set with a valid signature."""
        r = s.ask(A, "DNSKEY", tcp=True)
        ks = next(x for x in r.answer if x.rdtype == RD.DNSKEY)
        by = {}
        for k in ks:
            by.setdefault(k.flags, []).append(k)
        signed = set()
        for x in (x for x in r.answer if x.rdtype == RD.RRSIG):
            for one in x:
                dns.dnssec.validate_rrsig(ks, one, {ZONE: ks})
                signed.add(one.key_tag)
        return by, signed

    def phase():
        return (v("GET", "dnssec:%s:ksk_rollover" % A) or "none").split("|")[0]

    def state():
        try:
            with open(path) as f:
                return {x.split()[1]: x.split()[2] for x in f if x.startswith(A + " ")}
        except FileNotFoundError:
            return None

    def days_pass(n):
        with open(path) as f:
            lines = [x.split() for x in f if not x.startswith("#")]
        with open(path, "w") as f:
            f.write("".join("%s %s %s %d\n" % (z, h, st, int(t) - n * DAY) for z, h, st, t in lines))
    first, _ = keys()
    old = first[257]
    env = dict(os.environ, ASAN_OPTIONS="detect_leaks=0", LISTEN_PORT=str(RES), DNSSEC_ANCHOR_FILE=path,
               DNSSEC_TRUST_ANCHORS=",".join("%s=%s" % (A, plain(k)) for k in old))

    def resolver(want, what):
        """Run a resolverd until its file says `want`, and ask it."""
        p = subprocess.Popen([d + "/resolverd_debug", "--upstream", "127.0.0.1:%d" % PORT, "--no-mdns", "--no-valkey"],
                             env=env, stdout=open(v.dir + "/res", "ab"), stderr=subprocess.STDOUT)
        K.running.append(p)
        check(until(lambda: state() == want, 15), what, (state(), want))

        def ask():
            try:
                q = dns.message.make_query("www." + A, "A", want_dnssec=True)
                return dns.query.udp(q, "127.0.0.1", port=RES, timeout=2)
            except (OSError, dns.exception.DNSException):
                return None
        until(ask, 10)
        r = ask()
        check(r and r.rcode() == 0 and r.flags & dns.flags.AD, "  and it validates the zone", r and r.to_text()[:200])
        p.terminate()
        p.wait()
    resolver({}, "resolverd starts with the KSKs of today")

    print("  -- double: old and new")
    v("SET", "config:zone:%s:ksk_rollover_request" % A, 1)
    check(until(lambda: phase() == "double" and len(keys()[0][257]) == 4, 15), "both sets are published", phase())
    new = [k for k in keys()[0][257] if k not in old]
    pending, valid = {plain(k): "pending" for k in new}, {plain(k): "valid" for k in new}
    resolver(pending, "resolverd sees the new KSKs")
    days_pass(31)
    resolver(valid, "31 days later it trusts them")

    print("  -- the old ones are revoked")
    v("SET", "config:ksk_publish_hold", 0)
    check(until(lambda: phase() == "none" and 385 in keys()[0], 20), "the rollover ends", phase())
    by, signed = keys()
    check({plain(k) for k in by[385]} == {plain(k) for k in old} and set(by[257]) == set(new) and len(by[256]) == 2,
          "DNSKEY: the new KSKs, and the old ones with the REVOKE bit", by)
    check(signed == {dns.dnssec.key_id(k) for k in by[385] + by[257]}, "signed by each of them", signed)
    for t in ("CDS", "CDNSKEY", "DS"):
        r = s.ask(A, t)
        rrs = next(x for x in r.answer if x.rdtype == RD.from_text(t))
        tags = {k.key_tag if t != "CDNSKEY" else dns.dnssec.key_id(k) for k in rrs}
        check(tags == {dns.dnssec.key_id(k) for k in new}, "%s: only the new ones" % t, tags)
    r = s.ask(A, "DNSKEY", tcp=True)
    check(len(r.to_wire(max_size=65535)) < 1232, "the DNSKEY answer fits in UDP", len(r.to_wire(max_size=65535)))
    for k in ("ksk_revoked", "ksk_ed25519_revoked", "ksk_revoke"):
        check(v("EXISTS", "dnssec:%s:%s" % (A, k)) == "1", "  %s is stored" % k)
    done = dict(valid, **{plain(k): "revoked" for k in old})
    resolver(done, "resolverd does not trust the old ones any more")
    if shutil.which("delv"):
        for who, ks, want in (("new", new, True), ("old", old, False)):
            with open(v.dir + "/anchors", "w") as f:
                f.write("trust-anchors {\n%s};\n" % "".join('"%s" static-key 257 3 %d "%s";\n' % (A, k.algorithm, k.to_text().split(" ", 3)[3].replace(" ", ""))
                                                            for k in ks))
            o = subprocess.run(["delv", "@127.0.0.1", "-p", str(PORT), "-a", v.dir + "/anchors", "+root=" + A, "www." + A, "A"],
                               capture_output=True, text=True, timeout=60)
            check(("; fully validated" in o.stdout) == want, "delv with the %s KSKs: %s" % (who, "valid" if want else "refused"),
                  (o.stdout + o.stderr)[-500:])

    print("  -- a restart, and the other rollover, meanwhile")
    s.proc.terminate()
    s.proc.wait()
    s = K.Dnsd(d + "/dns_server_debug", v.dir + "/dnsd2")
    check(keys()[0] == by or {f: set(x) for f, x in keys()[0].items()} == {f: set(x) for f, x in by.items()}, "the same keys after a restart")
    zsk = {plain(k) for k in by[256]}
    v("SET", "config:rollover_publish_hold", 0)
    v("SET", "config:rollover_commit_hold", 0)
    v("SET", "config:zone:%s:zsk_rollover_request" % A, 1)

    def zsk_done():
        now = keys()[0]
        return len(now[256]) == 2 and not zsk & {plain(k) for k in now[256]} and len(now.get(385, [])) == 2
    check(until(zsk_done, 20), "a ZSK rollover does not wait for it")

    print("  -- the end of it")
    time.sleep(3)
    check(385 in keys()[0], "they stay until ksk_revoke_hold is over (30 days by default)")
    serial = s.ask(A, "SOA").answer[0][0].serial
    v("SET", "config:ksk_revoke_hold", 1)
    check(until(lambda: 385 not in keys()[0], 15), "then they are gone")
    by, signed = keys()
    check(set(by[257]) == set(new) and signed == {dns.dnssec.key_id(k) for k in new}, "  the new KSKs are left")
    check(not v("KEYS", "dnssec:%s:ksk*revoke*" % A), "  the keys are deleted from Valkey", v("KEYS", "dnssec:*revoke*"))
    check(s.ask(A, "SOA").answer[0][0].serial != serial, "  the serial has changed")
    resolver(done, "resolverd goes on")
    with open(path) as f:
        check("revoked" in f.read(), "  and still knows what was revoked")

    print("  -- switched off, and a key that cannot be used")
    v("SET", "config:ksk_revoke_hold", 0)
    v("SET", "config:zone:%s:ksk_rollover_request" % A, 2)
    check(until(lambda: phase() == "none" and not set(new) & set(keys()[0][257]), 30), "a rollover with ksk_revoke_hold 0", phase())
    check(385 not in keys()[0] and not v("KEYS", "dnssec:%s:ksk*revoke*" % A), "  revokes nothing")
    v("SET", "dnssec:%s:ksk_revoked" % A, "nonsense")
    v("SET", "config:ksk_revoke_hold", 1000)
    v("SET", "dnssec:%s:ksk_revoke" % A, int(time.time()))
    s.proc.terminate()
    s.proc.wait()
    s = K.Dnsd(d + "/dns_server_debug", v.dir + "/dnsd3")
    by, _ = keys()
    check(385 not in by and len(by[257]) == 2 and s.ask("www." + A, "A").answer, "a revoked key that is damaged is left out, the zone works",
          s.text()[-500:])
    for n in ("dnsd", "dnsd2", "dnsd3", "res"):
        with open(v.dir + "/" + n, errors="replace") as f:
            t = f.read()
        check("Sanitizer" not in t and "runtime error" not in t, "no sanitizer report: " + n, t[-1500:])


if __name__ == "__main__":
    main()
