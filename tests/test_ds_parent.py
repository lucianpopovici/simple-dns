#!/usr/bin/env python3
"""dnsd answers for the DS of a child zone as its parent, and proves that a delegation has none
(CLAUDE-ds-parent.md; make check-ds-parent).

  test_ds_parent.py DIR     DIR holds dns_server_debug and resolverd_debug

Checked record by record, then with two validators that have only the parent's key: resolverd,
and delv of BIND 9 if it is installed.
"""
import hashlib
import os
import shutil
import socket
import subprocess
import sys
import threading
import time

import dns.dnssec
import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.query
import dns.rcode
import dns.rdatatype
import dns.rrset
from cryptography.hazmat.primitives.asymmetric import ec

import dnssec_keys as K
from dnssec_keys import A, B, PORT, check, until

UP = PORT + 71
ROOT = dns.name.from_text(A)
DS, NS, NSEC, NSEC3, SOA, RRSIG = 43, 2, 47, 50, 6, 46


def n(label):
    return dns.name.from_text((label + "." if label else "") + A)


class Resolver:
    """What a recursive server would send for zones that dnsd delegates to another server:
    `un` without signatures, `si` signed, both only here. All else is from dnsd."""

    def __init__(self):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.dnskey = dns.dnssec.make_dnskey(self.key.public_key(), 13, 257)
        self.ds = dns.dnssec.make_ds(n("si"), self.dnskey, "SHA256")
        self.u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.u.bind(("127.0.0.1", UP))
        threading.Thread(target=self.run, daemon=True).start()

    def run(self):
        while True:
            data, peer = self.u.recvfrom(4096)
            try:
                self.u.sendto(self.answer(dns.message.from_wire(data)), peer)
            except Exception as e:  # noqa: BLE001
                check(False, "the other server", repr(e))

    def answer(self, q):
        name, t = q.question[0].name, q.question[0].rdtype
        zone = next((z for z in (n("un"), n("si")) if name.is_subdomain(z) and (name != z or t != DS)), None)
        if not zone:
            return dns.query.tcp(q, "127.0.0.1", port=PORT, timeout=3).to_wire(max_size=65535)
        r = dns.message.make_response(q)
        r.flags |= dns.flags.RA
        if t == dns.rdatatype.DNSKEY and name == n("si"):
            s = [dns.rrset.from_rdata(name, 300, self.dnskey)]
        elif t == dns.rdatatype.A:
            s = [dns.rrset.from_text(name, 300, 1, "A", "192.0.2.7")]
        else:
            s = []
        for x in s:
            r.answer.append(x)
            if zone == n("si"):
                now = int(time.time())
                r.answer.append(dns.rrset.from_rdata(name, 300, dns.dnssec.sign(
                    x, self.key, zone, self.dnskey, inception=now - 99, expiration=now + 9999)))
        return r.to_wire()


def bitmap(s):
    return sorted(w * 256 + i * 8 + b for w, bits in s[0].windows for i, x in enumerate(bits) for b in range(8) if x & (0x80 >> b))


def main():
    d = os.path.abspath(sys.argv[1])
    for mode in ("nsec", "nsec3"):
        print("  -- " + mode)
        v = K.Valkey()
        try:
            run(d, v, mode)
        finally:
            for p in K.running:
                if p.poll() is None:
                    p.kill()
                    p.wait()
            v.proc.kill()
            v.proc.wait()
            shutil.rmtree(v.dir, ignore_errors=True)
    print("  OK" if not K.fails else "  %d FAILED" % K.fails)
    sys.exit(1 if K.fails else 0)


other = []


def run(d, v, mode):
    denial = NSEC if mode == "nsec" else NSEC3
    v.setup(dnssec_nsec_mode=mode)
    if not other:
        other.append(Resolver())
    si = other[0].ds

    def rec(t, label, val, zone=A):
        v("SET", "zone:%s:%s:%s" % (zone, t, (label + "." if label else "") + zone), val)
    # child zones of this server: with an NS in the parent, without, deeper, and with a DS stored
    for c in ("c", "bare", "x.y", "kept"):
        z = c + "." + A
        v("SET", "zone_table:" + z, "ns1.%s|h.%s|1|3600|900|604800|300|127.0.0.1|" % (z, z))
        rec("NS", "", "300|ns1." + z, z)
        rec("A", "www", "300|192.0.2.1", z)
    rec("NS", "c", "300|ns1.c." + A)
    rec("DS", "kept", "600|4660,13,2," + "ab" * 32)
    # delegations to another server; both have an address at the same name
    for c in ("un", "si", "broken"):
        rec("NS", c, "300|ns.%s.%s" % (c, A))
        rec("A", c, "300|192.0.2.8")
        rec("A", "ns." + c, "300|192.0.2.9")
    rec("DS", "si", "300|%d,%d,%d,%s" % (si.key_tag, si.algorithm, si.digest_type, si.digest.hex()))
    rec("DS", "broken", "300|nonsense")
    rec("A", "*", "300|192.0.2.5")
    dnsd = K.Dnsd(os.path.join(d, "dns_server_debug"), v.dir + "/log")

    def keys(zone):
        r = dnsd.ask(zone, "DNSKEY", tcp=True)
        return next(s for s in r.answer if s.rdtype == 48)
    until(lambda: dnsd.ask("www.x.y." + A, "A").flags & dns.flags.AA, 10)
    zsk = {ROOT: keys(A)}

    def ask(label, t, do=True):
        return dnsd.ask(n(label).to_text(), t, do=do)

    def rrset(section, name, t):
        """The set, and whether the parent alone has signed it."""
        s = next((x for x in section if x.rdtype == t and (name is None or x.name == name)), None)
        if s is None:
            return None, None
        sigs = [x for x in section if x.rdtype == RRSIG and x.covers == t and x.name == s.name]
        try:
            for x in sigs:
                for one in x:
                    dns.dnssec.validate_rrsig(s, one, zsk)
        except dns.exception.DNSException as e:
            return s, repr(e)
        return s, all(one.signer == ROOT for x in sigs for one in x) if sigs else "no signature"

    print("  the DS of a zone that is here too")
    for c in ("c", "bare", "x.y"):
        r = ask(c, "DS")
        s, ok = rrset(r.answer, n(c), DS)
        want = {dns.dnssec.make_ds(n(c), k, "SHA256") for k in keys(c + "." + A) if k.flags == 257}
        check(s is not None and ok is True and set(s) == want and r.flags & dns.flags.AA,
              "%s: fits its KSKs, signed by the parent" % c, (ok, r.to_text()[-900:]))
        check(not [x for x in ask(c, "DS", do=False).answer if x.rdtype == RRSIG], "  and without DO no signature")
        s = next(x for x in ask(c, "DNSKEY").answer if x.rdtype == RRSIG)
        check(s[0].signer == n(c), "  its DNSKEY is still its own")
    s, ok = rrset(ask("kept", "DS").answer, n("kept"), DS)
    check(s is not None and ok is True and [x.key_tag for x in s] == [4660] and s.ttl == 600, "a stored DS comes first", (s, ok))
    r = dnsd.ask(B, "DS")
    check(r.answer and r.answer[0].rdtype == DS, "a zone without its parent here: as before")

    print("  names above such a zone")
    for do in (True, False):
        r = ask("y", "A", do)
        check(r.rcode() == 0 and not r.answer, "y exists, as x.y is a zone: no data, no wildcard", r.to_text()[-600:])
    s, _ = rrset(ask("y", "A").authority, None, denial)
    check(s is not None and 128 not in bitmap(s), "  and the denial does not say NXNAME", s)
    check(ask("z", "A").answer, "another name has the wildcard")

    print("  a delegation to another server")
    for q, t in (("un", "DS"), ("www.un", "A"), ("un", "A"), ("un", "NS"), ("www.un", "DS")):
        r = ask(q, t)
        s, ok = rrset(r.authority, None, denial)
        want = [NS, RRSIG, NSEC] if mode == "nsec" else [NS]
        check(r.rcode() == 0 and not r.answer and s is not None and ok is True and bitmap(s) == want,
              "%s %s: signed proof that it has no DS" % (q, t), (ok, r.to_text()[-900:]))
        soa, refer = rrset(r.authority, ROOT, SOA)[0], rrset(r.authority, n("un"), NS)[0]
        if (q, t) == ("un", "DS"):
            check(soa is not None and refer is None and r.flags & dns.flags.AA, "  an answer, not a referral")
        else:
            check(soa is None and refer is not None and not r.flags & dns.flags.AA and r.additional, "  a referral with glue")
            check(not [x for x in r.authority if x.rdtype == RRSIG and x.covers == NS], "  its NS is not signed")
    r = ask("www.un", "A", do=False)
    check([x.rdtype for x in r.authority] == [NS], "without DO only the NS", r.authority)
    r = ask("www.si", "A")
    s, ok = rrset(r.authority, n("si"), DS)
    check(s is not None and list(s) == [si] and ok is True and not rrset(r.authority, None, denial)[0],
          "a referral to a signed zone has its DS", r.to_text()[-900:])
    r = ask("si", "DS")
    check(rrset(r.answer, n("si"), DS)[1] is True, "and a query gets it")
    r = ask("broken", "DS")
    check(r.rcode() == 2, "a DS that cannot be read: SERVFAIL, not a denial", r.rcode())
    s, _ = rrset(ask("www.broken", "A").authority, None, denial)
    check(s is None, "  nor is there one in the referral")
    v("DEL", "zone:%s:DS:si.%s" % (A, A))
    check(until(lambda: not ask("si", "DS").answer, 5), "a deleted DS is denied")
    rec("DS", "si", "300|%d,%d,%d,%s" % (si.key_tag, si.algorithm, si.digest_type, si.digest.hex()))
    until(lambda: ask("si", "DS").answer, 5)

    print("  validators with the key of the parent only")
    ksk = [k for k in zsk[ROOT] if k.flags == 257]
    names = [("www", "SECURE"), ("www.c", "SECURE"), ("www.bare", "SECURE"), ("www.x.y", "SECURE"), ("zz", "SECURE"),
             ("www.si", "SECURE"), ("www.un", "INSECURE")]
    env = dict(os.environ, ASAN_OPTIONS="detect_leaks=0",
               DNSSEC_TRUST_ANCHORS=",".join("%s=%s" % (A, hashlib.sha256(k.to_wire()).hexdigest()) for k in ksk))
    for name, want in names + [("www.kept", "failed")]:
        o = subprocess.run([os.path.join(d, "resolverd_debug"), "--upstream", "127.0.0.1:%d" % UP, "--no-mdns", "--no-valkey",
                            name + "." + A], env=env, capture_output=True, text=True)
        got = o.stdout.split("DNSSEC: ")[1].split()[0] if "DNSSEC: " in o.stdout else "failed"
        check(got == want, "resolverd: %s is %s" % (name, want), o.stdout[:500] + o.stderr[-500:])
    if not shutil.which("delv"):
        print("  SKIP  delv is not installed")
        check(os.environ.get("CHECK_STRICT") != "1", "delv is there")
    else:
        with open(v.dir + "/anchors", "w") as f:
            f.write("trust-anchors {\n%s};\n" % "".join('"%s" static-key 257 3 %d "%s";\n' % (A, k.algorithm, k.to_text().split(" ", 3)[3].replace(" ", ""))
                                                        for k in ksk))
        for name, want in names + [("www.kept", "failed")]:
            o = subprocess.run(["delv", "@127.0.0.1", "-p", str(UP), "-a", v.dir + "/anchors", "+root=" + A, name + "." + A, "A"],
                               capture_output=True, text=True, timeout=60)
            out = o.stdout + o.stderr
            got = "SECURE" if "; fully validated" in out else "INSECURE" if "; unsigned answer" in out else "failed"
            check(got == want, "delv: %s is %s" % (name, want), out[-700:])
    check(dnsd.alive() and "Sanitizer" not in dnsd.text() and "runtime error" not in dnsd.text(), "no sanitizer report", dnsd.text()[-1500:])


if __name__ == "__main__":
    main()
