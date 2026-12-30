#!/usr/bin/env python3
"""tools/dns-backup: take, check, restore (ADR-007 Add 2; make check-backup).

  test_backup.py DNSD     tools/dns-backup and tools/dns-secret are next to tests/

Starts its own Valkeys and dnsds, and a small DNS server that plays the parent.
"""
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request

import dns.exception
import dns.flags
import dns.message
import dns.rcode
import dns.rrset

import dnssec_keys as K
from dnssec_keys import A, B, METRICS, PORT, VPORT, check, until
from test_write_failure import update

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
TOOL = os.path.join(ROOT, "tools", "dns-backup")
SECRET = os.path.join(ROOT, "tools", "dns-secret")
V2, PORT2, METRICS2, PARENT = VPORT + 1, PORT + 5, METRICS + 5, PORT + 20
TABLE = "ns1.%s|h.%s|1|3600|3600|604800|300|127.0.0.1|%s"


class Parent:
    """Answers DS questions from self.ds: zone -> list of rdata texts, None = SERVFAIL."""

    def __init__(self):
        self.ds, self.aa = {}, False
        self.s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.s.bind(("127.0.0.1", PARENT))
        threading.Thread(target=self.run, daemon=True).start()

    def run(self):
        while True:
            q, who = self.s.recvfrom(4096)
            m = dns.message.from_wire(q)
            r = dns.message.make_response(m)
            name = m.question[0].name.to_text(True)
            if self.ds.get(name, []) is None:
                r.set_rcode(dns.rcode.SERVFAIL)
            elif self.ds.get(name):
                r.answer.append(dns.rrset.from_text(name + ".", 60, "IN", "DS", *self.ds[name]))
                r.flags |= dns.flags.AA if self.aa else 0
            self.s.sendto(r.to_wire(), who)


class T:
    def __init__(self, dirname):
        self.dir = dirname
        self.env = dict(os.environ, DNS_VALKEY_HOST="127.0.0.1", DNS_VALKEY_PORT=str(VPORT),
                        DNS_BACKUP_RESOLVER="127.0.0.1:%d" % PARENT)
        for k in ("DNS_SECRETS_FILE", "DNS_BACKUP_FILTER", "DNS_BACKUP_UNFILTER", "TMPDIR",
                  "DNS_VALKEY_PASSWORD"):
            self.env.pop(k, None)

    def __call__(self, *args, **env):
        e = {k: v for k, v in dict(self.env, **env).items() if v is not None}
        r = subprocess.run([TOOL] + list(args), env=e, capture_output=True, text=True, timeout=120, check=False)
        self.out = r.stdout + r.stderr
        return r.returncode

    def files(self):
        return sorted(f for f in os.listdir(self.dir) if not f.startswith(".") and not f.endswith(".txt"))


def answers(d, name, rdtype="A"):
    try:
        return [x.to_text() for rs in d.ask(name, rdtype, do=False).answer for x in rs]
    except (OSError, dns.exception.DNSException):
        return []


def contents(v):
    out = {}
    for k in v("KEYS", "*"):
        t = v("TYPE", k)
        out[k] = (v("GET", k) if t == "string" else v("LRANGE", k, 0, -1) if t == "list" else
                  sorted(v("SMEMBERS", k)) if t == "set" else v("OBJECT", "ENCODING", k))
    return out


def ds_of(t, v, **env):
    """What the parent would hold, from dns-secret check."""
    r = subprocess.run([SECRET, "check"], env=dict(t.env, **env), capture_output=True, text=True, check=False)
    out = {}
    for line in r.stdout.splitlines():
        f = line.split("\t")
        if len(f) == 7 and f[0].endswith(":ksk"):
            out[f[0].split(":")[1]] = ["%s %s 2 %s" % (f[5], f[4], f[6])]
    return out


def last_metric():
    with urllib.request.urlopen("http://127.0.0.1:%d/metrics" % METRICS, timeout=3) as r:
        m = re.search(r"^dns_backup_last_timestamp_seconds (\d+)", r.read().decode(), re.M)
    return int(m[1]) if m else 0


def main():
    exe = os.path.abspath(sys.argv[1])
    tmp = tempfile.mkdtemp(prefix="backup-")
    bdir = os.path.join(tmp, "backups")
    os.mkdir(bdir)
    v, s, parent, t = K.Valkey(), K.Valkey(V2), Parent(), T(bdir)
    lg = os.path.join(tmp, "dnsd")
    pw = os.path.join(tmp, "pw")
    with open(pw, "w") as f:
        f.write("a passphrase\n")
    enc = "openssl enc -aes-256-cbc -pbkdf2 -pass file:%s" % pw
    seal = dict(DNS_BACKUP_FILTER=enc)
    unseal = dict(DNS_BACKUP_UNFILTER=enc.replace(" enc ", " enc -d "))
    try:
        print("  -- take")
        v.setup(update_unsigned_allow="127.0.0.1", notify_targets="127.0.0.1:%d" % PORT2)
        v("SET", "zone_table:" + B, TABLE % (B, B, "127.0.0.1:%d" % PORT2))
        v("SET", "epp:domain:d1." + A, "x")
        v("SET", "epp:contact:c1", "y")
        v("SET", "blob", "z" * 200000)
        v("SET", "ddns:%s:A:lease.%s" % (A, A), "192.0.2.50", "EX", 5000)
        v("SET", "ddns:%s:A:short.%s" % (A, A), "192.0.2.51", "EX", 3)
        s.setup(zone_role="secondary", primary_host="127.0.0.1", primary_port=PORT, primary_tls=0,
                soa_refresh=3600, soa_retry=1)
        s("SET", "config:metrics_port", METRICS2)
        s("SET", "config:dot_port", PORT2 + 2)
        for k in s("KEYS", "zone:*"):
            s("DEL", k)
        d = K.Dnsd(exe, lg + "1")
        d2 = K.Dnsd(exe, lg + "2", port=PORT2, metrics=METRICS2, DNS_VALKEY_PORT=str(V2))
        until(lambda: answers(d2, "www." + A) and answers(d2, "www." + B), 20)
        tags = {z: d.tags(z) for z in (A, B)}
        parent.ds = ds_of(t, v)
        check(len(parent.ds) == 2 and all(int(x[0].split()[0]) in tags[z] for z, x in parent.ds.items()),
              "dns-secret check knows the key tags", (parent.ds, tags))
        check(t("take", bdir) == 1 and "readable" in t.out and not t.files(), "not without encryption", t.out)
        check(v("GET", "backup:wanted") == "1", "dnsd asks for a backup of its new keys")
        stop = threading.Event()

        def load():
            i = 0
            while not stop.is_set():
                update("load%d.%s. 300 IN A 192.0.2.9" % (i % 50, A))
                i += 1
        w = threading.Thread(target=load, daemon=True)
        w.start()
        time.sleep(0.5)
        rc = t("take", "--if-wanted", bdir, **seal)
        stop.set()
        w.join()
        check(rc == 0 and len(t.files()) == 1 and "The backup is good" in t.out, "taken under load", t.out)
        check(t.out.count("DS matches") == 2 and "1 contact, 1 domain" in t.out, "  it says what is in it", t.out)
        f1 = os.path.join(bdir, t.files()[0])
        with open(f1, "rb") as f:
            raw = f.read()
        check(os.stat(f1).st_mode & 0o777 == 0o600 and b"REDIS" not in raw[:20] and A.encode() not in raw,
              "  encrypted, readable for the owner only")
        check(not v("GET", "backup:wanted") and t("take", "--if-wanted", bdir, **seal) == 0 and
              len(t.files()) == 1, "nothing to do without a new key", t.out)
        check(until(lambda: abs(last_metric() - time.time()) < 60, 15), "dnsd reports when it was taken")
        check(not [x for x in os.listdir("/dev/shm") if x.startswith("dns-backup-")], "no plain copy is left")

        print("  -- check")
        check(t("check", f1, **unseal) == 0, "it is good", t.out)
        check(t("check", f1) == 1 and "DNS_BACKUP_UNFILTER" in t.out, "encrypted, and no way to open it", t.out)
        with open(pw + "2", "w") as f:
            f.write("another\n")
        check(t("check", f1, DNS_BACKUP_UNFILTER=unseal["DNS_BACKUP_UNFILTER"] + "2") == 1, "the wrong key", t.out)
        broken = os.path.join(tmp, "broken")
        with open(broken, "wb") as f:
            f.write(raw[:len(raw) // 2] + bytes([raw[len(raw) // 2] ^ 1]) + raw[len(raw) // 2 + 1:])
        check(t("check", broken, **unseal) == 1, "one bit changed", t.out)
        shutil.copy(f1 + ".txt", broken + ".txt")
        check(t("check", broken, **unseal) == 1 and "damaged" in t.out, "  with its .txt, before it is opened", t.out)
        old = dict(parent.ds)
        parent.ds = {A: ["12345 13 2 " + "ab" * 32], B: None}
        check(t("check", f1, **unseal) == 1 and "%s: no key matches the DS" % A in t.out and
              "%s: cannot ask" % B in t.out, "a KSK that the parent does not know; a parent that fails", t.out)
        check(t("check", "--no-ds", f1, **unseal) == 0, "  --no-ds", t.out)
        parent.ds, parent.aa = old, True
        check(t("check", f1, **unseal) == 0 and "server of the zone itself" in t.out,
              "the zone's own server is not taken for the parent", t.out)
        parent.aa, parent.ds = False, {}
        check(t("check", f1, **unseal) == 0 and t.out.count("no DS at the parent") == 2, "unsigned delegations", t.out)
        parent.ds = old
        if shutil.which("age-keygen") and shutil.which("age"):
            ident = os.path.join(tmp, "identity")
            subprocess.run(["age-keygen", "-o", ident], check=True, capture_output=True)
            with open(ident) as f:
                to = re.search(r"public key: (\S+)", f.read())[1]
            check(t("take", "--no-check", bdir, DNS_BACKUP_FILTER="age -r " + to) == 0 and
                  t("check", os.path.join(bdir, [x for x in t.files() if x.endswith(".rdb.age")][0]),
                    DNS_BACKUP_UNFILTER="age -d -i " + ident) == 0, "with age", t.out)
        else:
            print("  SKIP  no age on PATH")

        print("  -- sealed secrets")
        keys = os.path.join(tmp, "all.keys")
        with open(os.open(keys, os.O_WRONLY | os.O_CREAT, 0o600), "w") as f:
            for c in ("dnssec", "tls", "acme", "auth", "token"):
                f.write(subprocess.run([SECRET, "keygen", c], capture_output=True, text=True, check=True).stdout)
        plain = contents(v)
        subprocess.run([SECRET, "enable", "--force"], env=dict(t.env, DNS_SECRETS_FILE=keys), check=True,
                       capture_output=True)
        time.sleep(1.1)
        n = len(t.files())
        check(t("take", bdir, DNS_SECRETS_FILE=keys, **seal) == 0 and t.out.count("DS matches") == 2,
              "with the key file", t.out)

        last = v("GET", "backup:last")
        time.sleep(1.1)
        check(t("take", bdir, **seal) == 1 and "do not rely" in t.out and len(t.files()) == n + 2 and
              v("GET", "backup:last") == last, "without it: kept, but it does not count", t.out)
        shutil.copy(keys, bdir + "/all.keys")
        check(t("take", bdir, DNS_SECRETS_FILE=bdir + "/all.keys", **seal) == 1 and "is inside" in t.out,
              "the key file may not be next to the backups", t.out)
        os.unlink(bdir + "/all.keys")
        for k, x in plain.items():
            if k.startswith("dnssec:") or k == "schema:version":
                v("SET", k, x)

        print("  -- old ones go")
        sid = v("GET", "store:id")
        fake = ["%s-202601%02dT%02d0000Z.rdb.enc" % (sid, day, h) for day in range(1, 11) for h in (1, 2)]
        other = "f" * 32 + "-20260101T010000Z.rdb.enc"
        for f in fake + [other]:
            with open(os.path.join(bdir, f), "w"):
                pass
        real = [f for f in t.files() if f not in fake + [other]]
        check(t("take", "--keep", "4,5", bdir, **seal) == 0, "take --keep 4,5", t.out)
        left = [f for f in t.files() if f in fake]
        check(left == [f for f in fake if "T02" in f][-4:] and other in t.files(),
              "the newest, and the last one of each day; another store's stay", (left, real))
        final = os.path.join(bdir, [f for f in t.files() if f.startswith(sid)][-1])

        print("  -- disaster")
        saved = contents(v)
        for i in range(5):
            update("lost%d.%s. 300 IN A 192.0.2.7" % (i, A))
        until(lambda: answers(d2, "lost4." + A), 10)
        top = d2.ask(A, "SOA", do=False).answer[0][0].serial
        d.stop()
        v("SET", "something", "1")
        check(t("restore", final, **unseal) == 1 and "not empty" in t.out, "never over other data", t.out)
        v("FLUSHALL")
        check(t("take", bdir, **seal) == 1 and "No backup taken" in t.out, "an emptied Valkey is not backed up", t.out)
        parent.ds = {A: ["12345 13 2 " + "ab" * 32]}
        check(t("restore", final, **unseal) == 1 and not v("KEYS", "*"), "a bad backup is not restored", t.out)
        check(t("restore", "--force", final, **unseal) == 0, "  unless told to", t.out)
        parent.ds = old
        v("FLUSHALL")
        v("ACL", "SETUSER", "default", "resetkeys", "~store:*", "~config:*", "~blob*")
        check(t("restore", final, **unseal) == 1 and "NOT COMPLETE" in t.out and v("DBSIZE") > "0",
              "interrupted", t.out[-300:])
        v("ACL", "SETUSER", "default", "allkeys")
        d = K.Dnsd(exe, lg + "3", wait=False)
        check(until(lambda: d.proc.poll() == 1, 40) and "has not finished" in d.text() and
              not v("GET", "store:id"), "  dnsd does not start on it, even without DNS_STORE_ID", d.text()[-300:])
        check(t("restore", final, **unseal) == 0, "restored on the second try", t.out)
        check("serial" in t.out and "Restored" in t.out, "  it says what it did")
        now = contents(v)
        skip = ("ixfr:", "zidx:", "stats:", "backup:", "cache:", "ddns:%s:A:short" % A)
        diff = {k for k in set(saved) | set(now) if saved.get(k) != now.get(k) and not k.startswith(skip)}
        check(diff <= {"config:zone_serial", "config:zone:%s:serial" % B}, "everything is back", diff)
        ttl = int(v("TTL", "ddns:%s:A:lease.%s" % (A, A)))
        check(4000 < ttl < 5000 and not [k for k in now if k.startswith("ixfr:")],
              "with its expiry, without the transfer journal", ttl)
        d = K.Dnsd(exe, lg + "4", DNS_STORE_ID=sid)
        check(d.alive() and {z: d.tags(z) for z in (A, B)} == tags, "dnsd starts with the same keys")
        check(int(v("GET", "config:zone_serial")) == top + 1, "the serial is past the secondary's",
              (v("GET", "config:zone_serial"), top))
        check(update("after.%s. 300 IN A 192.0.2.8" % A) == "NOERROR" and
              until(lambda: answers(d2, "after." + A) and not answers(d2, "lost4." + A), 10),
              "the secondary has the next change, and not the lost ones")

        print("  -- with dnsd running, and a silent secondary")
        d2.stop()
        sx = int(v("GET", "config:zone_serial"))
        v("FLUSHALL")
        until(lambda: "lost its data" in d.text(), 5)
        check(t("restore", final, **unseal) == 0 and "did not answer" in t.out, "restored", t.out)
        check(until(lambda: answers(d, "www." + A), 15) and d.tags(A) == tags[A] and
              int(v("GET", "config:zone_serial")) > max(sx, 100000), "dnsd goes on by itself",
              (sx, v("GET", "config:zone_serial")))
        check(t("take", bdir, DNS_VALKEY_PORT="1", **seal) == 1 and "cannot connect" in t.out, "no server: a clear error", t.out)
        v("DEL", "dnssec:%s:zsk" % B)
        v("SET", "dnssec:%s:ksk" % A, "rubbish")
        time.sleep(1.1)
        check(t("take", bdir, **seal) == 1 and "half of a key pair" in t.out and "not a private key" in t.out,
              "missing and damaged keys are found", t.out)
        d.stop()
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
