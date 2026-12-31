#!/usr/bin/env python3
"""Disaster drill (ADR-007 Add 6; make check-dr): every case of RUNBOOK.md that a machine can
do, with the command blocks as they stand there, while clients that validate ask a primary
and a secondary.

  test_dr.py DNSD     tools/dns-backup, tools/dns-secret and RUNBOOK.md are next to tests/

Starts its own Valkeys.
"""
import os
import random
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request

import dns.dnssec
import dns.exception
import dns.name
import dns.rcode
import dns.rdatatype

import dnssec_keys as K
from dnssec_keys import A, B, METRICS, PORT, VPORT, check, until
from test_backup import PARENT, Parent, ds_of
from test_write_failure import update

ROOT = os.path.realpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
V2, PORT2, METRICS2 = VPORT + 1, PORT + 5, METRICS + 5
ZONE = dns.name.from_text(A)
RD = dns.rdatatype


def block(name):
    with open(os.path.join(ROOT, "RUNBOOK.md")) as f:
        return re.search(r"<!-- drill: %s -->\n```bash\n(.*?)```" % re.escape(name), f.read(), re.S)[1]


class Server:
    """A Valkey with a configuration file and a directory, like a real one."""

    def __init__(self, v, path):
        self.v, self.dir = v, path
        self.exe = shutil.which("valkey-server") or shutil.which("redis-server")
        os.makedirs(path)

    def start(self, aof="yes"):
        with open(self.dir + ".conf", "w") as f:
            f.write("port %d\nbind 127.0.0.1\ndir %s\nappendonly %s\nsave 3600 1\n" % (self.v.port, self.dir, aof))
        self.p = subprocess.Popen([self.exe, self.dir + ".conf"], stdout=subprocess.DEVNULL,
                                  start_new_session=True)
        K.running.append(self.p)

        def up():
            try:
                return self.v("PING") == "PONG"
            except OSError:
                return False
        until(up, 10)

    def kill(self):
        """With its children: one that rewrites the AOF would go on writing into the
        directory."""
        try:
            os.killpg(self.p.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        self.p.wait()

        def gone():
            try:
                os.killpg(self.p.pid, 0)
            except ProcessLookupError:
                return True
            return False
        until(gone, 10)

    def destroy(self):
        self.kill()
        shutil.rmtree(self.dir)
        os.makedirs(self.dir)


class Client(threading.Thread):
    """Asks one server, and the other one if that fails. Everything must validate."""

    def __init__(self, servers, ds):
        super().__init__(daemon=True)
        self.servers, self.ds, self.stop = servers, ds, False
        self.wrong, self.none, self.done = [], 0, 0
        self.start()

    def ask(self, name, rdtype):
        for d in random.sample(self.servers, len(self.servers)):
            try:
                r = d.ask(name, rdtype, tcp=rdtype == "DNSKEY", timeout=1)
            except (OSError, EOFError, dns.exception.DNSException):
                continue
            if r.rcode() != dns.rcode.SERVFAIL:
                return r
        return None

    def one(self):
        r = self.ask(A, "DNSKEY")
        if not r:
            return False
        keys = {rs.rdtype: rs for rs in r.answer}
        good = [k for k in keys.get(RD.DNSKEY, []) if k.flags == 257 and any(
            dns.dnssec.make_ds(ZONE, k, "SHA256").to_text().lower() == x.lower() for x in self.ds)]
        if not good:
            raise dns.dnssec.ValidationFailure("no key matches the DS")
        dns.dnssec.validate(keys[RD.DNSKEY], keys[RD.RRSIG], {ZONE: good})
        for name, t in (("www." + A, "A"), ("nx." + A, "A")):
            r = self.ask(name, t)
            if not r:
                return False
            if name.startswith("www") and not r.answer:
                raise dns.dnssec.ValidationFailure("www is denied: " + dns.rcode.to_text(r.rcode()))
            sets = r.answer or r.authority
            sigs = {(rs.name, rs.covers): rs for rs in sets if rs.rdtype == RD.RRSIG}
            for rs in sets:
                if rs.rdtype != RD.RRSIG:
                    if (rs.name, rs.rdtype) not in sigs:
                        raise dns.dnssec.ValidationFailure("%s is not signed" % rs.name)
                    dns.dnssec.validate(rs, sigs[rs.name, rs.rdtype], {ZONE: keys[RD.DNSKEY]})
        return True

    def run(self):
        while not self.stop:
            try:
                if self.one():
                    self.done += 1
                else:
                    self.none += 1
            except (dns.dnssec.ValidationFailure, KeyError) as e:
                self.wrong.append("%s %r" % (time.strftime("%T"), e))
            time.sleep(0.02)


def main():
    exe = os.path.abspath(sys.argv[1])
    tmp = tempfile.mkdtemp(prefix="dr-")
    os.chmod(tmp, 0o755)
    lg = os.path.join(tmp, "dnsd")
    path = os.path.join(tmp, "bin")
    os.mkdir(path)
    for n in ("cli", "server"):
        os.symlink(shutil.which("valkey-" + n) or shutil.which("redis-" + n), path + "/valkey-" + n)
    for n in ("dns-backup", "dns-secret"):
        os.symlink(os.path.join(ROOT, "tools", n), path + "/" + n)
    with open(tmp + "/pw", "w") as f:
        f.write("drill\n")
    enc = "openssl enc -aes-256-cbc -pbkdf2 -pass file:%s/pw" % tmp
    env = dict(os.environ, PATH=path + ":" + os.environ["PATH"], ZONE=A, SERVER="127.0.0.1", KEEP=tmp,
               DNS_VALKEY_HOST="127.0.0.1", DNS_VALKEY_PORT=str(VPORT), DNS_BACKUP_FILTER=enc,
               DNS_BACKUP_UNFILTER=enc.replace(" enc ", " enc -d "),
               DNS_BACKUP_RESOLVER="127.0.0.1:%d" % PARENT, DNS_PORT=str(PORT))
    env.pop("DNS_SECRETS_FILE", None)

    def sh(*blocks, **more):
        text = block("setup") + "".join(block(b) for b in blocks)
        r = subprocess.run(["bash", "-c", "set -o pipefail\n" + text], env=dict(env, **more),
                           capture_output=True, text=True, timeout=90, check=False)
        sh.out = r.stdout + r.stderr
        return r.returncode

    def backup():
        d = tmp + "/backups"
        os.makedirs(d, exist_ok=True)
        r = subprocess.run(["dns-backup", "take", d], env=env, capture_output=True, text=True, check=False,
                           executable=path + "/dns-backup")
        backup.out = r.stdout + r.stderr
        time.sleep(1.1)
        return os.path.join(d, sorted(f for f in os.listdir(d) if f.endswith(".enc"))[-1]) if not r.returncode else ""

    def has(d, name):
        try:
            return [x.to_text() for rs in d.ask(name, "A", do=False).answer for x in rs]
        except (OSError, dns.exception.DNSException):
            return []

    def serial(d, zone=A):
        try:
            return d.ask(zone, "SOA", do=False).answer[0][0].serial
        except (OSError, IndexError, dns.exception.DNSException):
            return None

    def change(name, addr="192.0.2.9"):
        """An UPDATE on the primary reaches the secondary. Tried again if refused, and so is the
        SOA query: for a second after Valkey is back, a connection that failed to reach it
        still does not try."""
        return until(lambda: update("%s.%s. 300 IN A %s" % (name, A, addr)) == "NOERROR", 10) and \
            until(lambda: has(d2, "%s.%s" % (name, A)), 15) and \
            until(lambda: serial(d) is not None and serial(d) == serial(d2), 15)

    v, s, parent = K.Valkey(), K.Valkey(V2), Parent()
    v.proc.kill()
    v.proc.wait()
    live = Server(v, tmp + "/valkey")
    live.start()
    try:
        v.setup(update_unsigned_allow="127.0.0.1", notify_targets="127.0.0.1:%d" % PORT2)
        v("SET", "zone_table:" + B, "ns1.%s|h.%s|1|3600|3600|604800|300|127.0.0.1|127.0.0.1:%d" % (B, B, PORT2))
        s.setup(zone_role="secondary", primary_host="127.0.0.1", primary_port=PORT, primary_tls=0,
                soa_refresh=3600, soa_retry=1)
        s("SET", "config:metrics_port", METRICS2)
        s("SET", "config:dot_port", PORT2 + 2)
        for k in s("KEYS", "zone:*"):
            s("DEL", k)
        start = lambda n, **more: K.Dnsd(exe, lg + n, **more)
        start2 = lambda n: K.Dnsd(exe, lg + n, port=PORT2, metrics=METRICS2, DNS_VALKEY_PORT=str(V2))
        d, d2 = start("1"), start2("2")
        until(lambda: has(d2, "www." + A) and has(d2, "www." + B), 20)

        def copy_keys():
            return subprocess.run([path + "/dns-secret", "copy", "127.0.0.1:%d,127.0.0.1:%d" % (V2, PORT2)],
                                  env=env, capture_output=True, check=False).returncode
        check(copy_keys() == 0, "the secondary has the keys")
        env0 = type("E", (), {"env": env})
        parent.ds = ds_of(env0, v)
        sid, tags = v("GET", "store:id"), d.tags(A)
        file = backup()
        check(file, "a backup is there", backup.out)
        servers = [d, d2]
        clients = [Client(servers, parent.ds[A]) for _ in range(3)]

        print("  -- 1. Valkey is down")
        check(change("before"), "changes work")
        time.sleep(1.2)
        live.kill()
        time.sleep(2)
        check(has(d2, "www." + A) and update("x.%s. 300 IN A 192.0.2.9" % A) != "NOERROR",
              "queries go on, changes are refused")
        live.start()
        check(sh("is-it-back") == 0 and sid in sh.out and "loading:0" in sh.out, "started again", sh.out)
        check(until(lambda: update("again.%s. 300 IN A 192.0.2.9" % A) == "NOERROR", 10) and
              until(lambda: has(d, "before." + A), 10) and change("later"),
              "nothing is lost, and changes work")

        print("  -- 2 a. Valkey came back empty, the data is on the disk")
        v("CONFIG", "SET", "appendonly", "no")
        v("SAVE")
        live.kill()
        shutil.rmtree(live.dir + "/appendonlydir")
        live.start()  # appendonly yes in the file only
        check(until(lambda: "lost its data" in d.text(), 5) and not v("GET", "store:id"), "it is empty")
        check(sh("save-files") == 0 and "dump.rdb" in sh.out, "the files are copied", sh.out)
        sh("stop-nosave")
        live.p.wait(10)
        live.start(aof="no")
        check(sh("is-it-back") == 0 and sid in sh.out, "with appendonly no it has the data", sh.out)
        check(until(lambda: "the data is back" in d.text(), 15) and change("a2"), "dnsd goes on, changes work")
        v("CONFIG", "SET", "appendonly", "yes")

        print("  -- 2 b. all is lost, dnsd runs")
        lost = serial(d)
        live.destroy()
        live.start()
        until(lambda: "lost its data" in d.text().split("is back")[-1], 5)
        check(sh("restore", FILE=file) == 0, "restored", sh.out[-500:])
        check(until(lambda: d.text().count("the data is back") == 2, 15) and change("b2") and
              (serial(d) - lost) & 0xffffffff < 1 << 31, "dnsd goes on, the secondary follows", (lost, serial(d)))
        check(until(lambda: not has(d2, "a2." + A), 5), "  what came after the backup is gone on both")
        if shutil.which("dig"):
            check(sh("check-signed") == 0 and sh.out.count("257 3") == 2, "the commands to check it", sh.out)
        file = backup() or file

        print("  -- 3. the host is gone")
        d.stop()
        live.destroy()
        time.sleep(1)
        live.start()
        check(sh("restore", FILE=file) == 0, "restored", sh.out[-500:])
        d = start("3", DNS_STORE_ID=sid)
        servers[0] = d
        check(d.tags(A) == tags and change("host"), "a new dnsd has the same keys, the secondary follows")

        print("  -- 5. a bad change is everywhere")
        file = backup() or file
        v("DEL", "zone:%s:A:www.%s" % (B, B))
        v("SET", "zone:%s:A:evil.%s" % (B, B), "300|192.0.2.66")
        v("SET", "zone:%s:NS:%s" % (B, B), "300|ns.evil.example")
        v("INCR", "config:zone:%s:serial" % B)
        check(until(lambda: has(d2, "evil." + B) and not has(d2, "www." + B), 10), "it is on the secondary")
        check(sh("rollback", "rollback-apply", FILE=file, ZONE=B) in (0, 1), "one zone from the backup", sh.out[-600:])
        check("< zone:%s:A:www.%s" % (B, B) in sh.out and "> zone:%s:A:evil.%s" % (B, B) in sh.out,
              "  it shows what differs", sh.out[-600:])
        check(until(lambda: has(d2, "www." + B) and not has(d2, "evil." + B), 10) and
              v("GET", "zone:%s:NS:%s" % (B, B)) == "300|ns1." + B and has(d, "host." + A),
              "both servers are right again, other zones untouched")

        print("  -- 6 a. a KSK is lost")
        gone = ["dnssec:%s:%s" % (A, x) for x in ("ksk", "ksk_ed25519")]
        v("DEL", *gone)
        check(until(lambda: "was deleted from Valkey" in d.text(), 5) and not v("EXISTS", gone[0]) == "1" and
              d.tags(A) == tags, "a running dnsd keeps its key and makes no other", d.text()[-400:])
        d.stop()
        for k in v("KEYS", "dnssec:%s:*" % A):
            v("DEL", k)
        check(sh("keys-back", SECONDARY="127.0.0.1", SECONDARY_PORT=str(V2)) == 0 and
              all("\t%d\t" % t in sh.out for t in tags), "back from the secondary", sh.out)
        d = start("6", DNS_STORE_ID=sid)
        servers[0] = d
        check(d.tags(A) == tags and change("key"), "dnsd starts with the same keys")

        print("  -- the clients")
        time.sleep(1)
        for c in clients:
            c.stop = True
        for c in clients:
            c.join()
        wrong, none, done = [w for c in clients for w in c.wrong], sum(c.none for c in clients), sum(
            c.done for c in clients)
        check(done > 300 and not wrong, "%d rounds: everything valid, no name denied" % done, wrong[:3])
        check(not none, "there was always an answer", none)

        print("  -- 4. a secondary becomes the primary")
        d.stop()
        live.destroy()
        top = serial(d2)
        check(sh("promote", DNS_VALKEY_PORT=str(V2)) == 0 and "dnssec:%s:ksk" % A in sh.out, "promoted", sh.out)
        s("SET", "config:update_unsigned_allow", "127.0.0.1")
        d2.stop()
        d2 = start2("4")
        import test_write_failure as W
        W.PORT = PORT2
        check(d2.tags(A) == tags and has(d2, "key." + A) and update("new.%s. 300 IN A 192.0.2.9" % A) == "NOERROR"
              and until(lambda: has(d2, "new." + A), 5) and serial(d2) == top + 1,
              "same keys, all the data, and it takes changes", (top, serial(d2)))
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
            if x.proc.poll() is None:
                x.proc.kill()
            shutil.rmtree(x.dir, ignore_errors=True)
        shutil.rmtree(tmp, ignore_errors=True)
    print("  OK" if not K.fails else "  %d FAILED" % K.fails)
    sys.exit(1 if K.fails else 0)


if __name__ == "__main__":
    main()
