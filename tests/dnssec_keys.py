#!/usr/bin/env python3
"""DNSSEC key handling in dnsd and certd (CLAUDE-key-custody.md, Fixes 1 and 2).

  dnssec_keys.py safety DNSD CERTD    a key that cannot be read is never replaced
  dnssec_keys.py reload DNSD [SECS]   reloads and rollovers under query load

Starts its own Valkey (valkey-server or redis-server), so nothing else is touched.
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

import dns.dnssec
import dns.flags
import dns.message
import dns.name
import dns.query
import dns.rcode
import dns.rdatatype
import dns.rrset
import dns.zone

VPORT, PORT, METRICS, DOT = 16390, 18690, 18691, 18692
A, B = "alpha.test", "beta.test"
GARBAGE = "not a private key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
KEYS = ("zsk", "zsk_ed25519", "ksk", "ksk_ed25519")
fails = 0
running = []


def check(ok, what, detail=""):
    global fails
    print("  %s  %s%s" % ("PASS" if ok else "FAIL", what, "" if ok or not detail else "  [%s]" % (detail,)),
          flush=True)
    fails += not ok


class Valkey:
    def __init__(self, port=None):
        self.port = port or VPORT
        exe = shutil.which("valkey-server") or shutil.which("redis-server")
        if not exe:
            print("  SKIP  no valkey-server/redis-server on PATH")
            sys.exit(1 if os.environ.get("CHECK_STRICT") == "1" else 0)
        self.dir = tempfile.mkdtemp(prefix="dnskeys-")
        os.chmod(self.dir, 0o1777)  # dnsd, run as root, drops to nobody: TSan reports
        self.proc = subprocess.Popen([exe, "--port", str(self.port), "--bind", "127.0.0.1", "--save", "",
                                      "--dir", self.dir], stdout=subprocess.DEVNULL)
        for _ in range(50):
            try:
                if self("PING") == "PONG":
                    return
            except OSError:
                time.sleep(0.1)
        sys.exit("Valkey does not start")

    def __call__(self, *args):
        with socket.create_connection(("127.0.0.1", self.port), 5) as s:
            f = s.makefile("rwb")
            f.write(b"*%d\r\n" % len(args) + b"".join(
                b"$%d\r\n%s\r\n" % (len(x), x) for x in (str(a).encode() for a in args)))
            f.flush()
            return self.reply(f)

    def reply(self, f):
        line = f.readline()
        kind, rest = line[:1], line[1:-2].decode()
        if kind == b"$":
            n = int(rest)
            return None if n < 0 else f.read(n + 2)[:-2].decode()
        if kind == b"*":
            return [self.reply(f) for _ in range(int(rest))]
        return "ERR " + rest if kind == b"-" else rest

    def setup(self, **config):
        self("FLUSHALL")
        self("ACL", "SETUSER", "default", "reset", "on", "nopass", "allkeys", "allchannels",
             "+@all")
        # no parent here: KSK rollovers go by time (test_ksk_ds.py has one)
        cfg = dict(dict(ksk_wait_ds=0), zone_name=A, dot_port=DOT, metrics_port=METRICS, rrl_enabled=0,
                   axfr_allow="127.0.0.1", rollover_tick_secs=1)
        cfg.update(config)
        for k, v in cfg.items():
            self("SET", "config:" + k, v)
        # A is the primary zone (config:zone_name); a zone_table entry as well would
        # give it two different SOAs and make every reload change it
        self("SET", "zone_table:" + B,
             "ns1.%s|hostmaster.%s|1|3600|900|604800|300|127.0.0.1|" % (B, B))
        for z in (A, B):
            self("SET", "zone:%s:NS:%s" % (z, z), "300|ns1." + z)
            self("SET", "zone:%s:A:www.%s" % (z, z), "300|192.0.2.1")


class Dnsd:
    def __init__(self, exe, log, port=PORT, metrics=METRICS, wait=True, **env):
        self.port, self.log = port, log
        e = dict(os.environ, DNS_VALKEY_HOST="127.0.0.1", DNS_VALKEY_PORT=str(VPORT),
                 LISTEN_PORT=str(port), METRICS_PORT=str(metrics), DNS_SECCOMP="off",
                 UDP_WORKERS="4")
        e.update(env)
        e.setdefault("ASAN_OPTIONS", "detect_leaks=0")
        self.proc = subprocess.Popen([exe], stdout=open(log, "wb"), stderr=subprocess.STDOUT, env=e)
        running.append(self.proc)
        if wait:
            until(lambda: self.proc.poll() is not None or self.answers(), 40)

    def answers(self):
        try:
            return bool(self.ask(A, "SOA"))
        except (OSError, dns.exception.DNSException):
            return False

    def ask(self, name, rdtype, do=True, tcp=False, timeout=2):
        q = dns.message.make_query(name, rdtype, want_dnssec=do)
        q.flags &= ~dns.flags.RD
        fn = dns.query.tcp if tcp else dns.query.udp
        r = fn(q, "127.0.0.1", port=self.port, timeout=timeout)
        if r.flags & dns.flags.TC and not tcp:
            return self.ask(name, rdtype, do, True, timeout)
        return r

    def tags(self, zone):
        """Key tags of the KSKs served."""
        r = self.ask(zone, "DNSKEY")
        return sorted(dns.dnssec.key_id(k) for rs in r.answer if rs.rdtype == dns.rdatatype.DNSKEY
                      for k in rs if k.flags == 257)

    def text(self):
        with open(self.log, "rb") as f:
            return f.read().decode(errors="replace")

    def alive(self):
        return self.proc.poll() is None

    def stop(self):
        if self.alive():
            self.proc.terminate()
        try:
            return self.proc.wait(15)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            return self.proc.wait()


def until(fn, secs, pause=0.1):
    end = time.time() + secs
    while time.time() < end:
        if fn():
            return True
        time.sleep(pause)
    return False


def validates(d, zone):
    name = dns.name.from_text(zone)
    k = d.ask(zone, "DNSKEY")
    keys = {name: k.find_rrset(k.answer, name, 1, dns.rdatatype.DNSKEY)}
    for r, owner, t in ((k, name, dns.rdatatype.DNSKEY),
                        (d.ask("www." + zone, "A"), dns.name.from_text("www." + zone), 1)):
        try:
            dns.dnssec.validate(r.find_rrset(r.answer, owner, 1, t),
                                r.find_rrset(r.answer, owner, 1, dns.rdatatype.RRSIG, t), keys)
        except (dns.dnssec.ValidationFailure, KeyError):
            return False
    return True


# ── safety ────────────────────────────────────────────────────────────────────
def safety(exe, certd):
    v = Valkey()
    tmp = v.dir
    log = os.path.join(tmp, "dnsd.log")
    try:
        ka, kb = "dnssec:%s:ksk" % A, "dnssec:%s:ksk" % B
        v.setup()
        d = Dnsd(exe, log)
        tags = d.tags(A)
        check(len(tags) == 2 and validates(d, A) and validates(d, B), "first start makes the keys")
        good, goodb = v("GET", ka), v("GET", kb)

        print("  -- while running")
        for what, val in (("unparseable", GARBAGE), ("empty", ""), ("of another algorithm",
                          v("GET", ka + "_ed25519")), ("cut short", good[:120])):
            v("SET", ka, val)
            time.sleep(1.5)
            check(v("GET", ka) == val, "a key that is %s is left as it is" % what)
            check(d.tags(A) == tags and validates(d, A), "  and the keys in memory stay in use")
        check("not reloaded" in d.text() and GARBAGE not in d.text(), "logged, without the value")
        v("SET", ka, good)
        time.sleep(1.5)
        check(d.tags(A) == tags, "restored")
        v("ACL", "SETUSER", "default", "-get")
        v("SET", "dnssec:%s:zsk_created" % A, "5")
        time.sleep(1.5)
        check(d.tags(A) == tags, "reads refused by Valkey: same keys served")
        v("ACL", "SETUSER", "default", "+get")
        check(v("GET", ka) == good, "  and the stored key is unchanged")
        v("DEL", ka)
        check(until(lambda: "was deleted from Valkey" in d.text(), 5) and d.tags(A) == tags and
              v("GET", ka) is None, "a deleted key is not replaced while dnsd runs")
        d.stop()
        d = Dnsd(exe, log)
        check(d.tags(A) != tags and v("GET", ka) not in (None, good), "  the next start makes a new one")
        v("SET", ka, good)
        until(lambda: d.tags(A) == tags, 5)
        d.stop()

        print("  -- at startup")
        v("SET", kb, GARBAGE)
        d = Dnsd(exe, log)
        rc = d.stop() if not d.alive() else None
        check(rc == 1, "a damaged key: does not start", rc)
        check(v("GET", kb) == GARBAGE and kb in d.text(), "  key untouched and named in the log")

        def servfail(want, what, env=None, **cfg):
            for k, val in cfg.items():
                v("SET", "config:" + k.replace("__", ":"), val)
            x = Dnsd(exe, log, **(env or {}))
            up = x.alive()
            check(up == want, what)
            for k in cfg:
                v("DEL", "config:" + k.replace("__", ":"))
            return x

        servfail(False, "dnssec_key_error=nonsense: exit", dnssec_key_error="nonsense").stop()
        per = "zone__%s__dnssec_key_error" % B
        servfail(True, "servfail for the zone only", **{per: "servfail"}).stop()
        servfail(False, "zone says exit, global says servfail: exit",
                 dnssec_key_error="servfail", **{per: "exit"}).stop()
        servfail(False, "environment says exit: exit", {"DNS_DNSSEC_KEY_ERROR": "exit"},
                 dnssec_key_error="servfail").stop()
        d = servfail(True, "dnssec_key_error=servfail: starts", dnssec_key_error="servfail")
        for tcp in (False, True):
            for name, t in ((B, "SOA"), ("www." + B, "A"), ("nx." + B, "A"), (B, "DNSKEY")):
                r = d.ask(name, t, tcp=tcp)
                if r.rcode() != dns.rcode.SERVFAIL or r.answer or r.authority:
                    check(False, "SERVFAIL for %s %s" % (name, t), r)
        check(d.ask("www." + B, "A", do=False).rcode() == dns.rcode.SERVFAIL,
              "the zone answers SERVFAIL, with and without DO, UDP and TCP")
        check(validates(d, A), "the other zone validates")
        m = urllib.request.urlopen("http://127.0.0.1:%d/metrics" % METRICS).read().decode()
        check('dnssec_key_error{zone="%s"} 1' % B in m and 'dnssec_key_error{zone="%s"} 0' % A in m,
              "shown in /metrics")

        def axfr(zone):
            try:
                return len(list(dns.query.xfr("127.0.0.1", zone, port=PORT, lifetime=5)))
            except Exception:
                return 0
        check(axfr(B) == 0 and axfr(A) > 0, "its transfer is refused, the other zone's is not")
        v("SET", kb, goodb)
        check(until(lambda: d.ask(B, "SOA").rcode() == 0, 5) and validates(d, B) and axfr(B) > 0,
              "recovers without a restart once the key is back")
        d.stop()

        v("ACL", "SETUSER", "default", "-get")
        d = Dnsd(exe, log, wait=False)
        time.sleep(4)
        stored = d.alive()
        v("ACL", "SETUSER", "default", "+get")
        until(d.answers, 40)
        check(stored and v("GET", ka) == good and v("GET", kb) == goodb,
              "Valkey refuses reads for a while at startup: keys unchanged")
        d.stop()

        print("  -- several servers, rollover")
        v.setup()
        ds = [Dnsd(exe, log + str(i), PORT + 10 * i, METRICS + 10 * i, wait=False) for i in (0, 1)]
        # the second cannot bind the DoT port and exits, but only after loading keys
        def logged(x):
            return {ln.split("[DNSSEC] ")[1] for ln in x.text().splitlines() if "key tags:" in ln}
        until(lambda: all(len(logged(x)) == 2 for x in ds), 40)
        check(len(logged(ds[0])) == 2 and logged(ds[0]) == logged(ds[1]),
              "two started together on an empty Valkey agree on the keys")
        for x in ds:
            x.stop()

        for t, holds in (("zsk", ("rollover_publish_hold", "rollover_commit_hold")),
                         ("ksk", ("ksk_publish_hold", "ksk_commit_hold"))):
            v.setup(**{holds[0]: 1, holds[1]: 6})
            d = Dnsd(exe, log)
            v("SET", "config:zone:%s:%s_rollover_request" % (A, t), "7")
            roll, nxt = "dnssec:%s:%s_rollover" % (A, t), "dnssec:%s:%s_next" % (A, t)
            last = "commit" if t == "zsk" else "retire"
            until(lambda: (v("GET", roll) or "").startswith(last), 15)
            incoming = v("GET", nxt)
            v("SET", nxt, GARBAGE)
            v("SET", "config:" + holds[1], 1)
            time.sleep(4)
            check(v("GET", nxt) == GARBAGE and (v("GET", roll) or "").startswith(last) and
                  validates(d, A), "%s rollover: not finished while the new key is unreadable" % t.upper())
            v("SET", nxt, incoming)
            check(until(lambda: v("GET", roll) is None, 10) and
                  v("GET", "dnssec:%s:%s" % (A, t)) == incoming and validates(d, A),
                  "  finished once it is readable")
            d.stop()

        print("  -- certd")
        v.setup(acme_domain="www." + A, acme_ca="https://127.0.0.1:1/directory")
        # cancelling a recurring order signs a request, so it loads the account key
        env = dict(os.environ, DNS_VALKEY_HOST="127.0.0.1", DNS_VALKEY_PORT=str(VPORT),
                   ASAN_OPTIONS="detect_leaks=0", CERTD_SECCOMP="off")

        def run():
            v("SET", "acme:star_order_url", "https://127.0.0.1:1/order")
            p = subprocess.run([certd, "--once"], env=env, timeout=60, stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, text=True, errors="replace")
            return p.stdout
        v("SET", "acme:account_key", GARBAGE)
        out = run()
        check(v("GET", "acme:account_key") == GARBAGE and "left as it is" in out,
              "a damaged ACME account key is not replaced", out[-300:])
        v("DEL", "acme:account_key")
        v("ACL", "SETUSER", "default", "resetkeys", "~config:*", "~schema:*", "~cert:*", "~acme:star*",
          "%W~acme:account_key")
        run()
        v("ACL", "SETUSER", "default", "allkeys")
        check(v("GET", "acme:account_key") is None, "none is made while Valkey refuses the read")
        run()
        check("BEGIN" in (v("GET", "acme:account_key") or ""), "a missing one is created")
    finally:
        for p in running:
            if p.poll() is None:
                p.kill()
        v.proc.terminate()
        v.proc.wait()
        shutil.rmtree(tmp, ignore_errors=True)


# ── reload ────────────────────────────────────────────────────────────────────
def reload(exe, secs):
    v = Valkey()
    log = os.path.join(v.dir, "dnsd.log")
    tsan = os.path.join(v.dir, "tsan")
    env = {"TSAN_OPTIONS": "halt_on_error=0 report_signal_unsafe=0 suppressions=%s log_path=%s" % (
        os.path.join(os.path.dirname(os.path.abspath(__file__)), "tsan.supp"), tsan)}
    try:
        v.setup(**{h: 1 for h in ("rollover_publish_hold", "rollover_commit_hold",
                                  "ksk_publish_hold", "ksk_commit_hold")})
        d = Dnsd(exe, log, **env)
        stop = threading.Event()
        count, bad = [0] * 8, []
        want = [(A, "DNSKEY"), (A, "CDS"), ("www." + A, "A"), ("nx." + A, "A")]
        apex = dns.name.from_text(A)

        def client(i):
            name, t = want[i % 4]
            while not stop.is_set():
                try:
                    r = d.ask(name, t, tcp=i == 4, timeout=1)
                except (OSError, dns.exception.DNSException):
                    continue
                count[i] += 1
                if r.rcode() == dns.rcode.SERVFAIL or not any(
                        rs.rdtype == dns.rdatatype.RRSIG for rs in r.answer + r.authority):
                    bad.append("unsigned %s %s" % (name, t))
                if t == "DNSKEY":
                    try:
                        ks = r.find_rrset(r.answer, apex, 1, dns.rdatatype.DNSKEY)
                        dns.dnssec.validate(ks, r.find_rrset(r.answer, apex, 1, dns.rdatatype.RRSIG,
                                                             dns.rdatatype.DNSKEY), {apex: ks})
                    except (dns.dnssec.ValidationFailure, KeyError) as e:
                        bad.append("DNSKEY: %r" % e)
        th = [threading.Thread(target=client, args=(i,)) for i in range(8)]
        for t in th:
            t.start()
        pem, n, end = v("GET", "dnssec:%s:ksk" % A), 0, time.time() + secs
        while time.time() < end and d.alive():
            v("SET", "dnssec:%s:ksk" % A, pem)
            # and a change that does swap the set
            v("SET", "dnssec:%s:zsk_created" % A, int(time.time()) - n % 7)
            n += 1
            time.sleep(0.1)
        check(d.alive(), "%d key rewrites under load: still running" % n)
        for t in ("zsk", "ksk"):
            old = v("GET", "dnssec:%s:%s" % (A, t))
            v("SET", "config:zone:%s:%s_rollover_request" % (A, t), "1")
            done = until(lambda: not d.alive() or (v("GET", "dnssec:%s:%s" % (A, t)) != old and
                         v("GET", "dnssec:%s:%s_rollover" % (A, t)) is None), 40)
            time.sleep(1)
            check(done and d.alive(), "complete %s rollover under load" % t.upper())
            if not done and d.alive():
                print("  state: %s\n%s" % (
                    {k: (v("GET", k) or "")[:40] for k in v("KEYS", "dnssec:%s:%s*" % (A, t))},
                    "\n".join(ln for ln in d.text().splitlines()
                              if "Rollover" in ln or "ERR" in ln)[-2500:]))
        stop.set()
        for t in th:
            t.join()
        check(not bad, "every answer signed, every DNSKEY RRset self-consistent",
              "%d bad, first: %s" % (len(bad), bad[:1]))
        check(min(count) > 5, "queries answered: %d" % sum(count), count)
        if d.alive():
            check(validates(d, A), "validates afterwards")
        d.stop()
        text = d.text()
        if d.proc.returncode not in (0, -15):
            print("  exit status %s\n%s" % (d.proc.returncode, text[-3000:]))
        for f in os.listdir(v.dir):
            if f.startswith("tsan."):
                with open(os.path.join(v.dir, f), errors="replace") as fh:
                    text += fh.read()
        rep = re.findall(r"(?:ERROR: AddressSanitizer|WARNING: ThreadSanitizer|runtime error)[^\n]*",
                         text)
        check(not rep, "no sanitizer report", rep[:2])
        if rep:
            i = text.index(rep[0])
            print(text[i:i + 4000])
    finally:
        for p in running:
            if p.poll() is None:
                p.kill()
        v.proc.terminate()
        v.proc.wait()
        shutil.rmtree(v.dir, ignore_errors=True)


if __name__ == "__main__":
    if sys.argv[1] == "safety":
        safety(sys.argv[2], sys.argv[3])
    else:
        reload(sys.argv[2], int(sys.argv[3]) if len(sys.argv) > 3 else 20)
    print("  OK" if not fails else "  %d FAILED" % fails)
    sys.exit(1 if fails else 0)
