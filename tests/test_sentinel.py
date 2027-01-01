#!/usr/bin/env python3
"""Every daemon and tool follows the primary that Sentinel names (CLAUDE-ha-dr.md Add 5;
make check-sentinel).

  test_sentinel.py DIR [tls]   DIR holds the *_debug binaries; tls: everything over TLS, no
                               plain port anywhere (CLAUDE-valkey-tls.md)

Starts three Valkeys and three Sentinels of its own, with passwords. Daemons that were not
built are left out, but dnsd and eppd are needed.
"""
import os
import re
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

import dns.exception
import dns.rcode

import dnssec_keys as K
from dnssec_keys import A, B, check, until
from h2_probe import H2, make_certs, tls_ctx
from test_write_failure import EPP, HTTPS, Epp, obj, port_open, update

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
VK, SEN = (16410, 16411, 16412), (16420, 16421, 16422)
PW, SPW = "valkey-pw", "sentinel-pw"
DOWN_AFTER = 2  # seconds
SENTINELS = ",".join("127.0.0.1:%d" % p for p in SEN)
CONTACT = ("<contact:id>%s</contact:id><contact:name>N</contact:name>"
           "<contact:email>a@b.test</contact:email>")
TLS = None  # the directory with the certificates
LOGIN = ("<login><clID>r1</clID><pw>pw</pw><options><version>1.0</version><lang>en</lang></options>"
         "<svcs><objURI>urn:ietf:params:xml:ns:domain-1.0</objURI></svcs></login>")


class Node(K.Valkey):
    """A Valkey or a Sentinel, with a configuration file that it may rewrite."""

    def __init__(self, d, port, pw, conf, sentinel=False):
        self.port, self.pw = port, pw
        self.dir = os.path.join(d, str(port))
        os.mkdir(self.dir)
        exe = shutil.which("valkey-server") or shutil.which("redis-server")
        file = os.path.join(self.dir, "conf")
        with open(file, "w") as f:
            f.write("port %d\nbind 127.0.0.1\ndir %s\nrequirepass %s\n%s\n" %
                    (0 if TLS else port, self.dir, pw, conf))
            if TLS:
                f.write("tls-port %d\ntls-replication yes\ntls-auth-clients no\ntls-cert-file %s/srv.pem\n"
                        "tls-key-file %s/srv.key\ntls-ca-cert-file %s/ca.pem\n" % (port, TLS, TLS, TLS))
        self.cmd = [exe, file] + ["--sentinel"] * sentinel
        self.start()

    def start(self):
        with open(os.path.join(self.dir, "log"), "ab") as log:
            self.proc = subprocess.Popen(self.cmd, stdout=log, stderr=log)
        K.running.append(self.proc)
        if not until(self.up, 10):
            sys.exit("%s does not start" % self.cmd)

    def up(self):
        try:
            return self("PING") == "PONG"
        except OSError:
            return False

    def connect(self):
        s = socket.create_connection(("127.0.0.1", self.port), 5)
        if not TLS:
            return s
        ctx = ssl.create_default_context(cafile=TLS + "/ca.pem")
        return ctx.wrap_socket(s, server_hostname="127.0.0.1")

    def __call__(self, *args):
        with self.connect() as s:
            f = s.makefile("rwb")
            for cmd in (("AUTH", self.pw), args):
                f.write(b"*%d\r\n" % len(cmd) + b"".join(
                    b"$%d\r\n%s\r\n" % (len(x), x) for x in (str(a).encode() for a in cmd)))
                f.flush()
                r = K.Valkey.reply(self, f)
            return r

    def role(self):
        try:
            return self("ROLE")[0]
        except (OSError, ValueError, IndexError):
            return "down"

    def kill(self):
        self.proc.kill()
        self.proc.wait()


class Cluster:
    def __init__(self, d):
        self.v = []
        for i, p in enumerate(VK):
            self.v.append(Node(d, p, PW, "\n".join([
                "masterauth " + PW, "appendonly yes", "appendfsync everysec", "save 3600 1",
                "maxmemory-policy noeviction", "min-replicas-to-write 1", "min-replicas-max-lag 10",
                "repl-diskless-sync-delay 0", "repl-ping-replica-period 1"] +
                (["replicaof 127.0.0.1 %d" % VK[0]] if i else []))))
        self.s = [Node(d, p, SPW, "\n".join([
            "sentinel monitor dns 127.0.0.1 %d 2" % VK[0], "sentinel auth-pass dns " + PW,
            "sentinel sentinel-pass " + SPW,
            "sentinel down-after-milliseconds dns %d" % (DOWN_AFTER * 1000),
            "sentinel failover-timeout dns 6000"]), True) for p in SEN]
        self.ready()

    def ready(self, n=2):
        """The primary has its replicas, and the Sentinels know each other and them."""
        def fine():
            try:
                p = self.primary()
                info = dict(zip(*[iter(self.s[0]("SENTINEL", "MASTER", "dns"))] * 2))
                return p and len(p("ROLE")[2]) == n and all(
                    r[-1] != "0" for r in p("ROLE")[2]) and int(info["num-slaves"]) == 2 and int(
                    info["num-other-sentinels"]) == 2 and info["flags"] == "master"
            except (OSError, ValueError, KeyError, IndexError):
                return False
        return until(fine, 40)

    def primary(self):
        m = [v for v in self.v if v.role() == "master"]
        return m[0] if len(m) == 1 else None

    def named(self):
        """The one that a Sentinel names."""
        for s in self.s:
            try:
                port = int(s("SENTINEL", "GET-MASTER-ADDR-BY-NAME", "dns")[1])
                return next(v for v in self.v if v.port == port)
            except (OSError, ValueError, TypeError):
                pass
        return None

    def replicas(self):
        p = self.primary()
        return [v for v in self.v if v is not p]


def clients(v):
    """The daemons connected to a server, by the name they give themselves."""
    if not v:
        return set()
    try:
        return {m[1] for m in re.finditer(r"\bname=simple-dns\.sec1:([a-z0-9]+)", v("CLIENT", "LIST"))}
    except OSError:
        return set()


class Load:
    """Queries, UPDATEs and EPP commands, one after the other in three threads."""

    rounds = 0  # names are new each time: an old one would hide a lost change

    def __init__(self, d, names, certs):
        self.d, self.names, self.certs = d, names, certs
        Load.rounds += 1
        self.round = Load.rounds
        self.stop, self.bad = threading.Event(), []
        self.updates, self.contacts, self.tried = {}, {}, 0
        self.t = [threading.Thread(target=f, daemon=True) for f in (self.ask, self.change, self.epp)]
        for t in self.t:
            t.start()

    def ask(self):
        while not self.stop.is_set():
            for n in self.names:
                try:
                    r = self.d.ask(n, "A", timeout=5)
                    if r.rcode() or not r.answer:
                        self.bad.append((n, dns.rcode.to_text(r.rcode()), time.time()))
                except (OSError, dns.exception.DNSException) as e:
                    self.bad.append((n, type(e).__name__, time.time()))
            time.sleep(0.02)

    def change(self):
        i = 0
        while not self.stop.is_set():
            i += 1
            n = "u%d-%d.%s" % (self.round, i, A)
            self.tried += 1
            if update("%s. 300 IN A 192.0.2.9" % n) == "NOERROR":
                self.updates[n] = time.time()
            time.sleep(0.05)

    def epp(self):
        c, i = None, 0
        while not self.stop.is_set():
            i += 1
            n = "C%d-%d" % (self.round, i)
            try:
                if not c:
                    c = Epp(self.certs)
                    if c(LOGIN) != 1000:
                        c = None
                if c and c(obj("create", "contact", CONTACT % n)) == 1000:
                    self.contacts[n] = time.time()
            except (OSError, TypeError, AttributeError, Exception):  # a session that broke
                c = None
            time.sleep(0.05)

    def end(self):
        self.stop.set()
        for t in self.t:
            t.join(20)


def tool(*cmd, **env):
    e = dict(os.environ, DNS_VALKEY_HOST="127.0.0.1", DNS_VALKEY_PORT="1", DNS_VALKEY_PASSWORD=PW,
             DNS_VALKEY_SENTINELS=SENTINELS, DNS_VALKEY_SENTINEL_PASSWORD=SPW,
             ASAN_OPTIONS="detect_leaks=0", **env)
    r = subprocess.run([os.path.join(ROOT, cmd[0])] + list(cmd[1:]), env=e, capture_output=True,
                       text=True, input="", timeout=60)
    return r.returncode, r.stdout + r.stderr


def failover(c, d, names, certs, what, act, everyone, after=None):
    """One failover under load, whatever `act` does to cause it. `after`: instead of the limit
    from the start, changes must work within so many seconds of the Sentinels naming another."""
    print("  -- " + what)
    old, load = c.primary(), None
    load = Load(d, names, certs)
    time.sleep(2)
    t0 = time.time()
    act(old)
    check(until(lambda: c.named() not in (None, old), 30, 0.05), "another server is the primary")
    new = c.named()
    t1 = time.time()
    ok = until(lambda: any(t > t1 for t in load.updates.values()) and
               any(t > t1 for t in load.contacts.values()), 30, 0.05)
    first = min([t for t in load.updates.values() if t > t1] or [0])
    if after is None:
        check(ok and first - t0 < DOWN_AFTER + 5, "changes work again in time", "%.1f s" % (first - t0))
    else:
        check(ok and first - t1 < after, "changes work soon after the switch", "%.1f s" % (first - t1))
    print("        after %.1f s; the failover took %.1f s" % (first - t0, t1 - t0))
    time.sleep(2)
    seen = until(lambda: everyone <= clients(new), 40)
    check(seen, "every daemon is on it", everyone - clients(new))
    if old.proc.poll() is not None:
        old.start()
        check(until(lambda: old.role() == "slave", 30), "the old one comes back, as a replica")
    # The old one may be a second primary for a moment after it is back.
    until(lambda: old.role() == "slave" and c.primary() is new, 30)
    time.sleep(2)
    load.end()
    rest = {v.port: clients(v) for v in c.v if v is not new}
    check(c.primary() is new and not any(rest.values()), "  and no daemon is on another one", rest)
    check(not load.bad, "no query for a known name failed", load.bad[:5])
    lost = [n for n in load.updates if not new("GET", "ddns:%s:A:%s" % (A, n)) and
            not new("GET", "zone:%s:A:%s" % (A, n))]
    late = [n for n in lost if not t0 - 1 <= load.updates[n] <= t1]
    print("        %d of %d changes were stored, %d of them lost" %
          (len(load.updates), load.tried, len(lost)))
    check(not late and len(load.updates) > 20, "none lost but around the failure", late[:5])
    gone = [n for n in load.contacts if not new("KEYS", "epp:contact:%s" % n)]
    check(not gone and len(load.contacts) > 5, "no EPP object that was reported as stored is gone", gone[:5])
    check(c.ready(), "both replicas follow")


def cli():
    exe = shutil.which("valkey-cli") or shutil.which("redis-cli")
    return [exe] + (["--tls", "--cacert", TLS + "/ca.pem"] if TLS else [])


def main():
    global TLS
    bin_ = {n: os.path.abspath(os.path.join(sys.argv[1], n + "_debug"))
            for n in ("dns_server", "eppd", "apid", "certd", "mdnsd", "doqd", "doh3d", "resolverd")}
    bin_ = {n: p for n, p in bin_.items() if os.access(p, os.X_OK)}
    if not (shutil.which("valkey-server") or shutil.which("redis-server")):
        print("  SKIP  no valkey-server/redis-server on PATH")
        sys.exit(1 if os.environ.get("CHECK_STRICT") == "1" else 0)
    tmp = tempfile.mkdtemp(prefix="sentinel-")
    os.chmod(tmp, 0o755)
    lg, certs = tmp + "/logs", tmp + "/certs"
    os.mkdir(lg)
    os.mkdir(certs)
    make_certs(certs, san="DNS:localhost,IP:127.0.0.1")
    if sys.argv[2:] == ["tls"]:
        TLS = certs
        os.environ["DNS_VALKEY_TLS_CA"] = certs + "/ca.pem"

    def text(f):
        with open(f, errors="replace") as x:
            return x.read()

    env = dict(os.environ, DNS_VALKEY_HOST="127.0.0.1", DNS_VALKEY_PORT="1", DNS_VALKEY_PASSWORD=PW,
               VALKEY_HOST="127.0.0.1", VALKEY_PORT="1", VALKEY_PASS=PW,
               DNS_VALKEY_SENTINELS="127.0.0.1:1," + SENTINELS, DNS_VALKEY_SENTINEL_PASSWORD=SPW,
               ASAN_OPTIONS="detect_leaks=0", LISTEN_PORT="18770",
               **{x + "_SECCOMP": "off" for x in ("APID", "CERTD", "EPPD", "MDNSD", "DOQD", "DOH3D")})

    def start(name, *argv):
        p = subprocess.Popen([bin_[name]] + list(argv), stdout=open("%s/%s" % (lg, name), "ab"),
                             stderr=subprocess.STDOUT, env=env)
        K.running.append(p)
        return p

    def dnsd(log):
        return K.Dnsd(bin_["dns_server"], lg + "/" + log,
                      **{k: x for k, x in env.items() if k.startswith("DNS_VALKEY")})

    try:
        c = Cluster(tmp)
        check(c.ready(), "three Valkeys, three Sentinels")
        v = c.primary()
        Node.setup(v, update_unsigned_allow="127.0.0.1", stale_refresh_sample=1, http_port=18752,
                   https_port=HTTPS, http1_port=0, mtls_ca_pem=text(certs + "/ca.pem"), eppd_enabled=1,
                   eppd_port=EPP, eppd_tls_cert_pem=text(certs + "/srv.pem"),
                   eppd_tls_key_pem=text(certs + "/srv.key"), eppd_mtls_ca_pem=text(certs + "/ca.pem"),
                   doq_enabled=1, doq_port=18773, doh3_enabled=1, doh3_port=18774, mdns_enabled=1, mdns_interfaces="lo", doh3_adn="localhost",
                   rollover_publish_hold=2, rollover_commit_hold=2, eppd_registrar_pw="x")
        v("ACL", "SETUSER", "default", "resetpass", ">" + PW)
        v("SET", "config:eppd_registrar_pw:r1", "pw")
        v("SET", "cert:current", text(certs + "/srv.pem") + text(certs + "/srv.key"))
        d = dnsd("dnsd")
        check(d.answers(), "dnsd finds the primary, although the first Sentinel of the list is down")
        ps = {n: start(n) for n in bin_ if n not in ("dns_server", "resolverd")}
        if "resolverd" in bin_:
            ps["resolverd"] = start("resolverd", "--upstream", "127.0.0.1:1", "--no-mdns")
        until(lambda: port_open(EPP) and port_open(HTTPS), 20)
        time.sleep(4)
        everyone = clients(c.primary())
        idle = everyone & {"certd"}  # connects when it has something to do
        for n, p in ps.items():
            if p.poll() is not None:
                print("        %s does not run here: %s" % (n, text(lg + "/" + n)[-200:]))
        print("        connected: " + " ".join(sorted(everyone)))
        check({"dnsd", "eppd"} <= everyone and ("apid" in everyone or "apid" not in bin_), "and the others", everyone)
        everyone -= idle
        alive = {n: p for n, p in ps.items() if p.poll() is None}

        names = ["www." + A, "www." + B]
        for n in names:
            d.ask(n, "A")
        time.sleep(1)

        def fds():
            return {n: len(os.listdir("/proc/%d/fd" % p.pid)) for n, p in [("dnsd", d.proc)] + list(alive.items())}
        before = fds()
        failover(c, d, names, certs, "the primary is killed", lambda old: old.kill(), everyone)

        def planned(old):  # as in RUNBOOK.md
            shim = tmp + "/bin"
            os.makedirs(shim, exist_ok=True)
            with open(shim + "/valkey-cli", "w") as f:
                f.write('#!/bin/sh\ncase "$*" in *SENTINEL*) p=%s ;; *) p=%s ;; esac\n'
                        'REDISCLI_AUTH=$p VALKEYCLI_AUTH=$p exec %s "$@"\n' %
                        (SPW, PW, " ".join(cli())))
            os.chmod(shim + "/valkey-cli", 0o755)
            block = re.search(r"<!-- drill: planned-failover -->\n```bash\n(.*?)```",
                              text(ROOT + "/RUNBOOK.md"), re.S)[1]
            r = subprocess.run(["bash", "-c", block], cwd=ROOT, text=True, capture_output=True, env=dict(
                env, PATH=shim + ":" + os.environ["PATH"], SENTINEL_HOST="127.0.0.1", SENTINEL_PORT=str(SEN[1])))
            check(r.stdout.split() == ["OK", "OK"], "the commands of RUNBOOK.md", r.stdout + r.stderr)
        failover(c, d, names, certs, "planned", planned, everyone)

        def freeze(old):
            old.proc.send_signal(signal.SIGSTOP)
            threading.Timer(12, lambda: old.proc.send_signal(signal.SIGCONT)).start()
        failover(c, d, names, certs, "the primary hangs, and goes on after 12 s", freeze, everyone)
        check(all(p.poll() is None for p in alive.values()) and d.alive(), "no daemon was restarted",
              [n for n, p in alive.items() if p.poll() is not None])

        # A switch that comes after a command's time-out (4 s): nothing may wait that long again
        for s in c.s:
            s("SENTINEL", "SET", "dns", "down-after-milliseconds", "3200")
        check(c.ready(), "the replicas are back")
        failover(c, d, names, certs, "the primary hangs, and Sentinel is slow", freeze, everyone, after=2.5)

        after = fds()
        check(all(after[n] <= before[n] + 6 for n in after), "no descriptor leak", (before, after))

        print("  -- tools")
        port = str(c.primary().port)
        check(tool("tools/vk-primary") == (0, "127.0.0.1 %s\n" % port), "vk-primary", tool("tools/vk-primary"))
        rc, out = tool("tools/policy-bind", "add", "192.0.2.77", "--ttl", "60", "--user", "u")
        check(rc == 0 and c.primary()("GET", "policy:bind:192.0.2.77"), "policy-bind", out)
        rc, out = tool("tools/dns-secret", "status")
        check(rc == 0, "dns-secret", out)
        # the daemons have no keys, so it must refuse: because of them, not of the Sentinels
        with open(tmp + "/keys", "w", encoding="ascii") as f:
            os.fchmod(f.fileno(), 0o600)
            for k in ("dnssec", "tls", "acme", "auth", "token"):
                f.write(tool("tools/dns-secret", "keygen", k)[1])
        rc, out = tool("tools/dns-secret", "enable", DNS_SECRETS_FILE=tmp + "/keys")
        check(rc and "nothing changed" in out and "dnsd" in out and "sentinel-" not in out,
              "dns-secret enable does not take a Sentinel for an old daemon", out)
        rc, out = tool("tools/dns-backup", "take", tmp, "--plain")
        check(rc == 0 and any(f.endswith(".rdb") for f in os.listdir(tmp)), "dns-backup", out)
        rc, out = tool("tools/vk-primary", DNS_VALKEY_PRIMARY="other")
        check(rc == 1 and "other" in out, "a wrong name is reported", out)
        sys.path.insert(0, ROOT + "/dashboard")
        os.environ.update(DNS_VALKEY_SENTINELS=SENTINELS, DNS_VALKEY_SENTINEL_PASSWORD=SPW)
        import valkey_client
        dash = valkey_client.ValkeyClient("127.0.0.1", 1, PW)
        check(dash.set("config:x", "1"), "the dashboard's client")

        print("  -- no Sentinel answers")
        e = Epp(certs)
        check(e(LOGIN) == 1000, "login")
        for s in c.s:
            s.proc.send_signal(signal.SIGSTOP)
        p = c.primary()
        p("CLIENT", "KILL", "TYPE", "normal")
        p("CLIENT", "KILL", "TYPE", "pubsub")
        time.sleep(3)
        check(until(lambda: update("s1.%s. 300 IN A 192.0.2.1" % A) == "NOERROR", 10) and
              until(lambda: e(obj("create", "contact", CONTACT % "S1")) == 1000, 10) and
              d.ask("www." + A, "A").answer and dash.get("config:x") == "1",
              "the last primary stays in use, also after the connections broke")
        check("staying with the last primary" in d.text(), "  and the log says so")
        for s in c.s:
            s.proc.send_signal(signal.SIGCONT)
        time.sleep(4)
        p("CLIENT", "KILL", "TYPE", "normal")
        until(lambda: update("s2.%s. 300 IN A 192.0.2.1" % A) == "NOERROR", 10)
        check(until(lambda: "Sentinel answers again" in d.text(), 10), "until one answers again")
        check(c.ready(), "nothing has failed over") if c.primary() is p else None

        print("  -- replicas")
        c.ready()
        p, reps = c.primary(), c.replicas()
        reps[0].kill()
        time.sleep(1)
        check(update("r1.%s. 300 IN A 192.0.2.1" % A) == "NOERROR" and
              e(obj("create", "contact", CONTACT % "R1")) == 1000, "one is down: everything works")
        reps[1].kill()
        # Without min-replicas-to-write: what only the primary has is not good enough.
        p("CONFIG", "SET", "min-replicas-to-write", "0")
        check(until(lambda: "goes on taking writes" in d.text(), 15), "dnsd warns that writes are not guarded")
        check(e(obj("create", "contact", CONTACT % "R2")) == 2400, "both down: an EPP command gets 2400")
        check("no replica has confirmed" in text(lg + "/eppd"), "  and the log says why")
        k0 = d.ask(A, "DNSKEY").answer
        p("SET", "config:zone:%s:zsk_rollover_request" % A, "7")
        time.sleep(4)
        check(not p("GET", "dnssec:%s:zsk_next" % A) and
              len(d.ask(A, "DNSKEY").answer[0]) == len(k0[0]), "  a rollover does not start")
        check(update("r2.%s. 300 IN A 192.0.2.1" % A) == "NOERROR", "  other changes are not held up")
        p("CONFIG", "SET", "min-replicas-to-write", "1")
        got = update("r3.%s. 300 IN A 192.0.2.1" % A), e(obj("create", "contact", CONTACT % "R3"))
        check(got == ("SERVFAIL", 2400), "guarded, both down: every change is refused", got)
        check(d.ask("www." + A, "A").answer and d.ask("nope." + A, "A").rcode() in (0, 3), "  queries are answered")
        for r in reps:
            r.start()
        c.ready()
        check(until(lambda: update("r4.%s. 300 IN A 192.0.2.1" % A) == "NOERROR", 10), "they are back: changes work")
        check(until(lambda: "complete — active ZSK" in d.text(), 40), "  and the rollover that waited runs", d.text()[-600:])
        d.stop()

        print("  -- without Sentinel")
        p = c.primary()
        mon = subprocess.Popen(cli() + ["-p", str(p.port),
                                "-a", PW, "MONITOR"], stdout=open(lg + "/monitor", "w"), stderr=subprocess.DEVNULL)
        K.running.append(mon)
        for n in alive.values():
            n.terminate()
        d = K.Dnsd(bin_["dns_server"], lg + "/plain", DNS_VALKEY_PORT=str(p.port), DNS_VALKEY_PASSWORD=PW,
                   DNS_VALKEY_SENTINELS="")
        update("w1.%s. 300 IN A 192.0.2.1" % A)
        p("SET", "config:zone:%s:ksk_rollover_request" % A, "8")
        check(until(lambda: "KSK started" in d.text(), 10), "a rollover starts")
        mon.kill()
        # The replicas' own link and the Sentinels do not use the name of dnsd's connections.
        t = text(lg + "/monitor")
        check('"w1.' in t.lower() or "w1." in t, "(the monitor sees the change)")
        check('"WAIT"' not in t and "store:confirm" not in t, "no WAIT")
        d.stop()
        d = K.Dnsd(bin_["dns_server"], lg + "/bad", wait=False, DNS_VALKEY_PORT=str(p.port),
                   DNS_VALKEY_PASSWORD=PW, DNS_VALKEY_SENTINELS="127.0.0.1:x")
        check(until(lambda: "is not a list of host:port" in d.text(), 5) and not d.answers(),
              "a list that cannot be read: no fallback to a fixed address")
        d.stop()
        for f in os.listdir(lg):
            t = text(lg + "/" + f)
            i = max(t.find("Sanitizer"), t.find("runtime error"))
            check(i < 0, "no sanitizer report in the log of %s" % f, t[max(i - 200, 0):i + 1500])
    finally:
        for p in K.running:
            if p.poll() is None:
                p.kill()
        if os.environ.get("KEEP"):
            print("  kept: " + tmp)
        else:
            shutil.rmtree(tmp, ignore_errors=True)
    print("  OK" if not K.fails else "  %d FAILED" % K.fails)
    sys.exit(1 if K.fails else 0)


if __name__ == "__main__":
    main()
