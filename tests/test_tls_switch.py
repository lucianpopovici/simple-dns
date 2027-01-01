#!/usr/bin/env python3
"""RUNBOOK.md section 11, with the command blocks as they stand there, on three Valkeys with
Sentinels that are in use: TLS on, back, on again, a failover, renewals, an expired
certificate, another CA (CLAUDE-valkey-tls.md Adds 3 and 4; make check-tls-switch).

  test_tls_switch.py DNSD     tools/ and RUNBOOK.md are next to tests/

Starts its own servers, on 127.0.0.1 to 127.0.0.3: three "hosts" with the same ports.
"""
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request

import dns.exception

import dnssec_keys as K
from dnssec_keys import A, METRICS, check, until
from test_dr import block
from test_valkey_tls import issue, make_ca
from test_write_failure import update

ROOT = os.path.realpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
HOSTS = ("127.0.0.1", "127.0.0.2", "127.0.0.3")
P, T, S = 16450, 16451, 16452
OLD, NEW, SOLD, SPW = "old-pw", "new-pw", "old-sentinel-pw", "new-sentinel-pw"
SAN = ",".join("IP:" + h for h in HOSTS)


def day(n):
    return time.strftime("%Y%m%d", time.gmtime(time.time() + n * 86400))


class Host:
    """One Valkey and one Sentinel, with files of their own."""

    def __init__(self, top, ip):
        self.ip, self.dir, self.v, self.s = ip, "%s/%s" % (top, ip), None, None
        self.ca = top + "/tls/ca.crt"
        os.mkdir(self.dir)
        with open(self.dir + "/valkey.conf", "w") as f:
            f.write("bind %s\nbind-source-addr %s\nport %d\ndir %s\nrequirepass %s\nmasterauth %s\nappendonly yes\n"
                    "min-replicas-to-write 1\nmin-replicas-max-lag 10\nrepl-diskless-sync-delay 0\n"
                    "replica-announce-ip %s\nmaxmemory-policy noeviction\n%s\n" %
                    (ip, ip, P, self.dir, OLD, OLD, ip, "" if ip == HOSTS[0] else "replicaof %s %d" % (HOSTS[0], P)))
        with open(self.dir + "/old-sentinel.conf", "w") as f:
            f.write("bind %s\nport %d\ndir %s\nrequirepass %s\nsentinel sentinel-pass %s\n"
                    "sentinel monitor dns %s %d 2\nsentinel auth-pass dns %s\nsentinel announce-ip %s\n"
                    "sentinel down-after-milliseconds dns 5000\n" %
                    (ip, S, self.dir, SOLD, SOLD, HOSTS[0], P, OLD, ip))
        shutil.copy(self.dir + "/old-sentinel.conf", self.dir + "/old.conf")
        self.start()

    def run(self, *args):
        exe = shutil.which("valkey-server") or shutil.which("redis-server")
        with open(self.dir + "/log", "ab") as log:
            p = subprocess.Popen([exe] + list(args), stdout=log, stderr=log)
        K.running.append(p)
        return p

    def start(self):
        self.v = self.run(self.dir + "/valkey.conf")

    def sentinel(self, conf):
        self.s = self.run(self.dir + "/" + conf, "--sentinel")

    def __call__(self, port, pw, *args, tls=None):
        s = socket.create_connection((self.ip, port), 3)
        if port == T if tls is None else tls:
            c = ssl.create_default_context(cafile=self.ca)
            s = c.wrap_socket(s, server_hostname=self.ip)
        with s, s.makefile("rwb") as f:
            for cmd in (("AUTH", pw), args):
                f.write(b"*%d\r\n" % len(cmd) + b"".join(
                    b"$%d\r\n%s\r\n" % (len(x), x) for x in (str(a).encode() for a in cmd)))
                f.flush()
                r = K.Valkey.reply(self, f)
            return r

    reply = K.Valkey.reply

    def says(self, *a, **k):
        try:
            return self(*a, **k)
        except (OSError, ValueError):
            return None

    @staticmethod
    def end(p):
        p.terminate()
        p.wait()


class Load(threading.Thread):
    """Queries and changes all the time."""

    def __init__(self):
        super().__init__(daemon=True)
        self.d, self.bad, self.refused, self.good, self.i = None, [], [], 0, 0
        self.start()

    def run(self):
        while True:
            d = self.d
            if d:
                try:
                    r = d.ask("www." + A, "A", timeout=3)
                    if not r.answer and d is self.d:
                        self.bad.append(time.strftime("%X"))
                except (OSError, dns.exception.DNSException) as e:
                    if d is self.d:
                        self.bad.append("%s %s" % (time.strftime("%X"), type(e).__name__))
                self.i += 1
                rc = update("l%d.%s. 300 IN A 192.0.2.9" % (self.i, A))
                if rc == "NOERROR":
                    self.good += 1
                elif d is self.d:
                    self.refused.append("%s %s" % (time.strftime("%X"), rc))
            time.sleep(0.05)

    def report(self, what, refused=0):
        time.sleep(1)
        check(not self.bad, "%s: no query failed" % what, self.bad[:5])
        check(self.good > 5 and len(self.refused) <= refused, "  and %d changes were taken, %d not" % (
            self.good, len(self.refused)), self.refused[:5])
        self.bad, self.refused, self.good = [], [], 0


def main():
    cli = shutil.which("valkey-cli") or shutil.which("redis-cli")
    if not (shutil.which("valkey-server") or shutil.which("redis-server")) or not cli:
        print("  SKIP  no valkey-server/redis-server and their cli on PATH")
        sys.exit(1 if os.environ.get("CHECK_STRICT") == "1" else 0)
    top = tempfile.mkdtemp(prefix="tlsswitch-")
    os.chmod(top, 0o755)
    os.mkdir(top + "/bin")  # RUNBOOK.md and tools/vk-primary say valkey-cli; as in test_dr.py
    os.symlink(cli, top + "/bin/valkey-cli")
    os.environ["PATH"] = top + "/bin:" + os.environ["PATH"]
    tls, client = top + "/tls", top + "/client-ca.crt"
    os.mkdir(tls)
    make_ca(tls, "ca")
    make_ca(tls, "ca2")
    shutil.copy(tls + "/ca.crt", tls + "/ca1.crt")
    shutil.copy(tls + "/ca.crt", client)
    ca_key = tls + "/ca.key"
    shutil.copy(ca_key, tls + "/ca1.key")
    issue(tls, "valkey", "ca1", SAN, day(-1), day(200))
    issue(tls, "soon", "ca1", SAN, day(-1), day(11))
    issue(tls, "gone", "ca1", SAN, day(-30), day(-1))
    for k in [k for k in os.environ if "VALKEY" in k]:
        del os.environ[k]
    pw = {"REDISCLI_AUTH": OLD}

    def sh(name, cwd=ROOT, **env):
        text = block(name).replace("26379", str(S))
        r = subprocess.run(["bash", "-c", block("tls-setup") + text], cwd=cwd, text=True, capture_output=True,
                           timeout=90, env=dict(os.environ, HOSTS=" ".join(HOSTS), CA=client, P=str(P), T=str(T),
                                                S=str(S), D=tls, SPW=SPW, NEW=NEW, **dict(pw, **env)))
        return r.stdout + r.stderr

    def oks(what, name, n, **env):
        out = sh(name, **env)
        check(out.count("OK") >= n and "ERR" not in out and "PROBLEM" not in out, what, out[-700:])

    def daemon(log, new):
        env = dict(DNS_VALKEY_SENTINELS=",".join("%s:%d" % (h, S) for h in HOSTS), DNS_VALKEY_HOST="", DNS_VALKEY_PORT="1",
                   DNS_VALKEY_PASSWORD=NEW if new else OLD, DNS_VALKEY_SENTINEL_PASSWORD=SPW if new else SOLD)
        if new:
            env["DNS_VALKEY_TLS_CA"] = client
        d = K.Dnsd(sys.argv[1], top + "/" + log, **env)
        check(d.answers() and until(lambda: update("s.%s. 300 IN A 192.0.2.1" % A) == "NOERROR", 10), "  dnsd is up")
        return d

    def restart(d, log):
        load.d = None
        time.sleep(1)
        d.stop()
        load.d = daemon(log, True)
        return load.d

    def certs():
        r = subprocess.run([ROOT + "/tools/vk-primary", "--certs"], text=True, capture_output=True, env=dict(
            os.environ, DNS_VALKEY_SENTINELS=",".join("%s:%d" % (h, S) for h in HOSTS),
            DNS_VALKEY_SENTINEL_PASSWORD=SPW, DNS_VALKEY_TLS_CA=client))
        return r.returncode, r.stdout + r.stderr

    def left():
        with urllib.request.urlopen("http://127.0.0.1:%d/metrics" % METRICS, timeout=5) as f:
            m = re.search(r"^dns_valkey_cert_expires_seconds (-?\d+)", f.read().decode(), re.M)
        return int(m[1]) / 86400 if m else None

    def quorum(port_tls, password):
        return until(lambda: all("OK 3 usable" in str(h.says(S, password, "SENTINEL", "CKQUORUM", "dns", tls=port_tls))
                                 for h in hosts), 40)

    def sentinels(conf):
        for h in hosts:
            if h.s and h.s.poll() is None:
                h.end(h.s)
        for h in hosts:
            h.sentinel(conf)

    def links(port, password, n=2):
        """The replicas of the one primary, as it sees them."""
        def fine():
            m = [h for h in hosts if (h.says(port, password, "ROLE") or [""])[0] == "master"]
            return len(m) == 1 and len(m[0](port, password, "ROLE")[2]) == n and m[0]
        until(fine, 40)
        return fine()

    try:
        hosts = [Host(top, ip) for ip in HOSTS]
        check(until(lambda: links(P, OLD), 1), "three Valkeys")
        h0 = hosts[0]
        for k, x in (("config:zone_name", A), ("config:update_unsigned_allow", "127.0.0.1"), ("config:rrl_enabled", 0),
                     ("config:metrics_port", METRICS), ("config:dot_port", K.DOT), ("config:stale_refresh_sample", 1),
                     ("zone:%s:A:www.%s" % (A, A), "300|192.0.2.1")):
            h0(P, OLD, "SET", k, x)
        sentinels("old.conf")
        check(quorum(False, SOLD), "three Sentinels")
        load = Load()
        load.d = d = daemon("dnsd1", False)

        print("  -- d) TLS on")
        oks("2. the port with TLS", "tls-port", 6)
        for h in hosts:
            h.end(h.s)
        out = sh("tls-replication")
        check(links(P, OLD) and "ERR" not in out, "4. replication", out)
        check(h0(P, OLD, "INFO", "replication").count("port=%d" % T) == 2, "  goes over TLS")

        print("  -- e) and back")
        out = sh("tls-back")
        check(links(P, OLD) and h0(P, OLD, "INFO", "replication").count("port=%d" % P) == 2, "replication", out)
        sentinels("old-sentinel.conf")
        check(quorum(False, SOLD), "the old Sentinels")
        time.sleep(12)
        check(links(P, OLD) is h0, "  leave it as it is")
        load.report("until here", 1)

        print("  -- d) again")
        for h in hosts:
            h.end(h.s)
        sh("tls-replication")
        check(links(P, OLD), "4. replication")
        for h in hosts:
            out = sh("tls-sentinel", cwd=h.dir)
            with open(h.dir + "/sentinel.conf", "a") as f:
                f.write("bind %s\ndir %s\nsentinel announce-ip %s\n" % (h.ip, h.dir, h.ip))
            h.sentinel("sentinel.conf")
        check(quorum(True, SPW), "5. the new Sentinels", out)
        oks("  as the block says", "tls-quorum", 3)
        load.report("dnsd, not changed yet, stays with its primary", 1)
        oks("6. the second password", "tls-password", 3)
        check("addr=" in sh("tls-who"), "7. somebody is on the plain port")
        d = restart(d, "dnsd2")
        check(until(lambda: not sh("tls-who").strip(), 20), "  nobody is on the plain port", sh("tls-who")[:300])
        oks("  close it", "tls-only", 3)
        check(h0.says(P, OLD, "PING") is None, "  it is closed")
        oks("8. the Sentinels' password for Valkey", "tls-sentinel-password", 3)
        oks("  the old password goes", "tls-old-password", 9)
        pw["REDISCLI_AUTH"] = NEW
        check("WRONGPASS" in str(h0(T, OLD, "PING")) or "NOAUTH" in str(h0(T, OLD, "PING")), "  it is refused")
        rc, out = certs()
        check(rc == 0 and out.count("ok ") == 7, "vk-primary --certs: 1 CA, 3 Sentinels, 3 Valkeys", out)
        load.report("TLS everywhere", 1)

        print("  -- a failover, and a restart from the files")
        h0.v.kill()
        h0.v.wait()
        check(until(lambda: links(T, NEW, 1) not in (False, h0), 5), "another one is the primary")
        check(until(lambda: update("f.%s. 300 IN A 192.0.2.1" % A) == "NOERROR", 20), "changes work")
        rc, out = certs()
        check(rc == 1 and "PROBLEM" in out and "127.0.0.1" in out, "--certs reports the server that is down", out)
        h0.start()
        check(until(lambda: links(T, NEW), 5), "the old one is a replica again")
        check(not load.bad, "no query failed", load.bad[:5])
        load.bad, load.refused, load.good = [], [], 0

        print("  -- a) renewal")
        prim = links(T, NEW)
        rep = next(h for h in hosts if h is not prim)
        soon = ("CONFIG", "SET", "tls-cert-file", tls + "/soon.crt", "tls-key-file", tls + "/soon.key")
        rep(T, NEW, *soon)
        rc, out = certs()
        check(rc == 1 and re.search(r"PROBLEM  replica %s port %d: soon, 1[01] days left" % (rep.ip, T), out),
              "10 days left on a replica: reported", out)
        check(until(lambda: left() and left() > 100, 5) and "expires in" not in d.text(), "dnsd: all is well", left())
        prim(T, NEW, *soon)
        check(until(lambda: "the certificate /CN=soon expires in 1" in d.text(), 75), "on the primary: dnsd warns")
        check(9 < left() < 12, "  and in /metrics", left())
        r = subprocess.run([sys.executable, "-c",
                            "import app, valkey_client as c; app.vk = c.ValkeyClient('x', 1, %r); print(app.cert_left())" % NEW],
                           cwd=ROOT + "/dashboard", text=True, capture_output=True, env=dict(
                               os.environ, DNS_VALKEY_SENTINELS="%s:%d" % (rep.ip, S), DNS_VALKEY_SENTINEL_PASSWORD=SPW,
                               DNS_VALKEY_TLS_CA=client))
        if "No module named 'flask'" in r.stderr:
            print("        dashboard not checked: no flask")
        else:
            check("'bad': True" in r.stdout and "(soon)" in r.stdout, "  and the dashboard", r.stdout + r.stderr[-300:])
        oks("the block", "tls-renew", 3)
        check(certs()[0] == 0, "all is well again", certs()[1])
        check(until(lambda: "the certificate has been renewed" in d.text(), 75) and left() > 100, "dnsd, too, without a restart")
        load.report("renewal")

        print("  -- b) expired")
        prim(T, NEW, "CONFIG", "SET", "tls-cert-file", tls + "/gone.crt", "tls-key-file", tls + "/gone.key")
        rc, out = certs()
        check(rc == 1 and "expired" in out, "--certs", out)
        check(until(lambda: "failed: its certificate: certificate has expired" in d.text(), 75), "dnsd says so")
        load.report("connections that are open go on")
        out = sh("tls-renew")  # a host that is not reached has no line on stdout: count, do not index
        check(out.splitlines().count("OK") == 2 and "Could not connect" in out and "%s:%d" % (prim.ip, T) in out,
              "a) does not work now", out[-400:])
        oks("the block", "tls-expired", 1, LOCAL=prim.ip)
        check(certs()[0] == 0, "all is well again", certs()[1])
        check(until(lambda: "works again" in d.text(), 75), "  for dnsd too")

        print("  -- c) another CA")
        with open(tls + "/ca.crt", "a") as f, open(tls + "/ca2.crt") as g:
            f.write(g.read())
        shutil.copy(tls + "/ca.crt", client)
        oks("1. both CAs", "tls-renew", 3)
        for h in hosts:
            h.end(h.s)
            h.sentinel("sentinel.conf")
            quorum(True, SPW)
        d = restart(d, "dnsd3")
        issue(tls, "valkey", "ca2", SAN, day(-1), day(200))
        oks("2. the new certificates", "tls-renew", 3)
        for h in hosts:
            h.end(h.s)
            h.sentinel("sentinel.conf")
            quorum(True, SPW)
        check(certs()[0] == 0, "  all is well", certs()[1])
        shutil.copy(tls + "/ca2.crt", tls + "/ca.crt")
        shutil.copy(tls + "/ca2.crt", client)
        oks("3. without the old CA", "tls-renew", 3)
        check(certs()[0] == 0 and certs()[1].count("CA") == 1, "  all is well", certs()[1])
        d = restart(d, "dnsd4")
        for h in hosts:
            h.end(h.s)
            h.sentinel("sentinel.conf")
        check(quorum(True, SPW) and links(T, NEW), "Sentinels and replicas agree")
        load.report("another CA", 1)
        for i in range(1, 5):
            with open(top + "/dnsd%d" % i, errors="replace") as f:
                t = f.read()
            i = max(t.find("Sanitizer"), t.find("runtime error"))
            check(i < 0, "no sanitizer report", t[max(i - 200, 0):i + 1500])
    finally:
        for p in K.running:
            if p.poll() is None:
                p.kill()
        if os.environ.get("KEEP"):
            print("  kept: " + top)
        else:
            shutil.rmtree(top, ignore_errors=True)
    print("  OK" if not K.fails else "  %d FAILED" % K.fails)
    sys.exit(1 if K.fails else 0)


if __name__ == "__main__":
    main()
