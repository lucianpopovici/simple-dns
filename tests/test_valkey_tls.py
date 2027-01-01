#!/usr/bin/env python3
"""TLS to Valkey (CLAUDE-valkey-tls.md Adds 1 and 2; make check-valkey-tls).

  test_valkey_tls.py DIR     DIR holds the *_debug binaries

Starts its own Valkeys, one of them with no plain port. With Sentinel: test_sentinel.py tls.
"""
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

import dnssec_keys as K
from dnssec_keys import A, check, until
from test_sync_policy import ONE

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
# long: a handshake is random bytes, and some of them hold any two
TLS, PLAIN, FAKE, PW = 16440, 16441, 16442, "pw-for-check-valkey-tls"
EXE = shutil.which("valkey-server") or shutil.which("redis-server")


def openssl(d, *a):
    subprocess.run(["openssl"] + list(a), check=True, capture_output=True, cwd=d)


def make_ca(d, ca):
    openssl(d, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days",
            "900", "-keyout", ca + ".key", "-out", ca + ".crt", "-subj", "/CN=" + ca, "-addext",
            "keyUsage=critical,keyCertSign,cRLSign")


def issue(d, name, ca, san, start="20250101", end="20990101"):
    os.makedirs(d + "/db", exist_ok=True)
    with open(d + "/ca.cnf", "w") as f:
        f.write("[a]\nnew_certs_dir=db\ndatabase=db/index\nserial=db/serial\ndefault_md=sha256\n"
                "policy=p\nx509_extensions=x\ncopy_extensions=copy\n[p]\ncommonName=supplied\n"
                "[x]\nbasicConstraints=critical,CA:FALSE\nauthorityKeyIdentifier=keyid\n")
    open(d + "/db/index", "w").close()
    with open(d + "/db/serial", "w") as f:
        f.write("77\n")
    openssl(d, "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout",
            name + ".key", "-out", name + ".csr", "-subj", "/CN=" + name, "-addext", "subjectAltName=" + san)
    openssl(d, "ca", "-batch", "-notext", "-config", "ca.cnf", "-name", "a", "-cert", ca + ".crt",
            "-keyfile", ca + ".key", "-in", name + ".csr", "-out", name + ".crt",
            "-startdate", start + "000000Z", "-enddate", end + "000000Z")
    os.chmod(d + "/%s.key" % name, 0o644)


def make_certs(d):
    """Some that must be accepted, and some that must be refused."""
    make_ca(d, "ca")
    make_ca(d, "other")
    issue(d, "good", "ca", "IP:127.0.0.1,DNS:localhost")
    issue(d, "name", "ca", "IP:10.0.0.9,DNS:valkey.test")
    issue(d, "expired", "ca", "IP:127.0.0.1", end="20250201")
    issue(d, "signer", "other", "IP:127.0.0.1")


class Valkey(K.Valkey):
    def __init__(self, d, port, tls):  # pylint: disable=super-init-not-called
        self.port, self.tls, self.d = port, tls, d
        self.dir = "%s/v%d" % (d, port)
        os.mkdir(self.dir)
        os.chmod(self.dir, 0o1777)
        self.start()

    def start(self):
        cmd = [EXE, "--bind", "127.0.0.1", "--requirepass", PW, "--appendonly", "yes", "--dir", self.dir,
               "--port", str(0 if self.tls else self.port)]
        if self.tls:
            cmd += ["--tls-port", str(self.port), "--tls-auth-clients", "no", "--tls-cert-file",
                    self.d + "/good.crt", "--tls-key-file", self.d + "/good.key",
                    "--tls-ca-cert-file", self.d + "/ca.crt"]
        with open(self.dir + "/log", "ab") as log:
            self.proc = subprocess.Popen(cmd, stdout=log, stderr=log)
        K.running.append(self.proc)
        if not until(self.up, 10):
            with open(self.dir + "/log") as f:
                t = f.read()
            print("  SKIP  this Valkey has no TLS: " + t[-200:])
            sys.exit(1 if os.environ.get("CHECK_STRICT") == "1" else 0)

    def up(self):
        try:
            return self("PING") == "PONG"
        except OSError:
            return False

    def __call__(self, *args):
        s = socket.create_connection(("127.0.0.1", self.port), 5)
        if self.tls:
            s = ssl.create_default_context(cafile=self.d + "/ca.crt").wrap_socket(
                s, server_hostname="127.0.0.1")
        with s, s.makefile("rwb") as f:
            for cmd in (("AUTH", PW), args):
                f.write(b"*%d\r\n" % len(cmd) + b"".join(
                    b"$%d\r\n%s\r\n" % (len(x), x) for x in (str(a).encode() for a in cmd)))
                f.flush()
                r = self.reply(f)
            return r

    def names(self):
        return {w.split(":")[1] for w in self("CLIENT", "LIST").split() if w.startswith("name=simple-dns.sec1:")}


class Fake:
    """Something on Valkey's port that is not it. Remembers what it is told."""

    def __init__(self, d, kind):
        self.got, self.kind, self.ctx = b"", kind, None
        if kind != "plain":
            c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            name = "good" if kind == "tls12" else kind
            c.load_cert_chain("%s/%s.crt" % (d, name), "%s/%s.key" % (d, name))
            if kind == "tls12":
                c.maximum_version = ssl.TLSVersion.TLSv1_2
            self.ctx = c
        self.s = socket.create_server(("127.0.0.1", FAKE), reuse_port=False)
        threading.Thread(target=self.run, daemon=True).start()

    def run(self):
        while True:
            try:
                c, _ = self.s.accept()
            except OSError:
                return
            try:
                c.settimeout(2)
                if self.ctx:
                    c = self.ctx.wrap_socket(c, server_side=True)
                x = c.recv(4096)
                self.got += x
                if not self.ctx:
                    c.sendall(b"-ERR unknown command\r\n")
            except OSError:
                pass
            c.close()

    def end(self):
        self.s.shutdown(socket.SHUT_RDWR)
        self.s.close()


def main():
    if not EXE:
        print("  SKIP  no valkey-server/redis-server on PATH")
        sys.exit(1 if os.environ.get("CHECK_STRICT") == "1" else 0)
    bins = {n: os.path.abspath(os.path.join(sys.argv[1], n + "_debug"))
            for n in ("dns_server", "eppd", "apid", "certd", "mdnsd", "doqd", "doh3d", "resolverd")}
    bins = {n: p for n, p in bins.items() if os.access(p, os.X_OK)}
    d = tempfile.mkdtemp(prefix="vktls-")
    os.chmod(d, 0o755)
    make_certs(d)
    ca = d + "/ca.crt"
    for k in [k for k in os.environ if "VALKEY" in k or k == "DNS_SECRETS_FILE"]:
        del os.environ[k]

    def env(port=TLS, **more):
        e = dict(os.environ, DNS_VALKEY_HOST="127.0.0.1", DNS_VALKEY_PORT=str(port), DNS_VALKEY_PASSWORD=PW,
                 VALKEY_HOST="127.0.0.1", VALKEY_PORT=str(port), VALKEY_PASS=PW, DNS_VALKEY_TLS_CA=ca,
                 ASAN_OPTIONS="detect_leaks=0", LISTEN_PORT="18870", METRICS_PORT="18871")
        e.update(more)
        return e

    def run(*cmd, stdin="", **e):
        r = subprocess.run([os.path.join(ROOT, cmd[0])] + list(cmd[1:]), env=env(**e), capture_output=True,
                           text=True, input=stdin, timeout=60)
        return r.returncode, r.stdout + r.stderr

    def daemon(name, *argv, **e):
        p = subprocess.Popen([bins[name]] + list(argv), stdout=open("%s/%s.log" % (d, name), "ab"),
                             stderr=subprocess.STDOUT, env=env(**e))
        K.running.append(p)
        return p

    def log(name):
        with open("%s/%s.log" % (d, name), errors="replace") as f:
            return f.read()

    try:
        v, plain = Valkey(d, TLS, True), Valkey(d, PLAIN, False)
        v("SET", "config:zone_name", A)
        for k, x in dict(eppd_enabled=1, eppd_port=18872, http_port=18873, https_port=18874, http1_port=0,
                         doq_enabled=1, doq_port=18875, doh3_enabled=1, doh3_port=18876, doh3_adn="localhost",
                         eppd_registrar_pw="x", dot_port=18877, rrl_enabled=0, update_unsigned_allow="127.0.0.1",
                         metrics_port=18871, mdns_enabled=1, mdns_interfaces="lo").items():
            v("SET", "config:" + k, x)
        with open(d + "/good.crt") as c, open(d + "/good.key") as k, open(ca) as a:
            c, k, a = c.read(), k.read(), a.read()
        for key, x in (("cert:current", c + k), ("config:eppd_tls_cert_pem", c), ("config:eppd_tls_key_pem", k),
                       ("config:eppd_mtls_ca_pem", a), ("config:mtls_ca_pem", a),
                       ("zone:%s:A:www.%s" % (A, A), "300|192.0.2.1")):
            v("SET", key, x)

        print("  -- daemons, no plain port, seccomp on")
        # The CA file is read before the sandbox: with it gone, a reconnect must still work.
        shutil.copy(ca, d + "/gone.crt")
        gone = dict(DNS_VALKEY_TLS_CA=d + "/gone.crt")
        if os.geteuid() == 0:
            jail = d + "/jail"
            os.makedirs(jail + "/var")
            gone["DNS_CHROOT"] = jail
        ps = {"dns_server": daemon("dns_server", **gone)}
        dns = K.Dnsd.__new__(K.Dnsd)
        dns.port, dns.log, dns.proc = 18870, d + "/dns_server.log", ps["dns_server"]
        check(until(dns.answers, 40), "dnsd answers", log("dns_server")[-600:])
        for n in bins:
            if n not in ps:
                ps[n] = daemon(n, *(("--upstream", "127.0.0.1:1", "--no-mdns") if n == "resolverd" else ()),
                               **dict(gone, LISTEN_PORT="18879", METRICS_PORT="18880"))
        time.sleep(4)
        alive = {n for n, p in ps.items() if p.poll() is None}
        idle = {"certd"}  # connects when it has something to do
        want = {"dnsd" if n == "dns_server" else n for n in alive}
        check({"dns_server", "eppd", "apid"} <= alive or not {"eppd", "apid"} <= set(bins), "they run", alive)
        check(until(lambda: want - idle <= v.names(), 15), "each is connected: " + " ".join(sorted(v.names())),
              want - v.names())
        filtered = []
        for n in alive:
            with open("/proc/%d/status" % ps[n].pid) as f:
                if "Seccomp:\t2" in f.read():
                    filtered.append(n)
        print("        with a seccomp filter: " + (" ".join(sorted(filtered)) or "none (no libseccomp)"))
        if "DNS_CHROOT" in gone:
            root = os.readlink("/proc/%d/root" % ps["dns_server"].pid)
            check(root == gone["DNS_CHROOT"], "  dnsd is in a chroot", root)
        os.unlink(d + "/gone.crt")
        for n in range(2):
            v.proc.kill()
            v.proc.wait()
            time.sleep(1)
            v.start()
            check(until(lambda: want - idle <= v.names(), 60), "Valkey restarts: all are back",
                  want - idle - v.names())
        check(all(ps[n].poll() is None for n in alive), "  and none has restarted")
        until(dns.answers, 10)
        time.sleep(3)

        print("  -- changes and connections")
        for i in range(300):  # a subscriber that loses one would go on answering NXDOMAIN
            if i % 100 == 0:
                dns.ask("m%d.%s" % (i, A), "A")
        v("EVAL", "for i=0,299 do redis.call('SET','zone:%s:A:m'..i..'.%s','300|192.0.2.9') end" % (A, A), "0")
        time.sleep(1)
        check(all(dns.ask("m%d.%s" % (i, A), "A").answer for i in range(300)), "300 changes at once all arrive")

        def made():
            return int(next(x for x in v("INFO", "stats").split() if "total_connections_received" in x).split(":")[1])
        n0 = made()
        for i in range(100):
            dns.ask("q%d.%s" % (i, A), "A")
        n = made() - n0 - 1
        check(n <= 12, "100 queries do not each make a connection", n)
        exe = os.path.join(ROOT, "tests", "vkc_tls_leak")
        f = Fake(d, "signer")
        r = subprocess.run([exe, str(TLS), str(FAKE)], env=env(ASAN_OPTIONS="detect_leaks=1"), text=True,
                           capture_output=True, timeout=120)
        check(r.returncode == 0, "1000 connections and 1000 failures: no leak", (r.stdout + r.stderr)[:800])
        f.end()
        for n in alive:
            ps[n].terminate()
        for n in alive:
            ps[n].wait()

        print("  -- what must be refused")
        pyc = "import valkey_client as c; print(c.ValkeyClient('127.0.0.1', %d, '%s').get('x'))"

        def python(port, **e):
            r = subprocess.run([sys.executable, "-c", pyc % (port, PW)], cwd=ROOT + "/dashboard", env=env(port, **e),
                               capture_output=True, text=True, timeout=30)
            return r.returncode, r.stdout + r.stderr
        for kind, c_says, py_says in (
                ("name", "not for 127.0.0.1", "IP address mismatch"), ("signer", "certificate: ", "certificate: "),
                ("expired", "expired", "expired"), ("plain", "does not use TLS", "does not use TLS"),
                ("tls12", "failed: ", "failed: ")):
            f = Fake(d, kind)
            for what, (rc, out), says in (("C", run("tools/dns-secret", "status", port=FAKE), c_says),
                                          ("Python", python(FAKE), py_says)):
                check(rc and says in out and "[Valkey] TLS" in out + "[Valkey] TLS" * (what == "Python"),
                      "%s, %s" % (kind, what), out[-400:])
            check(PW.encode() not in f.got and b"AUTH" not in f.got, "  and nothing was told to it", f.got[:80])
            f.end()
        n = int(plain("INFO", "stats").split("total_commands_processed:")[1].split()[0])
        rc, out = run("tools/dns-secret", "status", port=PLAIN)
        n = int(plain("INFO", "stats").split("total_commands_processed:")[1].split()[0]) - n
        check(rc and n <= 2, "a real Valkey without TLS: no fallback", (n, out))
        rc, out = run("tools/dns-secret", "status", DNS_VALKEY_TLS_CA="")
        check(rc, "a TLS port without the setting")
        open(d + "/empty", "w").close()
        for f in ("/nowhere", d + "/empty"):
            for n in bins:
                p = daemon(n, *(("--upstream", "127.0.0.1:1", "--no-mdns") if n == "resolverd" else ()),
                           DNS_VALKEY_TLS_CA=f)
                try:
                    rc = p.wait(8)
                except subprocess.TimeoutExpired:
                    rc = 0
                    p.kill()
                check(rc and "DNS_VALKEY_TLS_CA: " + f in log(n), "%s does not start with %s" % (n, os.path.basename(f)))
        for t in (("tools/dns-secret", "status"), ("tools/policy-bind", "list"), ("tools/policy-test", "status"),
                  ("tools/dns-backup", "take", d, "--plain"), ("tools/asnfeedd", "--allow-root", "--once")):
            rc, out = run(*t, DNS_VALKEY_TLS_CA="/nowhere")
            check(rc and "DNS_VALKEY_TLS_CA: /nowhere" in out, t[0], out[-300:])

        print("  -- tools")
        rc, out = run("tools/dns-secret", "status")
        check(rc == 0, "dns-secret", out)
        rc, out = run("tools/policy-bind", "add", "192.0.2.77", "--ttl", "60", "--user", "u")
        check(rc == 0 and v("GET", "policy:bind:192.0.2.77"), "policy-bind", out)
        rc, out = run("tools/dns-backup", "take", d, "--plain")
        check(rc == 0 and any(f.endswith(".rdb") for f in os.listdir(d)), "dns-backup", out)
        rc, out = run("tools/migrate-multizone.sh", VALKEY_CLI=shutil.which("valkey-cli") or "redis-cli")
        check(rc == 0 and "Primary zone: " + A in out, "migrate-multizone.sh", out)
        check(python(TLS)[0] == 0, "the dashboard's client", python(TLS))

        print("  -- other sites")
        here = "127.0.0.1:%d" % PLAIN
        plain("SET", "config:zone_role", "primary")
        for e, ok in ((dict(), False), (dict(DNS_VALKEY_PEER_TLS_CA="none"), True)):
            rc, out = run("tools/dns-secret", "copy", here, **e)
            check(("it is not a secondary" in out) == ok and (ok or "does that port use TLS?" in out),
                  "copy to a peer without TLS, %s" % (e or "no setting"), out)
        rc, out = run("tools/dns-secret", "copy", "127.0.0.1:%d" % TLS)
        check("it is not a secondary" in out, "copy to a peer with TLS", out)
        rc, out = run("tools/dns-secret", "copy", "127.0.0.1:%d" % TLS, DNS_VALKEY_PEER_TLS_CA=d + "/other.crt")
        check(rc and "cannot connect" in out, "  with another CA for peers", out)
        rc, out = run("tools/dns-secret", "copy", here, DNS_VALKEY_PEER_TLS_CA="/nowhere")
        check(rc and "DNS_VALKEY_PEER_TLS_CA: /nowhere" in out, "  with a file that is not there", out)
        rc, out = run("tools/policy-test", "put", "-", stdin=ONE)
        run("tools/policy-test", "activate", "1")
        check(rc == 0 and "office" in run("tools/policy-test", "show", "active")[1], "policy-test", out)
        for e, ok in ((dict(), False), (dict(DNS_VALKEY_PEER_TLS_CA="none"), True)):
            rc, out = run("tools/sync-policy.sh", here, POLICY_SYNC_WAIT="0", **e)
            check((plain("GET", "policy:active") is not None) == ok, "sync-policy.sh to a peer without TLS, %s" %
                  (e or "no setting"), out)

        for f in sorted(os.listdir(d)):
            if f.endswith(".log"):
                t = log(f[:-4])
                i = max(t.find("Sanitizer"), t.find("runtime error"))
                check(i < 0, "no sanitizer report in %s" % f, t[max(i - 200, 0):i + 1500])
                check(PW + "\n" not in t, "  no password in it")
    finally:
        for p in K.running:
            if p.poll() is None:
                p.kill()
        if os.environ.get("KEEP"):
            print("  kept: " + d)
        else:
            shutil.rmtree(d, ignore_errors=True)
    print("  OK" if not K.fails else "  %d FAILED" % K.fails)
    sys.exit(1 if K.fails else 0)


if __name__ == "__main__":
    main()
