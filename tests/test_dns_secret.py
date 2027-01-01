#!/usr/bin/env python3
"""tools/dns-secret against a running dnsd (make check-dns-secret,
CLAUDE-key-custody.md Add 4).

  test_dns_secret.py DNS-SECRET DNSD

Starts its own Valkey.
"""
import base64
import os
import pty
import shutil
import signal
import socket
import subprocess
import sys
import time

import dnssec_keys as K
from dnssec_keys import A, B, Dnsd, check, until, validates

VK = K.VPORT
CLASSES = ("dnssec", "tls", "acme", "auth", "token")
outputs = []  # everything the tool printed


def write(path, text, mode=0o600):
    if os.path.exists(path):
        os.unlink(path)
    with open(os.open(path, os.O_WRONLY | os.O_CREAT, mode), "w") as f:
        f.write(text)
    return path


class Tool:
    def __init__(self, exe, keys):
        self.exe, self.keys = exe, keys

    def popen(self, *args, keys=None, **kw):
        env = dict(os.environ, DNS_VALKEY_HOST="127.0.0.1", DNS_VALKEY_PORT=str(VK),
                   DNS_SECRETS_FILE=self.keys if keys is None else keys)
        return subprocess.Popen([self.exe] + list(args), env=env, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, text=True, **kw)

    def __call__(self, *args, keys=None, stdin="", secret=False):
        p = self.popen(*args, keys=keys, stdin=subprocess.PIPE)
        out = p.communicate(stdin, timeout=120)[0]
        if not secret:
            outputs.append(out)
        return p.returncode, out

    def status(self, **kw):
        rc, out = self("status", **kw)
        rows = [x.split("\t") for x in out.splitlines() if "\t" in x]
        return rc, {r[0]: r[2:] for r in rows}, out


def pem():
    return subprocess.run(["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt",
                           "ec_paramgen_curve:P-256"], capture_output=True, text=True).stdout


def dump(v):
    """The raw bytes of a dump of everything."""
    v("CONFIG", "SET", "rdbcompression", "no")
    v("SAVE")
    with open(os.path.join(v.dir, v("CONFIG", "GET", "dbfilename")[1]), "rb") as f:
        return f.read()


def snapshot(v):
    return {k: v("GET", k) for k in v("KEYS", "*") if v("TYPE", k) == "string" and
            not k.startswith(("stats:", "zidx:"))}


def marks(values):
    """A piece of each secret that a dump of it must contain."""
    return [("".join(x.split("\n")[1:-2])[:60] if "BEGIN" in x else x) for x in values.values()]


def main():
    exe, dnsd = os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2])
    v = K.Valkey()
    kd, log = os.path.join(v.dir, "keys"), os.path.join(v.dir, "dnsd.log")
    os.mkdir(kd, 0o700)
    t = Tool(exe, "")
    try:
        print("  -- keygen")
        line = {c: t("keygen", c, "k1", secret=True)[1] for c in CLASSES}
        new = {c: t("keygen", c, "k2", secret=True)[1] for c in CLASSES}
        check(all(len(x.split()) == 3 and len(x.split()[2]) == 64 for x in line.values()) and
              len(set(line.values()) | set(new.values())) == 10, "prints key-file lines")
        loose = os.open(kd + "/loose", os.O_WRONLY | os.O_CREAT, 0o644)
        rc = subprocess.run([exe, "keygen", "dnssec"], stdout=loose, stderr=subprocess.DEVNULL).returncode
        check(rc == 1 and os.fstat(loose).st_size == 0, "not into a file that others can read")
        os.close(loose)
        full = write(kd + "/all", "".join(line.values()))
        t.keys = full

        def dkeys(name, which, extra=""):  # dnsd's own file: no acme key
            return write(kd + "/" + name, "".join("".join(w[c] for w in which) for c in CLASSES
                                                  if c != "acme") + extra)
        kf = dkeys("dnsd", [line])

        print("  -- enable: refusals")
        v.setup(rollover_publish_hold=1, rollover_commit_hold=1)
        cert = pem()
        given = {"cert:current": cert, "config:tls_key_pem": pem(), "acme:account_key": pem(),
                 "config:ddns_secret": "correct horse battery staple",
                 "config:tsig_secret_b64": base64.b64encode(os.urandom(32)).decode(),
                 "config:policy_token_key": os.urandom(16).hex()}
        for k, x in given.items():
            v("SET", k, x)
        v("SET", "config:cookie_secret", "")
        d = Dnsd(dnsd, log, DNS_SECRETS_FILE=kf)
        for k in ("ksk", "zsk"):  # what a single-zone installation left behind
            v("SET", "dnssec:" + k, v("GET", "dnssec:%s:%s" % (A, k)))
        plain = {k: x for k, x in snapshot(v).items() if x and
                 (k in given or k.split(":")[-1] in ("ksk", "zsk", "ksk_ed25519", "zsk_ed25519"))}
        raw = dump(v)
        check(len(plain) == 16 and all(m.encode() in raw for m in
              (x for x in marks({k: x.replace("\n", "\n") for k, x in given.items()
                                 if "BEGIN" not in x}))),
              "(16 secrets; a dump shows them)", len(plain))
        rc, st, out = t.status()
        check(rc == 0 and st["schema:version"][-1] == "encryption off" and
              all(st[k] == ["plaintext"] for k in plain) and st["config:cookie_secret"] == ["empty"],
              "status lists every one of them", out)

        def refused(what, needle, cmd=("enable",), **kw):
            before = snapshot(v)
            rc, out = t(*cmd, **kw)
            check(rc == 1 and needle in out and snapshot(v) == before, what, (rc, out[-500:]))
        refused("no key file", "DNS_SECRETS_FILE is not set", keys="")
        refused("no key for a class in use", "acme:account_key (acme): no key for it",
                keys=dkeys("noacme", [line]))
        old = socket.create_connection(("127.0.0.1", VK))
        old.sendall(b"PING\r\n")
        old.recv(10)
        port = old.getsockname()[1]
        refused("an older client is connected", "127.0.0.1:%d" % port)
        old.close()
        until(lambda: not any("addr=127.0.0.1:%d " % port in r for r in
                              v("CLIENT", "LIST").splitlines()), 5)
        d.stop()
        d = Dnsd(dnsd, log)
        refused("dnsd runs without a key file", "dnsd at 127.0.0.1 does not have the dnssec key k1/")
        d.stop()
        d = Dnsd(dnsd, log, DNS_SECRETS_FILE=write(kd + "/other", "".join(
            (line if c != "tls" else {"tls": t("keygen", "tls", "k1", secret=True)[1]})[c]
            for c in CLASSES if c != "acme")))
        refused("dnsd has another key under the same id", "does not have the tls key k1/")
        d.stop()
        d = Dnsd(dnsd, log, DNS_SECRETS_FILE=kf)
        good = v("GET", "acme:account_key")
        v("SET", "acme:account_key", "enc:v1:k9:AAAA")
        refused("a value that does not open", "acme:account_key (acme): no key for it")
        v("SET", "acme:account_key", good)
        v("SET", "schema:version", "4.0")
        refused("a newer schema", "schema:version is '4.0'")
        v("SET", "schema:version", "1.3")
        tags = d.tags(A)

        print("  -- enable: interrupted")
        extra = {"dnssec:z%03d.test:ksk" % i: "filler-%d-" % i + "x" * 200 for i in range(3000)}
        for k, x in extra.items():
            v("SET", k, x)
        # enable refuses a client it does not know, so a poll that connects anew can stop it
        with socket.create_connection(("127.0.0.1", VK), 5) as s, s.makefile("rwb") as f:
            def ask(*args):
                f.write(b"*%d\r\n" % len(args) + b"".join(b"$%d\r\n%s\r\n" % (len(x), x.encode()) for x in args))
                f.flush()
                return v.reply(f)
            ask("CLIENT", "SETNAME", "simple-dns.sec1")  # VKC_CLIENT_NAME
            p = t.popen("enable", stdin=subprocess.DEVNULL)
            until(lambda: (ask("GET", "dnssec:z300.test:ksk") or "").startswith("enc:"), 20, 0.005)
            p.send_signal(signal.SIGKILL)
            p.communicate()
        rc, st, out = t.status()
        half = sum(x[0] == "encrypted" for x in st.values())
        check(rc == 1 and 0 < half < len(plain) + len(extra) and "run enable again" in out and
              v("GET", "schema:version") == "2.3", "killed after %d: schema 2.x, status says so" % half)
        check(d.tags(A) == tags and validates(d, A) and validates(d, B), "dnsd serves on")
        d.stop()
        d = Dnsd(dnsd, log, DNS_SECRETS_FILE=kf)
        check(d.tags(A) == tags and validates(d, A), "and starts in that state")
        v("SET", "config:zone:%s:zsk_rollover_request" % A, "1")
        rc, out = t("enable")
        check(rc == 0, "run again, during a rollover: finishes", out[-500:])
        until(lambda: not v("KEYS", "dnssec:%s:zsk_*rollover" % A), 30)
        rc, st, out = t.status()
        check(rc == 0 and all(x[0] == "encrypted" for n, x in st.items() if n not in
                              ("schema:version", "config:cookie_secret")), "everything is encrypted",
              out[-400:])
        check(d.tags(A) == tags and validates(d, A) and validates(d, B), "zones validate, same KSK")
        for k in extra:
            v("DEL", k)
        for k in ("zsk", "zsk_ed25519"):  # rolled
            plain.pop("dnssec:%s:%s" % (A, k))
        raw = dump(v)
        found = [m for m in marks(plain) if m.encode() in raw or m[:40].encode() in raw]
        check(b"PRIVATE KEY" not in raw and not found and b"enc:v1:k1:" in raw,
              "no secret in a dump", found[:1])
        check(t("enable")[0] == 0, "enable twice is harmless")
        with socket.create_connection(("127.0.0.1", VK)) as old:
            old.sendall(b"PING\r\n")
            old.recv(10)
            check(t("enable")[0] == 1 and t("enable", "--force")[0] == 0,
                  "--force goes on in spite of a foreign client")

        print("  -- rotation")
        both, swapped = dkeys("both", [line, new]), dkeys("swapped", [new, line])
        adm = write(kd + "/adm", "".join(new[c] + line[c] for c in CLASSES))
        refused("dnsd does not have the new key yet", "does not have the dnssec key k2/",
                cmd=("reseal", "dnssec"), keys=adm)
        for f in (both, swapped):
            d.stop()
            d = Dnsd(dnsd, log, DNS_SECRETS_FILE=f)
            check(validates(d, A), "dnsd restarts with keys in the order %s" % os.path.basename(f))
        rc, st, out = t.status(keys=adm)
        check(rc == 0 and st["cert:current"] == ["encrypted", "k1", "old key"], "status: old key", out)
        for c in CLASSES:
            rc, out = t("reseal", c, keys=adm)
            _, st, _ = t.status(keys=adm)
            left = [n for n, x in st.items() if x[-1] == "old key"]
            check(rc == 0 and not any(n.startswith("dnssec:") if c == "dnssec" else n in
                  {"tls": ("cert:current", "config:tls_key_pem"), "acme": ("acme:account_key",),
                   "auth": ("config:ddns_secret", "config:tsig_secret_b64"),
                   "token": ("config:policy_token_key",)}[c] for n in left),
                  "reseal %s" % c, (out, left))
        check(not left, "nothing needs the old keys", left)
        d.stop()
        d = Dnsd(dnsd, log, DNS_SECRETS_FILE=dkeys("dnsd", [new]))
        check(d.tags(A) == tags and validates(d, A), "dnsd starts without them")
        t.keys = full = write(kd + "/all", "".join(new.values()))

        print("  -- set and get")
        sec = "s3cr3t ünïcode"
        rc, out = t("set", "config:ddns_secret", stdin=sec + "\n")
        got = t("get", "config:ddns_secret", secret=True)
        check(rc == 0 and got == (0, sec + "\n") and v("GET", "config:ddns_secret").startswith(
            "enc:v1:k2:"), "set stores it encrypted, get prints it", (rc, out))
        key = pem()
        rc, out = t("set", "config:tls_key_pem", stdin=key)
        check(rc == 0 and t.status()[1]["config:tls_key_pem"][0] == "encrypted", "set a private key", out)
        plain.update({"config:ddns_secret": sec, "config:tls_key_pem": key})
        refused("an empty value", "the value is empty", cmd=("set", "config:ddns_secret"), stdin="\n")
        refused("something that is no key", "holds no unencrypted private key",
                cmd=("set", "dnssec:%s:ksk" % A), stdin="hello")
        refused("another setting", "not the name of a secret", cmd=("set", "config:nsid"), stdin="x")
        for n in ("dnssec:%s:ksk" % A, "cert:current", "acme:account_key"):
            refused("get %s" % n, "private keys are not printed", cmd=("get", n))
        m, s = pty.openpty()
        p = t.popen("set", "config:ddns_secret", stdin=s)
        time.sleep(0.5)
        os.write(m, b"typed\n")
        out = p.communicate(timeout=10)[0]
        os.set_blocking(m, False)
        try:
            echo = os.read(m, 1000)
        except BlockingIOError:
            echo = b""
        check(p.returncode == 0 and b"typed" not in echo and
              t("get", "config:ddns_secret", secret=True)[1] == "typed\n", "typed at a terminal, unseen",
              (out, echo))
        plain["config:ddns_secret"] = "typed"

        print("  -- disable")
        refused("not without a yes", "nothing changed", cmd=("disable",), stdin="no\n")
        d.stop()
        d = Dnsd(dnsd, log, DNS_SECRETS_FILE=dkeys("req", [new], "require dnssec\n"))
        check(validates(d, A), "(dnsd with `require dnssec`)")
        refused("a daemon refuses plaintext", 'dnsd at 127.0.0.1 has "require dnssec"',
                cmd=("disable", "--yes"))
        refused("so does the key file", 'has "require" lines', cmd=("disable", "--yes"),
                keys=write(kd + "/req2", "".join(new.values()) + "require tls\n"))
        d.stop()
        d = Dnsd(dnsd, log, DNS_SECRETS_FILE=kd + "/dnsd")
        rc, out = t("disable", "--yes")
        now = {k: v("GET", k) for k in plain}
        rc2, st, _ = t.status()
        check(rc == 0 and rc2 == 0 and v("GET", "schema:version") == "1.3" and now == plain and
              all(x[0] in ("plaintext", "empty") for n, x in st.items() if n != "schema:version"),
              "every value is back as it was, schema 1.x",
              (out, [k for k in plain if now[k] != plain[k]]))
        d.stop()
        d = Dnsd(dnsd, log)
        check(d.tags(A) == tags and validates(d, A) and validates(d, B), "dnsd runs without a key file")
        d.stop()
        v("SET", "cert:current", "enc:v1:k2:AAAA")
        rc, st, out = t.status()
        check(rc == 1 and "schema:version is 1.3" in out and st["cert:current"][0] == "unusable",
              "status reports encrypted values on schema 1.x", out)

        text = "".join(outputs)
        secrets = marks(plain) + ["PRIVATE KEY", "enc:v1:"] + [x.split()[2] for w in (line, new)
                                                             for x in w.values()]
        check(not any(x in text for x in secrets), "the tool never printed a secret or a key")
        with open(log, errors="replace") as f:
            check("AddressSanitizer" not in f.read(), "no sanitizer report from dnsd")
    finally:
        for p in K.running:
            if p.poll() is None:
                p.kill()
        v.proc.terminate()
        v.proc.wait()
        shutil.rmtree(v.dir, ignore_errors=True)
    print("  OK" if not K.fails else "  %d FAILED" % K.fails)
    sys.exit(1 if K.fails else 0)


main()
