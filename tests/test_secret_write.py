#!/usr/bin/env python3
"""Secrets are written sealed on schema 2.x and as before on 1.x (make
check-secret-write, CLAUDE-key-custody.md Add 3).

  test_secret_write.py DIR     DIR holds the *_debug binaries

MONITOR runs throughout: every write counts, not only what is stored at the end.
Starts its own Valkey.
"""
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.request

import dnssec_keys as K
from dnssec_keys import A, B, METRICS, PORT, VPORT, Dnsd, check, until, validates
from h2_probe import H2, make_certs, tls_ctx
from sealing import KEYS, key_file, seal, unseal

STUB, HTTP, HTTPS, EPP, DSO = 18740, 18743, 18744, 18745, 18746
CLIENT = "simple-dns.sec1"
HOLDS = dict(rollover_publish_hold=2, rollover_commit_hold=2, ksk_publish_hold=2, ksk_commit_hold=2)
logs = []


def text(path):
    with open(path, errors="replace") as f:
        return f.read()


class Monitor(threading.Thread):
    """Collects every command that carries a private key in plaintext."""
    def __init__(self):
        super().__init__(daemon=True)
        self.leaks, self.n = [], 0
        self.s = socket.create_connection(("127.0.0.1", VPORT))
        self.s.sendall(b"CLIENT SETNAME %s\r\nMONITOR\r\n" % CLIENT.encode())
        self.start()

    def run(self):
        for line in self.s.makefile("rb"):
            self.n += 1
            if b"PRIVATE KEY" in line:
                self.leaks.append(line[:120])

    def take(self):
        time.sleep(0.3)
        got, self.leaks = self.leaks, []
        return got


def start(argv, log, **env):
    e = dict(os.environ, DNS_VALKEY_HOST="127.0.0.1", DNS_VALKEY_PORT=str(VPORT),
             ASAN_OPTIONS="detect_leaks=0", **env)
    for d in ("DNS", "APID", "CERTD", "EPPD", "MDNSD"):
        e.setdefault(d + "_SECCOMP", "off")
    p = subprocess.Popen(argv, stdout=open(log, "ab"), stderr=subprocess.STDOUT, env=e)
    K.running.append(p)
    return p


def stop(p):
    p.terminate()
    try:
        p.wait(10)
    except subprocess.TimeoutExpired:
        p.kill()
        p.wait()


def with_require(path, *classes):
    out = path + "-req-" + "-".join(classes)
    with open(os.open(out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
        f.write(text(path) + "".join("require %s\n" % c for c in classes))
    return out


def keys(v):
    """The private keys stored for all zones."""
    names = [k for k in v("KEYS", "dnssec:*") if k.split(":")[-1].startswith(("zsk", "ksk")) and
             not k.endswith(("_rollover", "_created", "_seen", "_revoke"))]
    return {k: v("GET", k) for k in names}


def all_sealed(v):
    k = keys(v)
    try:
        return bool(k) and all("PRIVATE KEY" in unseal(n, x) for n, x in k.items())
    except Exception:
        return False


def rollover(v, d, t, meanwhile=lambda: None):
    old, roll = v("GET", "dnssec:%s:%s" % (A, t)), "dnssec:%s:%s_rollover" % (A, t)
    v("SET", "config:zone:%s:%s_rollover_request" % (A, t), str(time.time()))
    if not until(lambda: v("GET", roll), 10):
        return False
    meanwhile()
    ok = True
    while v("GET", roll) and d.alive():
        ok &= validates(d, A)
        time.sleep(0.3)
    return ok and v("GET", "dnssec:%s:%s" % (A, t)) != old and validates(d, A)


def dnsd(v, m, exe, log, kd):
    kf = key_file(kd, "dnssec", "tls", "auth", "token")
    print("  -- dnsd, schema 1.x")
    v.setup(**HOLDS)
    d = Dnsd(exe, log, DNS_SECRETS_FILE=kf)
    ok = rollover(v, d, "zsk") and rollover(v, d, "ksk")
    k = keys(v)
    check(ok and len(k) == 10 and all(x.startswith("-----BEGIN") for x in k.values()),
          "keys are made and rolled in plaintext, with the revoked KSK", list(k))
    check(v("GET", "schema:version") == "1.3", "the schema version is not touched")
    d.stop()

    print("  -- dnsd, schema 2.x")
    legacy = {n.split(":")[-1]: x for n, x in k.items() if ":" + A + ":" in n}
    v.setup(**HOLDS)
    v("SET", "schema:version", "2.1")
    m.take()
    d = Dnsd(exe, log, DNS_SECRETS_FILE=kf)
    check(len(keys(v)) == 8 and all_sealed(v) and validates(d, A) and validates(d, B),
          "new keys are sealed, and the zones validate")
    check(v("GET", "schema:version") == "2.3", "an older minor is raised, the major stays",
          v("GET", "schema:version"))
    for t in ("zsk", "ksk"):
        check(rollover(v, d, t) and all_sealed(v), "%s rollover: sealed, and validates throughout"
              % t.upper())
    leaks = m.take()
    check(not leaks, "no plaintext key was written at any step", leaks[:2])

    def plain_next():
        for n in ("dnssec:%s:zsk_next" % A, "dnssec:%s:zsk_ed25519_next" % A):
            v("SET", n, unseal(n, v("GET", n)))
    check(rollover(v, d, "zsk", plain_next) and all_sealed(v),
          "an incoming key still in plaintext is sealed when it is promoted")
    v("ACL", "SETUSER", "default", "resetkeys", "~dnssec:*", "~zone*", "~config:*", "~zidx*",
      "~cert*", "~ddns*", "~srp*", "~ixfr*", "~stats*", "~policy*", "~acme*")
    before = keys(v)
    v("SET", "config:zone:%s:ksk_rollover_request" % A, "9")
    check(until(lambda: "cannot store a new KSK" in d.text(), 10) and keys(v) == before,
          "schema version unreadable: no new key is written")
    v("ACL", "SETUSER", "default", "allkeys")
    d.stop()

    v.setup()
    v("SET", "schema:version", "2.3")
    for n, x in legacy.items():
        v("SET", "dnssec:" + n, x)
    d = Dnsd(exe, log, DNS_SECRETS_FILE=kf)
    check(unseal("dnssec:%s:ksk" % A, v("GET", "dnssec:%s:ksk" % A)) == legacy["ksk"],
          "legacy plaintext keys are adopted sealed")
    d.stop()

    v.setup()
    v("SET", "schema:version", "2.3")
    d = Dnsd(exe, log, DNS_SECRETS_FILE=key_file(kd, "tls"))
    check(validates(d, A) and all("BEGIN" in x for x in keys(v).values()) and
          "stored in plaintext" in d.text(), "no key for the class: plaintext, with a warning")
    d.stop()

    v.setup()
    t0 = time.time()
    d = Dnsd(exe, log, DNS_SECRETS_FILE=with_require(kf, "dnssec"))
    check(not d.alive() and time.time() - t0 < 15 and not keys(v) and "still 1.x" in d.text(),
          "`require dnssec` on 1.x: no plaintext key is made, and it says why", keys(v))
    d.stop()
    v.setup(**HOLDS)
    v("SET", "schema:version", "2.3")
    d = Dnsd(exe, log, DNS_SECRETS_FILE=with_require(kf, "dnssec"))
    check(rollover(v, d, "zsk") and all_sealed(v), "`require dnssec` on 2.x: works from the start")
    d.stop()
    v.setup()
    v("SET", "schema:version", "4.0")
    d = Dnsd(exe, log, DNS_SECRETS_FILE=kf)
    check(not d.alive() and not keys(v), "schema 4.x: does not start")
    d.stop()
    m.take()


def certd(v, m, exe, log, kd, tmp):
    print("  -- certd")
    d = os.path.join(tmp, "certs")
    os.mkdir(d)
    # by address: certd tries only the first one of a name, and the stub is IPv4
    make_certs(d, san="DNS:localhost,IP:127.0.0.1")
    stub = start([sys.executable, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                  "star_stub.py"), "127.0.0.1", str(STUB), d + "/srv.pem", d + "/srv.key",
                  d + "/srv.pem", d + "/cli.pem", "300"], log + "-stub")
    ctx = ssl.create_default_context()
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE

    def stats():
        try:
            return json.load(urllib.request.urlopen("https://127.0.0.1:%d/__stats" % STUB,
                                                    context=ctx, timeout=3))
        except OSError:
            return None
    until(lambda: stats() is not None, 10)

    def run(kf):
        n = len(text(log)) if os.path.exists(log) else 0
        start([exe, "--once"], log, DNS_SECRETS_FILE=kf).wait(90)
        return text(log)[n:]

    def setup(schema):
        v.setup(acme_domain="www." + A, acme_ca="https://127.0.0.1:%d/dir" % STUB,
                acme_ca_pem=text(d + "/ca.pem"), acme_star_enabled=1, acme_star_lifetime_secs=3600,
                acme_star_renew_before_secs=200000)
        v("SET", "schema:version", schema)
    names = ("acme:account_key", "acme:star_key_pem", "cert:current")
    kf = key_file(kd, "tls", "acme")

    setup("1.3")
    out = run(kf)
    check(all("PRIVATE KEY" in (v("GET", n) or "") for n in names),
          "schema 1.x: account key, order key and certificate in plaintext, as before", out[-600:])
    setup("2.3")
    m.take()
    out = run(kf)
    vals = {n: v("GET", n) or "" for n in names}
    ok = all(x.startswith("enc:v1:") for x in vals.values())
    check(ok and all("PRIVATE KEY" in unseal(n, x) for n, x in vals.items()),
          "schema 2.x: all three sealed", out[-600:])
    orders = stats().get("/new-order", 0)
    first = vals["cert:current"]
    run(kf)
    now = v("GET", "cert:current")
    check(ok and now != first and "PRIVATE KEY" in unseal("cert:current", now) and stats().get("/new-order", 0) == orders and
          v("GET", "acme:account_key") == vals["acme:account_key"],
          "a refresh uses the sealed keys and stores the new certificate sealed")
    leaks = m.take()
    check(not leaks, "no plaintext key was written at any step", leaks[:2])

    setup("1.3")
    before = stats().get("/new-order", 0)
    check(before == 2, "(the stub took %d orders)" % before)
    out = run(with_require(kf, "tls"))
    check("not ordering" in out and stats().get("/new-order", 0) == before,
          "a certificate that could not be stored is not ordered", out[-300:])
    out = run(with_require(kf, "acme"))
    check(v("GET", "acme:account_key") is None and stats().get("/new-order", 0) == before,
          "nor is an account made whose key could not be stored", out[-300:])
    setup("2.3")
    v("ACL", "SETUSER", "default", "resetkeys", "~config:*", "~cert:*", "~schema:*",
      "%R~acme:account_key", "~acme:s*", "~acme:account_url", "~zone*")
    accounts = stats().get("/new-account", 0)
    out = run(kf)
    v("ACL", "SETUSER", "default", "allkeys")
    check("cannot store a new account key" in out and stats().get("/new-account", 0) == accounts,
          "Valkey refuses the account key: no account is made with it", out[-300:])
    stop(stub)
    m.take()
    return d


def apid(v, exe, log, kd, certs):
    print("  -- apid POST /config")
    from urllib.parse import quote
    kf = key_file(kd, "tls", "auth", "token")
    cert = text(certs + "/srv.pem") + text(certs + "/srv.key")

    def run(schema, kf):
        v.setup(http_port=HTTP, https_port=HTTPS, http1_port=0, mtls_ca_pem=text(certs + "/ca.pem"))
        v("SET", "schema:version", schema)
        v("SET", "cert:current", seal("cert:current", cert))
        p = start([exe], log, DNS_SECRETS_FILE=kf)

        def up():
            try:
                socket.create_connection(("127.0.0.1", HTTPS), 1).close()
                return True
            except OSError:
                return False
        until(up, 20)

        def post(key, value):
            c = H2(HTTPS, tls_ctx(certs, client=True))
            r = c.request("POST", "/config", body=("key=%s&value=%s" % (key, quote(value, safe="")))
                          .encode(), ctype="text/plain")
            c.close()
            return r["status"], v("GET", "config:" + key)
        return p, post
    p, post = run("1.3", kf)
    check(post("ddns_secret", "s3cret+/=") == (200, "s3cret+/="), "schema 1.x: as before")
    stop(p)
    p, post = run("2.3", kf)
    for name, val in (("ddns_secret", "s3cret+/="), ("tls_key_pem", text(certs + "/srv.key"))):
        st, x = post(name, val)
        check(st == 200 and unseal("config:" + name, x) == val, "schema 2.x: %s is sealed" % name,
              (st, x))
    check(post("nsid", "x") == (200, "x"), "other settings are not")
    check(post("ddns_secret", "") == (200, ""), "an empty value still means not set")
    st, x = post("cookie_secret", "enc:v1:t1:AAAA")
    check(st == 409 and x is None, "text that looks sealed is refused", (st, x))
    stop(p)
    p, post = run("1.3", with_require(kf, "auth"))
    st, x = post("ddns_secret", "other")
    check(st == 409 and x is None, "`require auth` on 1.x: refused, not stored in plaintext", (st, x))
    stop(p)


def clients(v, exe, log, kd):
    print("  -- CLIENT LIST")
    v.setup(eppd_enabled=1, eppd_port=EPP, http_port=HTTP, https_port=0, http1_port=0, dso_enabled=1,
            dso_port=DSO, dnssec_enabled=1)

    def others():
        rows = [dict(f.split("=", 1) for f in r.split()) for r in v("CLIENT", "LIST").splitlines()]
        return [r for r in rows if not r.get("name", "").startswith(CLIENT) and r.get("cmd") not in
                ("client", "client|list")]
    n0 = len(v("CLIENT", "LIST").splitlines())
    kf = key_file(kd, "tls")
    ps = [start([e], log + "-" + n, DNS_SECRETS_FILE=kf) for n, e in exe.items() if n != "certd"]
    until(lambda: len(v("CLIENT", "LIST").splitlines()) >= n0 + 5, 20)
    time.sleep(2)
    n = len(v("CLIENT", "LIST").splitlines())
    check(n > n0 + 3 and not others(), "all %d connections carry the name" % n, others()[:2])
    for p in ps:
        stop(p)


def main():
    exe = {n: os.path.abspath(os.path.join(sys.argv[1], n + "_debug"))
           for n in ("dns_server", "certd", "apid", "eppd", "mdnsd")}
    v = K.Valkey()
    try:
        kd, lg = os.path.join(v.dir, "keys"), os.path.join(v.dir, "logs")
        os.mkdir(kd, 0o700)
        os.mkdir(lg)
        m = Monitor()
        dnsd(v, m, exe["dns_server"], lg + "/dnsd", kd)
        certs = certd(v, m, exe["certd"], lg + "/certd", kd, v.dir)
        apid(v, exe["apid"], lg + "/apid", kd, certs)
        check(m.n > 1000, "(MONITOR saw %d commands)" % m.n)
        clients(v, exe, lg + "/all", kd)
        everything = "".join(text(os.path.join(lg, f)) for f in os.listdir(lg))
        check("PRIVATE KEY" not in everything and "s3cret" not in everything and
              "enc:v1:t1:" not in everything and not any(x.hex() in everything for x in KEYS.values()),
              "no secret, sealed value or key in the logs")
        for bad in ("AddressSanitizer", "runtime error"):
            i = everything.find(bad)
            check(i < 0, "no %s report" % bad, everything[max(i - 200, 0):i + 1500])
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
