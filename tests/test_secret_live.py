#!/usr/bin/env python3
"""Sealed secrets in every daemon (make check-secret-live, CLAUDE-key-custody.md Add 2).

  test_secret_live.py DIR [DOQD DOH3D]     DIR holds the *_debug binaries

Each secret is read sealed, then with a value sealed under an unknown key id and
with an altered one. Each daemon gets a key file with its own classes only (D1).
Starts its own Valkey.
"""
import base64
import http.client
import os
import shutil
import socket
import ssl
import subprocess
import sys
import time

import dns.edns
import dns.message
import dns.query
import dns.rcode
import dns.tsig
import dns.tsigkeyring
import dns.update

import dnssec_keys as K
from dnssec_keys import A, B, DOT, PORT, VPORT, Dnsd, check, until, validates
from h2_probe import make_certs
from sealing import broken, key_file, seal, unseal

HTTP, HTTPS, EPP, DSO, DOQ, DOH3 = 18700, 18701, 18702, 18703, 18704, 18705
KEYNAMES = ("zsk", "zsk_ed25519", "ksk", "ksk_ed25519")
secrets = []  # plaintexts that must never be logged


def start(argv, log, **env):
    e = dict(os.environ, DNS_VALKEY_HOST="127.0.0.1", DNS_VALKEY_PORT=str(VPORT),
             ASAN_OPTIONS="detect_leaks=0", **env)
    for d in ("DNS", "APID", "CERTD", "EPPD", "MDNSD", "DOQD", "DOH3D"):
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


def tls_cert(port):
    """The certificate a TLS listener shows, or None."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    try:
        with socket.create_connection(("127.0.0.1", port), 3) as s:
            with ctx.wrap_socket(s) as t:
                return t.getpeercert(True)
    except OSError:
        return None


def quic_cert(alpn, port):
    import asyncio
    from aioquic.asyncio.protocol import QuicConnectionProtocol
    from aioquic.quic.configuration import QuicConfiguration
    from aioquic.quic.connection import QuicConnection
    from cryptography.hazmat.primitives.serialization import Encoding
    conf = QuicConfiguration(is_client=True, alpn_protocols=[alpn], server_name="localhost",
                             verify_mode=ssl.CERT_NONE)

    async def go():
        # not aioquic.asyncio.connect(): that needs IPv6
        tr, c = await asyncio.get_running_loop().create_datagram_endpoint(
            lambda: QuicConnectionProtocol(QuicConnection(configuration=conf)),
            local_addr=("127.0.0.1", 0))
        try:
            c.connect(("127.0.0.1", port))
            await asyncio.wait_for(c.wait_connected(), 3)
            return c._quic.tls._peer_certificate.public_bytes(Encoding.DER)
        finally:
            c.close()
            tr.close()
    try:
        return asyncio.run(go())
    except (OSError, asyncio.TimeoutError):
        return None


def text(path):
    with open(path, errors="replace") as f:
        return f.read()


def certs(tmp):
    out = []
    for n in ("one", "two"):
        d = os.path.join(tmp, n)
        os.mkdir(d)
        make_certs(d)
        pem, key = text(d + "/srv.pem"), text(d + "/srv.key")
        secrets.append("".join(key.split("\n")[1:-2])[40:100])
        out.append((pem + key, ssl.PEM_cert_to_DER_cert(pem), pem, key, text(d + "/ca.pem")))
    return out


def tls_daemon(v, name, argv, port, log, kf, c, probe=tls_cert, fallback="config:tls"):
    """cert:current for one daemon: one, bad ones, one again, two; then the config:*
    pair on its own; then a start with nothing it can open."""
    print("  -- %s: certificate" % name)
    one, two = c
    v("DEL", "cert:current")
    if fallback:  # must not be used while cert:current exists
        v("SET", fallback + "_cert_pem", two[2])
        v("SET", fallback + "_key_pem", seal(fallback + "_key_pem", two[3]))
    v("SET", "cert:current", seal("cert:current", one[0]))
    p = start(argv, log, DNS_SECRETS_FILE=kf)
    check(until(lambda: probe(port) == one[1], 25), "sealed cert:current is served")
    for what, val in broken("cert:current", two[0]).items():
        v("SET", "cert:current", val)
        time.sleep(1)
        check(probe(port) == one[1], "%s: the certificate in use stays" % what)
    v("SET", "cert:current", seal("cert:current", two[0]))
    check(until(lambda: probe(port) == two[1], 8), "a new sealed one is picked up")
    stop(p)
    if fallback:
        v("SET", fallback + "_cert_pem", one[2])
        v("SET", fallback + "_key_pem", seal(fallback + "_key_pem", one[3]))
        v("DEL", "cert:current")
        p = start(argv, log, DNS_SECRETS_FILE=kf)
        check(until(lambda: probe(port) == one[1], 25), "sealed %s_key_pem is used" % fallback)
        stop(p)
    v("SET", "cert:current", two[0])
    p = start(argv, log, DNS_SECRETS_FILE=kf)
    check(until(lambda: probe(port) == two[1], 25), "plaintext still works")
    stop(p)


def dnsd_keys(v, exe, log, kf):
    print("  -- dnsd: DNSSEC keys")
    v.setup()
    d = Dnsd(exe, log)
    tags = {z: d.tags(z) for z in (A, B)}
    d.stop()
    pem = {}
    for z in (A, B):
        for k in KEYNAMES:
            n = "dnssec:%s:%s" % (z, k)
            pem[n] = v("GET", n)
            secrets.append("".join(pem[n].split("\n")[1:-2])[20:60])
            v("SET", n, seal(n, pem[n]))
    d = Dnsd(exe, log, DNS_SECRETS_FILE=kf)
    check(all(d.tags(z) == tags[z] and validates(d, z) for z in (A, B)), "sealed keys are used")
    ka, kb = "dnssec:%s:ksk" % A, "dnssec:%s:ksk" % B
    for what, val in broken(ka, pem[ka]).items():
        v("SET", ka, val)
        time.sleep(1.5)
        check(d.tags(A) == tags[A] and validates(d, A) and v("GET", ka) == val,
              "%s, while running: keys in memory stay, value untouched" % what)
    v("SET", ka, v("GET", kb))
    time.sleep(1.5)
    check(d.tags(A) == tags[A], "another zone's sealed key is not accepted")
    d.stop()
    for what, val in broken(ka, pem[ka]).items():
        v("SET", ka, val)
        t = time.time()
        d = Dnsd(exe, log, DNS_SECRETS_FILE=kf)
        check(not d.alive() and time.time() - t < 15 and v("GET", ka) == val,
              "%s, at startup: does not start (and does not wait)" % what)
        d.stop()
    v("SET", "config:zone:%s:dnssec_key_error" % A, "servfail")
    d = Dnsd(exe, log, DNS_SECRETS_FILE=kf)
    check(d.ask("www." + A, "A").rcode() == dns.rcode.SERVFAIL and validates(d, B),
          "with servfail: only that zone is affected")
    v("SET", ka, seal(ka, pem[ka]))
    check(until(lambda: d.ask(A, "SOA").rcode() == 0, 5) and validates(d, A), "and it recovers")
    d.stop()

    v.setup(rollover_publish_hold=2, rollover_commit_hold=4, ksk_publish_hold=2, ksk_commit_hold=4)
    for n, p in pem.items():
        v("SET", n, seal(n, p))
    d = Dnsd(exe, log, DNS_SECRETS_FILE=kf)
    for t, last in (("zsk", "commit"), ("ksk", "retire")):
        names = ["dnssec:%s:%s%s" % (A, t, alg) for alg in ("", "_ed25519")]
        v("SET", "config:zone:%s:%s_rollover_request" % (A, t), "1")
        roll = "dnssec:%s:%s_rollover" % (A, t)
        until(lambda: (v("GET", roll) or "").startswith(last), 15)
        nxt = [v("GET", n + "_next") for n in names]
        for n, p in zip(names, nxt):
            v("SET", n + "_next", seal(n + "_next", p))
        done = until(lambda: v("GET", roll) is None, 15)
        now = [v("GET", n) for n in names]
        check(done and all(x.startswith("enc:") for x in now) and
              [unseal(n, x) for n, x in zip(names, now)] == nxt and validates(d, A),
              "%s rollover: a sealed incoming key is stored sealed under its new name" % t.upper())
    d.stop()

    v.setup()
    for k in KEYNAMES:  # the pre-multi-zone layout
        v("SET", "dnssec:" + k, seal("dnssec:" + k, pem["dnssec:%s:%s" % (A, k)]))
    d = Dnsd(exe, log, DNS_SECRETS_FILE=kf)
    check(d.tags(A) == tags[A] and unseal(ka, v("GET", ka)) == pem[ka],
          "legacy keys are adopted sealed")
    d.stop()


def dnsd_config(v, exe, log, kf, c):
    print("  -- dnsd: TSIG, cookies, transfers")
    v.setup(tsig_key_name="xfr.")
    raw = os.urandom(32)
    b64 = base64.b64encode(raw).decode()
    secrets.append(b64)
    ring = dns.tsigkeyring.from_text({"xfr.": b64})
    name = "config:tsig_secret_b64"
    v("SET", name, seal(name, b64))
    d = Dnsd(exe, log, DNS_SECRETS_FILE=kf)

    def axfr(keyring=ring):
        try:
            kw = dict(keyring=keyring, keyname="xfr.",
                      keyalgorithm=dns.tsig.HMAC_SHA256) if keyring else {}
            return len(list(dns.query.xfr("127.0.0.1", A, port=PORT, lifetime=5, **kw))) > 0
        except dns.tsig.BadSignature:
            return True  # request accepted; the reply's signature is another matter
        except Exception:
            return False
    check(axfr() and not axfr(None), "sealed TSIG secret: signed transfer only")
    bad = broken(name, b64)
    for what, val in bad.items():
        v("SET", name, val)
        time.sleep(1.5)
        check(not axfr() and not axfr(None), "%s: every transfer refused" % what)
        check(not axfr(dns.tsigkeyring.from_text(
            {"xfr.": base64.b64encode(val.encode()).decode()})), "  also with the sealed text as key")
    v("SET", name, seal(name, b64))
    check(until(axfr, 5), "recovers")
    v("ACL", "SETUSER", "default", "resetkeys", "~config:[^t]*", "~zone*", "~zidx*", "~schema*",
      "~dnssec:*", "~cert:*", "~ddns:*", "~stats:*", "~ixfr:*", "~srp:*", "~policy*", "~acme:*")
    v("SET", "config:nsid", "x")
    time.sleep(1.5)
    check(axfr() and not axfr(None), "reload while Valkey refuses the read: TSIG stays on")
    v("ACL", "SETUSER", "default", "allkeys")
    d.stop()

    v("DEL", name)
    ck = "0123456789abcdef" * 2
    secrets.append(ck)
    name = "config:cookie_secret"
    v("SET", name, seal(name, ck))

    def cookie(dd, server=b""):
        q = dns.message.make_query(A, "SOA", use_edns=0,
                                   options=[dns.edns.GenericOption(10, b"clientck" + server)])
        r = dns.query.udp(q, "127.0.0.1", port=PORT, timeout=3)
        opt = [o for o in r.options if int(o.otype) == 10]
        data = opt[0].to_wire() if opt else b""
        return r.rcode(), data[8:]
    d = Dnsd(exe, log, DNS_SECRETS_FILE=kf)
    _, server = cookie(d)  # BADCOOKIE, with a server cookie to come back with
    d.stop()
    d = Dnsd(exe, log, DNS_SECRETS_FILE=kf)
    check(server and cookie(d, server)[0] == 0,
          "sealed cookie secret: cookies survive a restart")
    for what, val in broken(name, ck).items():
        v("SET", name, val)
        time.sleep(1.5)
        check(cookie(d, server)[0] == 0, "%s: the secret in use stays" % what)
    d.stop()
    d = Dnsd(exe, log, DNS_SECRETS_FILE=kf)
    rcode, fresh = cookie(d, server)
    check(rcode == 23 and fresh and fresh != server,
          "at startup: a random one, not one made from the sealed text")
    d.stop()


def apid_ddns(v, argv, log, kf):
    print("  -- apid: DDNS secret")
    v.setup(http_port=HTTP + 50, http1_port=HTTP, https_port=0, ddns_allow_suffix="dyn." + A)
    name, sec = "config:ddns_secret", "correct-horse-battery"
    secrets.append(sec)
    v("SET", name, seal(name, sec))
    p = start(argv, log, DNS_SECRETS_FILE=kf)

    def update(key):
        from urllib.parse import quote
        c = http.client.HTTPConnection("127.0.0.1", HTTP, timeout=5)
        c.request("GET", "/update?hostname=h.dyn.%s&ip=192.0.2.9&key=%s" % (A, quote(key, safe="")))
        s = c.getresponse().status
        c.close()
        return s

    def up():
        try:
            return update("x")
        except OSError:
            return 0
    until(up, 20)
    check(update(sec) == 200 and update("x") == 403, "sealed secret works",
          (update(sec), update("x")))
    for what, val in broken(name, sec).items():
        v("SET", name, val)
        check((update(sec), update(val), update("")) == (403, 403, 403),
              "%s: nobody gets in, not even with the sealed text" % what)
    stop(p)


def certd(v, exe, log, kf, c):
    print("  -- certd")

    def run():
        n = len(text(log)) if os.path.exists(log) else 0
        p = start([exe, "--once"], log, DNS_SECRETS_FILE=kf)
        p.wait(60)
        return text(log)[n:]
    ca = "https://127.0.0.1:1/directory"
    v.setup(acme_domain="www." + A, acme_ca=ca)
    v("SET", "acme:star_order_url", "https://127.0.0.1:1/order")
    run()
    name = "acme:account_key"
    pem = v("GET", name)
    for what, val in broken(name, pem).items():
        v("SET", name, val)
        v("SET", "acme:star_order_url", "https://127.0.0.1:1/order")
        out = run()
        check(v("GET", name) == val and "not creating another" in out,
              "account key %s: left as it is" % what)
    v("SET", name, seal(name, pem))
    v("SET", "acme:star_order_url", "https://127.0.0.1:1/order")
    out = run()
    check("acme:account_key" not in out and "account key" not in out and
          unseal(name, v("GET", name)) == pem, "sealed account key is used", out[-300:])

    def orders(out):
        return "Trying ACME" in out
    v.setup(acme_domain="www." + A, acme_ca=ca)
    check(orders(run()), "(without a certificate it orders one)")
    for name, val in (("cert:current", c[0][0]), ("config:acme_client_key_pem", c[0][3]),
                      ("config:est_client_key_pem", c[0][3])):
        v("SET", "cert:current", "")
        for what, x in broken(name, val).items():
            v("SET", name, x)
            check(not orders(run()), "%s %s: no order" % (name, what))
        v("SET", name, seal(name, val))
        out = run()
        check("cannot be" not in out and orders(out), "%s sealed: works" % name, out[-300:])
        v("DEL", name)
    v("SET", "cert:current", c[0][0])
    v("ACL", "SETUSER", "default", "resetkeys", "~config:*", "~schema*", "~acme:*")
    check(not orders(run()), "cert:current while Valkey refuses the read: no order")
    v("ACL", "SETUSER", "default", "allkeys")
    v("DEL", "cert:current")
    v("SET", "config:acme_star_enabled", "1")
    for k, val in (("order_url", ca), ("cert_url", "https://127.0.0.1:1/c"),
                   ("end_epoch", int(time.time()) + 10**6)):
        v("SET", "acme:star_" + k, val)
    name = "acme:star_key_pem"
    v("SET", name, seal(name, c[0][3]))
    check("star-certificate refresh failed" in run(), "acme:star_key_pem sealed: goes on to fetch")
    v("SET", name, broken(name, c[0][3])["altered"])
    check("missing or unreadable" in run(), "acme:star_key_pem altered: stops there")


def main():
    base, quic = sys.argv[1], sys.argv[2:]
    exe = {n: os.path.abspath(os.path.join(base, n + "_debug"))
           for n in ("dns_server", "certd", "apid", "eppd", "mdnsd")}
    v = K.Valkey()
    tmp = v.dir
    logs = os.path.join(tmp, "logs")
    os.mkdir(logs)
    try:
        c = certs(tmp)
        kd = os.path.join(tmp, "keys")
        os.mkdir(kd, 0o700)
        kf = {"dnsd": key_file(kd, "dnssec", "tls", "auth", "token"),
              "certd": key_file(kd, "tls", "acme"), "apid": key_file(kd, "tls", "auth", "token"),
              "eppd": key_file(kd, "tls"), "resolverd": key_file(kd, "token"),
              "doh3d": key_file(kd, "tls", "token")}
        log = {n: os.path.join(logs, n) for n in ("dnsd", "apid", "eppd", "mdnsd", "certd", "quic")}

        print("  -- key file")
        for n, e in list(exe.items()) + [(os.path.basename(q), os.path.abspath(q)) for q in quic]:
            p = start([e], os.path.join(logs, "nokeys-" + n), DNS_SECRETS_FILE="/nonexistent")
            until(lambda: p.poll() is not None, 10)
            check(p.poll() == 1 and "DNS_SECRETS_FILE" in text(os.path.join(logs, "nokeys-" + n)),
                  "%s: an unusable DNS_SECRETS_FILE stops it" % n)
            if p.poll() is None:
                stop(p)

        dnsd_keys(v, exe["dns_server"], log["dnsd"], kf["dnsd"])
        dnsd_config(v, exe["dns_server"], log["dnsd"], kf["dnsd"], c)

        v.setup(dns_port=PORT, http_port=0)
        tls_daemon(v, "dnsd", [exe["dns_server"]], DOT, log["dnsd"], kf["dnsd"], c)
        v.setup(http_port=HTTP + 50, http1_port=HTTP, https_port=HTTPS)
        tls_daemon(v, "apid", [exe["apid"]], HTTPS, log["apid"], kf["apid"], c)
        v.setup(eppd_enabled=1, eppd_port=EPP, eppd_mtls_ca_pem=c[0][4])
        tls_daemon(v, "eppd", [exe["eppd"]], EPP, log["eppd"], kf["eppd"], c,
                   fallback="config:eppd_tls")
        mdns = dict(dso_enabled=1, dso_port=DSO, mdns_enabled=1, mdns_interfaces="all",
                    dp_enabled=1, dp_port=DSO + 50, dp_subdomains="lan." + A + ":all")
        v.setup(**mdns)
        p = start([exe["mdnsd"]], log["mdnsd"], DNS_SECRETS_FILE=kf["eppd"])
        time.sleep(3)
        have = p.poll() is None
        stop(p)
        if have:
            v.setup(**mdns)
            tls_daemon(v, "mdnsd", [exe["mdnsd"]], DSO, log["mdnsd"], kf["eppd"], c, fallback="")
        else:
            print("  SKIP  mdnsd does not start here (no multicast)")
        for q in quic:
            v.setup(doq_enabled=1, doh3_enabled=1, doq_port=DOQ, doh3_port=DOH3, doh3_adn="localhost")
            h3 = "doh3d" in q
            tls_daemon(v, "doh3d" if h3 else "doqd", [os.path.abspath(q)], DOH3 if h3 else DOQ,
                       log["quic"], kf["doh3d" if h3 else "eppd"], c,
                       probe=lambda port, a="h3" if h3 else "doq": quic_cert(a, port))
        apid_ddns(v, [exe["apid"]], log["apid"], kf["apid"])
        certd(v, exe["certd"], log["certd"], kf["certd"], c)

        everything = "".join(text(os.path.join(logs, f)) for f in os.listdir(logs))
        check(not any(s in everything for s in secrets) and "enc:v1" not in everything,
              "no secret and no sealed value in %d kB of logs" % (len(everything) // 1024))
        check("key id gone" in everything, "the key id is named")
        for bad in ("AddressSanitizer", "runtime error"):
            i = everything.find(bad)
            check(i < 0, "no %s report" % bad, everything[max(i - 200, 0):i + 1500])
    finally:
        for p in K.running:
            if p.poll() is None:
                p.kill()
        v.proc.terminate()
        v.proc.wait()
        if K.fails and os.environ.get("KEEP"):
            print("  kept", tmp)
        else:
            shutil.rmtree(tmp, ignore_errors=True)
    print("  OK" if not K.fails else "  %d FAILED" % K.fails)
    sys.exit(1 if K.fails else 0)


main()
