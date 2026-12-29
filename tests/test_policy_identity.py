#!/usr/bin/env python3
"""People and devices, end to end (make check-policy-identity, CLAUDE-policy.md
Add 6): address bindings, DoH tokens through apid to dnsd and to resolverd, a
forged identity header, and DoT client certificates.

  test_policy_identity.py DNSD APID RESOLVERD POLICY_TEST

Uses the running Valkey. Refuses to run if it already holds policy:* keys;
removes the records and restores the settings it changes.
"""
import hashlib
import hmac
import os
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time

import dns.message
import dns.query
import dns.rcode

from h2_probe import H2, b64, make_certs, tls_ctx, vk
from test_policy_dnsd import addrs, check, rc, tool
from test_policy_resolverd import upstream
import test_policy_dnsd

DNSD, DOT, H2C, TLS, DOH, RESOLVERD, UP = 18683, 18684, 18685, 18686, 18687, 18688, 18665
ZONE = "id.test"
WHO = "who." + ZONE
GUEST, AWAY = "127.0.0.2", "127.9.0.1"
KEY = os.urandom(32)  # made for this run only
TOKEN_PHONE, TOKEN_LAPTOP = b64(os.urandom(24)), b64(os.urandom(24))
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
BIND = os.path.join(ROOT, "tools", "policy-bind")
KEYS = ["config:" + k for k in (
    "policy_enabled", "policy_default", "dnsd_policy_default", "resolverd_policy_default",
    "apid_policy_default", "policy_log", "policy_log_identity", "policy_token_key", "dns_port",
    "dot_port", "dot_ask_client_cert", "dot_require_client_cert", "mtls_ca_pem", "tls_cert_pem",
    "tls_key_pem", "http_port", "http1_port", "https_port", "doh_tls_port", "doh_backend",
    "doh_resolver_port", "forward_enabled", "zone_name", "policy_geo_country_db")] + [
    "cert:current"]
# set when dnsd and resolverd can read location databases: the policy then has a
# rule apid, which cannot, must still load to check tokens
GEO = os.environ.get("GEO_TEST") == "1"
RECORDS = {
    "zone_table:" + ZONE: "ns1.id.test|hostmaster.id.test|1|3600|900|604800|300||",
    "zone:%s:NS:%s" % (ZONE, ZONE): "300|ns1.id.test",
    "zone:%s:A:%s" % (ZONE, WHO): "300|192.0.2.10",
}


def token_key():
    """The token key as stored: sealed when the test runs with SEALED=1."""
    if os.environ.get("SEALED") != "1":
        return KEY.hex()
    from sealing import key_file, seal
    os.environ["DNS_SECRETS_FILE"] = key_file(tempfile.mkdtemp(prefix="seal-"), "token")
    return seal("config:policy_token_key", KEY.hex())


def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


def policy(cert_hash, phone=True):
    lines = ["policy staff"]
    if phone:
        lines.append("  identify token=sha256:%s as=alice/phone" % sha(TOKEN_PHONE))
    lines += ["  identify token=sha256:%s as=alice/laptop" % sha(TOKEN_LAPTOP),
              "  identify user=alice verified=yes",
              "  identify cert=sha256:%s as=router" % cert_hash,
              "  allow",
              "policy guests",
              "  identify net=127.0.0.0/8",
              "  refuse name=%s" % WHO,
              "  refuse name=guest.polr.test",
              "  allow"]
    if GEO:
        lines += ["policy far", "  identify country=ZZ", "  allow"]
    return "\n".join(lines) + "\n"


def run(*args, **kw):
    return subprocess.run(list(args), check=True, capture_output=True, **kw)


def key_hash(d, name):
    pub = run("openssl", "x509", "-in", name + ".pem", "-pubkey", "-noout", cwd=d).stdout
    der = run("openssl", "pkey", "-pubin", "-outform", "der", input=pub, cwd=d).stdout
    return hashlib.sha256(der).hexdigest()


def extra_certs(d):
    """A second certificate from the same CA, and one from another CA."""
    ec = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes"]
    run("openssl", "req", *ec, "-keyout", "cli2.key", "-out", "cli2.csr", "-subj", "/CN=other",
        cwd=d)
    run("openssl", "x509", "-req", "-in", "cli2.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
        "-CAcreateserial", "-out", "cli2.pem", "-days", "2", "-extfile", "cli.ext", cwd=d)
    run("openssl", "req", "-x509", *ec, "-keyout", "rogue.key", "-out", "rogue.pem", "-days", "2",
        "-subj", "/CN=operator", cwd=d)


def tcp(src, name=WHO):
    q = dns.message.make_query(name, "A")
    return dns.query.tcp(q, "127.0.0.1", port=DNSD, source=src, timeout=3)


def dot(d, src, cert=None):
    """The rcode over DoT, or "" if the handshake or connection fails."""
    ctx = tls_ctx(d, alpn=("dot",))
    if cert:
        ctx.load_cert_chain(os.path.join(d, cert + ".pem"), os.path.join(d, cert + ".key"))
    q = dns.message.make_query(WHO, "A").to_wire()
    try:
        with socket.create_connection(("127.0.0.1", DOT), timeout=5,
                                      source_address=(src, 0)) as raw:
            with ctx.wrap_socket(raw, server_hostname="localhost") as s:
                s.sendall(struct.pack("!H", len(q)) + q)
                head = s.recv(2)
                if len(head) != 2:
                    return ""
                msg = s.recv(struct.unpack("!H", head)[0])
                return rc(dns.message.from_wire(msg))
    except (OSError, ssl.SSLError):
        return ""


def doh(d, src, path, name=WHO, port=DOH, secure=True):
    """(status, DNS reply or None, headers) of one DoH request."""
    c = H2(port, tls_ctx(d) if secure else None, src=src)
    q = dns.message.make_query(name, "A").to_wire()
    r = c.request("POST", path, body=q, ctype="application/dns-message")
    c.close()
    ok = r["status"] == 200
    return r["status"], dns.message.from_wire(r["body"]) if ok else None, r["headers"]


def relayed(client, key, when=None, token=TOKEN_PHONE, name=WHO):
    """A query sent to dnsd with a hand-made identity header."""
    q = dns.message.make_query(name, "A", use_edns=0).to_wire()
    stamp = struct.pack("!Q", int(time.time()) if when is None else when)
    digest = bytes.fromhex(sha(token))
    addr = socket.inet_aton(client)
    mac = hmac.new(key, b"simple-dns/policy-identity/1\0" + b"\x04" + addr + bytes(12) + digest +
                   stamp + q, hashlib.sha256).digest()
    value = b"\x01" + stamp + digest + mac
    body = addr + socket.inet_aton("127.0.0.1") + struct.pack("!HH", 4444, 0)
    body += b"\xe0" + struct.pack("!H", len(value)) + value
    head = b"\r\n\r\n\0\r\nQUIT\n" + struct.pack("!BBH", 0x21, 0x12, len(body))
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(3)
    s.sendto(head + body + q, ("127.0.0.1", DNSD))
    return dns.message.from_wire(s.recv(4096))


class Daemon:
    def __init__(self, argv, **env):
        self.log = tempfile.NamedTemporaryFile("w+", delete=False)
        self.p = subprocess.Popen(argv, stdout=self.log, stderr=self.log,
                                  env=dict(os.environ, ASAN_OPTIONS="detect_leaks=0", **env))

    def stop(self):
        alive = self.p.poll() is None
        if alive:
            self.p.terminate()
            self.p.wait(10)
        with open(self.log.name) as f:
            out = f.read()
        os.unlink(self.log.name)
        return alive, out


def bindings():
    check(rc(tcp(GUEST)) == "REFUSED", "network: a guest address gets the guests policy")
    run(BIND, "add", GUEST, "--ttl", "60", "--user", "alice", "--device", "laptop")
    time.sleep(0.8)
    check(addrs(tcp(GUEST)) == ["192.0.2.10"], "person: the bound address gets staff")
    q = dns.message.make_query(WHO, "A", use_edns=0)
    r = dns.query.udp(q, "127.0.0.1", port=DNSD, source=GUEST, timeout=3)
    check(rc(r) == "REFUSED", "verified=yes: not over plain UDP")
    run(BIND, "remove", GUEST)
    time.sleep(1.0)
    check(rc(tcp(GUEST)) == "REFUSED", "within 1 s of the binding ending, not any more")
    vk("set", "policy:bind:" + GUEST, "user=alice")
    time.sleep(0.8)
    check(rc(tcp(GUEST)) == "REFUSED", "a binding with no TTL is ignored")
    vk("del", "policy:bind:" + GUEST)
    run(BIND, "add", GUEST, "--ttl", "1", "--user", "alice")
    time.sleep(2.0)
    check(rc(tcp(GUEST)) == "REFUSED", "an expired binding is gone")


def forged():
    check(addrs(relayed(GUEST, KEY)) == ["192.0.2.10"], "a genuine identity header is honoured")
    check(rc(relayed(GUEST, os.urandom(32))) == "REFUSED", "forged header: no identity")
    check(rc(relayed(GUEST, KEY, when=int(time.time()) - 120)) == "REFUSED",
          "stale header: no identity")


def certificates(d):
    check(dot(d, GUEST) == "REFUSED", "DoT without a certificate is still served")
    check(dot(d, GUEST, "cli") == "NOERROR", "cert=: the listed certificate gets staff")
    check(dot(d, GUEST, "cli2") == "REFUSED", "an unlisted certificate does not match")
    check(dot(d, GUEST, "rogue") in ("", "REFUSED"), "nor one from another CA")


def tokens(d):
    for src in (GUEST, AWAY):
        status, r, h = doh(d, src, "/dns-query/" + TOKEN_PHONE)
        check(status == 200 and addrs(r) == ["192.0.2.10"] and h.get("cache-control") == "no-store",
              "token from %s gets staff, no-store (%s)" % (src, status))
    status, r, _ = doh(d, GUEST, "/dns-query")
    check(status == 200 and rc(r) == "REFUSED", "without a token the address decides")
    check(doh(d, GUEST, "/dns-query/" + b64(os.urandom(24)))[0] == 404, "unknown token: 404")
    check(doh(d, GUEST, "/dns-query/short")[0] == 404, "a short path component: 404")
    status = doh(d, GUEST, "/dns-query/" + TOKEN_PHONE, port=H2C, secure=False)[0]
    check(status == 404, "a token is not accepted in clear (%s)" % status)


def revocation(d, policy_test, cert_hash):
    tool(policy_test, policy(cert_hash, phone=False))
    time.sleep(1.5)
    check(doh(d, GUEST, "/dns-query/" + TOKEN_PHONE)[0] == 404, "revoked token: 404")
    status, r, _ = doh(d, GUEST, "/dns-query/" + TOKEN_LAPTOP)
    check(status == 200 and addrs(r) == ["192.0.2.10"], "her other device keeps working")
    tool(policy_test, policy(cert_hash))
    time.sleep(1.5)


def to_resolverd(d):
    """AWAY is outside RESOLVERD_ALLOW."""
    status, r, _ = doh(d, AWAY, "/dns-query", name="a.polr.test")
    check(status == 200 and rc(r) == "REFUSED", "resolverd: no token from outside is REFUSED")
    status, r, _ = doh(d, AWAY, "/dns-query/" + TOKEN_PHONE, name="guest.polr.test")
    check(status == 200 and addrs(r), "resolverd: a valid token is answered from anywhere")
    check(doh(d, AWAY, "/dns-query/" + b64(os.urandom(24)), name="a.polr.test")[0] == 404,
          "resolverd: unknown token is a 404")
    vk("set", "config:policy_token_key", os.urandom(32).hex())
    # apid and resolverd both follow the key; a token needs both to agree
    time.sleep(1.5)
    status, r, _ = doh(d, AWAY, "/dns-query/" + TOKEN_PHONE, name="guest.polr.test")
    check(status == 200 and addrs(r), "a rotated key is picked up by both")


def disabled(d):
    vk("set", "config:policy_enabled", "0")
    time.sleep(1.5)
    check(doh(d, AWAY, "/dns-query/" + TOKEN_PHONE, name="a.polr.test")[0] == 404,
          "policy disabled: token paths are 404")
    status, r, h = doh(d, AWAY, "/dns-query", name="a.polr.test")
    check(status == 200 and rc(r) == "REFUSED" and h.get("cache-control") == "max-age=0",
          "policy disabled: outside the ACL is still REFUSED")


def main():
    dnsd, apid, resolverd, policy_test = (os.path.abspath(a) for a in sys.argv[1:5])
    if vk("keys", "policy:*").strip():
        print("  SKIP  Valkey already holds policy:* keys; not touching them")
        return 0
    saved = {k: vk("get", k)[:-1] for k in KEYS + list(RECORDS) if vk("exists", k).strip() == "1"}
    d = tempfile.mkdtemp()
    running = {}

    def pem(n):
        with open(os.path.join(d, n)) as f:
            return f.read()

    def start_apid():
        running["apid"] = Daemon([apid])
        time.sleep(2.5)

    try:
        make_certs(d)
        extra_certs(d)
        upstream()
        for k in KEYS:
            vk("del", k)
        for k, v in RECORDS.items():
            vk("set", k, v)
        if GEO:
            vk("set", "config:policy_geo_country_db", "/nonexistent/country.mmdb")
        for k, v in {"policy_enabled": "1", "policy_token_key": token_key(),
                     "policy_log_identity": "1", "policy_log": "all", "dns_port": str(DNSD),
                     "dot_port": str(DOT), "dot_ask_client_cert": "1", "http_port": str(H2C), "http1_port": "0",
                     "https_port": str(TLS), "doh_tls_port": str(DOH),
                     "doh_resolver_port": str(RESOLVERD)}.items():
            vk("set", "config:" + k, v)
        for k, f in (("tls_cert_pem", "srv.pem"), ("tls_key_pem", "srv.key"),
                     ("mtls_ca_pem", "ca.pem")):
            vk("set", "config:" + k, data=pem(f))
        cert_hash = key_hash(d, "cli")
        tool(policy_test, policy(cert_hash))
        running["dnsd"] = Daemon([dnsd], LISTEN_PORT=str(DNSD))
        time.sleep(3)
        start_apid()

        bindings()
        forged()
        certificates(d)
        tokens(d)
        revocation(d, policy_test, cert_hash)

        alive, out = running.pop("apid").stop()
        check(alive and "AddressSanitizer" not in out and TOKEN_PHONE not in out
              and sha(TOKEN_PHONE) not in out, "apid: no sanitiser report, no token in its log")
        vk("set", "config:doh_backend", "resolverd")
        running["resolverd"] = Daemon(
            [resolverd, "--upstream", "127.0.0.1:%d" % UP, "--no-mdns", "--no-dnssec"],
            LISTEN_PORT=str(RESOLVERD), RESOLVERD_ALLOW="127.0.0.1/32")
        start_apid()
        to_resolverd(d)
        disabled(d)
    finally:
        for name, daemon in running.items():
            alive, out = daemon.stop()
            check(alive and "AddressSanitizer" not in out and "runtime error" not in out,
                  "%s: stayed up, no sanitiser report" % name)
            check(TOKEN_PHONE not in out and sha(TOKEN_PHONE) not in out,
                  "%s: neither token nor hash in its log" % name)
            if name == "dnsd":
                check('as="alice/phone"' in out and 'user="alice"' in out,
                      "dnsd logs who it was, when asked to")
            if test_policy_dnsd.failed:
                print("--- %s\n%s" % (name, "\n".join(out.splitlines()[-15:])))
        for k in vk("keys", "policy:*").split() + vk("keys", "*polr.test*").split():
            vk("del", k)
        for k in KEYS + list(RECORDS) + ["zidx:" + ZONE]:
            vk("del", k)
        for k in vk("keys", "dnssec:%s:*" % ZONE).split():
            vk("del", k)
        for k, v in saved.items():
            vk("set", k, data=v)
    return 1 if test_policy_dnsd.failed else 0


if __name__ == "__main__":
    sys.exit(main())
