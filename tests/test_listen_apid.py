#!/usr/bin/env python3
"""apid on listen addresses (CLAUDE-anycast.md Add 4; `make check-listen-apid`):
public DoH on one address, management on another, asked with curl from another
network namespace."""
import base64
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import netlab  # noqa: E402
from netlab import CLIENT4, CLIENT6, NODE4, NODE6, check  # noqa: E402

DNSD = os.environ.get("DNSD", "./dns_server_debug")
APID = os.environ.get("APID", "./apid_debug")
HTTP, TLS = 8053, 443
REFUSED = "refused"


def main():
    lab = netlab.Lab(needs=(("curl",),))
    import dns.message
    import dns.rcode
    import dns.update

    # a CA for the management client
    t = lab.tmp
    lab.sh("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
           "-nodes", "-days", "2", "-subj", "/CN=test CA", "-keyout", f"{t}/ca.key", "-out",
           f"{t}/ca.pem")
    lab.sh("openssl", "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
           "-subj", "/CN=operator", "-keyout", f"{t}/cli.key", "-out", f"{t}/cli.csr")
    with open(f"{t}/ext", "w") as f:
        f.write("extendedKeyUsage=clientAuth\n")
    lab.sh("openssl", "x509", "-req", "-in", f"{t}/cli.csr", "-CA", f"{t}/ca.pem", "-CAkey",
           f"{t}/ca.key", "-CAcreateserial", "-days", "2", "-extfile", f"{t}/ext", "-out",
           f"{t}/cli.pem")
    with open(f"{t}/ca.pem") as f:
        lab.kv("-x", "set", "config:mtls_ca_pem", input=f.read())

    def url(addr, port, path):
        host = f"[{addr}]" if ":" in addr else addr
        return f"{'https' if port == TLS or port == 8443 else 'http'}://{host}:{port}{path}"

    def curl(addr, port, path, *args, out="/dev/null"):
        """HTTP status as text, or REFUSED"""
        ver = [] if port in (TLS, 8443) else ["--http1.0"]
        r = subprocess.run(["nsenter", "-t", str(lab.peer), "-n", "curl", "-gsk", "--noproxy", "*", "--max-time",
                            "8", "--cert", f"{t}/cli.pem", "--key", f"{t}/cli.key", "-o", out,
                            "-w", "%{http_code}", *ver, *args, url(addr, port, path)],
                           capture_output=True, text=True, check=False)
        if r.returncode == 7:
            return REFUSED
        return r.stdout if r.returncode == 0 else f"curl {r.returncode}"

    def doh(addr, port, wire):
        """rcode of a DoH request, or what went wrong"""
        p = "/dns-query?dns=" + base64.urlsafe_b64encode(wire).rstrip(b"=").decode()
        got = curl(addr, port, p, "-H", "accept: application/dns-message", out=f"{t}/answer")
        if got != "200":
            return got
        with open(f"{t}/answer", "rb") as f:
            return dns.rcode.to_text(dns.message.from_wire(f.read()).rcode())

    def update(label):
        up = dns.update.Update("example.local")
        up.replace(f"{label}.example.local.", 60, "TXT", "listen")
        return up.to_wire()

    def start(env=None, name="apid"):
        p = lab.spawn(name, [APID], env)
        netlab.time.sleep(2)
        return p

    soa = dns.message.make_query("example.local", "SOA").to_wire()
    mgmt = [netlab.SVC4[0]] + ([netlab.SVC6[0]] if lab.ipv6 else [])
    public = [netlab.SVC4[1]] + ([netlab.SVC6[1]] if lab.ipv6 else [])
    cards = [NODE4] + ([NODE6] if lab.ipv6 else [])
    for k, v in (("http_port", HTTP), ("http1_port", HTTP), ("https_port", TLS),
                 ("doh_tls_port", TLS)):
        lab.kv("set", f"config:{k}", str(v))
    lab.spawn("dnsd", [DNSD])
    netlab.time.sleep(2)

    print("-- management and public DoH on their own addresses, 443 for both")
    lab.kv("set", "config:apid_mgmt_listen", ", ".join(mgmt + ["127.0.0.1"]))
    lab.kv("set", "config:apid_doh_listen", ", ".join(public))
    a = start()
    check(a.poll() is None, "apid starts with https_port and doh_tls_port both 443")
    for m in mgmt:
        check(curl(m, TLS, "/list") == "200", f"{m}: /list with the client certificate")
        check(curl(m, HTTP, "/metrics") == "200", f"{m}: /metrics")
        check(curl(m, HTTP, "/update?name=x.example.local") not in (REFUSED, "404"),
              f"{m}: /update is there")
        check(doh(m, HTTP, soa) == "NOERROR", f"{m}: DoH on the management port")
    for p in public:
        check(doh(p, TLS, soa) == "NOERROR", f"{p}: DoH")
        check(curl(p, TLS, "/health") == "200", f"{p}: /health, as on any DoH port")
        for path in ("/list", "/metrics", "/update?name=x.example.local", "/zone/list"):
            got = curl(p, TLS, path)
            check(got in ("403", "404"), f"{p}: {path} does not answer ({got})")
        for port in (HTTP, 8443):
            check(curl(p, port, "/metrics") == REFUSED, f"{p}: nothing on port {port}")
    for c in cards:
        check(curl(c, HTTP, "/metrics") == REFUSED, f"{c}:{HTTP} refuses")
        check(curl(c, TLS, "/list") == REFUSED, f"{c}:{TLS} refuses")

    for family, client, node, addr in (("IPv4", CLIENT4, NODE4, netlab.SVC4[1]),
                                       ("IPv6", CLIENT6, NODE6, netlab.SVC6[1])):
        if family == "IPv6" and not lab.ipv6:
            continue
        for allow, want in ((client, "NOERROR"), (node, "REFUSED")):
            lab.kv("set", "config:update_unsigned_allow", allow)
            netlab.time.sleep(0.7)
            got = doh(addr, TLS, update(f"{family}-{want}".lower()))
            check(got == want, f"an {family} client is judged by its own address: "
                               f"updates allowed from {allow} -> {got}")
    second = lab.spawn("second", [APID])
    check(lab.exits(second) == 1, "a second apid with the same lists exits with status 1")
    lab.stop(a)

    print("-- what is refused")
    for why, env in (
            ("a DoH list without a management list",
             {"APID_DOH_LISTEN": netlab.SVC4[1]}),
            ("one address in both lists",
             {"APID_MGMT_LISTEN": netlab.SVC4[0],
              "APID_DOH_LISTEN": f"{netlab.SVC4[1]} {netlab.SVC4[0]}"}),
            ("a wildcard", {"APID_MGMT_LISTEN": "0.0.0.0"})):
        lab.kv("del", "config:apid_mgmt_listen", "config:apid_doh_listen")
        p = lab.spawn("refused", [APID], env)
        check(lab.exits(p) == 1, f"{why}: exits with status 1")
    p = lab.spawn("refused", [APID])
    check(lab.exits(p) == 1, "no lists, and one port for both kinds: exits with status 1")

    print("-- no lists: the wildcard, now IPv6 as well")
    lab.kv("set", "config:https_port", "8443")
    a = start()
    for c in cards:
        check(curl(c, HTTP, "/metrics") == "200", f"{c}:{HTTP}")
        check(curl(c, 8443, "/list") == "200", f"{c}:8443")
        check(doh(c, TLS, soa) == "NOERROR", f"{c}:{TLS} DoH")
    lab.stop(a)
    lab.close()


if __name__ == "__main__":
    main()
