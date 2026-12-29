#!/usr/bin/env python3
"""A secondary answers with every record that the primary has, whole (CSA-PROTO-007;
make check-xfr-types).

  test_xfr_types.py DIR     DIR holds dns_server_debug, its source is next to tests/

Primaries: dnsd, and BIND if it is installed. AXFR and IXFR. Starts its own Valkeys.
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request

import dns.exception
import dns.message
import dns.name
import dns.query
import dns.rcode
import dns.rdata
import dns.rdatatype
import dns.zone

import dnssec_keys as K
from dnssec_keys import A, B, METRICS, PORT, VPORT, check, until
from test_write_failure import update

HERE = os.path.dirname(os.path.abspath(__file__))
V2, PORT2, METRICS2, NAMED = VPORT + 1, PORT + 5, METRICS + 5, PORT + 10
OWN = {"SOA", "DNSKEY", "CDS", "CDNSKEY", "NSEC", "NSEC3", "NSEC3PARAM", "RRSIG", "ZONEMD"}
LONG = "".join(chr(33 + i % 90) for i in range(3700)).replace("|", "x")


def rdata(rdtype, text):
    """The raw form of a value: works for any type."""
    return "\\#|" + dns.rdata.from_text("IN", rdtype, text).to_wire().hex()


# what each type looks like in Valkey, owner first
RECORDS = {
    "A": [("www", "192.0.2.1|192.0.2.2")],
    "AAAA": [("www", "2001:db8::1|2001:db8::2")],
    "CNAME": [("alias", "www." + A)],
    "MX": [("www", "10|mail." + A), ("two", rdata("MX", "10 a.example.") + "|" +
                                     rdata("MX", "20 b.example.")[3:])],
    "TXT": [("t1", "v=spf1 -all"), ("t255", LONG[:255]), ("t256", LONG[:256]), ("t401", LONG[:401]),
            ("t3700", LONG), ("strings", rdata("TXT", '"a=1" "b=2" ""')),
            ("odd", rdata("TXT", r'"one|two\000\255"'))],
    "SRV": [("_sip._tcp", "1|2|5060|sip." + A)],
    "CAA": [("www", "0|issue|ca.example"), ("none", "128|issue|;")],
    "SSHFP": [("www", "4|2|" + "ab" * 32)],
    "TLSA": [("_25._tcp.www", "3|1|1|" + "cd" * 32), ("_26._tcp.www", "3|0|0|" + "ef" * 900)],
    "DNAME": [("moved", "new." + A)],
    "LOC": [("www", dns.rdata.from_text("IN", "LOC", "52 22 23 N 4 53 32 E 2m").to_wire().hex())],
    "URI": [("_http._tcp", "10|1|https://www.%s/%s" % (A, "p" * 300))],
    "NAPTR": [("4.3.2.1", "100|10|u|E2U+sip|!^(a|b)$!sip:x@y!|.")],
    "SVCB": [("_dns", rdata("SVCB", "1 dns.example. alpn=h2 dohpath=/q{?dns} key99=x"))],
    "HTTPS": [("www", rdata("HTTPS", "1 . alpn=h3,h2 port=8443 ipv4hint=192.0.2.1 key7777=abc"))],
    "ZONEMD": [],
    "CSYNC": [("csync", "7|3|NS,A,AAAA")],
    "NS": [("", "ns1.%s|ns2.%s" % (A, A)), ("child", "ns.child.%s|ns.other.example" % A)],
    "PTR": [("1.0", "www." + A)],
    "DS": [("child", "12345,13,2,%s|23456,8,2,%s" % ("12" * 32, "34" * 32))],
}


def served_types():
    with open(os.path.join(HERE, "..", "dns_server.c")) as f:
        t = f.read()
    t = t[t.index("} k_served_types[] = {"):]
    return re.findall(r'\{"zone", DNS_TYPE_(\w+)\}', t[:t.index("};")])


def full(owner):
    return (owner + "." if owner else "") + A


def ask(port, name, rdtype):
    q = dns.message.make_query(name, rdtype)
    q.flags &= ~dns.flags.RD
    try:
        r = dns.query.tcp(q, "127.0.0.1", port=port, timeout=4)
    except (OSError, EOFError, dns.exception.DNSException) as e:
        return type(e).__name__
    # DS and the answers above a cut are in the answer, a referral in the authority section
    rs = [s for s in r.answer + r.authority if s.rdtype == dns.rdatatype.from_text(rdtype) and
          s.name == dns.name.from_text(name)]
    return (rs[0].ttl, sorted(x.to_wire() for x in rs[0])) if rs else dns.rcode.to_text(r.rcode())


def sorted_canon(x):
    return x if isinstance(x, str) else (x[0], sorted(w.lower() for w in x[1]))


def same(port, names, rcode="NOERROR"):
    """What the secondary answers differently from the primary on `port`."""
    out = {}
    for name, t in names:
        p, s = sorted_canon(ask(port, name, t)), sorted_canon(ask(PORT2, name, t))
        if p != s or isinstance(p, str):
            out[name[:30], t] = (str(p)[:120], str(s)[:120])
    return out


def skipped():
    with urllib.request.urlopen("http://127.0.0.1:%d/metrics" % METRICS2, timeout=3) as r:
        return dict((t, int(n)) for t, n in
                    re.findall(r'^dns_xfr_skipped_records\{zone="[^"]*",type="(\w+)"\} (\d+)',
                               r.read().decode(), re.M))


def secondary(s, exe, log, port, **config):
    s.setup(zone_role="secondary", primary_host="127.0.0.1", primary_port=port, primary_tls=0,
            soa_refresh=1, soa_retry=1, **config)
    s("SET", "config:metrics_port", METRICS2)
    s("SET", "config:dot_port", PORT2 + 2)
    for k in s("KEYS", "zone:*"):
        s("DEL", k)
    return K.Dnsd(exe, log, port=PORT2, metrics=METRICS2, DNS_VALKEY_PORT=str(V2), wait=False)


def serial(port):
    x = ask(port, A, "SOA")
    return int.from_bytes(x[1][0][-20:-16], "big") if not isinstance(x, str) else None


def digest_ok():
    """dnspython's own ZONEMD of the zone as transferred."""
    z = dns.zone.from_xfr(dns.query.xfr("127.0.0.1", A, port=PORT, relativize=False, lifetime=10),
                          relativize=False)
    try:
        z.verify_digest()
        return True
    except Exception as e:  # pylint: disable=broad-except
        return repr(e)


def from_dnsd(v, s, exe, log):
    print("  -- dnsd as the primary")
    types = served_types()
    check(set(types) == set(RECORDS), "there is a sample of every type that dnsd serves",
          set(types) ^ set(RECORDS))
    v.setup(update_unsigned_allow="127.0.0.1", ddns_auto_ptr=1, zonemd=1, srp_enabled=1,
            notify_targets="127.0.0.1:%d" % PORT2)
    names = []
    for t, rows in RECORDS.items():
        for owner, val in rows:
            v("SET", "zone:%s:%s:%s" % (A, t, full(owner)), "300|" + val)
            names.append((full(owner), t))
    d = K.Dnsd(exe, log + "-primary")
    d2 = secondary(s, exe, log + "-secondary", PORT)
    until(lambda: not isinstance(ask(PORT2, A, "NS"), str), 20)
    diff = same(PORT, names)
    check(not diff, "AXFR: the same %d RRsets, with the same TTLs" % len(names), diff)
    check(not skipped(), "nothing is reported as left out", skipped())
    check(s("GET", "zone:%s:CAA:www.%s" % (A, A)) == "300|0|issue|ca.example" and
          s("GET", "zone:%s:TXT:t401.%s" % (A, A)) == "300|" + LONG[:401],
          "ordinary values are stored in their ordinary form")

    print("  -- ZONEMD covers what is sent")
    check(update("dyn.%s. 300 IN A 192.0.2.9" % A) == "NOERROR", "an UPDATE")
    check(until(lambda: digest_ok() is True, 5), "dnspython agrees with the digest", digest_ok())

    print("  -- IXFR")
    until(lambda: serial(PORT2) == serial(PORT), 10)
    check(not isinstance(ask(PORT2, "dyn." + A, "A"), str), "a lease arrives")
    v("SET", "zone_table:2.0.192.in-addr.arpa", "ns1.%s|h.%s|1|3600|900|604800|300|127.0.0.1|" % (A, A))
    s("SET", "zone_table:2.0.192.in-addr.arpa", "ns1.%s|h.%s|1|1|1|604800|300|127.0.0.1|" % (A, A))
    until(lambda: ask(PORT2, "2.0.192.in-addr.arpa", "SOA") != "SERVFAIL", 10)
    rev = "33.2.0.192.in-addr.arpa"
    check(update("rev.%s. 300 IN A 192.0.2.33" % A) == "NOERROR" and
          until(lambda: not isinstance(ask(PORT2, rev, "PTR"), str), 10),
          "so does its reverse record (a change that no difference is sent for)",
          (ask(PORT, rev, "PTR"), ask(PORT2, rev, "PTR")))
    diff = same(PORT, names)
    check(not diff, "nothing else has changed", diff)

    key = log + ".key"
    subprocess.run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", key],
                   check=True, capture_output=True)
    subprocess.run([sys.executable, HERE + "/srp_client.py", "register", "127.0.0.1", str(PORT), A, key,
                    "dev." + A, "192.0.2.50", "3600", "86400", "prn", "_ipp._tcp", "631", "p=/"],
                   check=True, capture_output=True)
    srp = [("dev." + A, "A"), ("prn._ipp._tcp." + A, "SRV"), ("prn._ipp._tcp." + A, "TXT"),
           ("_ipp._tcp." + A, "PTR")]
    check(until(lambda: not [x for x in srp if isinstance(ask(PORT2, *x), str)], 10) and
          [ask(PORT2, *x)[1] for x in srp] == [ask(PORT, *x)[1] for x in srp], "an SRP registration arrives",
          [(ask(PORT, *x), ask(PORT2, *x)) for x in srp])
    check(until(lambda: digest_ok() is True, 5), "and is in the digest", digest_ok())

    print("  -- a copy that an older dnsd made")
    d2.stop()
    n = serial(PORT)
    s("SET", "xfr:%s:serial" % A, n)
    s("DEL", "zone:%s:CAA:www.%s" % (A, A))
    s("SET", "zone:%s:TXT:t401.%s" % (A, A), "300|" + LONG[:255])
    s("SET", "config:zone_serial", n)
    d2 = K.Dnsd(exe, log + "-secondary2", port=PORT2, metrics=METRICS2, DNS_VALKEY_PORT=str(V2))
    check(until(lambda: not same(PORT, names), 10) and s("GET", "xfr:%s:serial" % A) == "v2:%d" % n,
          "is transferred in full once, although the serial is the same", same(PORT, names))

    print("  -- a transfer that breaks off")
    before = {k: s("GET", k) for k in s("KEYS", "zone:*")}
    v("ACL", "SETUSER", "default", "resetkeys", "~config:*", "~dnssec:*", "~store:*", "~zidx:*", "~zone_table:*")
    v("INCR", "config:zone_serial")
    s("SET", "xfr:%s:serial" % A, "partial")
    time.sleep(4)
    now = {k: s("GET", k) for k in s("KEYS", "zone:*")}
    check(now == before, "a primary that cannot read its records does not empty the secondary",
          set(before) ^ set(now))
    v("ACL", "SETUSER", "default", "allkeys")
    d.stop()
    d2.stop()


ZONE = r"""
$TTL 300
@ IN SOA ns1 hostmaster 1 1 1 604800 300
@ NS ns1
@ NS ns2.other.example.
@ MX 10 mail
@ MX 20 Mail2.Example.
@ MX 30 mail3
@ TXT "v=spf1 -all"
@ TXT "second" "with two strings"
@ CAA 0 issue "ca.example"
@ CAA 0 iodef "mailto:a@b.example"
ns1 A 192.0.2.53
www 60 A 192.0.2.1
www 60 A 192.0.2.2
www HTTPS 1 . alpn="h2,h3" port=8443
www HINFO "PC" "BSD"
www RP me.example. .
_dns SVCB 1 dns.example. alpn=h2 dohpath=/q{?dns}
_dns SVCB 2 dns2.example. alpn=dot
_sip._tcp SRV 1 2 5060 a
_sip._tcp SRV 1 2 5060 b
www SSHFP 4 2 """ + "ab" * 32 + r"""
www SSHFP 1 2 """ + "cd" * 32 + r"""
_25._tcp TLSA 3 1 1 """ + "ef" * 32 + r"""
_25._tcp TLSA 2 1 1 """ + "01" * 32 + r"""
enum NAPTR 100 10 "u" "E2U+sip" "!^.*$!sip:Info@Example.com!" .
enum NAPTR 100 20 "u" "E2U+mailto" "!^.*$!mailto:i@e.com!" .
_http._tcp URI 10 1 "https://www.example/|x"
loc LOC 52 22 23.000 N 4 53 32.000 E 2.00m 1m 10000m 10m
child NS ns.child
child NS ns.other.example.
child DS 12345 13 2 """ + "12" * 32 + r"""
ptr PTR www
*.wild A 192.0.2.7
dkim TXT """ + " ".join('"%s"' % ("k" * 250) for _ in range(5)) + "\n"


def from_bind(s, exe, log, tmp):
    print("  -- BIND as the primary")
    if not shutil.which("named") or not shutil.which("nsupdate"):
        print("  SKIP  no named/nsupdate on PATH")
        if os.environ.get("CHECK_STRICT") == "1":
            check(False, "BIND is installed")
        return
    d = os.path.join(tmp, "bind")
    os.mkdir(d)
    os.chmod(d, 0o777)
    with open(d + "/zone", "w") as f:
        f.write(ZONE)
    with open(d + "/named.conf", "w") as f:
        f.write("""options { directory "%s"; listen-on port %d { 127.0.0.1; }; listen-on-v6 { none; };
 pid-file "%s/pid"; recursion no; dnssec-validation no; allow-transfer { any; }; notify no; };
controls { };
zone "%s" { type primary; file "%s/zone"; allow-update { any; }; ixfr-from-differences yes; };
""" % (d, NAMED, d, A, d))
    named = shutil.copy(shutil.which("named"), d)  # Debian's AppArmor profile goes by path
    p = subprocess.Popen([named, "-g", "-c", d + "/named.conf"], stdout=open(log + "-named", "wb"),
                         stderr=subprocess.STDOUT)
    K.running.append(p)
    until(lambda: not isinstance(ask(NAMED, A, "SOA"), str), 20)
    d2 = secondary(s, exe, log + "-of-bind", NAMED)
    until(lambda: not isinstance(ask(PORT2, A, "NS"), str), 20)

    def names():
        z = dns.zone.from_xfr(dns.query.xfr("127.0.0.1", A, port=NAMED, relativize=False), relativize=False)
        return [(n.to_text(True), dns.rdatatype.to_text(rs.rdtype)) for n, rs in z.iterate_rdatasets()
                if dns.rdatatype.to_text(rs.rdtype) not in OWN | {"HINFO", "RP"}]
    diff = same(NAMED, names())
    check(not diff, "AXFR: the same %d RRsets, several records each" % len(names()), diff)
    check(skipped() == {"TYPE13": 1, "TYPE17": 1}, "types that dnsd does not serve are counted", skipped())
    check("1 TYPE13 record(s) of the primary cannot be stored" in d2.text(), "  and logged")

    def change(text):
        r = subprocess.run(["nsupdate"], input="server 127.0.0.1 %d\nzone %s\n%s\nsend\n" % (NAMED, A, text),
                           text=True, capture_output=True, timeout=20, check=False)
        want = serial(NAMED)
        ok = until(lambda: serial(PORT2) == want, 15)
        diff = same(NAMED, names())
        check(r.returncode == 0 and ok and not diff, "IXFR: " + text.replace(A, "~").replace("\n", "; ")[:90],
              (r.stderr, diff))
    change("add %s 300 MX 40 mail4.example." % A)
    change("delete %s MX 20 mail2.example." % A)
    change('delete %s TXT "second" "with two strings"\nadd %s 300 TXT "third"' % (A, A))
    change("delete www.%s HINFO\nadd www.%s 300 A 192.0.2.3" % (A, A))
    check(skipped() == {"TYPE17": 1}, "the count follows", skipped())
    change('update delete %s CAA 0 iodef "mailto:a@b.example"' % A)
    change('add %s 300 CAA 0 issuewild ";"\nadd new.%s 60 DS 1 13 2 %s\nadd new.%s 60 NS ns.new.%s' %
           (A, A, "77" * 32, A, A))
    change("delete _sip._tcp.%s SRV\ndelete _dns.%s SVCB 1 dns.example. alpn=h2 dohpath=/q{?dns}" % (A, A))
    check(ask(PORT2, "_sip._tcp." + A, "SRV") == "NXDOMAIN", "what is deleted is gone")
    check(s("GET", "zone:%s:SVCB:_dns.%s" % (A, A)).startswith("300|\\#|"), "SvcParams are kept raw")
    n = d2.text().count("IXFR from")
    check(n >= 7, "these were incremental transfers", n)
    d2.stop()
    p.terminate()
    p.wait()


def main():
    exe = os.path.abspath(os.path.join(sys.argv[1], "dns_server_debug"))
    v, s = K.Valkey(), K.Valkey(V2)
    tmp = tempfile.mkdtemp(prefix="xfrtypes-")
    os.chmod(tmp, 0o755)
    try:
        from_dnsd(v, s, exe, tmp + "/dnsd")
        from_bind(s, exe, tmp + "/dnsd", tmp)
        for f in sorted(os.listdir(tmp)):
            if not f.startswith("dnsd"):
                continue
            with open(os.path.join(tmp, f), errors="replace") as x:
                t = x.read()
            i = max(t.find("Sanitizer"), t.find("runtime error"))
            check(i < 0, "no sanitizer report in the log of %s" % f, t[max(i - 200, 0):i + 1500])
    finally:
        for p in K.running:
            if p.poll() is None:
                p.kill()
        for x in (v, s):
            x.proc.kill()
            shutil.rmtree(x.dir, ignore_errors=True)
        shutil.rmtree(tmp, ignore_errors=True)
    print("  OK" if not K.fails else "  %d FAILED" % K.fails)
    sys.exit(1 if K.fails else 0)


if __name__ == "__main__":
    main()
