#!/usr/bin/env python3
"""Response policy in dnsd, end to end (make check-policy-dnsd,
CLAUDE-policy.md Add 3).

  test_policy_dnsd.py DNSD_BINARY POLICY_TEST_BINARY

Uses the running Valkey. Clients are told apart by their source address on the
loopback net (127.0.0.0/8) or by a PROXY v2 header. Refuses to run if Valkey
already holds policy:* keys; removes the records and settings it makes.
"""
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request

import dns.dnssec
import dns.edns
import dns.flags
import dns.message
import dns.name
import dns.query
import dns.rcode
import dns.rdatatype
import dns.rrset

from dnssec_validate import bitmap_types, denial_record, dnskeys, validate_section
from h2_probe import vk

PORT, METRICS, UPSTREAM, HEALTH = 18653, 18654, 18655, 18659
ZONE = "pol.test"
GUEST, OTHER, PROVEN = "127.0.0.2", "127.0.0.3", "127.0.0.4"
CONFIG = {
    "policy_enabled": "1", "forward_enabled": "1", "forwarders": "127.0.0.1:%d" % UPSTREAM,
    "forward_allow": "127.0.0.0/8", "metrics_port": str(METRICS), "lb_health_enabled": "1",
    "lb_health_interval": "1", "lb_health_targets": "lbf.%s:%d" % (ZONE, HEALTH),
    "policy_default": None, "dnsd_policy_default": None, "policy_log": None, "zone_name": None,
    "dns_port": None, "rrl_enabled": None, "policy_instance": None,
}
failed = False


def check(ok, what):
    global failed
    print("  %s  %s" % ("PASS" if ok else "FAIL", what))
    if not ok:
        failed = True


POLICY = """policy guests
  identify net=%(guest)s
  refuse zone=secret.pol.test
  refuse zone=blocked.example
  nodata name=txt.pol.test type=TXT
  nodata name=pol.test
  nxdomain name=gone.pol.test
  tcp name=big.pol.test
  drop name=drop.pol.test
  filter zone=pol.test keep=192.0.2.0/24,127.0.0.0/8,2001:db8::/32 ttl=30
  filter zone=up.example remove=10.0.0.0/8 ttl=20
  default allow
policy proven
  identify net=%(proven)s,10.9.0.0/16 verified=yes
  refuse zone=pol.test
policy everyone
  identify any
  allow
""" % {"guest": GUEST, "proven": PROVEN}


def records():
    z = "zone:%s:" % ZONE
    return {
        "zone_table:" + ZONE: "ns1.pol.test|hostmaster.pol.test|1|3600|900|604800|300||",
        z + "NS:" + ZONE: "300|ns1.pol.test",
        z + "A:www." + ZONE: "300|10.1.1.1|192.0.2.1",
        z + "A:only10." + ZONE: "300|10.1.1.2",
        z + "TXT:only10." + ZONE: "300|note",
        z + "A:lbf." + ZONE: "300|127.0.0.9|10.1.1.3",
        z + "A:*.w." + ZONE: "300|10.1.1.4|192.0.2.4",
        z + "A:host.secret." + ZONE: "300|192.0.2.9",
        z + "TXT:txt." + ZONE: "300|hidden",
        z + "A:txt." + ZONE: "300|192.0.2.8",
        z + "A:gone." + ZONE: "300|192.0.2.7",
        z + "A:big." + ZONE: "300|192.0.2.6",
        z + "A:drop." + ZONE: "300|192.0.2.5",
        "ddns:%s:A:dyn.%s" % (ZONE, ZONE): "10.1.1.5",
        "ddns:%s:A:dyn2.%s" % (ZONE, ZONE): "192.0.2.55",
        z + "NS:sub." + ZONE: "300|ns.sub.pol.test",
        z + "A:ns.sub." + ZONE: "300|10.1.1.6|192.0.2.66",
    }


def wire_name(n):
    return b"".join(bytes([len(p)]) + p.encode() for p in n.rstrip(".").split(".")) + b"\0"


def upstream():
    """A forwarder answering with compressed names, as real ones do."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", UPSTREAM))

    def run():
        while True:
            q, peer = s.recvfrom(4096)
            msg = dns.message.from_wire(q)
            qname = msg.question[0].name.to_text().rstrip(".").lower()
            qsec = q[12:12 + len(msg.question[0].name.to_wire()) + 4]

            def a(owner, ip, ttl=300):
                return owner + struct.pack("!HHIH", 1, 1, ttl, 4) + socket.inet_aton(ip)

            def cname(owner, target):
                return owner + struct.pack("!HHIH", 5, 1, 300, len(target)) + target

            ptr = b"\xc0\x0c"
            if qname == "alias.up.example":
                ans = [cname(ptr, wire_name("x.blocked.example")),
                       a(wire_name("x.blocked.example"), "192.0.2.99")]
            else:
                # CNAME whose target ends in a pointer to "up.example"
                zoff = 12 + len(qname.split(".")[0]) + 1
                target = b"\x04real" + struct.pack("!H", 0xC000 | zoff)
                ans = [cname(ptr, target)]
                toff = 12 + len(qsec) + 12
                ans += [a(struct.pack("!H", 0xC000 | toff), "10.1.1.1"),
                        a(struct.pack("!H", 0xC000 | toff), "192.0.2.77")]
            s.sendto(q[:2] + struct.pack("!HHHHH", 0x8180, 1, len(ans), 0, 0) + qsec +
                     b"".join(ans), peer)

    threading.Thread(target=run, daemon=True).start()


def ask(src, name, rdtype="A", tcp=False, do=False, co=False, rd=False, options=None, timeout=3):
    q = dns.message.make_query(name, rdtype, want_dnssec=do, use_edns=0, options=options or [])
    if not rd:
        q.flags &= ~dns.flags.RD
    if co:
        q.ednsflags |= 0x4000
    fn = dns.query.tcp if tcp else dns.query.udp
    return fn(q, "127.0.0.1", port=PORT, source=src, timeout=timeout)


def proxied(client, name, rdtype="A"):
    """A UDP query as a relay on this host sends it for `client`."""
    q = dns.message.make_query(name, rdtype, use_edns=0)
    head = b"\r\n\r\n\0\r\nQUIT\n" + struct.pack("!BBH", 0x21, 0x12, 12)
    head += socket.inet_aton(client) + socket.inet_aton("127.0.0.1") + struct.pack("!HH", 4444, 0)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(3)
    s.sendto(head + q.to_wire(), ("127.0.0.1", PORT))
    return dns.message.from_wire(s.recv(4096))


def addrs(r, section=None):
    return sorted(i.address for rr in (r.answer if section is None else section)
                  if rr.rdtype in (dns.rdatatype.A, dns.rdatatype.AAAA) for i in rr)


def ede(r):
    return [o.code for o in r.options if o.otype == dns.edns.EDE]


def rc(r):
    return dns.rcode.to_text(r.rcode())


def bitmap_of(r, denial):
    _, rd = denial_record(r, ZONE + ".", r.question[0].name.to_text(), denial)
    return bitmap_types(rd)


class Dnsd:
    def __init__(self, binary):
        self.log = tempfile.NamedTemporaryFile("w+", delete=False)
        env = dict(os.environ, LISTEN_PORT=str(PORT), ASAN_OPTIONS="detect_leaks=0")
        self.p = subprocess.Popen([binary], stdout=self.log, stderr=self.log, env=env)

    def up(self):
        for _ in range(100):
            try:
                ask(OTHER, ZONE, "SOA", timeout=0.5)
                return True
            except Exception:
                if self.p.poll() is not None:
                    return False
                time.sleep(0.2)
        return False

    def stop(self):
        alive = self.p.poll() is None
        if alive:
            self.p.terminate()
            self.p.wait(10)
        with open(self.log.name) as f:
            out = f.read()
        os.unlink(self.log.name)
        return alive, out


def tool(binary, text):
    p = subprocess.run([binary, "put", "-"], input=text, capture_output=True, text=True)
    ver = p.stdout.split()[-1] if p.returncode == 0 else ""
    if not ver or subprocess.run([binary, "activate", ver], capture_output=True).returncode != 0:
        check(False, "cannot store the test policy: " + p.stderr)
    return ver


def verdicts():
    r = ask(GUEST, "host.secret." + ZONE)
    check(rc(r) == "REFUSED" and ede(r) == [18] and not r.answer, "refuse: REFUSED with EDE 18")
    check(ask(OTHER, "host.secret." + ZONE).answer, "another client is answered")
    check(rc(ask(GUEST, "host.secret." + ZONE, tcp=True)) == "REFUSED", "the same over TCP")

    r = ask(GUEST, "gone." + ZONE)
    check(rc(r) == "NXDOMAIN" and not ede(r) and r.authority, "nxdomain, with SOA and no EDE")
    r = ask(GUEST, "txt." + ZONE, "TXT")
    check(rc(r) == "NOERROR" and not r.answer, "nodata for the hidden type")
    check(addrs(ask(GUEST, "txt." + ZONE)) == ["192.0.2.8"], "other types of that name remain")
    check(ask(GUEST, ZONE, "SOA").answer and ask(GUEST, ZONE, "DNSKEY", tcp=True).answer,
          "nodata never hides the apex SOA or DNSKEY")

    r = ask(GUEST, "big." + ZONE)
    check(r.flags & dns.flags.TC and not r.answer, "tcp: truncated over UDP")
    check(addrs(ask(GUEST, "big." + ZONE, tcp=True)) == ["192.0.2.6"], "and answered over TCP")
    try:
        ask(GUEST, "drop." + ZONE, timeout=1)
        check(False, "drop: no reply")
    except dns.exception.Timeout:
        check(True, "drop: no reply")


def filtering():
    r = ask(GUEST, "www." + ZONE)
    check(addrs(r) == ["192.0.2.1"] and r.answer[0].ttl <= 30, "filter keep= and ttl=")
    check(addrs(ask(OTHER, "www." + ZONE)) == ["10.1.1.1", "192.0.2.1"], "unfiltered for others")
    check(addrs(proxied(GUEST, "www." + ZONE)) == ["192.0.2.1"],
          "the same verdict for a relayed client")
    r = ask(GUEST, "only10." + ZONE)
    check(rc(r) == "NOERROR" and not r.answer, "nothing left: NODATA")
    check(addrs(ask(GUEST, "abc.w." + ZONE)) == ["192.0.2.4"], "a wildcard answer is filtered")
    check(not addrs(ask(GUEST, "dyn." + ZONE)) and addrs(ask(OTHER, "dyn." + ZONE)) == ["10.1.1.5"]
          and addrs(ask(GUEST, "dyn2." + ZONE)) == ["192.0.2.55"], "ddns: records are filtered")
    r = ask(GUEST, "www." + ZONE, "ANY", tcp=True)
    check("10.1.1.1" not in addrs(r), "ANY is filtered")
    r = ask(GUEST, "x.sub." + ZONE)
    check(addrs(r, r.additional) == ["192.0.2.66"], "glue is filtered")
    time.sleep(2.5)  # let the health checker find every address of lbf down
    check(addrs(ask(OTHER, "lbf." + ZONE)) == ["10.1.1.3", "127.0.0.9"],
          "health: all down serves all")
    check(addrs(ask(GUEST, "lbf." + ZONE)) == ["127.0.0.9"],
          "and never an address the filter removed")


def verified():
    name = "www." + ZONE
    check(addrs(ask(PROVEN, name)), "verified=yes does not match plain UDP")
    check(rc(ask(PROVEN, name, tcp=True)) == "REFUSED", "it matches TCP")
    cookie = os.urandom(8)
    r = ask(PROVEN, name, options=[dns.edns.GenericOption(10, cookie)])
    server = [o for o in r.options if o.otype == 10]
    full = server[0].to_wire() if server else b""
    r = ask(PROVEN, name, options=[dns.edns.GenericOption(10, full)])
    check(len(full) > 8 and rc(r) == "REFUSED", "it matches a valid server cookie")
    check(rc(proxied("10.9.1.1", name)) == "REFUSED", "it matches a relayed query")


def forwarding():
    r = ask(OTHER, "www.up.example", rd=True)
    check(addrs(r) == ["10.1.1.1", "192.0.2.77"], "forwarded, unfiltered")
    for tcp in (False, True):
        r = ask(GUEST, "www.up.example", rd=True, tcp=tcp)
        cn = [str(i.target) for rr in r.answer if rr.rdtype == dns.rdatatype.CNAME for i in rr]
        check(addrs(r) == ["192.0.2.77"] and cn == ["real.up.example."]
              and all(rr.ttl <= 20 for rr in r.answer),
              "forwarded answer filtered and capped, %s: %s %s" % ("TCP" if tcp else "UDP",
                                                                  addrs(r), cn))
        r = ask(GUEST, "alias.up.example", rd=True, tcp=tcp)
        check(rc(r) == "REFUSED" and not r.answer,
              "a CNAME to a refused name is refused, %s" % ("TCP" if tcp else "UDP"))
    r = ask(GUEST, "x.blocked.example", rd=True)
    check(rc(r) == "REFUSED" and ede(r) == [18], "a refused name is not forwarded")


def denial_proofs():
    for mode in ("nsec3", "nsec"):
        vk("set", "config:zone:%s:dnssec_nsec_mode" % ZONE, mode)
        time.sleep(1.5)
        keyset, _ = dnskeys("127.0.0.1", PORT, ZONE + ".")

        def validated(r):
            n = validate_section(r.answer, ZONE + ".", keyset, "answer")
            return n + validate_section(r.authority, ZONE + ".", keyset, "authority")

        r = ask(GUEST, "www." + ZONE, do=True)
        check(validated(r) >= 1 and addrs(r) == ["192.0.2.1"], mode + ": filtered set validates")
        r = ask(GUEST, "only10." + ZONE, do=True)
        types = bitmap_of(r, mode)
        check(validated(r) >= 2 and not r.answer and dns.rdatatype.A not in types
              and dns.rdatatype.TXT in types, mode + ": NODATA proof without the A type")
        r = ask(GUEST, "txt." + ZONE, "TXT", do=True)
        types = bitmap_of(r, mode)
        check(validated(r) >= 2 and dns.rdatatype.TXT not in types and dns.rdatatype.A in types,
              mode + ": nodata proof without the TXT type")
        r = ask(GUEST, "gone." + ZONE, do=True, co=True)
        check(validated(r) >= 2 and rc(r) == "NXDOMAIN", mode + ": nxdomain proof validates")


def default_deny(policy_test):
    tool(policy_test, "policy guests\n identify net=%s\n allow name=www.pol.test\n" % GUEST)
    vk("set", "config:dnsd_policy_default", "deny")
    time.sleep(1.2)
    check(addrs(ask(GUEST, "www." + ZONE)), "switched within 1 s; allow rule answers")
    r = ask(GUEST, "txt." + ZONE)
    check(rc(r) == "REFUSED" and ede(r) == [18], "deny: no matching rule is REFUSED, EDE 18")
    check(rc(ask(OTHER, "www." + ZONE)) == "REFUSED", "deny: an unidentified client is REFUSED")
    check(ask("127.0.0.1", ZONE, "SOA").answer, "a secondary's SOA check is not refused")
    xfr = list(dns.query.xfr("127.0.0.1", ZONE, port=PORT, source="127.0.0.1", lifetime=10))
    check(len(xfr) >= 1, "deny does not affect transfers")
    vk("set", "config:dnsd_policy_default", "bogus")
    time.sleep(1.2)
    check(rc(ask(OTHER, "www." + ZONE)) == "REFUSED", "an invalid default does not undo deny")
    vk("del", "config:dnsd_policy_default")
    vk("set", "config:policy_default", "allow")
    time.sleep(1.2)
    check(addrs(ask(OTHER, "www." + ZONE)), "the shared default applies without an override")


def metrics():
    with urllib.request.urlopen("http://127.0.0.1:%d/metrics" % METRICS, timeout=5) as f:
        return f.read().decode()


def instances(policy_test):
    """only-on follows config:policy_instance without a restart (Add 9)."""
    text = ("instances paris,rome\npolicy south\n only-on rome\n identify net=%s\n"
            " refuse name=www.pol.test\npolicy all\n identify any\n refuse zone=secret.pol.test\n"
            " allow\n" % GUEST)
    tool(policy_test, text)
    time.sleep(1.2)
    check(addrs(ask(GUEST, "www." + ZONE)), "no instance name: its policy does not apply")
    check(rc(ask(GUEST, "host.secret." + ZONE)) == "REFUSED", "the shared policy does")
    check("policy_instance_unknown 1" in metrics(), "no instance name: the metric says so")
    vk("set", "config:policy_instance", "rome")
    time.sleep(1.2)
    check(rc(ask(GUEST, "www." + ZONE)) == "REFUSED", "named: its own policy applies")
    check("policy_instance_unknown 0" in metrics(), "and the metric is clear")
    state = vk("get", "stats:policy:dnsd")
    check("instance=rome;known=1" in state, "the daemon reports its instance")
    vk("set", "config:policy_instance", "paris")
    time.sleep(1.2)
    check(addrs(ask(GUEST, "www." + ZONE)), "renamed: the policy is left out again")
    vk("set", "config:policy_instance", "oslo")
    time.sleep(1.2)
    check(addrs(ask(GUEST, "www." + ZONE)) and "policy_instance_unknown 1" in metrics(),
          "an unlisted name applies the shared policies only")
    vk("del", "config:policy_instance")


def main():
    dnsd_bin, policy_test = (os.path.abspath(a) for a in sys.argv[1:3])
    if vk("keys", "policy:*").strip():
        print("  SKIP  Valkey already holds policy:* keys; not touching them")
        return 0
    keys = list(records()) + ["config:" + k for k in CONFIG]
    saved = {k: vk("get", k)[:-1] for k in keys if vk("exists", k).strip() == "1"}
    daemon = None
    try:
        upstream()
        for k, v in records().items():
            vk("set", k, v)
        for k, v in CONFIG.items():
            vk("del", "config:" + k)
            if v is not None:
                vk("set", "config:" + k, v)
        # enabled, deny, and nothing to load yet
        vk("set", "config:dnsd_policy_default", "deny")
        daemon = Dnsd(dnsd_bin)
        time.sleep(3)
        r = ask(OTHER, "www." + ZONE)
        check(rc(r) == "SERVFAIL" and ede(r) == [14], "deny and no policy: SERVFAIL, EDE 14")
        vk("del", "config:dnsd_policy_default")
        time.sleep(1.2)
        check(addrs(ask(OTHER, "www." + ZONE)), "allow and no policy: answered")
        tool(policy_test, POLICY)
        time.sleep(1.2)
        verdicts()
        filtering()
        verified()
        forwarding()
        denial_proofs()

        with urllib.request.urlopen("http://127.0.0.1:%d/metrics" % METRICS, timeout=5) as f:
            m = f.read().decode()
        check("policy_loaded 1" in m and 'policy_hits_total{policy="guests"' in m,
              "metrics: loaded and hits per rule")
        vk("set", "config:policy_enabled", "0")
        time.sleep(1.2)
        check(addrs(ask(GUEST, "www." + ZONE)) == ["10.1.1.1", "192.0.2.1"],
              "disabled: nothing is filtered")
        vk("set", "config:policy_enabled", "1")
        time.sleep(1.2)
        default_deny(policy_test)
        vk("set", "config:policy_default", "allow")
        instances(policy_test)
    finally:
        if daemon:
            alive, out = daemon.stop()
            check(alive and "ERROR: AddressSanitizer" not in out and "runtime error" not in out,
                  "dnsd stayed up, no sanitiser report")
            check("[policy] policy=guests" in out and "action=refuse" in out,
                  "blocked queries are logged")
            if failed:
                print("\n".join(out.splitlines()[-30:]))
        for k in vk("keys", "policy:*").split() + keys:
            vk("del", k)
        for k in ("zidx:" + ZONE, "config:zone:%s:dnssec_nsec_mode" % ZONE):
            vk("del", k)
        for k in vk("keys", "dnssec:%s:*" % ZONE).split():
            vk("del", k)
        for k, v in saved.items():
            vk("set", k, data=v)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
