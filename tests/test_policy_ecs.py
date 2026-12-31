#!/usr/bin/env python3
"""EDNS Client Subnet in dnsd (make check-policy-geo, CLAUDE-policy.md Add 7).

  test_policy_ecs.py POLICY_TEST DNSD

Uses the running Valkey and database files it writes itself. Refuses to run if
Valkey already holds policy:* keys; restores what it changes.
"""
import os
import socket
import struct
import subprocess
import sys
import tempfile
import time

import dns.edns
import dns.message
import dns.query
import dns.rcode

import test_policy_dnsd
from h2_probe import vk
from test_policy_dnsd import check, rc, tool
from test_policy_geo import databases

PORT, METRICS = 18670, 18671
ZONE = "ecs.test"
ALLOWED, OTHER = "127.0.0.1", "127.0.0.3"
DE, JP, NOWHERE = "203.0.113.0", "198.51.100.0", "5.5.5.0"
FR_RESOLVER = "8.8.8.8"
DE_RESOLVER = "203.0.113.9"
ALL = ["10.1.1.1", "192.0.2.1", "198.51.100.1"]
CONFIG = {"policy_enabled": "1", "metrics_port": str(METRICS), "ecs_allow": ALLOWED + "/32",
          "policy_default": None, "dnsd_policy_default": None, "zone_name": None,
          "dns_port": None, "rrl_enabled": None, "policy_geo_country_db": None,
          "policy_geo_asn_db": None, "policy_asn_priority": None}
POLICY = """policy lan
  identify net=203.0.113.0/24
  filter name=www.ecs.test keep=10.9.9.9/32
policy france
  identify country=FR
  refuse name=secret.ecs.test
  allow
policy germany
  identify country=DE
  filter name=www.ecs.test keep=192.0.2.0/24
  refuse name=secret.ecs.test
  nxdomain name=gone.ecs.test
  nodata name=txt.ecs.test
  allow
policy japan
  identify country=JP
  filter name=www.ecs.test keep=198.51.100.0/24
  filter name=empty.ecs.test keep=203.0.113.0/24
  allow
policy everyone
  identify any
  allow
"""
RECORDS = {
    "zone_table:" + ZONE: "ns1.ecs.test|hostmaster.ecs.test|1|3600|900|604800|300||",
    "zone:%s:NS:%s" % (ZONE, ZONE): "300|ns1.ecs.test",
    "zone:%s:A:www.%s" % (ZONE, ZONE): "300|10.1.1.1|192.0.2.1|198.51.100.1",
    "zone:%s:A:empty.%s" % (ZONE, ZONE): "300|192.0.2.1",
    "zone:%s:A:secret.%s" % (ZONE, ZONE): "300|192.0.2.2",
    "zone:%s:A:gone.%s" % (ZONE, ZONE): "300|192.0.2.3",
    "zone:%s:A:txt.%s" % (ZONE, ZONE): "300|192.0.2.4",
    "zone_table:inside._view." + ZONE: "ns1.ecs.test|hostmaster.ecs.test|1|3600|900|604800|300||",
    "zone:inside._view.%s:A:www.%s" % (ZONE, ZONE): "300|10.9.9.9",
}


def query(name, options=(), rdtype="A"):
    q = dns.message.make_query(name + "." + ZONE, rdtype, use_edns=0, options=list(options))
    q.flags &= ~dns.flags.RD
    return q


def ask(name, subnet=None, source=ALLOWED, rdtype="A", tcp=False, options=None):
    if options is None:
        options = []
        if subnet:
            addr, _, bits = subnet.partition("/")
            options = [dns.edns.ECSOption(addr, int(bits or 24))]
    fn = dns.query.tcp if tcp else dns.query.udp
    return fn(query(name, options, rdtype), "127.0.0.1", port=PORT, source=source, timeout=3)


def relayed(client, name, subnet):
    """The query as a relay on this host sends it for the resolver `client`."""
    head = b"\r\n\r\n\0\r\nQUIT\n" + struct.pack("!BBH", 0x21, 0x12, 12)
    head += socket.inet_aton(client) + socket.inet_aton("127.0.0.1") + struct.pack("!HH", 4444, 0)
    q = query(name, [dns.edns.ECSOption(subnet, 24)])
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(3)
        s.sendto(head + q.to_wire(), ("127.0.0.1", PORT))
        return dns.message.from_wire(s.recv(4096))


def addrs(r):
    return sorted(rr.address for rrset in r.answer for rr in rrset)


def ecs(r):
    """(source, scope) of the echoed option, or None."""
    for o in r.options:
        if o.otype == 8:
            return o.srclen, o.scopelen
    return None


def answers():
    r = ask("www", DE)
    check(addrs(r) == ["192.0.2.1"] and ecs(r) == (24, 24),
          "the subnet's country filters, and the scope is the prefix")
    r = ask("www", JP, tcp=True)
    check(addrs(r) == ["198.51.100.1"] and ecs(r) == (24, 24), "another subnet, over TCP")
    check(r.options[[o.otype for o in r.options].index(8)].address == JP, "the address is echoed")
    r = ask("www", NOWHERE)
    check(addrs(r) == ALL and ecs(r) == (24, 24), "an unknown place: everything, scoped")
    r = ask("www")
    check(addrs(r) == ALL and ecs(r) is None, "no option: none in the answer")
    r = ask("www", DE, source=OTHER)
    check(addrs(r) == ALL and ecs(r) is None, "a resolver not in ecs_allow is not believed")
    r = ask("www", "10.1.2.0")
    check(addrs(r) == ALL, "a private subnet is not looked up")
    r = ask("www", "0.0.0.0/0")
    check(addrs(r) == ALL and ecs(r) == (0, 0), "source 0: the resolver's own address")
    r = ask("www", "2001:db8:1::/48")
    check(addrs(r) == ALL and ecs(r) == (48, 48), "an IPv6 subnet")

    # net= and everything negative stay with the resolver's address
    check(addrs(ask("www", "203.0.113.64/26")) == ["192.0.2.1"],
          "the subnet does not match net=")
    r = ask("secret", DE)
    check(rc(r) == "NOERROR" and addrs(r) == ["192.0.2.2"], "no REFUSED because of a subnet")
    r = ask("gone", DE)
    check(rc(r) == "NOERROR" and addrs(r) == ["192.0.2.3"], "no NXDOMAIN because of a subnet")
    check(addrs(ask("txt", DE)) == ["192.0.2.4"], "no NODATA rule because of a subnet")
    r = ask("empty", JP)
    check(addrs(r) == ["192.0.2.1"], "a filter that would leave nothing ignores the subnet")
    r = ask("www", DE, rdtype="AAAA")
    check(not r.answer and ecs(r) == (24, 0), "a negative answer has scope 0")
    r = ask("nothing", DE)
    check(rc(r) == "NXDOMAIN" and ecs(r) == (24, 0), "so has NXDOMAIN")
    r = relayed(FR_RESOLVER, "secret", JP)
    check(rc(r) == "REFUSED" and ecs(r) is None, "a relayed resolver not in ecs_allow")
    vk("set", "config:ecs_allow", "%s/32,%s/32" % (ALLOWED, FR_RESOLVER))
    time.sleep(1.5)
    r = relayed(FR_RESOLVER, "secret", JP)
    check(rc(r) == "REFUSED" and ecs(r) == (24, 0),
          "what the resolver is refused, a subnet does not give it")


BAD = [("a set scope", struct.pack("!HBB", 1, 24, 8) + b"\xcb\x00\x71"),
       ("an unknown family", struct.pack("!HBB", 3, 24, 0) + b"\xcb\x00\x71"),
       ("bits beyond the prefix", struct.pack("!HBB", 1, 20, 0) + b"\xcb\x00\x71"),
       ("too long a prefix", struct.pack("!HBB", 1, 33, 0) + b"\xcb\x00\x71\x00\x00"),
       ("too many octets", struct.pack("!HBB", 1, 16, 0) + b"\xcb\x00\x71"),
       ("too few octets", struct.pack("!HBB", 1, 24, 0) + b"\xcb"),
       ("a cut header", b"\x00\x01")]


def malformed():
    for what, data in BAD:
        opts = [dns.edns.GenericOption(8, data)]
        q = query("www", opts)
        wire = q.to_wire()

        def send(source):
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.bind((source, 0))
                s.settimeout(3)
                s.sendto(wire, ("127.0.0.1", PORT))
                got = s.recv(4096)
                return got[3] & 15, struct.unpack("!H", got[6:8])[0]

        check(send(ALLOWED) == (1, 0), "FORMERR for %s" % what)
        check(send(OTHER)[0] == 0, "and no matter from another: %s" % what)
    two = [dns.edns.ECSOption(DE, 24), dns.edns.ECSOption(JP, 24)]
    check(rc(ask("www", options=two)) == "FORMERR", "FORMERR for the option twice")


def main():
    policy_test, binary = (os.path.abspath(a) for a in sys.argv[1:3])
    if vk("keys", "policy:*").strip():
        print("  SKIP  Valkey already holds policy:* keys; not touching them")
        return 0
    keys = list(RECORDS) + ["config:" + k for k in CONFIG]
    saved = {k: vk("get", k)[:-1] for k in keys if vk("exists", k).strip() == "1"}
    work = tempfile.TemporaryDirectory()
    os.chmod(work.name, 0o755)  # the daemons drop privileges
    country_db = os.path.join(work.name, "country.mmdb")
    asn_db = os.path.join(work.name, "asn.mmdb")
    p = None
    log = tempfile.NamedTemporaryFile("w+", delete=False)
    try:
        databases(country_db, asn_db)
        for k, v in RECORDS.items():
            vk("set", k, v)
        for k, v in CONFIG.items():
            vk("del", "config:" + k)
            if v is not None:
                vk("set", "config:" + k, v)
        vk("set", "config:policy_geo_country_db", country_db)
        env = dict(os.environ, LISTEN_PORT=str(PORT), ASAN_OPTIONS="detect_leaks=0")
        p = subprocess.Popen([binary], stdout=log, stderr=log, env=env)
        time.sleep(3)
        tool(policy_test, POLICY)
        time.sleep(1.2)
        answers()
        malformed()
        tool(policy_test, POLICY.replace("identify country=DE", "identify country=DE\n  view inside")
             .replace("identify net=203.0.113.0/24", "identify net=10.99.0.0/16")
             .replace("keep=192.0.2.0/24", "keep=192.0.2.0/24,10.9.9.9/32", 1))
        time.sleep(1.5)
        r = ask("www", DE)
        check(addrs(r) == ALL, "a subnet never moves a resolver into a view")
        vk("set", "config:ecs_allow", "%s/32,%s/32" % (ALLOWED, DE_RESOLVER))
        time.sleep(1.5)
        check(addrs(relayed(DE_RESOLVER, "www", JP)) == ["10.9.9.9"], "nor out of one")
        vk("set", "config:ecs_allow", "")
        time.sleep(1.5)
        r = ask("www", DE)
        check(addrs(r) == ALL and ecs(r) is None, "ecs_allow empty: the option is not read")
        check(rc(ask("www", options=[dns.edns.GenericOption(8, b"\x00\x09")])) == "NOERROR",
              "nor checked")
    finally:
        if p:
            alive = p.poll() is None
            if alive:
                p.terminate()
                p.wait(10)
            log.seek(0)
            out = log.read()
            check(alive and "Sanitizer:" not in out and "runtime error" not in out,
                  "dnsd stayed up, no sanitiser report")
            if test_policy_dnsd.failed:
                print("\n".join(out.splitlines()[-30:]))
        log.close()
        os.unlink(log.name)
        for k in vk("keys", "policy:*").split() + keys:
            vk("del", k)
        vk("del", "zidx:" + ZONE)
        for k in vk("keys", "dnssec:%s:*" % ZONE).split():
            vk("del", k)
        for k, v in saved.items():
            vk("set", k, data=v)
    return 1 if test_policy_dnsd.failed else 0


if __name__ == "__main__":
    sys.exit(main())
