#!/usr/bin/env python3
"""Response policy in resolverd, end to end (make check-policy-resolverd,
CLAUDE-policy.md Add 4).

  test_policy_resolverd.py RESOLVERD_BINARY POLICY_TEST_BINARY

Uses the running Valkey and a fake upstream that records what it is asked.
Clients are told apart by their source address on the loopback net or by a
PROXY v2 header. Refuses to run if Valkey already holds policy:* keys.
"""
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

import dns.exception
import dns.flags
import dns.message
import dns.query
import dns.rdatatype

from h2_probe import vk
from test_policy_dnsd import addrs, check, ede, rc, tool, wire_name
import test_policy_dnsd

PORT, UPSTREAM = 18663, 18665
GUEST, OTHER, PROVEN = "127.0.0.2", "127.0.0.3", "127.0.0.4"
KEYS = ["config:policy_enabled", "config:policy_default", "config:resolverd_policy_default",
        "config:policy_log"]
asked = []  # (name, type) of every query the upstream received

POLICY = """policy guests
  identify net=%(guest)s
  refuse name=refused.polr.test
  nxdomain name=gone.polr.test
  nxdomain name=law.polr.test reason=censored
  nodata name=quiet.polr.test
  drop name=drop.polr.test
  tcp name=big.polr.test
  refuse zone=bad.polr.test
  filter zone=polr.test remove=10.0.0.0/8 ttl=20
  allow
policy proven
  identify net=%(proven)s verified=yes
  refuse zone=polr.test
policy everyone
  identify any
  allow
""" % {"guest": GUEST, "proven": PROVEN}


def upstream():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", UPSTREAM))

    def run():
        while True:
            q, peer = s.recvfrom(4096)
            msg = dns.message.from_wire(q)
            qname = msg.question[0].name.to_text().rstrip(".").lower()
            qtype = msg.question[0].rdtype
            asked.append((qname, qtype))
            qsec = q[12:12 + len(msg.question[0].name.to_wire()) + 4]
            ans = []
            if qname == "alias.polr.test":
                target = wire_name("x.bad.polr.test")
                ans.append(b"\xc0\x0c" + struct.pack("!HHIH", 5, 1, 300, len(target)) + target)
            elif qtype == dns.rdatatype.A:
                ans = [b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 300, 4) + socket.inet_aton(ip)
                       for ip in ("10.1.1.1", "192.0.2.1")]
            s.sendto(q[:2] + struct.pack("!HHHHH", 0x8180, 1, len(ans), 0, 0) + qsec +
                     b"".join(ans), peer)

    threading.Thread(target=run, daemon=True).start()


def ask(src, name, rdtype="A", tcp=False, timeout=3):
    q = dns.message.make_query(name, rdtype, use_edns=0)
    fn = dns.query.tcp if tcp else dns.query.udp
    return fn(q, "127.0.0.1", port=PORT, source=src, timeout=timeout)


def proxied(client, name):
    q = dns.message.make_query(name, "A", use_edns=0)
    head = b"\r\n\r\n\0\r\nQUIT\n" + struct.pack("!BBH", 0x21, 0x12, 12)
    head += socket.inet_aton(client) + socket.inet_aton("127.0.0.1") + struct.pack("!HH", 4444, 0)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(3)
    s.sendto(head + q.to_wire(), ("127.0.0.1", PORT))
    return dns.message.from_wire(s.recv(4096))


def upstream_saw(name):
    return any(n == name for n, _ in asked)


def scenarios():
    both = ["10.1.1.1", "192.0.2.1"]
    for tcp in (False, True):
        how = "TCP" if tcp else "UDP"
        first, second = ("a.polr.test", "b.polr.test") if not tcp else ("c.polr.test",
                                                                        "d.polr.test")
        check(addrs(ask(OTHER, first, tcp=tcp)) == both
              and addrs(ask(GUEST, first, tcp=tcp)) == ["192.0.2.1"]
              and addrs(ask(OTHER, first, tcp=tcp)) == both,
              "%s: cached name, unfiltered client first" % how)
        check(addrs(ask(GUEST, second, tcp=tcp)) == ["192.0.2.1"]
              and addrs(ask(OTHER, second, tcp=tcp)) == both,
              "%s: cached name, filtered client first" % how)
    check(all(rr.ttl <= 20 for rr in ask(GUEST, "a.polr.test").answer), "ttl= caps the answer")

    for name, want, code in (("refused", "REFUSED", 18), ("gone", "NXDOMAIN", 15),
                             ("law", "NXDOMAIN", 16), ("quiet", "NOERROR", 15)):
        full = name + ".polr.test"
        r = ask(GUEST, full)
        check(rc(r) == want and ede(r) == [code] and not r.answer and not upstream_saw(full),
              "%s: %s, EDE %d, nothing sent upstream" % (name, want, code))
    try:
        ask(GUEST, "drop.polr.test", timeout=1)
        check(False, "drop: no reply")
    except dns.exception.Timeout:
        check(not upstream_saw("drop.polr.test"), "drop: no reply, nothing sent upstream")
    r = ask(GUEST, "big.polr.test")
    check(r.flags & dns.flags.TC and not upstream_saw("big.polr.test"), "tcp: truncated over UDP")
    check(addrs(ask(GUEST, "big.polr.test", tcp=True)) == both, "and answered over TCP")

    for attempt in ("resolved", "cached"):
        r = ask(GUEST, "alias.polr.test")
        check(rc(r) == "REFUSED" and not r.answer, "a CNAME to a blocked name is blocked, " + attempt)
    r = ask(OTHER, "alias.polr.test")
    check(rc(r) == "NOERROR" and r.answer and r.answer[0].rdtype == dns.rdatatype.CNAME,
          "another client is still given that CNAME")

    check(addrs(ask(GUEST, "v6.polr.test", "AAAA")) == ["64:ff9b::c000:201"],
          "DNS64 does not rebuild a filtered address")
    check(len(addrs(ask(OTHER, "v6.polr.test", "AAAA"))) == 2, "unfiltered DNS64 for others")

    check(addrs(ask(PROVEN, "e.polr.test")), "verified=yes does not match plain UDP")
    check(rc(ask(PROVEN, "e.polr.test", tcp=True)) == "REFUSED", "it matches TCP")
    check(rc(proxied(PROVEN, "e.polr.test")) == "REFUSED", "it matches a relayed query")


def main():
    binary, policy_test = (os.path.abspath(a) for a in sys.argv[1:3])
    if vk("keys", "policy:*").strip():
        print("  SKIP  Valkey already holds policy:* keys; not touching them")
        return 0
    saved = {k: vk("get", k)[:-1] for k in KEYS if vk("exists", k).strip() == "1"}
    log = tempfile.NamedTemporaryFile("w+", delete=False)
    daemon = None
    try:
        upstream()
        for k in KEYS:
            vk("del", k)
        for k in vk("keys", "*polr.test*").split():
            vk("del", k)
        vk("set", "config:policy_enabled", "1")
        vk("set", "config:resolverd_policy_default", "deny")
        env = dict(os.environ, LISTEN_PORT=str(PORT), ASAN_OPTIONS="detect_leaks=0",
                   DNS64_ENABLED="1", RESOLVERD_SECCOMP="enforce")
        daemon = subprocess.Popen([binary, "--upstream", "127.0.0.1:%d" % UPSTREAM, "--no-mdns",
                                   "--no-dnssec", "--allow", "127.0.0.0/8"],
                                  stdout=log, stderr=log, env=env)
        time.sleep(3)
        r = ask(OTHER, "start.polr.test")
        check(rc(r) == "SERVFAIL" and ede(r) == [14] and not upstream_saw("start.polr.test"),
              "deny and no policy: SERVFAIL, EDE 14")
        vk("del", "config:resolverd_policy_default")
        time.sleep(1.2)
        check(addrs(ask(OTHER, "start.polr.test")), "allow and no policy: answered")
        tool(policy_test, POLICY)
        time.sleep(1.2)
        scenarios()
        vk("set", "config:policy_enabled", "0")
        time.sleep(1.2)
        check(len(addrs(ask(GUEST, "a.polr.test"))) == 2
              and addrs(ask(GUEST, "refused.polr.test")),
              "disabled: nothing is filtered or refused")
    finally:
        out = ""
        if daemon:
            alive = daemon.poll() is None
            if alive:
                daemon.terminate()
                daemon.wait(10)
            with open(log.name) as f:
                out = f.read()
            check(alive and "ERROR: AddressSanitizer" not in out and "runtime error" not in out,
                  "resolverd stayed up, no sanitiser report")
            if test_policy_dnsd.failed:
                print("\n".join(out.splitlines()[-30:]))
        os.unlink(log.name)
        for k in vk("keys", "policy:*").split() + vk("keys", "*polr.test*").split() + KEYS:
            vk("del", k)
        for k, v in saved.items():
            vk("set", k, data=v)
    return 1 if test_policy_dnsd.failed else 0


if __name__ == "__main__":
    sys.exit(main())
