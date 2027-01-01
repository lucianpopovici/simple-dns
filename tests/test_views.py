#!/usr/bin/env python3
"""Split-horizon views in dnsd (CLAUDE-views.md Adds 1 and 2; make check-views).

  test_views.py DNSD POLICY_TEST        answers inside and outside
  test_views.py write DNSD POLICY_TEST APID   the records written by apid (Add 3)
  test_views.py replicate DNSD POLICY_TEST    views on a secondary (Add 4)
  test_views.py tsan DNSD POLICY_TEST   views come and go under load

Starts its own Valkey. A client at IN is in the view, one at OUT is not.
"""
import os
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request

import dns.edns
import dns.exception
import dns.flags
import dns.message
import dns.query
import dns.rcode
import dns.rdatatype
import dns.tsig
import dns.tsigkeyring
import dns.zone

import dnssec_keys as K
from dnssec_keys import A, METRICS, PORT, check, until
from dnssec_validate import bitmap_types, denial_record, dnskeys, validate_section

IN, OUT = "127.0.0.2", "127.0.0.3"
V = "inside._view." + A
T = dns.rdatatype
SERVER = PORT  # the one that ask() asks
POLICY = """policy staff
  identify net=%s
  view inside
  default allow
policy everyone
  identify any
  allow
""" % IN
PUBLIC = {
    "A:www": "192.0.2.1", "AAAA:www": "2001:db8::1", "A:pub": "192.0.2.2", "A:*.w": "192.0.2.3",
    "A:*.v": "192.0.2.4", "A:exact.v": "192.0.2.5", "NS:sub": "ns.sub." + A, "A:ns.sub": "192.0.2.6",
    "NS:gone": "ns.gone." + A, "CNAME:alias": "www." + A, "TXT:": "public", "MX:": "10:mx." + A,
    "CNAME:out": "pub." + A, "A:cut": "192.0.2.7",
    "A:host.near.wc": "192.0.2.8",
}
VIEW = {
    "A:www": "10.0.0.1", "A:only": "10.0.0.2", "A:deep.under.ent": "10.0.0.3", "A:*.v": "10.0.0.4",
    "A:gone": "10.0.0.5", "CNAME:in": "www." + A, "TXT:": "private", "A:out": "10.0.0.6",
    "NS:cut": "ns.cut." + A, "A:ns.cut": "10.0.0.7", "NS:": "ns.evil." + A,
    "A:*.wc": "10.0.0.8",
}


def key(zone, k):
    t, owner = k.split(":")
    return "zone:%s:%s:%s" % (zone, t, owner + "." + A if owner else A)


def ask(src, name, rdtype="A", do=True, tcp=False, co=False, options=None, timeout=4):
    q = dns.message.make_query(name, rdtype, want_dnssec=do, use_edns=0, options=options or [])
    q.flags &= ~dns.flags.RD
    if co:
        q.ednsflags |= 0x4000
    fn = dns.query.tcp if tcp else dns.query.udp
    r = fn(q, "127.0.0.1", port=SERVER, source=src, timeout=timeout)
    return ask(src, name, rdtype, do, True, co, options, timeout) if r.flags & dns.flags.TC else r


def data(r, section=None):
    """What the answer holds, without signatures."""
    return sorted(i.to_text() for rr in (r.answer if section is None else section)
                  if rr.rdtype != T.RRSIG for i in rr)


def got(src, name, rdtype="A", **kw):
    return data(ask(src, name, rdtype, **kw))


def rc(r):
    return dns.rcode.to_text(r.rcode())


def n(label):
    return label + "." + A


class Setup:
    def __init__(self, exe, tool, view=True, **config):
        self.v = K.Valkey()
        K.running.append(self.v.proc)
        self.tool = tool
        self.v.setup(policy_enabled=1, axfr_allow="127.0.0.0/8", **config)
        for k, x in PUBLIC.items():
            self.v("SET", key(A, k), "300|" + x)
        if view:
            self.add_view()
        self.policy(POLICY)
        self.d = K.Dnsd(exe, os.path.join(self.v.dir, "dnsd.log"))

    def add_view(self, zone=V):
        for k, x in VIEW.items():
            self.v("SET", key(zone, k), "300|" + x)
        self.v("SET", "zone_table:" + zone,
               "ns1.%s|hostmaster.%s|7|3600|900|604800|300||" % (A, A))

    def policy(self, text):
        env = dict(os.environ, DNS_VALKEY_HOST="127.0.0.1", DNS_VALKEY_PORT=str(K.VPORT))
        p = subprocess.run([self.tool, "put", "-"], input=text, capture_output=True, text=True, env=env)
        ver = p.stdout.split("stored version ")[-1].split()[0]
        a = subprocess.run([self.tool, "activate", ver], capture_output=True, text=True, env=env)
        return p.stdout + p.stderr + a.stdout + a.stderr

    def stop(self):
        ok = self.d.alive()
        self.d.stop()
        self.v.proc.kill()
        self.v.proc.wait()
        return ok


def answers(s):
    print("  -- names")
    check(got(IN, n("www")) == ["10.0.0.1"] and got(OUT, n("www")) == ["192.0.2.1"],
          "one name, two answers")
    check(got(IN, n("www"), tcp=True) == ["10.0.0.1"], "the same over TCP")
    check(got(IN, n("www"), "AAAA") == [] and got(OUT, n("www"), "AAAA") == ["2001:db8::1"],
          "a name in the view has none of its public types")
    check(got(IN, n("www"), "ANY") and "192.0.2.1" not in str(ask(IN, n("www"), "ANY", tcp=True)),
          "nor with ANY")
    check(got(IN, n("only")) == ["10.0.0.2"] and rc(ask(OUT, n("only"), do=False)) == "NXDOMAIN",
          "a name only in the view does not exist outside")
    check(got(IN, n("pub")) == got(OUT, n("pub")) == ["192.0.2.2"], "a name only in public, for both")
    r = ask(IN, n("under.ent"), do=False)
    check(rc(r) == "NOERROR" and not r.answer and rc(ask(OUT, n("under.ent"), do=False)) == "NXDOMAIN",
          "an empty name above a view-only one: NODATA inside, NXDOMAIN outside")
    check(rc(ask(IN, n("none"), do=False)) == rc(ask(OUT, n("none"), do=False)) == "NXDOMAIN",
          "a name in neither")
    check(rc(ask(IN, "www." + V, do=False)) == rc(ask(IN, V, "SOA", do=False)) == "NXDOMAIN",
          "the view cannot be asked for by its name")

    print("  -- CNAME, wildcards, delegations")
    check(got(IN, n("alias")) == ["10.0.0.1", "www.%s." % A] and
          got(OUT, n("alias")) == ["192.0.2.1", "www.%s." % A], "a public CNAME leads to the view's address")
    check(got(IN, n("in")) == ["10.0.0.1", "www.%s." % A], "a CNAME in the view")
    check(got(IN, n("out")) == ["10.0.0.6"] and got(OUT, n("out")) == ["192.0.2.2", "pub.%s." % A],
          "an address in the view in place of a public CNAME")
    check(got(IN, n("x.w")) == ["192.0.2.3"], "a public wildcard, for both")
    check(got(IN, n("x.v")) == ["10.0.0.4"] and got(OUT, n("x.v")) == ["192.0.2.4"],
          "a wildcard in the view comes before a public one")
    check(got(IN, n("exact.v")) == ["192.0.2.5"], "but after an exact public name")
    check(got(IN, n("q.wc")) == ["10.0.0.8"] and rc(ask(OUT, n("q.wc"), do=False)) == "NXDOMAIN",
          "a view's wildcard is for its own clients")
    check(rc(ask(IN, n("q.near.wc"), do=False)) == "NXDOMAIN",
          "and stops at a closer name in the public zone")
    r = ask(IN, n("a.sub"))
    check(not r.answer and "192.0.2.6" in data(r, r.additional), "a public delegation, for both")
    check(got(IN, n("gone")) == ["10.0.0.5"], "a delegated name that the view replaces")
    check(rc(ask(IN, n("x.gone"), do=False)) == "NXDOMAIN" and
          data(ask(OUT, n("x.gone")), ask(OUT, n("x.gone")).authority), "and what is below it")
    r = ask(IN, n("x.cut"))
    check("ns.cut.%s." % A in data(r, r.authority) and "10.0.0.7" in data(r, r.additional),
          "a delegation in the view, with its glue")
    check(got(OUT, n("cut")) == ["192.0.2.7"], "that is none outside")

    print("  -- apex")
    check(got(IN, A, "TXT") == ['"private"'] and got(OUT, A, "TXT") == ['"public"'],
          "a type that the view has")
    check(got(IN, A, "MX") == got(OUT, A, "MX") != [], "a type that it does not have")
    for t in ("SOA", "NS", "DNSKEY", "CDS"):
        check(got(IN, A, t) == got(OUT, A, t) != [], "%s is the public one" % t)


def proofs(s):
    for mode in ("nsec3", "nsec"):
        print("  -- validator, " + mode)
        s.v("SET", "config:dnssec_nsec_mode", mode)
        time.sleep(1.5)
        keys, _ = dnskeys("127.0.0.1", SERVER, A + ".")

        def valid(r):
            return (validate_section(r.answer, A + ".", keys, "answer") +
                    validate_section(r.authority, A + ".", keys, "authority"))

        def types(src, name, rdtype):
            r = ask(src, name, rdtype)
            valid(r)
            _, rd = denial_record(r, A + ".", name, mode)
            return {T.to_text(t) for t in bitmap_types(rd)} - {"RRSIG", "NSEC"}

        for src in (IN, OUT):
            for name, t in (("www", "A"), ("alias", "A"), ("x.v", "A"), ("x.w", "A")):
                check(valid(ask(src, n(name), t)) >= 1, "%s from %s" % (name, src))
        check(types(IN, n("www"), "TXT") == {"A"} and types(OUT, n("www"), "TXT") == {"A", "AAAA"},
              "NODATA lists the types that this client can get")
        a, b = types(IN, A, "SRV"), types(OUT, A, "SRV")
        check(a == b and {"SOA", "NS", "MX", "TXT"} <= a, "and at the apex")
        for src, name in ((OUT, "only"), (OUT, "under.ent"), (OUT, "x.under.ent"), (IN, "none")):
            r = ask(src, n(name), co=True)
            check(rc(r) == "NXDOMAIN" and valid(r) >= 2 and denial_record(r, A + ".", n(name), mode),
                  "denial of %s from %s names nothing else" % (name, src))
        r = ask(IN, n("under.ent"), co=True)
        check(rc(r) == "NOERROR" and valid(r) >= 2, "the empty name inside")


def hidden(s):
    print("  -- nothing of the view outside")
    z = dns.zone.from_xfr(dns.query.xfr("127.0.0.1", A, port=PORT, source=OUT, lifetime=10))
    check("10.0.0" not in z.to_text() and "only" not in z.to_text(), "the zone's transfer")
    for src in (IN, OUT):
        try:
            msgs = list(dns.query.xfr("127.0.0.1", V, port=PORT, source=src, lifetime=10))
            check(False, "a transfer of the view from %s" % src, msgs[0])
        except (dns.exception.DNSException, OSError, EOFError):
            check(True, "a transfer of the view from %s is refused" % src)
    seen = "".join(ask(IN, n(x), t, options=[dns.edns.GenericOption(3, b"")]).to_text()
                   for x, t in (("www", "A"), ("www", "TXT"), ("none", "A"), ("x.cut", "A")))
    check("_view" not in seen and "inside" not in seen, "its name is in no answer")
    with urllib.request.urlopen("http://127.0.0.1:%d/metrics" % METRICS, timeout=5) as f:
        m = [x for x in f.read().decode().splitlines() if x.startswith("dns_view_answers_total")]
    check(len(m) == 1 and m[0].startswith('dns_view_answers_total{view="inside",zone="%s"} ' % A)
          and int(m[0].split()[-1]) > 5, "metric", m)
    check(not s.v("KEYS", "dnssec:%s:*" % V) and s.v("GET", "zone_table:" + V).split("|")[2] == "7",
          "no keys are made for it, and its serial is left alone")


def live(s):
    print("  -- changes while running")

    def becomes(src, name, want, what, t="A"):
        ok = until(lambda: got(src, n(name), t) == want, 5)
        check(ok, what, got(src, n(name), t))

    s.v("SET", key(V, "A:pub"), "300|10.0.0.9")
    becomes(IN, "pub", ["10.0.0.9"], "a name put into the view")
    check(got(OUT, n("pub")) == ["192.0.2.2"], "is as before outside")
    s.v("DEL", key(V, "A:pub"))
    becomes(IN, "pub", ["192.0.2.2"], "and taken out of it")
    s.v("SET", key(V, "TXT:www"), '300|x')
    becomes(IN, "www", ['"x"'], "a type added to a name in it", "TXT")
    s.policy(POLICY.replace(IN, OUT))
    becomes(OUT, "www", ["10.0.0.1"], "another client moved into it")
    becomes(IN, "www", ["192.0.2.1"], "and this one out")
    out = s.policy(POLICY.replace("view inside", "view lab"))
    check("no zone has a view lab" in out, "policy-test warns about a view that no zone has", out)
    becomes(OUT, "www", ["192.0.2.1"], "whose clients get the public answers")
    s.v("DEL", "config:policy_enabled")
    becomes(IN, "www", ["192.0.2.1"], "policy off: public")
    s.v("SET", "config:policy_enabled", 1)
    out = s.policy(POLICY)
    check("forged source address" in out, "and about a view given by address alone", out)
    becomes(IN, "www", ["10.0.0.1"], "back in the view")
    s.v("DEL", "zone_table:" + V)
    becomes(IN, "www", ["192.0.2.1"], "the view removed: public")
    s.add_view()
    becomes(IN, "www", ["10.0.0.1"], "and made again")
    s.add_view("inside._view.nowhere.test")
    check(until(lambda: "nowhere.test is a view of a zone that is not served" in s.d.text(), 5),
          "a view of a zone that is not served is logged")


def without_valkey(s, stale):
    print("  -- without Valkey, serve-stale " + ("on" if stale else "off"))
    # www, pub: asked from both sides; alias, x.v: from outside only
    for name in ("www", "pub"):
        ask(IN, n(name)), ask(OUT, n(name))
    for name in ("only", "gone"):
        ask(IN, n(name))
    for name in ("x.v", "alias", "cut", "out"):
        ask(OUT, n(name))
    time.sleep(0.5)
    s.v.proc.kill()
    s.v.proc.wait()
    time.sleep(0.5)
    bad, lines = [], []
    for name in ("www", "pub", "only", "gone", "x.v", "alias", "cut", "out", "never"):
        r = ask(IN, n(name), timeout=15)
        d = data(r)
        lines.append("%s=%s" % (name, d or rc(r)))
        if name != "pub" and ("192.0.2." in str(d) or rc(r) != "SERVFAIL" and not d):
            bad.append(lines[-1])
    check(not bad, "never the public answer, nor a denial, inside", lines)
    if stale:
        check("www=['10.0.0.1']" in lines, "what the view held last", lines)
    print("        " + " ".join(lines))


SECRET, KEYNAME = "c2VjcmV0LWZvci10aGUtdGVzdC1vZi12aWV3cw==", "xfr-key"
PORT2, METRICS2 = PORT + 20, METRICS + 20


class Secondary(Setup):
    """A dnsd that has the view in its zone_table and nothing else of it."""

    def __init__(self, exe, tool, primary, **config):
        main_port, K.VPORT = K.VPORT, K.VPORT + 1
        try:
            self.vport, self.tool = K.VPORT, tool
            self.v = v = K.Valkey()
            K.running.append(v.proc)
            v.setup(**dict(dict(policy_enabled=1, zone_role="secondary", primary_host="127.0.0.1",
                                primary_port=PORT, primary_tls=0, soa_refresh=3600, soa_retry=1,
                                metrics_port=METRICS2, dot_port=K.DOT + 20, tsig_key_name=KEYNAME,
                                tsig_secret_b64=SECRET), **config))
            for k in v("KEYS", "zone:*"):
                v("DEL", k)
            for k in primary.v("KEYS", "dnssec:%s:*" % A):  # dns-secret copy
                v("SET", k, primary.v("GET", k))
            self.policy(POLICY)
            self.d = K.Dnsd(exe, os.path.join(v.dir, "dnsd.log"), port=PORT2, metrics=METRICS2)
        finally:
            K.VPORT = main_port

    def policy(self, text):
        main_port, K.VPORT = K.VPORT, self.vport
        try:
            return super().policy(text)
        finally:
            K.VPORT = main_port

    def list_view(self):
        self.v("SET", "zone_table:" + V, "a|b|1|3600|1|604800|300||")


def ready(port):
    with urllib.request.urlopen("http://127.0.0.1:%d/metrics" % port, timeout=5) as f:
        m = [x for x in f.read().decode().splitlines() if x.startswith("dns_view_ready")]
    return m[0].split()[-1] if m else None


def transfer(zone, src="127.0.0.1", signed=True):
    """The records, or the bytes of the refusal without its ID."""
    q = dns.message.make_query(zone, "AXFR")
    if signed:
        q.use_tsig(dns.tsigkeyring.from_text({KEYNAME: SECRET}), KEYNAME, algorithm=dns.tsig.HMAC_SHA256)
    out, soas = [], 0
    with socket.create_connection(("127.0.0.1", PORT), 5, (src, 0)) as s:
        f = s.makefile("rb")
        w = q.to_wire()
        s.sendall(len(w).to_bytes(2, "big") + w)
        while soas < 2:
            w = f.read(int.from_bytes(f.read(2), "big"))
            if w[3] & 15:
                return w[2:4], w[4:12]
            for rr in dns.message.from_wire(w, ignore_trailing=True, keyring=False).answer:
                soas += rr.rdtype == T.SOA
                out.append((rr.name.to_text(), T.to_text(rr.rdtype)))
    return out


def replicate(exe, tool):
    global SERVER
    s = Setup(exe, tool, tsig_key_name=KEYNAME, tsig_secret_b64=SECRET, notify_targets="127.0.0.1:%d" % PORT2)
    s2 = None

    def lists(allow, notify=""):
        s.v("SET", "zone_table:" + V, "a|b|7|3600|900|604800|300|%s|%s" % (allow, notify))
        time.sleep(1)
    try:
        print("  -- who may transfer a view")
        nowhere = "none._view." + A
        refused = transfer(nowhere)
        check(transfer(V) == refused, "no list: refused, also to addresses in config:axfr_allow", refused)
        lists("127.0.0.1", "127.0.0.1:%d" % PORT2)
        check(transfer(V, "127.0.0.9") == refused, "an address not in it: like a view that does not exist")
        check(transfer(V, signed=False) == transfer(nowhere, signed=False), "unsigned: the same")
        got_ = transfer(V)
        check(("www.%s." % A, "A") in got_ and ("deep.under.ent.%s." % A, "A") in got_ and
              not [x for x in got_ if x[1] == "DNSKEY"], "in it and signed: its records, with their names", got_)
        check(("only.%s." % A, "A") not in transfer(A), "the zone's transfer has nothing of it")
        check(ready(METRICS) == "1", "ready on the primary")

        print("  -- on a secondary")
        s.v("SET", "zone:%s:A:www.evil.test" % V, "300|10.6.6.6")
        s2 = Secondary(exe, tool, s)
        SERVER = PORT2
        check(until(lambda: got(OUT, n("www")) == ["192.0.2.1"], 20), "the zone is loaded")
        check(ready(METRICS2) is None, "not ready without the view")
        s.d.proc.send_signal(signal.SIGSTOP)
        s2.list_view()
        seen = set()
        until(lambda: seen.add((rc(ask(IN, n("www"), timeout=9)))) or "SERVFAIL" in seen, 5)
        check("SERVFAIL" in seen and ready(METRICS2) == "0", "listed but not loaded: SERVFAIL, and not ready")
        s.d.proc.send_signal(signal.SIGCONT)
        check(until(lambda: got(IN, n("www")) == ["10.0.0.1"], 25), "loaded")
        check(ready(METRICS2) == "1", "ready")
        check(not s2.v("KEYS", "zone:*evil*") and "outside the zone" in s2.d.text(),
              "a name outside the zone is ignored, and logged")
        answers(s2)
        proofs(s2)

        print("  -- changes")

        def change(what, src, name, want, t="A"):
            s.v("INCR", "config:zone:%s:serial" % V)
            check(until(lambda: got(src, n(name), t) == want, 8), what, got(src, n(name), t))
        s.v("SET", key(V, "A:new"), "300|10.0.0.20")
        change("a new record arrives by NOTIFY", IN, "new", ["10.0.0.20"])
        check(got(OUT, n("new")) == [], "and not outside")
        s.v("DEL", key(V, "A:www"))
        change("a name taken out: the public one", IN, "www", ["192.0.2.1"])
        s.v("SET", key(V, "A:www"), "300|10.0.0.1")
        change("and back", IN, "www", ["10.0.0.1"])
        s2.policy("policy everyone\n identify any\n allow\n")
        check(until(lambda: ready(METRICS2) == "0", 5), "not ready without a policy that gives it")
        s2.policy(POLICY)
        check(until(lambda: ready(METRICS2) == "1", 5), "ready again")
        s2.v("DEL", "zone_table:" + V)
        check(until(lambda: ready(METRICS2) == "0", 5), "not ready when removed")
        s.v("SET", key(V, "A:new"), "300|10.0.0.21")
        s.v("INCR", "config:zone:%s:serial" % V)
        time.sleep(1.5)
        s2.list_view()
        check(until(lambda: got(IN, n("new")) == ["10.0.0.21"], 10), "listed again: transferred again")
        lists("127.0.0.9")
        s2.v("SET", "zone_table:" + V, "a|b|1|1|1|604800|300||")
        time.sleep(3)
        check(got(IN, n("www")) == ["10.0.0.1"], "a refused transfer leaves the copy")
        without_valkey(s2, True)
        s2.stop()

        s.v("SET", "config:tsig_secret_b64", "")
        time.sleep(1.5)
        lists("127.0.0.1")
        check(transfer(V, signed=False) == transfer(nowhere, signed=False) != [] and
              ("www.%s." % A, "A") in transfer(A, signed=False), "without a TSIG key, no view is given out")
        s2 = Secondary(exe, tool, s, tsig_secret_b64="")
        s2.list_view()
        check(until(lambda: "only transferred with a TSIG key" in s2.d.text(), 10) and
              rc(ask(IN, n("www"))) == "SERVFAIL", "nor asked for")
    finally:
        SERVER = PORT
        if s2:
            check(s2.stop(), "the secondary still runs")
        check(s.stop(), "the primary still runs")


def main(exe, tool):
    for stale in (1, 0):
        s = Setup(exe, tool, stale_cache_size=4096 if stale else 0)
        try:
            if stale:
                answers(s)
                proofs(s)
                hidden(s)
                live(s)
            without_valkey(s, stale)
        finally:
            check(s.stop(), "dnsd still runs")
    s = Setup(exe, tool, view=False)
    try:
        print("  -- no view of the zone")
        check(got(IN, n("www")) == ["192.0.2.1"], "public")

        def requests():
            line = next(x for x in s.v("INFO", "commandstats").splitlines() if x.startswith("cmdstat_exists"))
            return int(line.split("calls=")[1].split(",")[0])

        cost = []
        for src in (IN, OUT):
            ask(src, n("none")), time.sleep(0.2)
            before = requests()
            ask(src, n("nope%s" % src[-1])), time.sleep(0.2)
            cost.append(requests() - before)
        check(cost[0] == cost[1], "costs no extra request to Valkey", cost)
    finally:
        s.stop()


def writing(exe, tool, api):
    from h2_probe import H2, make_certs, tls_ctx
    from test_write_failure import HTTP, HTTPS, port_open, start
    tmp = tempfile.mkdtemp(prefix="views-")
    os.chmod(tmp, 0o755)
    make_certs(tmp, san="DNS:localhost,IP:127.0.0.1")
    with open(tmp + "/srv.pem") as f, open(tmp + "/srv.key") as g, open(tmp + "/ca.pem") as h:
        cert, ca = f.read() + g.read(), h.read()
    child = "child." + A
    s = Setup(exe, tool, view=False, http_port=HTTP, https_port=HTTPS, http1_port=0, mtls_ca_pem=ca,
              ddns_secret="s3cret")
    v = s.v
    try:
        v("SET", "cert:current", cert)
        v("SET", "zone_table:" + child, "ns1.%s|hostmaster.%s|1|3600|900|604800|300||" % (A, A))
        start(api, [], os.path.join(tmp, "apid.log"))
        until(lambda: port_open(HTTPS), 20)

        def req(method, path, body=""):
            c = H2(HTTPS, tls_ctx(tmp, client=True))
            r = c.request(method, path, **(dict(body=body.encode(), ctype="text/plain") if body else {}))
            c.close()
            return r["status"]

        def records():
            return {k: v("GET", k) for k in v("KEYS", "zone:*") + v("KEYS", "ddns:*") + v("KEYS", "zone_table:*")}

        def refused(status, method, path, body, what):
            before = records()
            st = req(method, path, body)
            check(st == status and records() == before, "%s: %d, and nothing is stored" % (what, status), st)

        print("  -- written by apid")
        rec = "name=%s&type=A&value=10.0.0.1" % n("www")
        refused(404, "POST", "/zone", rec + "&view=inside", "a record for a view that does not exist")
        refused(404, "POST", "/zone/add", "name=nowhere.test&view=inside", "a view of an unknown zone")
        refused(400, "POST", "/zone/add", "name=" + V, "a view under its stored name")
        check(req("POST", "/zone/add", "name=%s&view=inside" % A) == 201, "the view is made")
        check(v("GET", "zone_table:" + V).split("|")[7:] == ["", ""], "without transfers or NOTIFY")
        refused(409, "POST", "/zone/add", "name=%s&view=inside" % A, "again")
        refused(400, "POST", "/zone/add", "name=%s&view=inside&axfr_allow=a%%7Cb" % A, "a bad list")
        check(req("POST", "/zone/add", "name=%s&view=inside&axfr_allow=192.0.2.9,2001:db8::/48&notify=192.0.2.9:53"
                  % A) == 200 and
              v("GET", "zone_table:" + V).split("|")[2:] == ["1", "3600", "900", "604800", "300",
                                                             "192.0.2.9,2001:db8::/48", "192.0.2.9:53"],
              "who may transfer it can be set")
        check(req("POST", "/zone/add", "name=%s&view=inside&axfr_allow=" % A) == 200 and
              v("GET", "zone_table:" + V).split("|")[7:] == ["", "192.0.2.9:53"], "and emptied, by itself")
        check(req("POST", "/zone/add", "name=%s&view=inside&notify=" % A) == 200, "so can NOTIFY")
        serial = int(v("GET", "config:zone_serial") or 0)
        check(req("POST", "/zone", rec + "&view=inside") == 201, "a record")
        check(req("POST", "/zone?view=inside", rec.replace("www", "q")) == 201, "with view= in the query")
        check(until(lambda: got(IN, n("www")) == ["10.0.0.1"], 5) and got(OUT, n("www")) == ["192.0.2.1"],
              "is what the clients in the view get, and only they")
        check(got(OUT, n("q")) == [] and got(IN, n("q")) == ["10.0.0.1"], "so is the other")
        check(int(v("GET", "config:zone_serial") or 0) == serial and v("GET", "config:zone:%s:serial" % V),
              "it steps the serial of the view, not the zone's")
        for view, what in (("", "an empty view"), ("Inside", "a bad name"), ("a.b", "a dot"),
                           ("x" * 33, "a long name")):
            refused(400, "POST", "/zone", rec.replace("10.0.0.1", "10.0.0.8") + "&view=" + view, what)
        refused(400, "POST", "/zone?view=lab", rec + "&view=inside", "two different views")
        refused(400, "POST", "/zone", "name=www.other.test&type=A&value=10.0.0.8&view=inside",
                "a name outside the zone")
        refused(404, "POST", "/zone", "name=www.%s&type=A&value=10.0.0.8&view=inside" % child,
                "a name in a child zone, which has no such view")
        for t in ("SOA", "NS", "DS", "CNAME", "DNSKEY", "CDS", "ZONEMD"):
            refused(400, "POST", "/zone", "name=%s&type=%s&value=x&view=inside" % (A, t), t + " at the apex")
        check(req("POST", "/zone", "name=%s&type=TXT&value=private&view=inside" % A) == 201 and
              until(lambda: got(IN, A, "TXT") == ['"private"'], 5) and got(OUT, A, "TXT") == ['"public"'],
              "TXT there works")
        refused(400, "GET", "/update?hostname=u.%s&ip=10.0.0.9&view=inside" % A, "", "a dynamic record")
        refused(400, "GET", "/delete?hostname=u.%s&view=inside" % A, "", "or its removal")
        refused(400, "POST", "/enum/provision", "number=123&service=x&view=inside", "other calls")
        check(req("POST", "/zone", "name=x.%s&type=A&value=192.0.2.77" % V) == 201 and
              v("GET", "zone:%s:A:x.%s" % (A, V)), "without view=, a name that looks like one is public")
        v("DEL", "zone:%s:A:x.%s" % (A, V))

        v("SET", key(V, "NAPTR:www"), "300|x")
        check(req("DELETE", "/zone?name=%s&view=inside" % n("www")) == 200 and not
              [k for k in v("KEYS", "zone:%s:*" % V) if k.endswith(":" + n("www"))],
              "a name taken out of the view, with every type")
        check(until(lambda: got(IN, n("www")) == ["192.0.2.1"], 5) and
              v("GET", key(A, "A:www")), "gives its clients the public one, which is still there")
        refused(409, "POST", "/zone/del", "name=" + A, "deleting a zone that has a view")
        check(req("POST", "/zone/del", "name=%s&view=inside" % A) == 200 and
              until(lambda: got(IN, n("q")) == [], 5), "the view is deleted")
        refused(404, "POST", "/zone/del", "name=%s&view=inside" % A, "again")
        for i in range(63 - len(v("KEYS", "zone_table:*"))):
            v("SET", "zone_table:z%d.test" % i, "a|b|1|3600|900|604800|300||")
        refused(409, "POST", "/zone/add", "name=%s&view=inside" % A, "a view that dnsd has no room for")
    finally:
        check(s.stop(), "dnsd still runs")


def tsan(exe, tool):
    s = Setup(exe, tool)
    stop, wrong = threading.Event(), []

    def load(src, bad):
        names = ("www", "only", "x.v", "alias", "under.ent", "x.cut", "")
        i = 0
        while not stop.is_set():
            i += 1
            try:
                r = ask(src, (names[i % 7] + "." + A).lstrip("."), ("A", "TXT")[i % 2], timeout=5)
                if bad in str(data(r)):
                    wrong.append(r)
            except dns.exception.Timeout:
                pass

    ts = [threading.Thread(target=load, args=a) for a in ((IN, "none"), (OUT, "10.0.0.")) for _ in range(3)]
    [t.start() for t in ts]
    end = time.time() + 25
    while time.time() < end:
        s.v("DEL", "zone_table:" + V)
        time.sleep(0.4)
        s.add_view()
        s.policy(POLICY.replace("inside", "lab"))
        time.sleep(0.4)
        s.policy(POLICY)
    stop.set()
    [t.join() for t in ts]
    check(not wrong, "nothing of the view outside while it comes and goes", wrong[:1])
    check(s.stop(), "dnsd still runs")
    check("ThreadSanitizer" not in s.d.text(), "no data race", s.d.text()[-3000:])


if __name__ == "__main__":
    try:
        if sys.argv[1] == "tsan":
            tsan(sys.argv[2], sys.argv[3])
        elif sys.argv[1] == "replicate":
            replicate(sys.argv[2], sys.argv[3])
        elif sys.argv[1] == "write":
            writing(*sys.argv[2:5])
        else:
            main(sys.argv[1], sys.argv[2])
    finally:
        for p in K.running:
            if p.poll() is None:
                p.kill()
    sys.exit(1 if K.fails else 0)
