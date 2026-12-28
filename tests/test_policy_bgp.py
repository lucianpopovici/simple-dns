#!/usr/bin/env python3
"""ASN from BGP routing data: sources, conditions and switching
(make check-policy-geo, CLAUDE-policy.md Add 8).

  test_policy_bgp.py RESOLVERD POLICY_TEST

Uses the running Valkey and database files it writes itself. Refuses to run if
Valkey already holds policy:* keys; restores what it changes.
"""
import itertools
import os
import shutil
import subprocess
import sys
import tempfile
import time

import mmdb_make
import test_policy_dnsd
import test_policy_resolverd as rd
from h2_probe import vk
from mmdb_make import U32
from test_policy_dnsd import check, rc, tool

KEYS = ["config:policy_enabled", "config:policy_default", "config:resolverd_policy_default",
        "config:dnsd_policy_default", "config:policy_log", "config:policy_geo_country_db",
        "config:policy_geo_asn_db", "config:policy_bgp_dir", "config:policy_asn_priority",
        "config:policy_bgp_live_max_age", "config:policy_bgp_online_max_age",
        "config:policy_bgp_offline_max_age"]
YEAR = 365 * 86400


def route(origins, upstreams=(), plen=16):
    """A record as tools/bgp-asn-build writes it: origins are (asn, rpki)."""
    out = {"prefix_len": U32(plen)}
    if origins:
        out["autonomous_system_number"] = U32(origins[0][0])
        out["origins"] = [dict({"asn": U32(a), "peers": U32(1)}, **({"rpki": s} if s else {}))
                          for a, s in origins]
    if upstreams:
        out["upstreams"] = [U32(u) for u in upstreams]
    return out


def source(directory, name, age=60):
    entries = {
        "live": [("185.0.0.0/16", route([(3257, "valid")])),
                 ("185.0.7.0/24", route([(666, "invalid")], plen=24)),
                 ("31.0.0.0/8", route([(3257, "valid"), (8966, "invalid")], [1299, 174], 8)),
                 ("44.0.0.0/8", route([(8966, "not-found")], plen=8)),
                 ("41.0.0.0/8", route([], plen=8)),  # a marked prefix
                 ("2a00:1000::/32", route([(4200000001, None)], plen=32)),
                 ("2a00:1000:1::/48", route([(8966, None)], plen=48))],
        "online": [("185.0.0.0/16", route([(1111, "valid")])),
                   ("62.0.0.0/8", route([(2222, None)], plen=8))],
        "offline": [("185.0.0.0/16", route([(3333, None)]))],
    }[name]
    mmdb_make.write(os.path.join(directory, name + ".mmdb"), entries, "BGP-ASN",
                    int(time.time()) - age)


def supplied(path):
    mmdb_make.write(path, [(p, {"autonomous_system_number": U32(a)}) for p, a in
                           (("185.0.0.0/16", 4444), ("77.0.0.0/8", 5555),
                            ("41.0.0.0/8", 5555))], "Test-ASN")


class Eval:
    def __init__(self, policy_test, directory, asn_db):
        self.tool, self.dir, self.db = policy_test, directory, asn_db

    def __call__(self, condition, client, priority="live", extra="", *args):
        """True if `identify <condition>` picks the client, and the output."""
        text = "policy p\n  %s\n  identify %s\n  refuse\npolicy other\n  identify any\n  allow\n" % (
            extra, condition)
        p = subprocess.run([self.tool, "eval", "-f", "-", "--client", client, "--bgp-dir",
                            self.dir, "--asn-db", self.db, "--asn-priority", priority,
                            *args, "x.bgp.test", "A"], input=text, capture_output=True, text=True)
        if p.returncode != 0:
            check(False, "eval %s %s: %s" % (condition, client, p.stderr.strip()))
        return "policy p (" in p.stdout, p.stdout + p.stderr


def expect(ev, want, what, *args, **kw):
    got, out = ev(*args, **kw)
    check(got == want, what)
    if got != want:
        print("        " + out.replace("\n", "\n        "))


def conditions(ev):
    for want, condition, client, what in (
            (True, "asn=666", "185.0.7.1", "a /24 inside a /16 has its own origin"),
            (True, "asn=3257", "185.0.8.1", "and the /16's elsewhere"),
            (True, "asn=8966", "2a00:1000:1::1", "a /48 inside a /32"),
            (True, "asn=4200000001", "2a00:1000:2::1", "a 32-bit ASN"),
            (True, "asn=8966", "31.1.1.1", "asn= matches the second origin"),
            (True, "asn=8966,100 rpki=invalid", "31.1.1.1", "the same origin: invalid"),
            (False, "asn=8966 rpki=valid", "31.1.1.1", "not the other origin's state"),
            (True, "asn=3257 rpki=valid", "31.1.1.1", "the valid origin"),
            (True, "rpki=valid", "185.0.8.1", "rpki=valid"),
            (True, "rpki=invalid", "185.0.7.1", "rpki=invalid"),
            (False, "rpki=valid", "185.0.7.1", "invalid is not valid"),
            (True, "rpki=not-found", "44.1.1.1", "rpki=not-found"),
            (True, "rpki=unknown", "2a00:1000:2::1", "no state is unknown"),
            (False, "rpki=not-found", "2a00:1000:2::1", "and not not-found"),
            (True, "rpki=unknown asn=unknown", "9.9.9.9", "an unlisted address"),
            (True, "rpki=valid,not-found", "44.1.1.1", "a list of states"),
            (True, "upstream=174", "31.1.1.1", "upstream="),
            (False, "upstream=64496", "31.1.1.1", "another upstream"),
            (True, "upstream=unknown", "185.0.8.1", "no upstream is unknown"),
            (True, "asn=unknown", "41.1.1.1", "a marked prefix is unknown")):
        expect(ev, want, what, condition, client)
    _, out = ev("asn=3257", "31.1.1.1")
    check("route: source=live age=0h prefix=31.0.0.0/8 origins=AS3257(rpki valid),"
          "AS8966(rpki invalid) upstreams=AS1299,AS174" in out, "eval prints the route")
    expect(ev, True, "--asn overrides", "asn=100", "185.0.8.1", "live", "", "--asn", "100")
    expect(ev, True, "--upstream and --rpki override", "upstream=7 rpki=not-found", "185.0.8.1",
           "live", "", "--upstream", "6,7", "--rpki", "not-found")


def priority(ev, directory):
    a = "185.0.1.1"
    expect(ev, True, "db last answers what the source does not list", "asn=5555", "77.1.1.1",
           "live,db")
    expect(ev, False, "but not a marked prefix", "asn=5555", "41.1.1.1", "live,db")
    expect(ev, True, "db first answers everything", "asn=4444", a, "db,live")
    expect(ev, False, "db elsewhere does not fill in", "asn=5555", "77.1.1.1", "live,db,online")
    expect(ev, False, "a prefix only in online is not used while live is", "asn=2222",
           "62.1.1.1", "live,online")
    expect(ev, True, "and is when online is in use", "asn=2222", "62.1.1.1", "online,live")

    # the same address has another AS in every file
    expect(ev, True, "no asn-source: the list", "asn=3257", a, "live,online,offline")
    expect(ev, True, "asn-source with one source", "asn=1111", a, "live,online,offline",
           "asn-source online")
    expect(ev, True, "asn-source with a list", "asn=3333", a, "live,online,offline",
           "asn-source offline,online")
    expect(ev, False, "a source removed from the list is ignored", "asn=1111", a, "live",
           "asn-source online")

    first = {"live": 3257, "online": 1111, "offline": 3333}
    for n in (1, 2, 3):
        for order in itertools.permutations(first, n):
            expect(ev, True, "order %s" % ",".join(order), "asn=%d" % first[order[0]], a,
                   ",".join(order))

    source(directory, "live", age=7 * 3600)
    expect(ev, True, "live expires after 6 h", "asn=1111", a, "live,online,offline")
    expect(ev, False, "asn-source does not fall back to the list", "asn=1111", a,
           "live,online,offline", "asn-source live")
    expect(ev, True, "it goes on to unknown", "asn=unknown", a, "live,online", "asn-source live")
    source(directory, "online", age=49 * 3600)
    source(directory, "offline", age=2 * YEAR)
    expect(ev, True, "offline never expires by default", "asn=3333", a, "live,online,offline")
    expect(ev, True, "nothing usable: unknown", "asn=unknown", a, "live,online")
    os.unlink(os.path.join(directory, "offline.mmdb"))
    expect(ev, True, "a removed file is not used", "asn=unknown", a, "live,online,offline")
    for name in first:
        source(directory, name)


def activation(policy_test, directory, asn_db):
    def check_text(body, default="allow"):
        vk("set", "config:policy_default", default)
        p = subprocess.run([policy_test, "check", "-"], input=body, capture_output=True, text=True)
        return p.returncode, p.stdout + p.stderr

    rest = "policy o\n identify any\n allow\n"
    vk("set", "config:policy_geo_asn_db", asn_db)
    vk("del", "config:policy_bgp_dir")
    vk("del", "config:policy_asn_priority")
    code, out = check_text("policy p\n identify rpki=valid\n allow\n" + rest)
    check(code == 1 and "line 2" in out and "BGP" in out, "rpki= with only db is refused")
    code, out = check_text("policy p\n identify upstream=5\n allow\n" + rest)
    check(code == 1 and "BGP" in out, "upstream= with only db is refused")
    code, out = check_text("policy p\n identify asn=5\n allow\n" + rest)
    check(code == 0, "asn= with db is accepted")

    vk("set", "config:policy_bgp_dir", directory)
    vk("set", "config:policy_asn_priority", "live,online")
    code, out = check_text("policy p\n asn-source online\n identify rpki=valid\n allow\n" + rest)
    check(code == 0, "a listed asn-source is accepted: " + out.strip())
    code, out = check_text("policy p\n asn-source offline\n identify asn=5\n allow\n" + rest)
    check(code == 1 and "line 2" in out and "not in config:policy_asn_priority" in out,
          "a source outside the list is refused")
    code, out = check_text("policy p\n asn-source live\n identify asn=5\n"
                           " asn-source online\n allow\n" + rest)
    check(code == 1 and "twice" in out, "asn-source twice is refused")
    for bad in ("live,live", "live,", "bgp", "live online"):
        code, out = check_text("policy p\n asn-source %s\n identify asn=5\n" % bad + rest)
        check(code == 1, "asn-source %s is refused" % bad)
    code, out = check_text("policy p\n asn-source online\n identify asn=5\n refuse\n" + rest)
    check(code == 0 and "get past it when online is unavailable" in out,
          "a refusing policy with one source is warned about")
    code, out = check_text("policy p\n identify asn=5\n allow\n" + rest, "deny")
    check("asn= without rpki=valid" in out, "asn= that grants without rpki=valid is warned about")
    code, out = check_text("policy p\n identify asn=5 rpki=valid\n allow\n" + rest, "deny")
    check("without rpki=valid" not in out, "with rpki=valid it is not")


def what(client, name):
    r = rd.proxied(client, name)
    return rc(r), bool(r.answer)


def wait_for(client, want, secs=8):
    end = time.time() + secs
    n = 0
    while time.time() < end:
        n += 1
        if what(client, "w%d-%d.bgp.test" % (int(time.time()), n)) == want:
            return True
        time.sleep(0.2)
    return False


LIVE, ONLINE, OFFLINE, NONE = (("REFUSED", False), ("NXDOMAIN", False), ("NOERROR", False),
                               ("NOERROR", True))
DAEMON_POLICY = """policy live
  identify asn=3257
  refuse
policy online
  identify asn=1111
  nxdomain
policy offline
  identify asn=3333
  nodata
policy everyone
  identify any
  allow
"""


def state():
    return dict(f.split("=", 1) for f in vk("get", "stats:policy:resolverd").strip().split(";")
                if "=" in f)


def daemon(binary, policy_test, directory):
    for name in ("live", "online", "offline"):
        source(directory, name)
    vk("set", "config:policy_bgp_dir", directory)
    vk("set", "config:policy_asn_priority", "live,online,offline")
    vk("set", "config:policy_default", "allow")
    vk("set", "config:policy_enabled", "1")
    log = tempfile.NamedTemporaryFile("w+", delete=False)
    env = dict(os.environ, LISTEN_PORT=str(rd.PORT), ASAN_OPTIONS="detect_leaks=0",
               RESOLVERD_SECCOMP="enforce")
    p = subprocess.Popen([binary, "--upstream", "127.0.0.1:%d" % rd.UPSTREAM, "--no-mdns",
                          "--no-dnssec", "--allow", "0.0.0.0/0"], stdout=log, stderr=log, env=env)
    a = "185.0.1.1"
    try:
        time.sleep(3)
        tool(policy_test, DAEMON_POLICY)
        check(wait_for(a, LIVE), "daemon: live is used")
        time.sleep(0.6)
        check(state().get("source") == "live", "status names the source")

        source(directory, "live", age=6 * 3600 - 4)
        check(wait_for(a, ONLINE, 10), "daemon: live expires and online takes over")
        time.sleep(1.2)  # the poll that logs the switch
        source(directory, "live")
        check(wait_for(a, LIVE), "daemon: a new live build is used again")

        vk("set", "config:policy_asn_priority", "live,bogus")
        time.sleep(1.5)
        check(what(a, "x1.bgp.test") == LIVE, "an unusable list leaves the current one")
        vk("set", "config:policy_asn_priority", "offline,live")
        check(wait_for(a, OFFLINE), "a new list is applied")
        vk("set", "config:policy_asn_priority", "live,online,offline")
        check(wait_for(a, LIVE), "and back")

        os.unlink(os.path.join(directory, "live.mmdb"))
        check(wait_for(a, ONLINE), "daemon: a removed file is left")
        os.unlink(os.path.join(directory, "online.mmdb"))
        check(wait_for(a, OFFLINE), "then the next one")
        os.unlink(os.path.join(directory, "offline.mmdb"))
        check(wait_for(a, NONE), "with no file the ASN is unknown")
        time.sleep(0.6)
        check(state().get("source") == "none" and state().get("missing") == "asn",
              "status says so")
        source(directory, "online")
        check(wait_for(a, ONLINE), "a file that appears is used")

        # a version that names a source which has since left the list still loads
        tool(policy_test, DAEMON_POLICY.replace("policy live\n", "policy live\n  asn-source live\n"))
        vk("set", "config:policy_asn_priority", "online")
        time.sleep(1.5)
        check(what(a, "x2.bgp.test") == ONLINE, "a source no longer listed is only ignored")
    finally:
        alive = p.poll() is None
        if alive:
            p.terminate()
            p.wait(10)
        with open(log.name) as f:
            out = f.read()
        os.unlink(log.name)
        check(alive and "Sanitizer:" not in out and "runtime error" not in out,
              "resolverd stayed up, no sanitiser report")
        for line in ("ASN source: live -> online (it expired)",
                     "ASN source: online -> live (a better source has a file)",
                     "policy_asn_priority 'live,bogus' is not usable",
                     "ASN source: live -> online (its file is gone)",
                     "ASN source live is no longer listed"):
            check(line in out, "logged: " + line)
        if test_policy_dnsd.failed:
            print("\n".join(out.splitlines()[-40:]))


def sites(policy_test, directory, asn_db):
    """Two instances with their own live file and one online file (Add 9)."""
    other = os.path.join(directory, "rome")
    os.mkdir(other)
    mmdb_make.write(os.path.join(other, "live.mmdb"), [("185.0.0.0/16", route([(9999, None)]))],
                    "BGP-ASN", int(time.time()) - 60)
    shutil.copy(os.path.join(directory, "online.mmdb"), other)
    for source_name, same in (("live", False), ("online", True)):
        answers = []
        for site in (directory, other):
            ev = Eval(policy_test, site, asn_db)
            got, _ = ev("asn=3257,1111", "185.0.8.1", priority="live,online",
                        extra="asn-source %s" % source_name)
            answers.append(got)
        check((answers[0] == answers[1]) == same,
              "two sites, asn-source %s: %s result" % (source_name,
                                                       "the same" if same else "a different"))


def main():
    resolverd, policy_test = (os.path.abspath(a) for a in sys.argv[1:3])
    if vk("keys", "policy:*").strip():
        print("  SKIP  Valkey already holds policy:* keys; not touching them")
        return 0
    saved = {k: vk("get", k)[:-1] for k in KEYS if vk("exists", k).strip() == "1"}
    work = tempfile.TemporaryDirectory()
    os.chmod(work.name, 0o755)  # the daemons drop privileges
    asn_db = os.path.join(work.name, "asn.mmdb")
    try:
        for k in KEYS:
            vk("del", k)
        supplied(asn_db)
        for name in ("live", "online", "offline"):
            source(work.name, name)
        ev = Eval(policy_test, work.name, asn_db)
        conditions(ev)
        priority(ev, work.name)
        activation(policy_test, work.name, asn_db)
        sites(policy_test, work.name, asn_db)
        for k in KEYS:
            vk("del", k)
        rd.upstream()
        daemon(resolverd, policy_test, work.name)
    finally:
        for k in vk("keys", "policy:*").split() + vk("keys", "*bgp.test*").split() + KEYS:
            vk("del", k)
        for k, v in saved.items():
            vk("set", k, data=v)
    return 1 if test_policy_dnsd.failed else 0


if __name__ == "__main__":
    sys.exit(main())
