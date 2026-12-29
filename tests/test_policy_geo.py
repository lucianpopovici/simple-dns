#!/usr/bin/env python3
"""Location rules end to end (make check-policy-geo, CLAUDE-policy.md Add 5).

  test_policy_geo.py RESOLVERD POLICY_TEST DNSD

Uses the running Valkey and database files it writes itself. Refuses to run if
Valkey already holds policy:* keys; restores what it changes.
"""
import os
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request

import mmdb_make
import test_policy_dnsd
import test_policy_resolverd as rd
from h2_probe import vk
from test_policy_dnsd import check, ede, rc, tool

KEYS = ["config:policy_enabled", "config:policy_default", "config:resolverd_policy_default",
        "config:dnsd_policy_default", "config:policy_log", "config:policy_geo_country_db",
        "config:policy_geo_asn_db", "config:metrics_port"]
METRICS, DNSD_PORT = 18667, 18668

# documentation and other public addresses; the entries are made up
DE, ASIA, BIG, SPLIT, ODD, UNLISTED = ("203.0.113.5", "198.51.100.5", "192.0.2.5", "8.8.8.8",
                                       "9.9.9.9", "5.5.5.5")


def place(country, continent, registered=None):
    out = {"country": {"iso_code": country}, "continent": {"code": continent}}
    if registered:
        out["registered_country"] = {"iso_code": registered}
    return out


def asn(number, width=mmdb_make.U32):
    return {"autonomous_system_number": width(number)}


def databases(country_db, asn_db, german="DE"):
    mmdb_make.write(country_db, [
        ("203.0.113.0/24", place(german, "EU")),
        ("198.51.100.0/24", place("JP", "AS")),
        ("8.8.8.0/24", place("FR", "EU", registered="US")),
        ("2001:db8:1::/48", place("SE", "EU")),
        ("10.0.0.0/8", place("DE", "EU")),
    ], "Test-Country")
    mmdb_make.write(asn_db, [
        ("203.0.113.0/24", asn(3320, mmdb_make.U16)),
        ("198.51.100.0/24", asn(64500, mmdb_make.U16)),
        ("192.0.2.0/24", asn(4200000000)),
        ("8.8.8.0/24", asn(64500)),
        ("9.9.9.0/24", {"autonomous_system_number": "64500"}),
        ("2001:db8:1::/48", asn(261108)),
        ("10.0.0.0/8", asn(64500)),
    ], "Test-ASN")


POLICY = """policy germany
  identify country=DE
  refuse zone=geo.test
policy big
  identify asn=4200000000
  nxdomain zone=geo.test
policy asia
  identify continent=AS
  nodata zone=geo.test
policy everyone
  identify any
  allow
"""


def lookups(policy_test, country_db, asn_db, policy_file):
    for client, want in (
            (DE, "asn=3320 country=DE continent=EU"),
            (ASIA, "asn=64500 country=JP continent=AS"),
            (BIG, "asn=4200000000 country=unknown continent=unknown"),
            (SPLIT, "asn=64500 country=FR continent=EU"),
            ("2001:db8:1::7", "asn=261108 country=SE continent=EU"),
            ("::ffff:203.0.113.9", "asn=3320 country=DE continent=EU"),
            (ODD, "asn=0 country=unknown continent=unknown"),
            (UNLISTED, "asn=0 country=unknown continent=unknown"),
            ("10.1.2.3", "asn=0 country=unknown continent=unknown"),
            ("127.0.0.1", "asn=0 country=unknown continent=unknown"),
            ("fd00::1", "asn=0 country=unknown continent=unknown")):
        p = subprocess.run([policy_test, "eval", "-f", policy_file, "--country-db", country_db,
                            "--asn-db", asn_db, "--client", client, "x.geo.test", "A"],
                           capture_output=True, text=True)
        got = p.stdout.partition("\n")[0]
        check(got == "location: " + want, "%s: %s" % (client, want))
        if got != "location: " + want:
            print("        got %r %r" % (got, p.stderr))


def what(client, name):
    r = rd.proxied(client, name)
    return rc(r), bool(r.answer)


def wait_for(client, want, name, secs=6):
    end = time.time() + secs
    while time.time() < end:
        if what(client, name) == want:
            return True
        time.sleep(0.2)
    return False


REFUSED, GIVEN = ("REFUSED", False), ("NOERROR", True)


def resolver(binary, policy_test, country_db, asn_db):
    log = tempfile.NamedTemporaryFile("w+", delete=False)
    env = dict(os.environ, LISTEN_PORT=str(rd.PORT), ASAN_OPTIONS="detect_leaks=0",
               RESOLVERD_SECCOMP="enforce", POLICY_GEO_CHECK_SECS="1")
    p = subprocess.Popen([binary, "--upstream", "127.0.0.1:%d" % rd.UPSTREAM, "--no-mdns",
                          "--no-dnssec", "--allow", "0.0.0.0/0"], stdout=log, stderr=log, env=env)
    try:
        time.sleep(3)
        tool(policy_test, POLICY)
        time.sleep(1.2)
        check(what(DE, "a.geo.test") == REFUSED, "country=DE: refused")
        check(what(BIG, "a.geo.test") == ("NXDOMAIN", False), "a 32-bit asn=: nxdomain")
        check(what(ASIA, "a.geo.test") == ("NOERROR", False), "continent=AS: nodata")
        check(what(SPLIT, "a.geo.test") == GIVEN, "where it is used, not where it is registered")
        check(what(UNLISTED, "a.geo.test") == GIVEN, "an unlisted address is unknown")

        # a corrupt file, then none at all: the good one stays
        with open(country_db + ".bad", "wb") as f:
            f.write(b"not a database" * 100)
        os.rename(country_db + ".bad", country_db)
        time.sleep(2.5)
        check(what(DE, "b.geo.test") == REFUSED, "a corrupt file does not replace a good one")
        os.unlink(country_db)
        time.sleep(2.5)
        check(what(DE, "c.geo.test") == REFUSED, "nor does a missing one")

        # replaced under load
        stop = threading.Event()
        bad, count = [], [0]

        def load():
            while not stop.is_set():
                try:
                    got = what(DE, "load.geo.test")
                    count[0] += 1
                    if got not in (REFUSED, GIVEN):
                        bad.append(got)
                except Exception as e:  # noqa: BLE001
                    bad.append(repr(e))

        threads = [threading.Thread(target=load, daemon=True) for _ in range(8)]
        for t in threads:
            t.start()
        for i in range(6):
            databases(country_db, asn_db, german="DE" if i % 2 else "AT")
            time.sleep(1.3)
        databases(country_db, asn_db, german="AT")
        swapped = wait_for(DE, GIVEN, "d.geo.test")
        stop.set()
        for t in threads:
            t.join()
        check(swapped, "a new file is used without a restart")
        check(not bad and count[0] > 500, "no errors while replacing it under load (%d queries)"
              % count[0])
        if bad:
            print("        %s" % bad[:3])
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
        if test_policy_dnsd.failed:
            print("\n".join(out.splitlines()[-30:]))


def dnsd(binary, country_db, asn_db):
    """The same code answers in dnsd, which also reports it."""
    vk("set", "config:metrics_port", str(METRICS))
    log = tempfile.NamedTemporaryFile("w+", delete=False)
    env = dict(os.environ, LISTEN_PORT=str(DNSD_PORT), ASAN_OPTIONS="detect_leaks=0")
    p = subprocess.Popen([binary], stdout=log, stderr=log, env=env)
    try:
        time.sleep(3)
        old, rd.PORT = rd.PORT, DNSD_PORT
        try:
            # dnsd refuses a name outside its zones anyway: the EDE tells them apart
            check(ede(rd.proxied(DE, "a.geo.test")) == [18], "dnsd: country=DE is refused by policy")
            check(ede(rd.proxied(UNLISTED, "a.geo.test")) != [18], "dnsd: another is not")
        finally:
            rd.PORT = old
        text = urllib.request.urlopen("http://127.0.0.1:%d/metrics" % METRICS, timeout=5).read()
        text = text.decode()
        for line in ("policy_geo_lookups_total 2", "policy_geo_unknown_total 1",
                     "policy_geo_lookup_failures_total 0",
                     'policy_geo_database_age_seconds{db="country"}',
                     'policy_geo_database_age_seconds{db="asn"}'):
            check(line in text, "metrics: " + line)
    finally:
        p.terminate()
        p.wait(10)
        with open(log.name) as f:
            out = f.read()
        os.unlink(log.name)
        if test_policy_dnsd.failed:
            print("\n".join(out.splitlines()[-30:]))


def main():
    resolverd, policy_test, dnsd_binary = (os.path.abspath(a) for a in sys.argv[1:4])
    if vk("keys", "policy:*").strip():
        print("  SKIP  Valkey already holds policy:* keys; not touching them")
        return 0
    saved = {k: vk("get", k)[:-1] for k in KEYS if vk("exists", k).strip() == "1"}
    work = tempfile.TemporaryDirectory()
    os.chmod(work.name, 0o755)  # the daemons drop privileges
    country_db = os.path.join(work.name, "country.mmdb")
    asn_db = os.path.join(work.name, "asn.mmdb")
    policy_file = os.path.join(work.name, "policy")
    with open(policy_file, "w") as f:
        f.write(POLICY)
    try:
        for k in KEYS:
            vk("del", k)
        databases(country_db, asn_db)
        lookups(policy_test, country_db, asn_db, policy_file)
        p = subprocess.run([policy_test, "check", policy_file], capture_output=True, text=True)
        check(p.returncode == 0, "the policy checks")
        rd.upstream()
        vk("set", "config:policy_enabled", "1")
        vk("set", "config:policy_geo_country_db", country_db)
        vk("set", "config:policy_geo_asn_db", asn_db)
        resolver(resolverd, policy_test, country_db, asn_db)
        databases(country_db, asn_db)
        dnsd(dnsd_binary, country_db, asn_db)
    finally:
        for k in vk("keys", "policy:*").split() + vk("keys", "*geo.test*").split() + KEYS:
            vk("del", k)
        for k, v in saved.items():
            vk("set", k, data=v)
    return 1 if test_policy_dnsd.failed else 0


if __name__ == "__main__":
    sys.exit(main())
