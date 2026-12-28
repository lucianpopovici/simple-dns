#!/usr/bin/env python3
"""tools/sync-policy.sh between two throwaway Valkey servers that the test
starts itself, with a resolverd on the peer.
Usage: test_sync_policy.py POLICY_TEST SYNC_SCRIPT RESOLVERD GEO(1 or 0)"""
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time

import mmdb_make

SERVER = shutil.which("valkey-server") or shutil.which("redis-server")
ONE = "policy everyone\n  identify any\n  allow\n%list office\n192.0.2.0/24\n"
TWO = "policy everyone\n  identify any\n  refuse\n"
NAMED = "instances paris,rome\npolicy everyone\n  identify any\n  allow\n"
GEO = "policy abroad\n  identify country=DE\n  refuse\npolicy everyone\n  identify any\n  allow\n"
STUB = """#!/bin/sh
echo "$DNS_VALKEY_HOST $DNS_VALKEY_PORT" >> "$STUB_LOG"
case $1 in show) echo same ;; settings) echo "enabled 0" ;; esac
"""
failed = False


def check(ok, what):
    global failed
    print("  %s  %s" % ("PASS" if ok else "FAIL", what))
    failed = failed or not ok


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def has_ipv6():
    try:
        with socket.socket(socket.AF_INET6) as s:
            s.bind(("::1", 0))
        return True
    except OSError:
        return False


def start(d, address="127.0.0.1"):
    port = free_port()
    p = subprocess.Popen([SERVER, "--port", str(port), "--bind", address, "--save", "",
                          "--dir", d], stdout=subprocess.DEVNULL)
    for _ in range(100):
        try:
            socket.create_connection((address, port), 0.2).close()
            return p, port
        except OSError:
            time.sleep(0.05)
    p.terminate()
    raise RuntimeError("Valkey did not start")


def command(port, *args):
    """One command to a Valkey, the reply as sent."""
    with socket.create_connection(("127.0.0.1", port), 5) as s:
        s.sendall(b"*%d\r\n" % len(args) +
                  b"".join(b"$%d\r\n%s\r\n" % (len(a), a.encode()) for a in args))
        return s.recv(65536).decode()


def peer_names(script, d):
    """Which host and port each way to write a peer means."""
    stub, log = os.path.join(d, "stub"), os.path.join(d, "stub.log")
    with open(stub, "w") as f:
        f.write(STUB)
    os.chmod(stub, 0o755)
    for peer, want in (("ns2", "ns2 6379"), ("ns2:6381", "ns2 6381"),
                       ("192.0.2.1:7000", "192.0.2.1 7000"),
                       ("2001:db8::5", "2001:db8::5 6379"),
                       ("[2001:db8::5]", "2001:db8::5 6379"),
                       ("[2001:db8::5]:6381", "2001:db8::5 6381")):
        open(log, "w").close()
        subprocess.run(["sh", script, peer], capture_output=True, check=True,
                       env=dict(os.environ, POLICY_TOOL=stub, STUB_LOG=log))
        with open(log) as f:
            check(f.read().splitlines()[-1] == want, "%s is %s" % (peer, want))
    r = subprocess.run(["sh", script, "ns2:"], capture_output=True, text=True,
                       env=dict(os.environ, POLICY_TOOL=stub, STUB_LOG=log))
    check(r.returncode == 1 and "not a port" in r.stderr, "an empty port is refused")


def peer_checks(d, src, dst, policy, sync, resolverd, geo):
    """A copied version that the peer does not enforce fails the run."""
    def expect(what, *words):
        r = sync(dst)
        ok = r.returncode == 1 and all(w in r.stderr for w in words)
        check(ok, what)
        if not ok:
            print("        exit %d %r %r" % (r.returncode, r.stdout, r.stderr))

    def good(what):
        r = sync(dst)
        check(r.returncode == 0 and not r.stderr, what)
        if r.returncode or r.stderr:
            print("        exit %d %r %r" % (r.returncode, r.stdout, r.stderr))

    command(src, "SET", "config:policy_enabled", "1")
    expect("policy off on the peer is reported", "not enabled there")
    command(dst, "SET", "config:policy_enabled", "1")
    expect("no daemon there is reported", "neither dnsd nor resolverd")

    log = open(os.path.join(d, "resolverd.log"), "w+")
    p = subprocess.Popen([resolverd, "--upstream", "127.0.0.1:9", "--no-mdns", "--no-dnssec"],
                         stdout=log, stderr=log,
                         env=dict(os.environ, LISTEN_PORT=str(free_port()),
                                  VALKEY_HOST="127.0.0.1", VALKEY_PORT=str(dst),
                                  ASAN_OPTIONS="detect_leaks=0", POLICY_GEO_CHECK_SECS="1"))
    try:
        for _ in range(100):
            if "version=" in command(dst, "GET", "stats:policy:resolverd"):
                break
            time.sleep(0.1)
        good("a daemon there that enforces it")
        ttl = int(command(dst, "TTL", "stats:policy:resolverd").strip()[1:])
        check(0 < ttl <= 15, "what the daemon reports expires")

        command(src, "SET", "config:policy_default", "deny")
        expect("another default is reported", "the dnsd default is 'allow' there, 'deny' here",
               "the resolverd default")
        command(dst, "SET", "config:resolverd_policy_default", "deny")
        command(dst, "SET", "config:policy_default", "deny")
        good("the same default is not")

        policy(src, "put", "-", text=TWO)
        policy(src, "activate", "3")
        good("a new version: the run waits until it is in use")

        policy(src, "put", "-", text=NAMED)
        policy(src, "activate", "4")
        expect("an instance without a name is reported", "config:policy_instance is unset")
        command(dst, "SET", "config:policy_instance", "oslo")
        expect("a name instances does not list is reported", "not in instances")
        command(src, "SET", "config:policy_instance", "paris")
        command(dst, "SET", "config:policy_instance", "paris")
        expect("two instances with one name are reported", "also another instance's")
        command(dst, "SET", "config:policy_instance", "rome")
        good("a name of its own")
        check(command(dst, "GET", "config:policy_instance").split()[-1] == "rome",
              "the name is not copied")

        policy(src, "put", "-", text=GEO)
        policy(src, "activate", "5")
        if policy(src, "show", "active").stdout != GEO:
            check(not geo, "built without location support: the rule is not stored")
            return
        expect("a location rule without a database is reported",
               "refused to load it" if not geo else "resolverd")
        if geo:
            db = os.path.join(d, "country.mmdb")
            command(dst, "SET", "config:policy_geo_country_db", db)
            expect("a database file that is not there is reported",
                   "no open location database (country)")
            p.terminate()
            p.wait(10)
            mmdb_make.write(db, [("203.0.113.0/24", {"country": {"iso_code": "DE"}})],
                            "Test-Country")
            p = subprocess.Popen(p.args, stdout=log, stderr=log,
                                 env=dict(os.environ, LISTEN_PORT=str(free_port()),
                                          VALKEY_HOST="127.0.0.1", VALKEY_PORT=str(dst),
                                          ASAN_OPTIONS="detect_leaks=0"))
            for _ in range(100):
                if "missing=none" in command(dst, "GET", "stats:policy:resolverd"):
                    break
                time.sleep(0.1)
            good("once the file is there it is not")
    finally:
        alive = p.poll() is None
        if alive:
            p.terminate()
            p.wait(10)
        log.seek(0)
        out = log.read()
        log.close()
        check(alive and "Sanitizer:" not in out and "runtime error" not in out,
              "resolverd stayed up, no sanitiser report")
        if failed:
            print("\n".join(out.splitlines()[-20:]))


def main():
    tool, script, resolverd = (os.path.abspath(a) for a in sys.argv[1:4])
    geo = sys.argv[4] == "1"
    if not SERVER:
        print("  SKIP  no valkey-server or redis-server on PATH")
        return 1 if os.environ.get("CHECK_STRICT") == "1" else 0
    env = {k: v for k, v in os.environ.items() if not k.startswith("DNS_VALKEY_")}
    env["POLICY_TOOL"] = tool
    env["POLICY_SYNC_WAIT"] = "3"
    servers = []
    with tempfile.TemporaryDirectory() as d:
        os.chmod(d, 0o755)  # the daemons drop privileges
        peer_names(script, d)
        try:
            servers = [start(d), start(d)]
            src, dst = (port for _, port in servers[:2])
            gone = free_port()

            def policy(port, *args, text=None):
                e = dict(env, DNS_VALKEY_HOST="127.0.0.1", DNS_VALKEY_PORT=str(port))
                return subprocess.run([tool] + list(args), input=text, env=e,
                                      capture_output=True, text=True)

            def sync(*ports):
                e = dict(env, DNS_VALKEY_HOST="127.0.0.1", DNS_VALKEY_PORT=str(src))
                return subprocess.run(["sh", script] + ["127.0.0.1:%d" % p for p in ports],
                                      env=e, capture_output=True, text=True)

            def active():
                return policy(dst, "show", "active").stdout

            def versions():
                return len(policy(dst, "versions").stdout.splitlines())

            r = sync()
            check(r.returncode == 2 and "usage" in r.stderr, "no peer: usage")
            r = sync(dst)
            check(r.returncode != 0 and versions() == 0,
                  "no active version here: nothing is sent")

            policy(src, "put", "-", text=ONE)
            policy(src, "activate", "1")
            r = sync(dst)
            check(r.returncode == 0 and "updated" in r.stdout and active() == ONE,
                  "the peer gets the active version")
            r = sync(dst)
            check(r.returncode == 0 and "up to date" in r.stdout and versions() == 1,
                  "a second run stores nothing")

            policy(src, "put", "-", text=TWO)
            r = sync(dst)
            check(active() == ONE, "a stored version that is not active is not sent")
            policy(src, "activate", "2")
            r = sync(gone, dst)
            check(r.returncode == 1 and "%d: FAILED" % gone in r.stderr and active() == TWO,
                  "an unreachable peer fails the run and the others are updated")
            policy(src, "activate", "1")
            r = sync(dst)
            check(r.returncode == 0 and active() == ONE, "a rollback is copied too")
            if has_ipv6():
                servers.append(start(d, "::1"))
                e = dict(env, DNS_VALKEY_HOST="127.0.0.1", DNS_VALKEY_PORT=str(src))
                r = subprocess.run(["sh", script, "[::1]:%d" % servers[-1][1]], env=e,
                                   capture_output=True, text=True)
                check(r.returncode == 0 and "updated" in r.stdout, "a peer over IPv6")
            else:
                print("  SKIP  a peer over IPv6: no IPv6 here")
            peer_checks(d, src, dst, policy, sync, resolverd, geo)
        finally:
            for p, _ in servers:
                p.terminate()
                p.wait(10)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
