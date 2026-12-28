#!/usr/bin/env python3
"""tools/sync-policy.sh between two throwaway Valkey servers that the test
starts itself. Usage: test_sync_policy.py POLICY_TEST SYNC_SCRIPT"""
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time

SERVER = shutil.which("valkey-server") or shutil.which("redis-server")
ONE = "policy everyone\n  identify any\n  allow\n%list office\n192.0.2.0/24\n"
TWO = "policy everyone\n  identify any\n  refuse\n"
failed = False


def check(ok, what):
    global failed
    print("  %s  %s" % ("PASS" if ok else "FAIL", what))
    failed = failed or not ok


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def start(d):
    port = free_port()
    p = subprocess.Popen([SERVER, "--port", str(port), "--bind", "127.0.0.1", "--save", "",
                          "--dir", d], stdout=subprocess.DEVNULL)
    for _ in range(100):
        try:
            socket.create_connection(("127.0.0.1", port), 0.2).close()
            return p, port
        except OSError:
            time.sleep(0.05)
    p.terminate()
    raise RuntimeError("Valkey did not start")


def main():
    tool, script = (os.path.abspath(a) for a in sys.argv[1:3])
    if not SERVER:
        print("  SKIP  no valkey-server or redis-server on PATH")
        return 1 if os.environ.get("CHECK_STRICT") == "1" else 0
    env = {k: v for k, v in os.environ.items() if not k.startswith("DNS_VALKEY_")}
    env["POLICY_TOOL"] = tool
    servers = []
    with tempfile.TemporaryDirectory() as d:
        try:
            servers = [start(d), start(d)]
            src, dst = (port for _, port in servers)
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
        finally:
            for p, _ in servers:
                p.terminate()
                p.wait(10)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
