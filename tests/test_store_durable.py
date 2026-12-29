#!/usr/bin/env python3
"""dnsd and the dashboard say when Valkey can lose data, and the settings that the README
recommends do keep it (ADR-007 Add 1; make check-store-durable).

  test_store_durable.py DIR     DIR holds dns_server_debug
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request

import dnssec_keys as K
from dnssec_keys import A, METRICS, VPORT, check, until

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, os.path.join(ROOT, "dashboard"))
os.environ.update(DASHBOARD_PASSWORD="test-only", DASHBOARD_INSECURE_COOKIE="1")
try:
    import app as dash
except ImportError:
    dash = None


def metric():
    with urllib.request.urlopen("http://127.0.0.1:%d/metrics" % METRICS, timeout=3) as r:
        m = re.search(r"^dns_store_durable (\d)", r.read().decode(), re.M)
    return m and int(m[1])


def page():
    """What the dashboard says, None without Flask."""
    if not dash:
        return None
    text = dash.app.jinja_env.from_string(dash.DASHBOARD_TMPL).render(
        m={}, vk_status=dash.valkey_status(), url_for=lambda *a, **k: "")
    return re.sub(r"<[^>]+>", "", re.search(r'id="durable">(.*?)</td>', text, re.S)[1]).strip()


def readme(marker):
    with open(os.path.join(ROOT, "README.md")) as f:
        t = f.read()
    return re.search(re.escape(marker) + r".*?```\w*\n(.*?)```", t, re.S)[1]


class Server:
    """A Valkey with a configuration file of its own."""

    def __init__(self, v, conf):
        self.v, self.dir = v, tempfile.mkdtemp(prefix="durable-")
        self.exe = shutil.which("valkey-server") or shutil.which("redis-server")
        self.conf = os.path.join(self.dir, "valkey.conf")
        with open(self.conf, "w") as f:
            f.write("port %d\nbind 127.0.0.1\ndir %s\n%s" % (VPORT, self.dir, conf))
        self.start()

    def start(self):
        self.p = subprocess.Popen([self.exe, self.conf], stdout=subprocess.DEVNULL)
        K.running.append(self.p)
        until(self.up, 10)

    def up(self):
        try:
            return self.v("PING") == "PONG"
        except OSError:
            return False

    def crash(self):
        """kill -9, and start again."""
        self.p.kill()
        self.p.wait()
        self.start()

    def end(self):
        self.p.kill()
        self.p.wait()
        shutil.rmtree(self.dir, ignore_errors=True)


def warnings(v, exe, log):
    print("  -- what is reported")
    v.setup()
    d = K.Dnsd(exe, log + "-1")
    check(until(lambda: metric() == 0, 5) and "AOF is off" in d.text(), "no AOF: a warning, and 0", metric())
    says = page()
    check(says is None or "AOF is off" in says, "  the dashboard says so", says)
    v("CONFIG", "SET", "appendonly", "yes")
    check(until(lambda: metric() == 1, 15) and "keeps the data" in d.text(), "switched on: 1", metric())
    says = page()
    check(says in (None, "yes"), "  the dashboard says so", says)
    v("CONFIG", "SET", "maxmemory-policy", "allkeys-lru")
    time.sleep(11)
    check(metric() == 1, "an eviction policy without a memory limit is no risk")
    v("CONFIG", "SET", "maxmemory", "500mb")
    check(until(lambda: metric() == 0, 15) and "maxmemory-policy" in d.text(), "with one, it is", metric())
    says = page()
    check(says is None or "memory is full" in says, "  the dashboard says so", says)
    n = d.text().count("can lose data")
    time.sleep(11)
    check(d.text().count("can lose data") == n, "it is logged once")
    v("ACL", "SETUSER", "default", "-info")
    check(until(lambda: metric() is None, 15) and "cannot tell" in d.text(), "INFO refused: unknown", metric())
    says = page()
    check(says is None or "unknown" in says, "  the dashboard says so", says)
    check(d.answers(), "and it goes on answering")
    d.stop()


def settings(v, exe, log):
    print("  -- the settings of the README")
    conf = readme("**Valkey settings.**")
    s = Server(v, conf)
    v("SET", "config:zone_name", A)
    v("SET", "config:metrics_port", METRICS)
    v("SET", "config:dot_port", K.DOT)
    d = K.Dnsd(exe, log + "-2")
    check(until(lambda: metric() == 1, 5) and "can lose data" not in d.text(), "no warning", conf)
    v("SET", "zone:%s:A:www.%s" % (A, A), "300|192.0.2.1")
    tags = d.tags(A)
    time.sleep(1.5)
    s.crash()
    check(until(lambda: d.ask("www." + A, "A").answer, 15), "Valkey killed and started: the data is there")
    d.stop()
    d = K.Dnsd(exe, log + "-3")
    check(d.tags(A) == tags, "  and the keys")
    d.stop()
    s.end()

    print("  -- switching it on, as the README says")
    s = Server(v, "save 3600 1\n")
    v("SET", "zone:x", "1")
    cli = shutil.which("valkey-cli") or shutil.which("redis-cli")
    todo = [x.split("#")[0].strip() for x in readme("Switch it on while the server runs").splitlines()]
    for x in todo:
        if x.startswith("valkey-cli"):
            r = subprocess.run(x.replace("valkey-cli", "%s -p %d" % (cli, VPORT), 1), shell=True,
                               capture_output=True, text=True, check=False)
            check(r.returncode == 0 and "ERR" not in r.stdout, x, r.stdout + r.stderr)
            until(lambda: "aof_rewrite_in_progress:0" in v("INFO", "persistence"), 5)
    v("SET", "zone:y", "1")
    time.sleep(1.5)
    s.crash()
    check((v("GET", "zone:x"), v("GET", "zone:y")) == ("1", "1") and "aof_enabled:1" in v("INFO", "persistence"),
          "old and new data survive a crash")
    s.end()


def main():
    exe = os.path.abspath(os.path.join(sys.argv[1], "dns_server_debug"))
    if not dash:
        print("  SKIP  the dashboard part: no Flask")
    v = K.Valkey()
    lg = tempfile.mkdtemp(prefix="durable-log-")
    try:
        if dash:
            dash.vk = dash.ValkeyClient("127.0.0.1", VPORT, "")
        warnings(v, exe, lg + "/dnsd")
        v.proc.kill()
        v.proc.wait()
        settings(v, exe, lg + "/dnsd")
        for f in sorted(os.listdir(lg)):
            with open(os.path.join(lg, f), errors="replace") as x:
                t = x.read()
            i = max(t.find("Sanitizer"), t.find("runtime error"))
            check(i < 0, "no sanitizer report in the log of %s" % f, t[max(i - 200, 0):i + 1500])
    finally:
        for p in K.running:
            if p.poll() is None:
                p.kill()
        v.proc.kill()
        for x in (v.dir, lg):
            shutil.rmtree(x, ignore_errors=True)
    print("  OK" if not K.fails else "  %d FAILED" % K.fails)
    sys.exit(1 if K.fails else 0)


if __name__ == "__main__":
    main()
