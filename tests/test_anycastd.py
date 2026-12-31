#!/usr/bin/env python3
"""tools/anycastd against a DNS server that can be made to fail, with a stub in
place of birdc (CLAUDE-anycast.md Add 6; `make check-anycastd`)."""
import http.server
import json
import os
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ANYCASTD = os.path.join(HERE, "..", "tools", "anycastd")
FAILED = []

STUB = r'''#!/usr/bin/env python3
import json, os, sys
d = os.environ["STUB_DIR"]
if os.path.exists(d + "/bird-down"):
    sys.stderr.write("Unable to connect to server control socket\n")
    sys.exit(1)
import fcntl
with open(d + "/bird.lock", "a") as lock:
    fcntl.flock(lock, fcntl.LOCK_EX)
    try:
        with open(d + "/bird.json") as f:
            st = json.load(f)
    except OSError:
        st = {}
    a = sys.argv[3:]  # after -s SOCKET
    print("BIRD 2.0 ready.")
    if a[0] in ("enable", "disable"):
        was = st.get(a[1], False)
        st[a[1]] = a[0] == "enable"
        print(f"{a[1]}: " + ("already " if was == st[a[1]] else "") + a[0] + "d")
        if was != st[a[1]]:
            with open(d + "/changes", "a") as f:
                f.write(f"{a[1]} {a[0]}\n")
        with open(d + "/bird.json.new", "w") as f:
            json.dump(st, f)
        os.replace(d + "/bird.json.new", d + "/bird.json")
    elif a[:2] == ["show", "protocols"]:
        print("Name       Proto      Table      State  Since")
        print(f"{a[2]}  Static  master4  {'up' if st.get(a[2]) else 'down'}  now")
'''


def check(ok, what):
    print(f"  {'PASS' if ok else 'FAIL'}  {what}", flush=True)
    if not ok:
        FAILED.append(what)
    return ok


class Dns:
    """Answers like dnsd for one zone; `mode` breaks it."""

    def __init__(self, hosts):
        self.mode = "ok"
        self.soas = {}  # by address: each is judged on its own
        self.seen = []
        probe = socket.socket()
        probe.bind(("127.0.0.1", 0))
        self.port = probe.getsockname()[1]
        probe.close()
        for host in hosts:
            family = socket.AF_INET6 if ":" in host else socket.AF_INET
            u = socket.socket(family, socket.SOCK_DGRAM)
            u.bind((host, self.port))
            t = socket.socket(family, socket.SOCK_STREAM)
            t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            t.bind((host, self.port))
            t.listen(16)
            for fn, s in ((self.udp, u), (self.tcp, t)):
                threading.Thread(target=fn, args=(s,), daemon=True).start()

    def answer(self, q, over_tcp, host):
        end = q.index(b"\0", 12) + 5
        question = q[12:end]
        qtype = struct.unpack(">H", question[-4:-2])[0]
        labels = question[:-4]
        self.seen.append(("tcp" if over_tcp else "udp", qtype, labels, q[2] & 1))
        rcode, an, aa, body = 0, b"", 0x0400, 0
        soa_rdata = b"\0\0" + struct.pack(">IIIII", 1, 2, 3, 4, 5)
        record = b"\xc0\x0c" + struct.pack(">HHIH", qtype, 1, 60, 0)
        if qtype == 6:
            if not over_tcp:
                self.soas[host] = self.soas.get(host, 0) + 1
            an = b"\xc0\x0c" + struct.pack(">HHIH", 6, 1, 60, len(soa_rdata)) + soa_rdata
            body = 1
            if self.mode == "third" and self.soas.get(host, 0) % 3 == 0:
                rcode, an, body = 2, b"", 0
        elif q[2] & 1:  # recursive
            if b"good" in labels or self.mode == "ok":
                an, body, aa = record, 1, 0
            else:
                rcode, aa = 2, 0
        else:
            rcode = 2 if self.mode == "no-store" else 3
        if self.mode == "dead" or (self.mode == "no-tcp" and over_tcp):
            return None
        rid = q[:2] if self.mode != "wrong-id" else bytes([q[0] ^ 1, q[1]])
        if self.mode == "not-aa":
            aa = 0
        return rid + struct.pack(">HHHHH", 0x8000 | aa | rcode, 1, body, 0, 0) + question + an

    def udp(self, s):
        while True:
            q, frm = s.recvfrom(4096)
            a = self.answer(q, False, s.getsockname()[0])
            if a:
                s.sendto(a, frm)

    def tcp(self, s):
        while True:
            c, _ = s.accept()
            with c:
                c.settimeout(2)
                try:
                    q = c.recv(4096)[2:]
                    a = self.answer(q, True, s.getsockname()[0])
                    if a:
                        c.sendall(struct.pack(">H", len(a)) + a)
                except OSError:
                    pass


class Node:
    def __init__(self, tmp, settings):
        self.dir = tempfile.mkdtemp(dir=tmp)
        stub = os.path.join(self.dir, "birdc")
        with open(stub, "w") as f:
            f.write(STUB)
        os.chmod(stub, 0o755)
        self.conf = os.path.join(self.dir, "anycast.toml")
        with open(self.conf, "w") as f:
            f.write(settings)
        self.env = dict(os.environ, STUB_DIR=self.dir, ANYCASTD_BIRDC=stub,
                        ANYCASTD_RUN=self.dir + "/run", ANYCASTD_CONFIG=self.conf)
        self.env.pop("NOTIFY_SOCKET", None)
        self.proc = None

    def start(self, **env):
        with open(self.dir + "/log", "ab") as log:
            self.proc = subprocess.Popen([sys.executable, ANYCASTD, "run"], stderr=log,
                                         env=dict(self.env, **env))

    def cmd(self, *args):
        return subprocess.run([sys.executable, ANYCASTD, *args], env=self.env, check=False,
                              capture_output=True, text=True, timeout=30)

    def bird(self):
        try:
            with open(self.dir + "/bird.json") as f:
                return json.load(f)
        except OSError:
            return {}

    def on(self, p):
        return self.bird().get(p, False)

    def changes(self, p):
        try:
            with open(self.dir + "/changes") as f:
                return [line.split()[1] for line in f if line.split()[0] == p]
        except OSError:
            return []

    def wait(self, fn, seconds):
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            if fn():
                return True
            time.sleep(0.05)
        return fn()

    def log(self):
        with open(self.dir + "/log") as f:
            return f.read()

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.send_signal(signal.SIGTERM)
            try:
                self.proc.wait(5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()


def settings(port, addresses, extra='zone = "example.com"', name="dnsd", last=True):
    return f"""
[service.{name}]
addresses = {json.dumps(addresses)}
port = {port}
{extra}
interval = 0.2
timeout = 0.3
fail_after = 3
healthy_after = 2
drain_wait = 1
last_resort = {str(last).lower()}
"""


def main():
    try:
        import tomllib  # noqa: F401
    except ImportError:
        print("  SKIP  needs Python 3.11 or later")
        return 1 if os.environ.get("CHECK_STRICT") == "1" else 0
    hosts = ["127.0.0.1"]
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as s:
            s.bind(("::1", 0))
        hosts.append("::1")
    except OSError:
        print("  SKIP  IPv6: none here")
    tmp = tempfile.mkdtemp(prefix="anycastd.")
    dns = Dns(hosts)
    routes = ["svc_dnsd4"] + (["svc_dnsd6"] if len(hosts) > 1 else [])
    node = Node(tmp, settings(dns.port, hosts))

    def up():
        return all(node.on(p) for p in routes)

    def down():
        return not any(node.on(p) for p in routes)

    print("-- start, and failures")
    notify = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    notify.bind(tmp + "/notify")
    notify.settimeout(5)
    began = time.monotonic()
    node.start(NOTIFY_SOCKET=tmp + "/notify")
    check(notify.recv(100) == b"READY=1", "READY=1 to systemd")
    check(notify.recv(100) == b"WATCHDOG=1", "WATCHDOG=1 to systemd")
    check(node.wait(lambda: node.on("last_dnsd4"), 3) and down(),
          "starts down: only the last-resort route")
    check(node.wait(up, 8) and time.monotonic() - began >= 2,
          "up, and not before healthy_after")
    check(node.wait(lambda: any(s[0] == "tcp" for s in dns.seen), 4), "SOA over TCP is asked")
    names = [s[2] for s in dns.seen if s[1] == 1]
    check(len(names) == len(set(names)) and len(names) > 3, "a new name every time")

    node.changes_before = len(node.changes("svc_dnsd4"))
    for _ in range(2):  # fewer than fail_after rounds
        dns.mode = "not-aa"
        time.sleep(0.25)
        dns.mode = "ok"
        time.sleep(0.8)
    check(up() and len(node.changes("svc_dnsd4")) == node.changes_before,
          "one or two failures do not withdraw")
    for mode, what in (("dead", "a daemon that does not answer"),
                       ("no-store", "new names fail although the SOA answers (Valkey stopped)"),
                       ("not-aa", "an answer without AA"),
                       ("wrong-id", "an answer with another ID"),
                       ("no-tcp", "no answer over TCP only")):
        dns.mode = mode
        if mode == "no-tcp":  # one round in five: never three in a row
            time.sleep(3)
            check(up(), "TCP failures alone, one round in five, do not reach fail_after")
        else:
            t = time.monotonic()
            check(node.wait(down, 5), f"{what}: withdrawn ({time.monotonic() - t:.1f} s)")
            check(node.on("last_dnsd4"), "the last-resort route stays")
        dns.mode = "ok"
        check(node.wait(up, 8), "and announced again")

    dns.mode = "dead"
    node.wait(down, 5)
    before = len(node.changes("svc_dnsd4"))
    dns.mode, dns.soas = "third", {}
    time.sleep(8)
    check(down() and len(node.changes("svc_dnsd4")) == before,
          "failing every third check for a while: no announcement")
    dns.mode = "ok"
    node.wait(up, 8)

    print("-- BIRD")
    os.unlink(node.dir + "/bird.json")  # restarted: everything svc_ disabled
    check(node.wait(up, 1.5), "BIRD restarted: right state within a round")
    open(node.dir + "/bird-down", "w").close()
    time.sleep(1)
    os.unlink(node.dir + "/bird-down")
    check(node.wait(up, 1.5) and node.proc.poll() is None, "BIRD away and back: still running")
    check(node.wait(lambda: node.log().count("BIRD answers again") == 1, 2), "said once")

    print("-- drain, undrain, status")
    t = time.monotonic()
    r = node.cmd("drain", "dnsd")
    check(r.returncode == 0 and time.monotonic() - t >= 1, "drain waits drain_wait")
    check(down() and not node.on("last_dnsd4"), "drained: nothing is announced, last_ too")
    time.sleep(1)
    check(down() and not node.on("last_dnsd4"), "and stays so while the daemon answers")
    st = node.cmd("status").stdout
    check("drained" in st and "127.0.0.1" in st, "status says drained")
    check(node.cmd("undrain", "dnsd").returncode == 0, "undrain")
    time.sleep(1)
    check(down() and node.on("last_dnsd4"), "down first")
    check(node.wait(up, 8), "up after healthy_after")
    dns.mode = "no-store"
    node.wait(down, 5)
    st = node.cmd("status").stdout
    check("down" in st and "a new name: rcode 2" in st, "status gives the reason")
    dns.mode = "ok"
    node.wait(up, 8)
    check(node.cmd("drain", "other").returncode == 2, "drain of an unknown service fails")
    open(node.dir + "/bird-down", "w").close()
    t = time.monotonic()
    r = node.cmd("drain", "dnsd")
    check(r.returncode == 0 and time.monotonic() - t < 1, "BIRD not running: drain returns at once")
    os.unlink(node.dir + "/bird-down")
    node.cmd("undrain", "dnsd")
    node.wait(up, 8)

    print("-- the checker itself fails")
    node.proc.kill()
    node.proc.wait()
    check(node.cmd("withdraw").returncode == 0, "kill -9, then ExecStopPost=")
    check(down() and node.on("last_dnsd4"), "svc_ withdrawn, last_ kept")
    with open(node.conf, "w") as f:
        f.write("not toml [")
    check(node.cmd("withdraw").returncode == 0, "withdraw with unreadable settings")

    print("-- recursive, and without last_resort")
    rec = Node(tmp, settings(dns.port, ["127.0.0.1"], name="res", last=False,
                             extra='kind = "recursive"\nnames = ["a.good.test", "b.bad.example"]'))
    rec.start()
    check(rec.wait(lambda: rec.on("svc_res4"), 8), "a recursive service comes up")
    check("last_res4" not in rec.bird(), "no last_ route unless last_resort")
    check(any(s[3] for s in dns.seen), "asked with RD")
    dns.mode = "no-store"  # only the name in the good domain still resolves
    time.sleep(1.5)
    check(rec.on("svc_res4"), "one name that resolves is enough")
    rec.stop()

    print("-- views")
    page = {"text": ""}

    class Metrics(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(page["text"].encode())

        def log_message(self, *a):
            pass
    dns.mode = "ok"
    web = http.server.HTTPServer(("127.0.0.1", 0), Metrics)
    threading.Thread(target=web.serve_forever, daemon=True).start()
    vw = Node(tmp, settings(dns.port, ["127.0.0.1"], name="vw", last=False,
                            extra='zone = "example.com"\nviews = ["inside", "lab@Other.test"]\n'
                                  f"metrics_port = {web.server_address[1]}"))
    ready = ('dns_view_ready{view="inside",zone="example.com"} 1\n'
             'dns_view_ready{view="lab",zone="other.test"} %d\n')
    vw.start()
    time.sleep(3)
    check(not vw.on("svc_vw4"), "not announced without the views")
    page["text"] = ready % 0
    time.sleep(3)
    check(not vw.on("svc_vw4") and "view lab of other.test is not ready" in vw.cmd("status").stdout,
          "nor when one is not ready, and status says which")
    page["text"] = ready % 1
    check(vw.wait(lambda: vw.on("svc_vw4"), 8), "announced with both")
    page["text"] = ready % 0
    check(vw.wait(lambda: not vw.on("svc_vw4"), 5), "withdrawn when one goes")
    page["text"] = ready % 1
    vw.wait(lambda: vw.on("svc_vw4"), 8)
    web.shutdown()
    web.server_close()
    check(vw.wait(lambda: not vw.on("svc_vw4"), 5), "and when dnsd does not say")
    vw.stop()

    print("-- settings that are refused")
    for why, text in (
            ("no zone", settings(dns.port, hosts, extra="")),
            ("a wildcard", settings(dns.port, ["0.0.0.0"])),
            ("a name that is not a BIRD symbol", settings(dns.port, hosts, name='"a b"')),
            ("one domain only", settings(dns.port, hosts,
                                         extra='kind="recursive"\nnames=["a.same.test", "b.same.test."]')),
            ("a bad view", settings(dns.port, hosts, extra='zone="x.test"\nviews=["A b"]')),
            ("an unknown setting", settings(dns.port, hosts,
                                            extra='zone="x.test"\nfail_afer=1'))):
        bad = Node(tmp, text)
        check(bad.cmd("run").returncode == 2, f"refused: {why}")

    node.stop()
    if FAILED:
        print(node.log()[-4000:])
        print(f"{len(FAILED)} FAILED")
    else:
        print("ALL TESTS PASSED")
    shutil.rmtree(tmp, ignore_errors=True)
    return 1 if FAILED else 0


if __name__ == "__main__":
    sys.exit(main())
