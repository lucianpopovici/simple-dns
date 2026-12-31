#!/usr/bin/env python3
"""The whole anycast set-up (CLAUDE-anycast.md Add 8; `make check-anycast`):

  client ── router (BIRD) ──┬── node 1: valkey, dnsd, anycastd, BIRD (last resort)
                            └── node 2: valkey, dnsd, anycastd, BIRD

All in unnamed network namespaces. The nodes' BIRD configurations are made from
tools/anycast/bird.conf.example. A client asks all along over UDP, one retry
allowed. Needs root and BIRD 2; without them SKIP, unless CHECK_STRICT=1.
"""
import os
import re
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from netlab import CLONE_NEWNET, FAILED, check, find, skip  # noqa: E402

ROOT = os.path.dirname(HERE)
DNSD = os.path.abspath(os.environ.get("DNSD", "./dns_server_debug"))
ANYCASTD = os.path.join(ROOT, "tools", "anycastd")
SVC4, SVC6 = "192.0.2.53", "2001:db8::53"
LAST_RESORT = "(65010,53)"

ROUTER = """router id 10.0.0.1;
protocol device { }
protocol bfd {
  interface "*" { min rx interval 300 ms; min tx interval 300 ms; multiplier 3; };
}
protocol kernel k4 { merge paths on; ipv4 { import none; export all; }; }
%(kernel6)s
template bgp node {
  local as 65000;
  connect delay time 1; error wait time 1, 5;
  graceful restart off; long lived graceful restart off;
  bfd on;
}
"""


class Lab:
    def __init__(self):
        if os.geteuid() != 0:
            skip("needs root (network namespaces)")
        for names in (("ip",), ("unshare",), ("nsenter",), ("bird",), ("birdc",),
                      ("redis-server", "valkey-server"), ("redis-cli", "valkey-cli")):
            if not find(*names):
                skip(f"{names[0]} is not installed")
        try:
            import dns.message  # noqa: F401
        except ImportError:
            skip("python3 dnspython not installed")
        if sys.version_info < (3, 11):
            skip("needs Python 3.11 or later")
        if os.environ.get("NETLAB_ROUTER") != "1":
            os.execvpe("unshare", ["unshare", "-n", sys.executable, *sys.argv],
                       dict(os.environ, NETLAB_ROUTER="1"))
        self.procs = []
        self.tmp = tempfile.mkdtemp(prefix="anycast.")
        os.chmod(self.tmp, 0o755)
        try:
            socket.socket(socket.AF_INET6, socket.SOCK_DGRAM).close()
            self.ipv6 = True
        except OSError:
            self.ipv6 = False
            print("  SKIP  IPv6: none here")
        self.svc = [SVC4] + ([SVC6] if self.ipv6 else [])

    def namespace(self):
        p = subprocess.Popen(["unshare", "-n", "sleep", "1800"])
        self.procs.append(p)
        mine = os.readlink("/proc/self/ns/net")
        for _ in range(100):
            if os.readlink(f"/proc/{p.pid}/ns/net") != mine:
                return p.pid
            time.sleep(0.05)
        raise RuntimeError("no namespace")

    def sh(self, *args, ns=None):
        pre = ["nsenter", "-t", str(ns), "-n"] if ns else []
        return subprocess.run([*pre, *args], check=True, capture_output=True, text=True).stdout

    def spawn(self, name, argv, ns=None, env=None):
        pre = ["nsenter", "-t", str(ns), "-n"] if ns else []
        with open(f"{self.tmp}/{name}.log", "ab") as log:
            full = {k: v for k, v in os.environ.items() if not k.endswith("_LISTEN")}
            full.pop("LISTEN_PORT", None)
            full.update(ASAN_OPTIONS="detect_leaks=0", **(env or {}))
            p = subprocess.Popen([*pre, *argv], stdout=log, stderr=log, env=full)
        self.procs.append(p)
        return p

    def log(self, name):
        with open(f"{self.tmp}/{name}.log", errors="replace") as f:
            return f.read()

    def link(self, n, peer):
        """a veth pair: rt<n> here (10.0.n.1), eth0 there (10.0.n.2)"""
        self.sh("ip", "link", "add", f"rt{n}", "type", "veth", "peer", "name", "eth0", "netns",
                str(peer))
        for ns, dev, host in ((None, f"rt{n}", 1), (peer, "eth0", 2)):
            self.sh("ip", "addr", "add", f"10.0.{n}.{host}/24", "dev", dev, ns=ns)
            if self.ipv6:
                self.sh("ip", "addr", "add", f"fd00:{n}::{host}/64", "dev", dev, "nodad", ns=ns)
            self.sh("ip", "link", "set", dev, "up", ns=ns)
        self.sh("ip", "link", "set", "lo", "up", ns=peer)
        self.sh("ip", "route", "add", "default", "via", f"10.0.{n}.1", ns=peer)
        if self.ipv6:
            self.sh("ip", "-6", "route", "add", "default", "via", f"fd00:{n}::1", ns=peer)


class Node:
    def __init__(self, lab, n, last):
        self.lab, self.n, self.last = lab, n, last
        self.name = f"node{n}"
        self.dir = f"{lab.tmp}/{self.name}"
        os.mkdir(self.dir)
        os.chmod(self.dir, 0o755)
        self.ns = lab.namespace()
        lab.link(n, self.ns)
        lab.sh("ip", "addr", "add", f"{SVC4}/32", "dev", "lo", ns=self.ns)
        if lab.ipv6:
            lab.sh("ip", "addr", "add", f"{SVC6}/128", "dev", "lo", "nodad", ns=self.ns)
        self.birdsock = f"{self.dir}/bird.ctl"
        with open(os.path.join(ROOT, "tools", "anycast", "bird.conf.example")) as f:
            conf = f.read()
        conf = conf.replace("10.0.1.", f"10.0.{n}.").replace("fd00:1::", f"fd00:{n}::")
        if not last:
            conf, gone = re.subn(r"protocol static last_\w+ \{.*?\n\}\n", "", conf, flags=re.S)
            assert gone == 2
        if not lab.ipv6:  # no IPv6 sockets here: without the IPv6 session
            conf, gone = re.subn(r"protocol bgp uplink6 \{.*?\n\}\n", "", conf, flags=re.S)
            assert gone == 1
        self.birdconf = f"{self.dir}/bird.conf"
        with open(self.birdconf, "w") as f:
            f.write(conf)
        self.env = {"ANYCASTD_RUN": f"{self.dir}/run",
                    "ANYCASTD_CONFIG": f"{self.dir}/anycast.toml"}

    def kv(self, *args):
        return self.lab.sh(find("redis-cli", "valkey-cli"), *args, ns=self.ns).strip()

    def start_valkey(self):
        self.valkey = self.lab.spawn(
            f"{self.name}-valkey", [find("redis-server", "valkey-server"), "--port", "6379",
                                    "--bind", "127.0.0.1", "--save", "", "--dir", self.dir],
            ns=self.ns)
        for _ in range(100):
            try:
                if self.kv("ping") == "PONG":
                    return
            except subprocess.CalledProcessError:
                pass
            time.sleep(0.05)
        raise RuntimeError("valkey did not start")

    def start_dnsd(self):
        listen = ", ".join([*self.lab.svc, f"10.0.{self.n}.2"])
        self.dnsd = self.lab.spawn(f"{self.name}-dnsd", [DNSD], ns=self.ns,
                                   env={"DNS_LISTEN": listen, "DNS_VALKEY_HOST": "127.0.0.1",
                                        "DNS_VALKEY_PORT": "6379"})

    def start_bird(self):
        self.bird = self.lab.spawn(f"{self.name}-bird", [find("bird"), "-f", "-c", self.birdconf,
                                                         "-s", self.birdsock], ns=self.ns)

    def start_checker(self, healthy_after):
        with open(self.env["ANYCASTD_CONFIG"], "w") as f:
            f.write(f'bird_socket = "{self.birdsock}"\n[service.dnsd]\n'
                    f"addresses = {self.lab.svc!r}\nzone = \"example.local\"\n"
                    f"interval = 2\ntimeout = 1\nfail_after = 3\n"
                    f"healthy_after = {healthy_after}\ndrain_wait = 10\n"
                    f"last_resort = {str(self.last).lower()}\n")
        self.checker = self.lab.spawn(f"{self.name}-anycastd",
                                      [sys.executable, ANYCASTD, "run"], ns=self.ns,
                                      env=self.env)

    def anycastd(self, *args):
        return subprocess.run(["nsenter", "-t", str(self.ns), "-n", sys.executable, ANYCASTD,
                               *args], env=dict(os.environ, **self.env), capture_output=True,
                              text=True, check=False, timeout=60)


class Client(threading.Thread):
    """Asks all along; a query is lost when the retry is not answered either."""

    def __init__(self, lab, ns):
        super().__init__(daemon=True)
        self.lab, self.ns = lab, ns
        self.lost, self.answered = [], 0
        self.done = threading.Event()

    def run(self):
        import dns.message
        import ctypes

        with open(f"/proc/{self.ns}/ns/net") as f:  # this thread only
            if ctypes.CDLL(None, use_errno=True).setns(f.fileno(), CLONE_NEWNET) != 0:
                raise OSError(ctypes.get_errno(), "setns")
        i = 0
        while not self.done.is_set():
            addr = self.lab.svc[i % len(self.lab.svc)]
            i += 1
            q = dns.message.make_query("example.local", "SOA")
            wire = q.to_wire()
            for _try in range(2):
                family = socket.AF_INET6 if ":" in addr else socket.AF_INET
                try:
                    with socket.socket(family, socket.SOCK_DGRAM) as s:
                        s.settimeout(1)
                        s.connect((addr, 53))
                        s.send(wire)
                        if s.recv(4096)[:2] == wire[:2]:
                            self.answered += 1
                            break
                except OSError:
                    pass
            else:
                self.lost.append((time.monotonic(), addr))
            self.done.wait(0.05)


def main():
    lab = Lab()
    lab.sh("ip", "link", "set", "lo", "up")
    lab.sh("sysctl", "-qw", "net.ipv4.ip_forward=1", "net.ipv4.fib_multipath_hash_policy=1")
    if lab.ipv6:
        lab.sh("sysctl", "-qw", "net.ipv6.conf.all.forwarding=1",
               "net.ipv6.fib_multipath_hash_policy=1")
    n1, n2 = Node(lab, 1, last=True), Node(lab, 2, last=False)
    nodes = (n1, n2)
    client_ns = lab.namespace()
    lab.link(3, client_ns)

    families = [4] + ([6] if lab.ipv6 else [])
    conf = ROUTER % {"kernel6": "protocol kernel k6 { merge paths on; ipv6 { import none; "
                                "export all; }; }" if lab.ipv6 else ""}
    for node in nodes:
        for f in families:
            mine, theirs = ((f"10.0.{node.n}.1", f"10.0.{node.n}.2") if f == 4 else
                            (f"fd00:{node.n}::1", f"fd00:{node.n}::2"))
            conf += (f"protocol bgp n{node.n}_{f} from node {{\n  neighbor {theirs} as 65010;\n"
                     f"  local {mine} as 65000;\n  ipv{f} {{ import all; export none; }};\n}}\n")
    rconf, rsock = f"{lab.tmp}/router.conf", f"{lab.tmp}/router.ctl"
    with open(rconf, "w") as f:
        f.write(conf)

    def routes(node, family):
        """what the router has from this node, or None"""
        svc = f"{SVC4}/32" if family == 4 else f"{SVC6}/128"
        out = lab.sh(find("birdc"), "-s", rsock, "show", "route", "protocol",
                     f"n{node.n}_{family}", "all")
        return out if svc in out else None

    def announced(node):
        return all(routes(node, f) for f in families)

    def silent(node):
        return not any(routes(node, f) for f in families)

    def as_svc(node):
        """announced as a healthy node, not as the last resort"""
        return all((r := routes(node, f)) and LAST_RESORT not in r for f in families)

    def only_last_resort():
        return silent(n2) and all((r := routes(n1, f)) and LAST_RESORT in r for f in families)

    def kernel_nodes():
        """the nodes the router forwards the service addresses to"""
        out = lab.sh("ip", "route", "show", SVC4)
        return {n for n in (1, 2) if f"via 10.0.{n}.2 " in out}

    def wait(fn, seconds):
        start = time.monotonic()
        while time.monotonic() - start < seconds:
            if fn():
                return time.monotonic() - start
            time.sleep(0.05)
        return None

    def within(fn, seconds, what, limit=None):
        took = wait(fn, limit or seconds + 5)
        return check(took is not None and took <= seconds,
                     f"{what} ({'never' if took is None else f'{took:.1f} s'})")

    def healthy():
        return as_svc(n1) and as_svc(n2) and kernel_nodes() == {1, 2}

    lab.spawn("router-bird", [find("bird"), "-f", "-c", rconf, "-s", rsock])
    for node in nodes:
        node.start_valkey()
        node.kv("set", "config:rrl_enabled", "0")  # one client asks 20 times a second
        node.kv("set", "config:nsid", node.name)
        node.start_dnsd()
        node.start_bird()
    time.sleep(3)
    began = time.monotonic()
    for node in nodes:
        node.start_checker(30)

    print("-- start")
    check(wait(lambda: announced(n1), 20) is not None and only_last_resort(),
          "at first only the last-resort route")
    client = Client(lab, client_ns)
    client.start()
    time.sleep(max(0, began + 25 - time.monotonic()))
    check(only_last_resort(), "still only that, 25 s after the start")
    took = wait(healthy, 40)
    after = time.monotonic() - began
    check(took is not None and after >= 30, f"both nodes announced after {after:.0f} s")
    time.sleep(3)
    check(not client.lost and client.answered > 100,
          f"no query lost so far ({client.answered} answered, {len(client.lost)} lost)")

    # from here on a shorter healthy_after, so that the test does not wait 30 s each time
    for node in nodes:
        node.checker.terminate()
        node.checker.wait(10)
        node.start_checker(4)
    check(wait(healthy, 40) is not None, "checkers restarted")

    print("-- drain, as `systemctl stop dnsd` does")
    time.sleep(2)
    mark = len(client.lost)
    r = n2.anycastd("drain", "dnsd")
    check(r.returncode == 0, f"drain returns 0 {r.stderr.strip()[-200:]}")
    check(silent(n2), "node 2 announces nothing")
    n2.dnsd.terminate()
    n2.dnsd.wait(10)
    time.sleep(3)
    check(len(client.lost) == mark, f"no query lost ({len(client.lost) - mark} lost)")
    n2.start_dnsd()
    n2.anycastd("undrain", "dnsd")
    check(wait(healthy, 40) is not None, "announced again after undrain")

    print("-- kill -9 of dnsd")
    n2.dnsd.kill()
    n2.dnsd.wait()
    within(lambda: silent(n2), 10, "withdrawn within 10 s")
    n2.start_dnsd()
    check(wait(healthy, 40) is not None, "announced again")

    print("-- Valkey of one node stopped")
    n2.kv("config", "set", "save", "3600 1")  # keep the data for the restart
    n2.valkey.terminate()
    n2.valkey.wait(10)
    within(lambda: silent(n2), 10, "withdrawn within 10 s")
    n2.start_valkey()
    check(wait(healthy, 60) is not None, "announced again")

    print("-- BIRD frozen")
    n2.bird.send_signal(signal.SIGSTOP)
    within(lambda: silent(n2) and kernel_nodes() == {1}, 2, "route gone within 2 s")
    n2.bird.send_signal(signal.SIGCONT)
    check(wait(healthy, 150) is not None, "announced again")

    print("-- anycastd killed")
    n2.checker.kill()
    n2.checker.wait()
    start = time.monotonic()
    n2.anycastd("withdraw")  # what ExecStopPost= of its unit does
    within(lambda: silent(n2), 5 - (time.monotonic() - start), "withdrawn within 5 s")
    n2.start_checker(4)
    check(wait(healthy, 40) is not None, "announced again")

    print("-- checks fail on both nodes")
    for node in nodes:
        node.dnsd.kill()
        node.dnsd.wait()
    within(only_last_resort, 10, "only the last-resort route is left")
    check(kernel_nodes() == {1}, "and it is the one used")
    for node in nodes:
        node.start_dnsd()
    check(wait(healthy, 40) is not None, "both announced again")

    print("-- the last-resort node drained")
    r = n1.anycastd("drain", "dnsd")
    check(r.returncode == 0 and silent(n1), "it announces nothing")
    check(as_svc(n2) and kernel_nodes() == {2}, "the other node answers")

    client.done.set()
    client.join(10)
    for p in reversed(lab.procs):
        if p.poll() is None:
            p.send_signal(signal.SIGCONT)
            p.terminate()
            try:
                p.wait(5)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()
    if FAILED:
        for name in sorted(os.listdir(lab.tmp)):
            if name.endswith(".log"):
                print(f"----- {name}\n{lab.log(name[:-4])[-2000:]}")
        print(f"{len(FAILED)} FAILED")
        return 1
    print("ALL TESTS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
