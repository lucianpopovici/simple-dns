#!/usr/bin/env python3
"""What the `make check-listen-*` tests share (CLAUDE-anycast.md).

Two network namespaces joined by a veth pair: the node, where the daemons and a
Valkey of the test's own run, and a client. Both are unnamed, so they are gone
when the processes in them are: nothing has to be removed afterwards.

  node    veth 10.99.0.1, 2001:db8:99::1   (the address of the network card)
          lo   192.0.2.53, .54, 2001:db8::53, ::54   (service addresses)
  client  veth 10.99.0.2, 2001:db8:99::2

Needs root. Without it, or a program it needs, a test says SKIP and succeeds,
unless CHECK_STRICT=1.
"""
import contextlib
import ctypes
import os
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time

NODE4, CLIENT4 = "10.99.0.1", "10.99.0.2"
NODE6, CLIENT6 = "2001:db8:99::1", "2001:db8:99::2"
SVC4 = ["192.0.2.53", "192.0.2.54"]
SVC6 = ["2001:db8::53", "2001:db8::54"]
CLONE_NEWNET = 0x40000000

FAILED = []


def check(ok, what):
    print(f"  {'PASS' if ok else 'FAIL'}  {what}", flush=True)
    if not ok:
        FAILED.append(what)
    return ok


def skip(why):
    print(f"  SKIP  {why}")
    sys.exit(1 if os.environ.get("CHECK_STRICT") == "1" else 0)


def find(*names):
    for n in names:
        p = shutil.which(n) or shutil.which(n, path="/usr/sbin:/sbin")
        if p:
            return p
    return None


def family(addr):
    return socket.AF_INET6 if ":" in addr else socket.AF_INET


class Lab:
    def __init__(self, needs=()):
        if os.geteuid() != 0:
            skip("needs root (network namespaces)")
        for names in (("ip",), ("unshare",), ("redis-server", "valkey-server"),
                      ("redis-cli", "valkey-cli"), ("openssl",), *needs):
            if not find(*names):
                skip(f"{names[0]} is not installed")
        try:
            import dns.message  # noqa: F401
        except ImportError:
            skip("python3 dnspython not installed")
        if os.environ.get("NETLAB_NODE") != "1":
            env = dict(os.environ, NETLAB_NODE="1")
            os.execvpe("unshare", ["unshare", "-n", sys.executable, *sys.argv], env)
        self.procs = []
        self.ipv6 = True
        try:
            socket.socket(socket.AF_INET6, socket.SOCK_DGRAM).close()
        except OSError:
            self.ipv6 = False
            print("  SKIP  IPv6: none here")
        self.tmp = tempfile.mkdtemp(prefix="netlab.")
        os.chmod(self.tmp, 0o755)
        self.addrs = SVC4 + (SVC6 if self.ipv6 else [])
        self._net()
        self._valkey()

    def sh(self, *args, ns=None, **kw):
        pre = ["nsenter", "-t", str(ns), "-n"] if ns else []
        return subprocess.run([*pre, *args], check=True, capture_output=True, **kw)

    def _net(self):
        peer = subprocess.Popen(["unshare", "-n", "sleep", "900"])
        self.procs.append(peer)
        mine = os.readlink("/proc/self/ns/net")
        for _ in range(100):
            if os.readlink(f"/proc/{peer.pid}/ns/net") != mine:
                break
            time.sleep(0.05)
        self.peer = peer.pid
        self.sh("ip", "link", "add", "lt0", "type", "veth", "peer", "name", "lt1")
        self.sh("ip", "link", "set", "lt1", "netns", str(peer.pid))
        for ns, dev, v4, v6 in ((None, "lt0", NODE4, NODE6), (peer.pid, "lt1", CLIENT4, CLIENT6)):
            self.sh("ip", "link", "set", "lo", "up", ns=ns)
            self.sh("ip", "addr", "add", f"{v4}/24", "dev", dev, ns=ns)
            if self.ipv6:
                self.sh("ip", "addr", "add", f"{v6}/64", "dev", dev, "nodad", ns=ns)
            self.sh("ip", "link", "set", dev, "up", ns=ns)
        for a in SVC4:
            self.sh("ip", "addr", "add", f"{a}/32", "dev", "lo")
        self.sh("ip", "route", "add", "192.0.2.0/24", "via", NODE4, ns=peer.pid)
        if self.ipv6:
            for a in SVC6:
                self.sh("ip", "addr", "add", f"{a}/128", "dev", "lo", "nodad")
            self.sh("ip", "-6", "route", "add", "2001:db8::/64", "via", NODE6, ns=peer.pid)

    def _valkey(self):
        self.spawn("valkey", [find("redis-server", "valkey-server"), "--port", "6379", "--bind",
                              "127.0.0.1", "--save", "", "--dir", self.tmp])
        for _ in range(100):
            if self.kv("ping", check=False) == "PONG":
                break
            time.sleep(0.05)
        crt, key = f"{self.tmp}/cert.pem", f"{self.tmp}/key.pem"
        self.sh("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                "-nodes", "-days", "2", "-subj", "/CN=ns1.example.local", "-addext",
                "subjectAltName=DNS:ns1.example.local", "-keyout", key, "-out", crt)
        for name, path in (("config:tls_cert_pem", crt), ("config:tls_key_pem", key)):
            with open(path) as f:
                self.kv("-x", "set", name, input=f.read())

    def kv(self, *args, check=True, input=None):
        r = subprocess.run([find("redis-cli", "valkey-cli"), "--raw", *args], input=input,
                           capture_output=True, text=True, check=False)
        if check and r.returncode != 0:
            raise RuntimeError(f"valkey {args}: {r.stderr}{r.stdout}")
        return r.stdout.strip()

    def spawn(self, name, argv, env=None):
        log = open(f"{self.tmp}/{name}.log", "ab")
        full = {k: v for k, v in os.environ.items() if not k.endswith("_LISTEN")}
        full.pop("LISTEN_PORT", None)
        full.update(ASAN_OPTIONS="detect_leaks=0", DNS_VALKEY_HOST="127.0.0.1",
                    DNS_VALKEY_PORT="6379", **(env or {}))
        p = subprocess.Popen(argv, stdout=log, stderr=log, env=full)
        log.close()
        self.procs.append(p)
        return p

    def log(self, name):
        with open(f"{self.tmp}/{name}.log", errors="replace") as f:
            return f.read()

    def stop(self, p):
        if p.poll() is None:
            p.send_signal(signal.SIGTERM)
            try:
                p.wait(5)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()

    def exits(self, p, seconds=20):
        """the exit status of a program that is expected to end by itself"""
        try:
            return p.wait(seconds)
        except subprocess.TimeoutExpired:
            self.stop(p)
            return None

    @contextlib.contextmanager
    def client_side(self):
        """sockets made in here belong to the client's namespace"""
        libc = ctypes.CDLL(None, use_errno=True)
        with open("/proc/self/ns/net") as mine, open(f"/proc/{self.peer}/ns/net") as theirs:
            if libc.setns(theirs.fileno(), CLONE_NEWNET) != 0:
                raise OSError(ctypes.get_errno(), "setns")
            try:
                yield
            finally:
                if libc.setns(mine.fileno(), CLONE_NEWNET) != 0:
                    raise OSError(ctypes.get_errno(), "setns back")

    def socket(self, addr, kind, client=True):
        with self.client_side() if client else contextlib.nullcontext():
            s = socket.socket(family(addr), kind)
        s.settimeout(3)
        return s

    def close(self):
        for p in reversed(self.procs):
            self.stop(p)
        if FAILED:
            for name in sorted(os.listdir(self.tmp)):
                if name.endswith(".log"):
                    print(f"----- {name}\n{self.log(name[:-4])[-3000:]}")
            print(f"{len(FAILED)} FAILED")
            sys.exit(1)
        print("ALL TESTS PASSED")


def recv_exact(s, n):
    b = b""
    while len(b) < n:
        got = s.recv(n - len(b))
        if not got:
            raise OSError("closed early")
        b += got
    return b


def udp(lab, addr, port, wire, client=True, src=None):
    """(answer, address it came from). The socket is not connected, so an answer
    from another address arrives too, and is seen for what it is."""
    with lab.socket(addr, socket.SOCK_DGRAM, client) as s:
        if src:
            s.bind((src, 0))
        s.sendto(wire, (addr, port))
        data, frm = s.recvfrom(4096)
        return data, frm[0]


def tcp(lab, addr, port, wire, tls=False, client=True):
    with lab.socket(addr, socket.SOCK_STREAM, client) as s:
        s.connect((addr, port))
        if tls:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE  # the test is of where it listens
            s = ctx.wrap_socket(s)
        with s:
            s.sendall(struct.pack(">H", len(wire)) + wire)
            n = struct.unpack(">H", recv_exact(s, 2))[0]
            return recv_exact(s, n), addr


def closed(lab, addr, port, wire, stream):
    """True if nothing listens there (refused, not merely silent)"""
    try:
        with lab.socket(addr, socket.SOCK_STREAM if stream else socket.SOCK_DGRAM) as s:
            s.connect((addr, port))
            if not stream:
                s.send(wire)
                s.recv(4096)
        return False
    except ConnectionRefusedError:
        return True
    except OSError:
        return False
