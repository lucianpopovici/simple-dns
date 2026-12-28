#!/usr/bin/env python3
"""End-to-end probe of doh3d (make check-doh3, CLAUDE-DoH3.md Add 3).

  doh3_probe.py DOH3D RESOLVERD POLICY_TEST

Starts doh3d against the running Valkey, first in front of a stub backend
(which records the client named in each PROXY v2 header, delays names starting
"slow" and never answers names starting "lost"), then in front of resolverd.
Restores what it changes. Refuses to touch existing policy:* keys.
"""
import asyncio
import base64
import os
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time

import dns.flags
import dns.message
import dns.rcode
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.h3.connection import H3Connection, encode_frame
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.connection import QuicConnection
from aioquic.quic.events import ConnectionTerminated, StreamDataReceived, StreamReset

PORT, STUB, RESOLVER, UP = 18944, 18945, 18946, 18947
ADN = "doh3.test"
TYPE = "application/dns-message"
SIG = b"\r\n\r\n\x00\r\nQUIT\n"
KEYS = ["config:" + k for k in (
    "doh3_enabled", "doh3_port", "doh3_dns_port", "doh3_adn", "doh3_max_conns", "doh3_workers",
    "doh3_relay_timeout_ms", "https_port", "doh_tls_port", "doh_backend", "tls_cert_pem",
    "tls_key_pem", "policy_enabled", "policy_token_key", "policy_default")] + ["cert:current"]

failed = False
seen_clients = []


def check(ok, what):
    global failed
    print("  %s  %s" % ("PASS" if ok else "FAIL", what))
    failed = failed or not ok


def vk(*args):
    cli = "valkey-cli" if subprocess.run(["sh", "-c", "command -v valkey-cli"],
                                         capture_output=True).returncode == 0 else "redis-cli"
    return subprocess.run([cli, "--raw", *args], check=True, capture_output=True,
                          text=True).stdout.rstrip("\n")


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def query(name, pad=0):
    q = dns.message.make_query(name, "A")
    q.id = 0
    return q.to_wire() + b"\0" * pad


# ── backends ────────────────────────────────────────────────────────────────
def stub():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 22)
    s.bind(("127.0.0.1", STUB))

    def reply(msg, src):
        first = msg[13:16].lower()
        if first == b"los":
            return
        if first == b"slo":
            time.sleep(2)
        out = msg[:2] + struct.pack("!H", 0x8180) + msg[4:512]
        if first == b"big":
            out += b"\xaa" * (43000 - len(out))
        s.sendto(out, src)

    def loop():
        while True:
            d, src = s.recvfrom(65535)
            if not d.startswith(SIG):
                continue
            alen = struct.unpack("!H", d[14:16])[0]
            seen_clients.append(socket.inet_ntoa(d[16:20]) if d[13] >> 4 == 1
                                else socket.inet_ntop(socket.AF_INET6, d[16:32]))
            threading.Thread(target=reply, args=(d[16 + alen:], src), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()


def upstream():
    """resolverd's upstream: an A record for anything but lost*."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", UP))

    def loop():
        while True:
            d, src = s.recvfrom(4096)
            q = dns.message.from_wire(d)
            if q.question[0].name.to_text().lower().startswith("lost"):
                continue
            r = dns.message.make_response(q)
            r.flags |= dns.flags.RA
            r.answer.append(dns.rrset.from_text(q.question[0].name, 60, "IN", "A", "192.0.2.10"))
            s.sendto(r.to_wire(), src)

    threading.Thread(target=loop, daemon=True).start()


# ── client ──────────────────────────────────────────────────────────────────
class Client(QuicConnectionProtocol):
    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.http = H3Connection(self._quic)
        self.replies = {}  # stream -> {"status", "headers", "body", "done"}
        self.resets = {}
        self.closed = None
        self.goaway = False
        self.changed = asyncio.Event()

    def quic_event_received(self, event):
        if isinstance(event, ConnectionTerminated):
            self.closed = event.error_code
        elif isinstance(event, StreamReset):
            self.resets[event.stream_id] = event.error_code
        elif isinstance(event, StreamDataReceived) and event.stream_id % 4 == 3:
            # the server's control stream: a GOAWAY frame has type 7
            if self.replies and event.data[:1] == b"\x07":
                self.goaway = True
        for e in self.http.handle_event(event):
            if not isinstance(e, (HeadersReceived, DataReceived)):
                continue
            r = self.replies.setdefault(e.stream_id, {"status": None, "headers": {}, "body": b"",
                                                      "done": False})
            if isinstance(e, HeadersReceived):
                r["headers"] = {k.decode(): v.decode() for k, v in e.headers}
                r["status"] = int(r["headers"][":status"])
            elif isinstance(e, DataReceived):
                r["body"] += e.data
            r["done"] = r["done"] or e.stream_ended
        self.changed.set()

    def send(self, method="POST", path="/dns-query", body=None, ctype=TYPE, end=True, extra=()):
        sid = self._quic.get_next_available_stream_id()
        headers = [(b":method", method.encode()), (b":scheme", b"https"),
                   (b":authority", ADN.encode()), (b":path", path.encode())]
        if body is not None:
            headers.append((b"content-type", ctype.encode()))
        headers += list(extra)
        self.http.send_headers(sid, headers, end_stream=body is None and end)
        if body is not None:
            self.http.send_data(sid, body, end_stream=end)
        self.transmit()
        return sid

    async def until(self, done, timeout):
        end = time.monotonic() + timeout
        while not done():
            self.changed.clear()
            left = end - time.monotonic()
            if left <= 0:
                return False
            try:
                await asyncio.wait_for(self.changed.wait(), left)
            except asyncio.TimeoutError:
                pass
        return True

    async def reply(self, sid, timeout=12):
        await self.until(lambda: self.replies.get(sid, {}).get("done") or sid in self.resets
                         or self.closed is not None, timeout)
        return self.replies.get(sid, {"status": None, "headers": {}, "body": b"", "done": False})

    async def ask(self, **kw):
        return await self.reply(self.send(**kw))

    def chain(self):
        tls = self._quic.tls
        return tls._peer_certificate, len(tls._peer_certificate_chain)


async def connect(src="127.0.0.1", host="127.0.0.1"):
    conf = QuicConfiguration(is_client=True, alpn_protocols=["h3"], server_name=ADN)
    conf.verify_mode = ssl.CERT_NONE
    loop = asyncio.get_running_loop()
    transport, proto = await loop.create_datagram_endpoint(
        lambda: Client(QuicConnection(configuration=conf)), local_addr=(src, 0))
    # aioquic tells paths apart by the whole address: the 4-tuple on IPv6
    proto.connect((host, PORT, 0, 0) if ":" in host else (host, PORT))
    await asyncio.wait_for(proto.wait_connected(), 5)
    return proto


def drop(c):
    c.close()
    c._transport.close()


def rcode(r):
    if r["status"] != 200:
        return "HTTP %s" % r["status"]
    return dns.rcode.to_text(dns.message.from_wire(r["body"]).rcode())


# ── certificates and the daemon ─────────────────────────────────────────────
def make_pems(d):
    ec = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes"]

    def run(*a):
        subprocess.run(["openssl", *a], check=True, capture_output=True, cwd=d)

    run("req", "-x509", *ec, "-keyout", "ca.key", "-out", "ca.pem", "-days", "2", "-subj", "/CN=ca")
    pems = {}
    for n, host in (("one", ADN), ("two", ADN), ("other", "elsewhere.test")):
        run("req", *ec, "-keyout", n + ".key", "-out", n + ".csr", "-subj", "/CN=" + host)
        with open(os.path.join(d, n + ".ext"), "w") as f:
            f.write("subjectAltName=DNS:%s\n" % host)
        run("x509", "-req", "-in", n + ".csr", "-CA", "ca.pem", "-CAkey", "ca.key",
            "-CAcreateserial", "-out", n + ".pem", "-days", "2", "-extfile", n + ".ext")
        pems[n] = "".join(open(os.path.join(d, f)).read()
                          for f in (n + ".pem", "ca.pem", n + ".key"))
    return pems


class Daemon:
    def __init__(self, argv, **env):
        self.log = tempfile.NamedTemporaryFile("w+", delete=False).name
        self.p = subprocess.Popen(argv, stdout=open(self.log, "w"), stderr=subprocess.STDOUT,
                                  env=dict(os.environ, ASAN_OPTIONS="detect_leaks=0", **env))

    def text(self):
        with open(self.log) as f:
            return f.read()

    def stop(self):
        if self.p.poll() is None:
            self.p.send_signal(signal.SIGTERM)
            try:
                self.p.wait(10)
            except subprocess.TimeoutExpired:
                self.p.kill()
        return self.p.returncode


daemons = []


def start(argv, **env):
    d = Daemon(argv, **env)
    daemons.append(d)
    time.sleep(1.2)
    return d


def finished(d, name):
    code = d.stop()
    text = d.text()
    ok = code == 0 or (name != "doh3d" and code in (0, -15))
    check(ok and "Sanitizer" not in text and "runtime error" not in text,
          "%s: exits cleanly, no sanitiser report (%s)" % (name, code))
    if not ok or "Sanitizer" in text or "runtime error" in text:
        print("\n".join(text.splitlines()[-40:]))


def refuses(doh3d, what, *settings):
    """doh3d must exit on its own with these settings."""
    for k, v in settings:
        vk("set", k, v)
    d = Daemon([doh3d])
    try:
        code = d.p.wait(5)
    except subprocess.TimeoutExpired:
        d.p.kill()
        code = None
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    probe.bind(("0.0.0.0", PORT))
    probe.close()
    check(code not in (None, 0), what)


def startup_cases(doh3d, pems):
    refuses(doh3d, "doh3_enabled=0: exits without binding", ("config:doh3_enabled", "0"))
    vk("set", "config:doh3_enabled", "1")
    refuses(doh3d, "a certificate that does not cover doh3_adn is rejected",
            ("cert:current", pems["other"]))
    vk("set", "cert:current", pems["one"])
    refuses(doh3d, "the same port as apid's https_port is refused",
            ("config:https_port", str(PORT)))
    vk("del", "config:https_port")
    refuses(doh3d, "the doh_tls_port with a dnsd backend is refused",
            ("config:doh_tls_port", str(PORT)))
    vk("del", "config:doh_tls_port")


async def request_rows(c):
    q = query("a.example")
    r = await c.ask(body=q)
    check(rcode(r) == "NOERROR" and r["headers"].get("content-type") == TYPE
          and r["headers"].get("cache-control") == "max-age=0"
          and r["headers"].get("content-length") == str(len(r["body"])),
          "POST is relayed, with its response headers")
    r = await c.ask(method="GET", path="/dns-query?dns=" + b64(q))
    check(rcode(r) == "NOERROR", "GET is relayed")
    rows = [
        (404, "another path", dict(path="/health", method="GET")),
        (404, "a token while policy is off", dict(path="/dns-query/" + "A" * 32, body=q)),
        (405, "another method", dict(method="PUT", body=q)),
        (415, "another content type", dict(body=q, ctype="text/plain")),
        (400, "no dns parameter", dict(method="GET")),
        (400, "an undecodable dns parameter", dict(method="GET", path="/dns-query?dns=!!!!")),
        (400, "a message under 12 bytes", dict(body=b"short")),
        (413, "a message over 8192 bytes", dict(body=q + b"\0" * 8200)),
        (414, "a :path too long to hold one",
         dict(method="GET", path="/dns-query?dns=" + "A" * 11500)),
        (431, "an oversized header section",
         dict(body=q, extra=[(b"x-pad", b"a" * 17000)])),
    ]
    for want, what, kw in rows:
        sid = c.send(**kw)
        r = await c.reply(sid)
        got = r["status"]
        if want == 431 and c.resets.get(sid) == 0x107:
            got = want  # nghttp3 refuses it itself: H3_EXCESSIVE_LOAD
        check(got == want, "%s: %s (%s)" % (what, want, got))
    big = query("max.example")
    big += b"\0" * (8192 - len(big))
    r = await c.ask(method="GET", path="/dns-query?dns=" + b64(big))
    check(r["status"] == 200, "a GET of exactly 8192 bytes is accepted (%s)" % r["status"])
    check(c.closed is None, "the connection survived all of them")


async def stub_cases(pems):
    try:
        socket.socket(socket.AF_INET6, socket.SOCK_DGRAM).bind(("::1", 0))
    except OSError:
        print("  SKIP  no IPv6 here: ::1 not tried")
    else:
        try:
            six = await connect(src="::1", host="::1")
            check(rcode(await six.ask(body=query("six.example"))) == "NOERROR",
                  "a query over ::1 is answered")
            drop(six)
        except asyncio.TimeoutError:
            check(False, "a query over ::1 is answered (no handshake)")
    c = await connect()
    seen_clients.clear()
    await request_rows(c)
    drop(c)

    seen_clients.clear()
    c = await connect(src="127.1.0.1")
    await c.ask(body=query("who.example"))
    check(seen_clients == ["127.1.0.1"], "the relay names the HTTP/3 client: %s" % seen_clients)

    start_t = time.monotonic()
    slow = [c.send(body=query("slow%d.example" % i)) for i in range(5)]
    r = await c.ask(body=query("fast.example"))
    fast = time.monotonic() - start_t
    rs = [await c.reply(s) for s in slow]
    total = time.monotonic() - start_t
    check(rcode(r) == "NOERROR" and fast < 0.5 and all(x["status"] == 200 for x in rs)
          and total < 3, "5 slow queries do not delay a fast one (%.2f s, %.1f s)" % (fast, total))

    r = await c.ask(body=query("big.example"))
    check(r["status"] == 200 and len(r["body"]) == 43000, "a 43 KB response arrives whole")

    good = 0
    for i in range(30):
        sids = [c.send(body=query("n%d-%d.example" % (i, k))) for k in range(20)]
        for s in sids:
            good += (await c.reply(s))["status"] == 200
    check(good == 600, "600 requests on one connection, 20 at a time (%d)" % good)

    stalled = c.send(body=b"\0" * 4, end=False)
    start_t = time.monotonic()
    r = await c.ask(body=query("next.example"))
    check(rcode(r) == "NOERROR" and time.monotonic() - start_t < 1,
          "a stalled request does not delay another")
    await c.until(lambda: stalled in c.resets, 8)
    took = time.monotonic() - start_t
    check(c.resets.get(stalled) == 0x10d and 4 < took < 7 and c.closed is None,
          "it is reset after 5 s with H3_REQUEST_INCOMPLETE (%.1f s, %s)"
          % (took, c.resets.get(stalled)))

    c.send(body=query("lost.example"))
    drop(c)
    c = await connect()
    check(rcode(await c.ask(body=query("after.example"))) == "NOERROR",
          "a client leaving during its query does not disturb the server")

    # a SETTINGS frame on a request stream
    sid = c._quic.get_next_available_stream_id()
    c._quic.send_stream_data(sid, encode_frame(0x4, b""), end_stream=False)
    c.transmit()
    await c.until(lambda: c.closed is not None, 3)
    check(c.closed == 0x105, "a SETTINGS frame on a request stream closes it: 0x105 (%s)" % c.closed)
    drop(c)

    c = await connect()
    leaf, n = c.chain()
    check(n == 1, "one CA certificate is sent (%d)" % n)
    for pem in ("two", "one", "two"):
        vk("set", "cert:current", pems[pem])
        await asyncio.sleep(0.5)
    fresh = await connect()
    new_leaf, n = fresh.chain()
    check(new_leaf != leaf and n == 1, "new connections get the new certificate, one CA")
    check(rcode(await c.ask(body=query("old.example"))) == "NOERROR", "an open one survives")
    vk("set", "cert:current", pems["other"])
    await asyncio.sleep(0.7)
    again = await connect()
    check(again.chain()[0] == new_leaf, "a certificate for another name is not taken up")
    for x in (c, fresh, again):
        drop(x)


async def overload():
    """One worker, a backend that stays silent: the 1024-job queue fills."""
    cs = [await connect() for _ in range(12)]
    sent = [(c, c.send(body=query("lost%d.example" % k))) for c in cs for k in range(100)]
    await cs[-1].until(lambda: any(r.get("status") == 503 for c in cs for r in c.replies.values()),
                       5)
    await asyncio.sleep(1.5)
    busy = sum(r.get("status") == 503 for c in cs for r in c.replies.values())
    check(150 <= busy <= 200, "over 1024 queued relays: 503 (%d of %d)" % (busy, len(sent)))
    for c in cs:
        drop(c)


async def limits():
    a = await connect()
    b = await connect()
    await b.until(lambda: b.closed is not None, 3)
    check(b.closed == 0x107 and a.closed is None,
          "over doh3_max_conns: H3_EXCESSIVE_LOAD (%s)" % b.closed)
    drop(a)
    drop(b)


async def shutdown(daemon):
    c = await connect()
    await c.ask(body=query("warm.example"))
    sid = c.send(body=query("slow.example"))
    await asyncio.sleep(0.3)
    daemon.p.send_signal(signal.SIGTERM)
    r = await c.reply(sid, 6)
    check(rcode(r) == "NOERROR", "SIGTERM: a request in progress is still answered")
    await c.until(lambda: c.closed is not None, 6)
    check(c.goaway and c.closed == 0x100,
          "with GOAWAY, then H3_NO_ERROR (%s, %s)" % (c.goaway, c.closed))
    drop(c)


async def resolverd_cases():
    c = await connect()
    r = await c.ask(body=query("a.example"))
    check(rcode(r) == "NOERROR" and r["body"][-4:] == bytes([192, 0, 2, 10]),
          "resolverd: POST resolves")
    r = await c.ask(method="GET", path="/dns-query?dns=" + b64(query("b.example")))
    check(rcode(r) == "NOERROR", "resolverd: GET resolves")
    outside = await connect(src="127.1.0.1")
    r = await outside.ask(body=query("c.example"))
    check(rcode(r) == "REFUSED", "resolverd: outside RESOLVERD_ALLOW is REFUSED (%s)" % rcode(r))
    start_t = time.monotonic()
    r = await c.ask(body=query("lost.example"))
    check(rcode(r) == "SERVFAIL", "resolverd: a silent upstream gives 200 SERVFAIL, not 502 (%s "
          "after %.1f s)" % (rcode(r), time.monotonic() - start_t))
    drop(c)
    drop(outside)


async def token_cases(policy_test):
    token = b64(os.urandom(24))
    import hashlib
    text = ("policy staff\n  identify token=sha256:%s as=alice/phone\n  allow\n"
            "policy guests\n  identify net=127.0.0.0/8\n  refuse name=held.example\n  allow\n"
            % hashlib.sha256(token.encode()).hexdigest())
    with tempfile.NamedTemporaryFile("w", delete=False) as f:
        f.write(text)
    vk("set", "config:policy_token_key", os.urandom(32).hex())
    vk("set", "config:policy_enabled", "1")
    for cmd in ("put", "activate"):
        out = subprocess.run([policy_test, cmd] + ([f.name] if cmd == "put" else ["1"]),
                             capture_output=True, text=True)
        if out.returncode:
            print(out.stderr)
    os.unlink(f.name)
    await asyncio.sleep(1.5)
    c = await connect(src="127.1.0.1")  # outside RESOLVERD_ALLOW
    r = await c.ask(body=query("held.example"))
    check(rcode(r) == "REFUSED" and r["headers"].get("cache-control") == "no-store",
          "policy on: no token from outside is REFUSED, no-store")
    r = await c.ask(body=query("held.example"), path="/dns-query/" + token)
    check(rcode(r) == "NOERROR", "a known token is answered from anywhere (%s)" % rcode(r))
    r = await c.ask(body=query("held.example"), path="/dns-query/" + b64(os.urandom(24)))
    check(r["status"] == 404, "an unknown token is a 404 (%s)" % r["status"])
    drop(c)
    return token


def main():
    doh3d, resolverd, policy_test = (os.path.abspath(a) for a in sys.argv[1:4])
    if vk("keys", "policy:*").strip():
        print("  SKIP  Valkey already holds policy:* keys; not touching them")
        return 0
    saved = {k: vk("get", k) for k in KEYS if vk("exists", k) == "1"}
    d = tempfile.mkdtemp()
    try:
        pems = make_pems(d)
        stub()
        upstream()
        for k in KEYS:
            vk("del", k)
        for k, v in (("doh3_port", PORT), ("doh3_dns_port", STUB), ("doh3_adn", ADN),
                     ("doh3_relay_timeout_ms", 8000)):
            vk("set", "config:" + k, str(v))
        vk("set", "cert:current", pems["one"])
        startup_cases(doh3d, pems)
        vk("set", "config:doh3_enabled", "1")

        daemon = start([doh3d])
        asyncio.run(stub_cases(pems))
        vk("set", "config:doh3_dns_port", "1")
        time.sleep(0.7)

        async def dead_backend():
            c = await connect()
            r = await c.ask(body=query("x.example"))
            check(r["status"] == 502, "a relay that fails is a 502 (%s)" % r["status"])
            drop(c)

        asyncio.run(dead_backend())
        vk("set", "config:doh3_dns_port", str(STUB))
        vk("set", "config:doh3_max_conns", "1")
        time.sleep(0.7)
        asyncio.run(limits())
        vk("del", "config:doh3_max_conns")
        time.sleep(0.7)
        asyncio.run(shutdown(daemon))
        finished(daemon, "doh3d")

        vk("set", "config:doh3_workers", "1")
        vk("set", "config:doh3_relay_timeout_ms", "300")
        vk("set", "cert:current", pems["one"])
        daemon = start([doh3d])
        asyncio.run(overload())
        daemon.p.kill()  # a queue of silent queries: nothing left to show
        daemon.p.wait()
        check("Sanitizer" not in daemon.text(), "no sanitiser report under overload")
        vk("del", "config:doh3_workers")
        vk("set", "config:doh3_relay_timeout_ms", "8000")

        vk("set", "config:doh3_dns_port", str(RESOLVER))
        res = start([resolverd, "--upstream", "127.0.0.1:%d" % UP, "--no-mdns", "--no-dnssec"],
                    LISTEN_PORT=str(RESOLVER), RESOLVERD_ALLOW="127.0.0.1/32")
        daemon = start([doh3d])
        asyncio.run(resolverd_cases())
        finished(daemon, "doh3d")
        finished(res, "resolverd")
        res = start([resolverd, "--upstream", "127.0.0.1:%d" % UP, "--no-mdns", "--no-dnssec"],
                    LISTEN_PORT=str(RESOLVER), RESOLVERD_ALLOW="127.0.0.1/32")
        daemon = start([doh3d])
        token = asyncio.run(token_cases(policy_test))
        check(token not in daemon.text() + res.text(), "no token in either log")
        finished(daemon, "doh3d")
        finished(res, "resolverd")
    finally:
        for p in daemons:
            if p.p.poll() is None:
                p.p.kill()
        for k in vk("keys", "policy:*").split():
            vk("del", k)
        for k in KEYS:
            vk("del", k)
        for k, v in saved.items():
            vk("set", k, v)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
