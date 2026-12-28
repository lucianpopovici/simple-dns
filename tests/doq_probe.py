#!/usr/bin/env python3
"""DoQ (RFC 9250) probe for `make check-doq-behaviour` (CLAUDE-doq-fixes.md).

  doq_probe.py suite DNSD DOQD DNS_PORT DOQ_PORT
      the stream, message-ID, certificate and address-family cases against a
      running Valkey; starts both daemons and restores what it changes.

  doq_probe.py update SERVER PORT ZONE LABEL [--src ADDR]
      unsigned UPDATE adding LABEL.ZONE TXT, sent on one QUIC stream from ADDR;
      prints "RCODE n" (or "TIMEOUT").

The server certificate is not verified: the probe tests who dnsd thinks the
client is, and check-doq already covers certificate validation with kdig.
"""
import asyncio
import os
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time

import dns.message
import dns.update
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.connection import QuicConnection
from aioquic.quic.events import ConnectionTerminated, StreamDataReceived, StreamReset


async def exchange(server, port, wire, src):
    conf = QuicConfiguration(is_client=True, alpn_protocols=["doq"], server_name="doq.test")
    conf.verify_mode = ssl.CERT_NONE
    loop = asyncio.get_running_loop()
    # aioquic.asyncio.connect() cannot choose the source address, so build the
    # endpoint here.
    transport, proto = await loop.create_datagram_endpoint(
        lambda: QuicConnectionProtocol(QuicConnection(configuration=conf)),
        local_addr=(src, 0))
    try:
        proto.connect((server, port))
        await proto.wait_connected()
        reader, writer = await proto.create_stream()
        writer.write(struct.pack("!H", len(wire)) + wire)
        writer.write_eof()
        return await reader.read()
    finally:
        proto.close()
        transport.close()


NAME = "a.doq.test"
KEYS = ["config:doq_enabled", "config:doq_port", "config:doq_dns_port", "config:doq_max_streams",
        "config:tls_cert_pem", "config:tls_key_pem", "config:zone_name", "cert:current",
        "zone:doq.test:A:" + NAME]
failed = False


def check(ok, what):
    global failed
    print("  %s  %s" % ("PASS" if ok else "FAIL", what))
    failed = failed or not ok


class Client(QuicConnectionProtocol):
    """One connection, recording what the server does on each stream."""

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.data, self.fin, self.reset = {}, set(), {}
        self.closed = None
        self.changed = asyncio.Event()

    def quic_event_received(self, event):
        if isinstance(event, StreamDataReceived):
            self.data[event.stream_id] = self.data.get(event.stream_id, b"") + event.data
            if event.end_stream:
                self.fin.add(event.stream_id)
        elif isinstance(event, StreamReset):
            self.reset[event.stream_id] = event.error_code
        elif isinstance(event, ConnectionTerminated):
            self.closed = event.error_code
        self.changed.set()

    def send(self, wire, end=True, frame=True):
        sid = self._quic.get_next_available_stream_id()
        data = struct.pack("!H", len(wire)) + wire if frame else wire
        self._quic.send_stream_data(sid, data, end_stream=end)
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

    async def answered(self, sid, timeout=3):
        await self.until(lambda: sid in self.fin or sid in self.reset or self.closed is not None,
                         timeout)
        wire = self.data.get(sid, b"")
        if sid not in self.fin or len(wire) < 2:
            return None
        return dns.message.from_wire(wire[2:])

    def chain(self):
        """(leaf, number of further certificates) the server sent."""
        tls = self._quic.tls
        return tls._peer_certificate, len(tls._peer_certificate_chain)


async def connect(port, host="127.0.0.1"):
    conf = QuicConfiguration(is_client=True, alpn_protocols=["doq"], server_name="doq.test")
    conf.verify_mode = ssl.CERT_NONE
    loop = asyncio.get_running_loop()
    transport, proto = await loop.create_datagram_endpoint(
        lambda: Client(QuicConnection(configuration=conf)), local_addr=(host, 0))
    # aioquic tells paths apart by the whole address: the 4-tuple on IPv6
    proto.connect((host, port, 0, 0) if ":" in host else (host, port))
    await asyncio.wait_for(proto.wait_connected(), 5)
    return proto


def drop(client):
    client.close()
    client._transport.close()


def query(qid=0):
    q = dns.message.make_query(NAME, "A")
    q.id = qid
    return q.to_wire()


async def ok(client):
    r = await client.answered(client.send(query()))
    return r is not None and r.rcode() == 0 and len(r.answer) == 1


async def fresh(port):
    """A new connection's chain, if it also answers."""
    c = await connect(port)
    good = await ok(c)
    got = c.chain()
    drop(c)
    return good, got


def vk(*args):
    cli = "valkey-cli" if subprocess.run(["sh", "-c", "command -v valkey-cli"],
                                         capture_output=True).returncode == 0 else "redis-cli"
    return subprocess.run([cli, "--raw", *args], check=True, capture_output=True,
                          text=True).stdout.rstrip("\n")


def make_pem(d):
    """A CA and a leaf it signed: what cert:current holds (leaf, CA, key)."""
    ec = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes"]

    def run(*a):
        subprocess.run(["openssl", *a], check=True, capture_output=True, cwd=d)

    run("req", "-x509", *ec, "-keyout", "ca.key", "-out", "ca.pem", "-days", "2", "-subj", "/CN=ca")
    pems = []
    for n in ("one", "two"):
        run("req", *ec, "-keyout", n + ".key", "-out", n + ".csr", "-subj", "/CN=doq.test")
        run("x509", "-req", "-in", n + ".csr", "-CA", "ca.pem", "-CAkey", "ca.key",
            "-CAcreateserial", "-out", n + ".pem", "-days", "2")
        pems.append("".join(open(os.path.join(d, f)).read()
                            for f in (n + ".pem", "ca.pem", n + ".key")))
    return pems


async def cases(port, pems, has_v6):
    if has_v6:
        try:
            c = await connect(port, "::1")
            check(await ok(c), "a query over ::1 is answered")
            drop(c)
        except asyncio.TimeoutError:
            check(False, "a query over ::1 is answered (no handshake)")
    else:
        print("  SKIP  no IPv6 here: ::1 not tried")

    _, (first_leaf, n) = await fresh(port)
    check(n == 1, "one CA certificate is sent after startup (%d)" % n)
    for pem in (pems[1], pems[0], pems[1]):
        vk("set", "cert:current", pem)
        await asyncio.sleep(0.7)
    good, (leaf, n) = await fresh(port)
    check(good and n == 1 and leaf != first_leaf,
          "still one after 3 rotations, and the new certificate (%d)" % n)
    vk("set", "cert:current", "garbage")
    await asyncio.sleep(0.7)
    good, (kept, _) = await fresh(port)
    check(good and kept == leaf, "a garbage cert:current leaves the previous certificate")

    stop = threading.Event()

    def rotate():
        for i in range(200):
            if stop.is_set():
                break
            vk("set", "cert:current", pems[i % 2])

    t = threading.Thread(target=rotate)
    t.start()
    good = 0
    for _ in range(25):
        good += (await fresh(port))[0]
    stop.set()
    t.join()
    check(good == 25, "25 connections during rapid rotations all succeed (%d)" % good)

    c = await connect(port)
    stalled = c.send(query()[:3], end=False, frame=False)
    start = time.monotonic()
    good = await ok(c)
    check(good and time.monotonic() - start < 1,
          "a stalled stream does not delay the next (%.2f s)" % (time.monotonic() - start))
    await c.until(lambda: stalled in c.reset, 7)
    check(c.reset.get(stalled) == 3 and c.closed is None,
          "the stalled one is reset after its deadline, the connection stays")
    drop(c)

    c = await connect(port)
    stalled = [c.send(b"\x00", end=False, frame=False) for _ in range(20)]
    start = time.monotonic()
    r = await c.answered(c.send(query()), 9)
    took = time.monotonic() - start
    check(r is not None and 4 < took < 8, "after 20 stalled streams the next waits (%.1f s)" % took)
    await c.until(lambda: all(s in c.reset for s in stalled), 8)
    check(all(c.reset.get(s) == 3 for s in stalled), "all 20 are reset")
    check(await ok(c), "and the connection is still usable")
    drop(c)

    c = await connect(port)
    abandoned = c.send(query()[:3], end=False, frame=False)
    c._quic.reset_stream(abandoned, 3)
    c.transmit()
    check(await ok(c) and c.closed is None, "a cancelled query leaves the others alone")
    drop(c)

    for what, send in (("Message ID 4660", lambda c: c.send(query(4660))),
                       ("bad framing", lambda c: c.send(b"\x00\x40" + query(), frame=False))):
        c = await connect(port)
        c.send(query()[:3], end=False, frame=False)  # something still in flight
        send(c)
        await c.until(lambda: c.closed is not None, 3)
        check(c.closed == 2, "%s closes the connection with 0x2 (%s)" % (what, c.closed))
        drop(c)

    vk("set", "config:doq_max_streams", "2")
    await asyncio.sleep(0.7)
    c = await connect(port)
    for _ in range(2):
        c.send(b"\x00", end=False, frame=False)
    third = c.send(query())
    await c.until(lambda: third in c.reset, 3)
    check(c.reset.get(third) == 4, "over config:doq_max_streams a stream is reset with 0x4")
    await asyncio.sleep(5.5)
    check(await ok(c), "and served again once the slots are free")
    drop(c)


def suite(dnsd, doqd, dns_port, doq_port):
    saved = {k: vk("get", k) for k in KEYS if vk("exists", k) == "1"}
    d = tempfile.mkdtemp()
    procs, logs = [], []
    try:
        pems = make_pem(d)
        for k in KEYS:
            vk("del", k)
        for k, v in (("cert:current", pems[0]), ("config:zone_name", "doq.test"),
                     ("zone:doq.test:A:" + NAME, "300|192.0.2.9"), ("config:doq_enabled", "1"),
                     ("config:doq_port", doq_port), ("config:doq_dns_port", dns_port)):
            vk("set", k, v)
        try:
            socket.socket(socket.AF_INET6, socket.SOCK_DGRAM).bind(("::1", 0))
            has_v6 = True
        except OSError:
            has_v6 = False
        for argv in ([dnsd], [doqd]):
            log = os.path.join(d, os.path.basename(argv[0]) + ".log")
            logs.append(log)
            procs.append(subprocess.Popen(
                argv, stdout=open(log, "w"), stderr=subprocess.STDOUT,
                env=dict(os.environ, LISTEN_PORT=dns_port, ASAN_OPTIONS="detect_leaks=0")))
        time.sleep(2.5)
        asyncio.run(cases(int(doq_port), pems, has_v6))
        codes = [p.poll() for p in procs]
        check(codes == [None, None], "both daemons stayed up (exit codes %s)" % codes)
        text = open(logs[1]).read()
        if not has_v6:
            check(text.count("[DoQ] IPv6 socket failed") == 1 and "listening on IPv4" in text,
                  "without IPv6 doqd warns once and serves IPv4")
        check(not any(s in open(log).read() for log in logs
                      for s in ("Sanitizer", "runtime error")), "no sanitiser report")
    finally:
        for p in procs:
            p.terminate()
            p.wait(10)
        if failed and logs:
            for log in logs:
                lines = open(log).read().splitlines()
                first = next((i for i, x in enumerate(lines) if "Sanitizer" in x), None)
                print("--- " + os.path.basename(log))
                print("\n".join(lines[first:first + 60] if first is not None else lines[-20:]))
        for k in KEYS + ["zone:doq.test:TLSA:_%s.doq.test" % t
                         for t in ("443._tcp", "853._tcp", "853._udp")]:
            vk("del", k)
        for k in vk("--scan", "--pattern", "dnssec:doq.test:*").split():
            vk("del", k)
        for k, v in saved.items():
            vk("set", k, v)
    return 1 if failed else 0


def main():
    args = sys.argv[1:]
    if len(args) == 5 and args[0] == "suite":
        return suite(*args[1:])
    src = "127.0.0.1"
    if "--src" in args:
        i = args.index("--src")
        src = args[i + 1]
        del args[i:i + 2]
    if len(args) != 5 or args[0] != "update":
        print(__doc__, file=sys.stderr)
        return 2
    server, port, zone, label = args[1:]
    update = dns.update.UpdateMessage(zone)
    update.id = 0  # RFC 9250 §4.2.1
    update.add(f"{label}.{zone}.", 60, "TXT", "probe")
    try:
        data = asyncio.run(asyncio.wait_for(
            exchange(server, int(port), update.to_wire(), src), 5))
    except (asyncio.TimeoutError, ConnectionError):
        print("TIMEOUT")
        return 0
    print(f"RCODE {data[5] & 0x0F}" if len(data) >= 14 else "TIMEOUT")
    return 0


if __name__ == "__main__":
    sys.exit(main())
