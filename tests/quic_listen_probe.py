#!/usr/bin/env python3
"""One DoQ or DoH3 query, and where the answer came from (`make check-listen-front`).

  quic_listen_probe.py doq|doh3 SERVER PORT SERVERNAME QNAME

A QUIC client matches packets by connection ID, so it would take an answer from
any address: the source of every datagram is noted and printed.
Prints "RCODE n from ADDR[,ADDR]" or "ERROR ...". The certificate is not checked.
"""
import asyncio
import base64
import ssl
import struct
import sys

import dns.message
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.h3.connection import H3Connection
from aioquic.h3.events import DataReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.connection import QuicConnection
from aioquic.quic.events import ConnectionTerminated, StreamDataReceived


class Client(QuicConnectionProtocol):
    def __init__(self, quic, h3):
        super().__init__(quic)
        self.h3 = H3Connection(quic) if h3 else None
        self.sources, self.body = set(), b""
        self.done = asyncio.Event()

    def datagram_received(self, data, addr):
        self.sources.add(addr[0])
        super().datagram_received(data, addr)

    def quic_event_received(self, event):
        if isinstance(event, ConnectionTerminated):
            self.done.set()
        if self.h3:
            for e in self.h3.handle_event(event):
                if isinstance(e, DataReceived):
                    self.body += e.data
                    if e.stream_ended:
                        self.done.set()
        elif isinstance(event, StreamDataReceived):
            self.body += event.data
            if event.end_stream:
                self.done.set()


async def run(mode, server, port, name, qname):
    conf = QuicConfiguration(is_client=True, server_name=name,
                             alpn_protocols=["h3" if mode == "doh3" else "doq"])
    conf.verify_mode = ssl.CERT_NONE
    q = dns.message.make_query(qname, "A")
    q.id = 0
    wire = q.to_wire()
    local = "::" if ":" in server else "0.0.0.0"
    transport, proto = await asyncio.get_running_loop().create_datagram_endpoint(
        lambda: Client(QuicConnection(configuration=conf), mode == "doh3"),
        local_addr=(local, 0))
    try:
        proto.connect((server, port, 0, 0) if ":" in server else (server, port))
        await asyncio.wait_for(proto.wait_connected(), 5)
        sid = proto._quic.get_next_available_stream_id()
        if mode == "doh3":
            path = "/dns-query?dns=" + base64.urlsafe_b64encode(wire).rstrip(b"=").decode()
            proto.h3.send_headers(sid, [(b":method", b"GET"), (b":scheme", b"https"),
                                        (b":authority", name.encode()),
                                        (b":path", path.encode())], end_stream=True)
        else:
            proto._quic.send_stream_data(sid, struct.pack("!H", len(wire)) + wire,
                                         end_stream=True)
        proto.transmit()
        await asyncio.wait_for(proto.done.wait(), 8)
        body = proto.body if mode == "doh3" else proto.body[2:]
        r = dns.message.from_wire(body)
        return f"RCODE {r.rcode()} from {','.join(sorted(proto.sources))}"
    finally:
        proto.close()
        transport.close()


if __name__ == "__main__":
    try:
        mode, server, port, name, qname = sys.argv[1:]
        print(asyncio.run(run(mode, server, int(port), name, qname)))
    except Exception as e:  # reported, never a traceback: the test compares stdout
        print(f"ERROR {type(e).__name__}: {e}")
