#!/usr/bin/env python3
"""DoQ (RFC 9250) probe for `make check-doq-behaviour` (CLAUDE-doq-fixes.md).

  doq_probe.py update SERVER PORT ZONE LABEL [--src ADDR]
      unsigned UPDATE adding LABEL.ZONE TXT, sent on one QUIC stream from ADDR;
      prints "RCODE n" (or "TIMEOUT").

The server certificate is not verified: the probe tests who dnsd thinks the
client is, and check-doq already covers certificate validation with kdig.
"""
import asyncio
import ssl
import struct
import sys

import dns.update
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.connection import QuicConnection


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


def main():
    args = sys.argv[1:]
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
