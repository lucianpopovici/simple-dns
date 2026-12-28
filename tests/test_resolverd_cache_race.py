#!/usr/bin/env python3
"""Workers missing the cache for one name at once (make check-resolverd-cache-race).

  test_resolverd_cache_race.py RESOLVERD_BINARY

A fake upstream answers with TTL 0, so every query misses and each worker
replaces the entry the others have just inserted. Uses the running Valkey.
"""
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

import dns.message
import dns.query

PORT, UPSTREAM = 18673, 18675
NAME, THREADS, SECS = "same.race.test", 16, 8


def upstream():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", UPSTREAM))

    def run():
        while True:
            q, peer = s.recvfrom(4096)
            msg = dns.message.from_wire(q)
            qsec = q[12:12 + len(msg.question[0].name.to_wire()) + 4]
            ans = [b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 0, 4) +
                   socket.inet_aton("192.0.2.%d" % i) for i in range(1, 9)]
            s.sendto(q[:2] + struct.pack("!HHHHH", 0x8180, 1, len(ans), 0, 0) + qsec +
                     b"".join(ans), peer)

    threading.Thread(target=run, daemon=True).start()


def main():
    upstream()
    log = tempfile.NamedTemporaryFile("w+", delete=False)
    env = dict(os.environ, LISTEN_PORT=str(PORT), ASAN_OPTIONS="detect_leaks=0")
    p = subprocess.Popen([sys.argv[1], "--upstream", "127.0.0.1:%d" % UPSTREAM, "--no-mdns",
                          "--no-dnssec"], stdout=log, stderr=log, env=env)
    answered = [0]
    try:
        time.sleep(3)
        end = time.time() + SECS

        def load():
            while time.time() < end and p.poll() is None:
                try:
                    q = dns.message.make_query(NAME, "A")
                    dns.query.udp(q, "127.0.0.1", port=PORT, timeout=1)
                    answered[0] += 1
                except Exception:  # noqa: BLE001 - a dead daemon is reported below
                    pass

        threads = [threading.Thread(target=load, daemon=True) for _ in range(THREADS)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
    finally:
        alive = p.poll() is None
        if alive:
            p.terminate()
            p.wait(10)
        with open(log.name) as f:
            out = f.read()
        os.unlink(log.name)

    report = [n for n, l in enumerate(out.splitlines()) if "Sanitizer:" in l]
    if not alive or report or "runtime error" in out or answered[0] < 500:
        lines = out.splitlines()
        start = report[0] if report else max(len(lines) - 40, 0)
        print("\n".join(lines[start:start + 40]))
        print("  FAIL  resolverd under same-name misses (%d answers, alive=%s)"
              % (answered[0], alive))
        return 1
    print("  PASS  %d answers, no sanitiser report" % answered[0])
    return 0


if __name__ == "__main__":
    sys.exit(main())
