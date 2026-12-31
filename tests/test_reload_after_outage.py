#!/usr/bin/env python3
"""After Valkey was away, dnsd reads its settings again, all of them (make
check-reload-after-outage).

  test_reload_after_outage.py DNSD

Every connection waits a second after a failed attempt. The reload used to run into that
wait: what it could not read went back to its default (a secondary became a primary), and
UPDATEs stayed refused because of a TSIG secret that "cannot be read".
"""
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time

import dnssec_keys as K
from dnssec_keys import A, check, until
from test_write_failure import update

ROUNDS = 6


def main():
    v = K.Valkey()
    log = tempfile.mktemp(prefix="outage-")
    stop = threading.Event()
    try:
        v.setup(update_unsigned_allow="127.0.0.1", ddns_allow_suffix="dyn." + A, stale_refresh_sample=1)
        d = K.Dnsd(sys.argv[1], log)
        good = "x.dyn.%s. 300 IN A 192.0.2.7" % A

        def load():  # keeps every connection of dnsd failing while Valkey is away
            while not stop.is_set():
                try:
                    d.ask("www." + A, "A", timeout=0.3)
                    d.ask("n%d.%s" % (time.time() * 1000, A), "A", timeout=0.3, tcp=True)
                except Exception:  # pylint: disable=broad-except
                    pass

        def change():
            while not stop.is_set():
                update(good)
        for f in (load, load, change, change):
            threading.Thread(target=f, daemon=True).start()
        check(until(lambda: update(good) == "NOERROR", 10), "an UPDATE is accepted")
        bad = []
        for i in range(ROUNDS):
            v("CONFIG", "SET", "dir", v.dir)
            v("SAVE")
            v.proc.kill()
            v.proc.wait()
            time.sleep(1.3 + i * 0.37)
            n = d.text().count("live reload active")
            v.proc = subprocess.Popen([shutil.which("valkey-server") or shutil.which("redis-server"), "--port", str(v.port), "--bind", "127.0.0.1", "--save", "",
                                       "--dir", v.dir], stdout=subprocess.DEVNULL)
            if not until(lambda: d.text().count("live reload active") > n, 40):
                bad.append("round %d: no reload" % i)
            time.sleep(1)
            if not until(lambda: update(good) == "NOERROR", 3):
                bad.append("round %d: UPDATE %s" % (i, update(good)))
            if update("y.%s. 300 IN A 192.0.2.7" % A) == "NOERROR":
                bad.append("round %d: ddns_allow_suffix is gone" % i)
        check(not bad, "%d outages: every setting is as before" % ROUNDS, bad)
        check("cannot be read" not in d.text(), "  and none could not be read")
        check(d.alive(), "dnsd runs")
    finally:
        stop.set()
        for p in K.running + [v.proc]:
            if p.poll() is None:
                p.kill()
        os.unlink(log)
    print("  OK" if not K.fails else "  %d FAILED" % K.fails)
    sys.exit(1 if K.fails else 0)


if __name__ == "__main__":
    main()
