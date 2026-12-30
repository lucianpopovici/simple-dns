#!/usr/bin/env python3
"""Secondaries are notified of every change of a zone, whoever makes it (make
check-notify-changes).

  test_notify_changes.py DIR     DIR holds dns_server_debug and apid_debug

The secondary's refresh timer is an hour: what arrives, arrives by NOTIFY. Starts its own
Valkeys.
"""
import os
import shutil
import socket
import sys
import threading
import time

import dns.exception
import dns.message

import dnssec_keys as K
from dnssec_keys import A, B, METRICS, PORT, VPORT, check, until
from h2_probe import H2, make_certs, tls_ctx
from test_write_failure import HTTP, HTTPS, port_open, start, update

V2, PORT2, METRICS2 = VPORT + 1, PORT + 5, METRICS + 5
TARGET = "127.0.0.1:%d" % PORT2
PROXY = PORT + 9  # the secondary transfers through this
TABLE = "ns1.%s|h.%s|1|3600|3600|604800|300|127.0.0.1|%s"


def has(d, name, rdtype="A"):
    try:
        return bool(d.ask(name, rdtype, do=False).answer)
    except (OSError, dns.exception.DNSException):
        return False


def arrives(d, name, rdtype="A", secs=4):
    t = time.time()
    ok = until(lambda: has(d, name, rdtype), secs)
    return ok, "%.1f s" % (time.time() - t)


class Proxy:
    """TCP to the primary. While `hold` is set, its replies reach the secondary that much later."""

    def __init__(self):
        self.hold, self.held = 0, threading.Event()
        self.s = socket.create_server(("127.0.0.1", PROXY))
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            a = self.s.accept()[0]
            b = socket.create_connection(("127.0.0.1", PORT))
            for src, dst, reply in ((a, b, False), (b, a, True)):
                threading.Thread(target=self.pipe, args=(src, dst, reply), daemon=True).start()

    def pipe(self, src, dst, reply):
        try:
            while True:
                x = src.recv(65536)
                if not x:
                    break
                if reply and self.hold:
                    self.held.set()
                    time.sleep(self.hold)
                dst.sendall(x)
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def put(v, name, val="300|192.0.2.1", rdtype="A", zone=A):
    """As apid, eppd and certd do it: the record, and one step of the serial."""
    v("SET", "zone:%s:%s:%s" % (zone, rdtype, name), val)
    v("INCR", "config:zone_serial" if zone == A else "config:zone:%s:serial" % zone)


def stale_ack(v, exe, log):
    """An answer to an older NOTIFY does not stand for the one that a later change asks for."""
    fake = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)  # the secondary, answering late
    fake.bind(("127.0.0.1", PORT2))

    def notify(secs, ack=False):
        """The first NOTIFY for A within secs, or the last one of all of them when acking."""
        end, got = time.time() + secs, (None, None)
        while time.time() < end:
            fake.settimeout(max(end - time.time(), 0.01))
            try:
                wire, who = fake.recvfrom(4096)
            except socket.timeout:
                break
            m = dns.message.from_wire(wire)
            answer = dns.message.make_response(m).to_wire()
            if m.question[0].name.to_text(True) != A:
                fake.sendto(answer, who)
                continue
            got = (answer, who)
            if not ack:
                break
            fake.sendto(answer, who)
        return got

    d = K.Dnsd(exe, log)
    notify(5, ack=True)  # those of the start
    put(v, "late." + A)
    first, who = notify(5)
    time.sleep(1.2)  # NOTIFYs are sent at most once a second
    mark = "[NOTIFY] %s sent to 127.0.0.1 (try 1," % A
    before = d.text().count(mark)
    put(v, "stale." + A)
    sent = until(lambda: d.text().count(mark) > before, 15)  # the second change's, unanswered
    end = time.time() + 3  # it may be sent twice: take all of them, answer none
    while time.time() < end:
        notify(max(end - time.time(), 0.01))
    if first:
        fake.sendto(first, who)
    third, _ = notify(9)
    check(sent and third, "the answer to an older NOTIFY does not end the newer one", (bool(first), sent))
    fake.close()
    return d


def main():
    exe = {n: os.path.abspath(os.path.join(sys.argv[1], n + "_debug")) for n in ("dns_server", "apid")}
    v, s = K.Valkey(), K.Valkey(V2)
    lg = os.path.join(v.dir, "logs")
    certs = os.path.join(v.dir, "certs")
    os.mkdir(lg)
    os.mkdir(certs)
    make_certs(certs, san="DNS:localhost,IP:127.0.0.1")
    try:
        with open(certs + "/srv.pem") as f, open(certs + "/srv.key") as g, open(certs + "/ca.pem") as h:
            cert, ca = f.read() + g.read(), h.read()
        v.setup(update_unsigned_allow="127.0.0.1", notify_targets=TARGET, zonemd=1, http_port=HTTP,
                https_port=HTTPS, http1_port=0, mtls_ca_pem=ca)
        v("SET", "zone_table:" + B, TABLE % (B, B, TARGET))
        proxy = Proxy()
        s.setup(zone_role="secondary", primary_host="127.0.0.1", primary_port=PROXY, primary_tls=0,
                soa_refresh=3600, soa_retry=3600)
        s("SET", "config:metrics_port", METRICS2)
        s("SET", "config:dot_port", PORT2 + 2)
        s("SET", "zone_table:" + B, TABLE % (B, B, ""))
        for k in s("KEYS", "zone:*"):
            s("DEL", k)
        d = K.Dnsd(exe["dns_server"], lg + "/primary")
        d2 = K.Dnsd(exe["dns_server"], lg + "/secondary", port=PORT2, metrics=METRICS2,
                    DNS_VALKEY_PORT=str(V2))
        check(until(lambda: has(d2, "www." + A) and has(d2, "www." + B), 20), "the secondary has the zones")
        time.sleep(3)

        check(update("up.%s. 300 IN A 192.0.2.9" % A) == "NOERROR", "an UPDATE")
        ok, t = arrives(d2, "up." + A)
        check(ok, "  arrives", t)
        v("SET", "cert:current", cert)  # dnsd publishes TLSA for it, with a NOTIFY of its own
        p = start(exe["apid"], [], lg + "/apid")
        until(lambda: port_open(HTTPS), 20)
        time.sleep(3)
        c = H2(HTTPS, tls_ctx(certs, client=True))
        r = c.request("POST", "/zone", body=b"name=api.%s&type=A&value=192.0.2.8" % A.encode(),
                      ctype="text/plain")
        c.close()
        ok, t = arrives(d2, "api." + A)
        check(r["status"] == 201 and ok, "a change through apid arrives", (r["status"], t))
        p.terminate()
        p.wait()
        name = "_acme-challenge." + A
        put(v, name, "120|token", "TXT")
        ok, t = arrives(d2, name, "TXT")
        check(ok, "a DNS-01 challenge arrives within the 5 s that certd waits", t)
        put(v, "other." + B, zone=B)
        check(arrives(d2, "other." + B)[0], "so does a change in another zone")

        time.sleep(3)
        n = d.text().count("[NOTIFY] %s sent" % A)
        m = d.text().count("[NOTIFY] %s sent" % B)
        time.sleep(3)
        check(d.text().count("[NOTIFY] %s sent" % A) == n, "no NOTIFY without a change")
        t0 = time.time()
        for i in range(400):
            put(v, "b%d.%s" % (i, A))
        secs = time.time() - t0
        check(arrives(d2, "b399." + A, secs=6)[0], "a burst of 400 changes arrives")
        sent = d.text().count("[NOTIFY] %s sent" % A) - n
        check(sent <= secs + 4, "  with few NOTIFYs", (sent, "%.1f s" % secs))
        check(d.text().count("[NOTIFY] %s sent" % B) == m, "  and none for the other zone")

        time.sleep(3)
        proxy.hold = 3
        put(v, "first." + A)
        held = proxy.held.wait(10)  # the primary has answered, the secondary is still waiting
        put(v, "second." + A)
        time.sleep(2)  # its NOTIFY arrives during that transfer
        proxy.hold = 0
        ok, t = arrives(d2, "second." + A, secs=12)
        check(held and ok, "a change notified during a transfer arrives", (held, t))

        for i in range(3):
            v("CLIENT", "KILL", "TYPE", "pubsub")
            put(v, "gap%d.%s" % (i, A))
        check(arrives(d2, "gap2." + A, secs=10)[0], "changes while dnsd is cut off from the events arrive")
        d.stop()
        v("DEL", "cert:current")  # else the start publishes TLSA, with a NOTIFY of its own
        put(v, "down." + A)
        d = K.Dnsd(exe["dns_server"], lg + "/primary2")
        check(arrives(d2, "down." + A, secs=8)[0], "a change while dnsd was down arrives after its start")
        d.stop()
        d2.stop()
        d = stale_ack(v, exe["dns_server"], lg + "/primary3")
        d.stop()
        for f in os.listdir(lg):
            with open(os.path.join(lg, f), errors="replace") as x:
                t = x.read()
            i = max(t.find("Sanitizer"), t.find("runtime error"))
            check(i < 0, "no sanitizer report in the log of %s" % f, t[max(i - 200, 0):i + 1500])
    finally:
        for p in K.running:
            if p.poll() is None:
                p.kill()
        for x in (v, s):
            x.proc.kill()
            shutil.rmtree(x.dir, ignore_errors=True)
    print("  OK" if not K.fails else "  %d FAILED" % K.fails)
    sys.exit(1 if K.fails else 0)


if __name__ == "__main__":
    main()
