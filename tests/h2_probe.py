#!/usr/bin/env python3
"""End-to-end probe of apid's HTTP/2 and HTTP/1.0 ports (make check-apid-http2,
CLAUDE-apid-http2.md).

  h2_probe.py APID_BINARY

Starts apid against the running Valkey with its own ports and certificates, and
a stub DNS backend standing in for dnsd: it records the client address in each
relayed PROXY v2 header, delays names starting "slow" by 2 s and never answers
names starting "lost". Every config key it sets is restored afterwards.
"""
import base64
import http.client
import os
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time

import h2.config
import h2.connection
import h2.events
import h2.exceptions

H2C, H1, TLS, DNS = 18071, 18072, 18473, 18074
DOH, RESOLVER = 18475, 18076
SIG = b"\r\n\r\n\x00\r\nQUIT\n"
DNS_TYPE = "application/dns-message"
KEYS = ["config:http_port", "config:http1_port", "config:https_port", "config:dns_port",
        "config:mtls_ca_pem", "config:tls_cert_pem", "config:tls_key_pem", "cert:current",
        "config:ddns_secret", "config:apid_max_conns", "config:doh_tls_port",
        "config:doh_backend", "config:doh_resolver_port", "config:doh_max_conns",
        "config:doh3_enabled", "config:doh3_adn", "config:doh3_port"]

failed = False
seen_clients = []


def check(ok, what):
    global failed
    print("  %s  %s" % ("PASS" if ok else "FAIL", what))
    if not ok:
        failed = True


VK = next((c for c in ("valkey-cli", "redis-cli")
           if subprocess.run(["sh", "-c", "command -v " + c], capture_output=True).returncode == 0),
          None)


def vk(*args, data=None):
    if data is not None:
        args = ("-x",) + args
    return subprocess.run([VK, "--raw"] + list(args), input=data, capture_output=True,
                          text=True, check=True).stdout


def query(name, qid=0x1234, pad=0):
    q = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    q += b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"
    q += struct.pack("!HH", 1, 1)
    return q + b"\0" * pad


def stub():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
    s.bind(("127.0.0.1", DNS))

    def reply(msg, src):
        first = msg[13:17].lower()  # resolverd randomises case (0x20)
        if first == b"lost":
            return
        if first == b"slow":
            time.sleep(2)
        s.sendto(msg[:2] + struct.pack("!H", 0x8180) + msg[4:512], src)

    def loop():
        while True:
            d, src = s.recvfrom(65535)
            if not d.startswith(SIG):
                # resolverd asking its upstream (the public DoH cases)
                threading.Thread(target=reply, args=(d, src), daemon=True).start()
                continue
            alen = struct.unpack("!H", d[14:16])[0]
            seen_clients.append(socket.inet_ntoa(d[16:20]))
            threading.Thread(target=reply, args=(d[16 + alen:], src), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()


def make_certs(d, san="DNS:localhost"):
    def run(*a):
        subprocess.run(["openssl"] + list(a), check=True, capture_output=True, cwd=d)

    ec = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes"]
    run("req", "-x509", *ec, "-keyout", "ca.key", "-out", "ca.pem", "-days", "2", "-subj",
        "/CN=probe-ca", "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    for name, cn, eku in (("srv", "localhost", "serverAuth"), ("cli", "operator", "clientAuth")):
        run("req", *ec, "-keyout", name + ".key", "-out", name + ".csr", "-subj", "/CN=" + cn)
        with open(os.path.join(d, name + ".ext"), "w") as f:
            f.write("extendedKeyUsage=%s\nsubjectAltName=%s\n" % (eku, san))
        run("x509", "-req", "-in", name + ".csr", "-CA", "ca.pem", "-CAkey", "ca.key",
            "-CAcreateserial", "-out", name + ".pem", "-days", "2", "-extfile", name + ".ext")


def tls_ctx(d, client=False, alpn=("h2",)):
    ctx = ssl.create_default_context(cafile=os.path.join(d, "ca.pem"))
    if alpn:
        ctx.set_alpn_protocols(list(alpn))
    if client:
        ctx.load_cert_chain(os.path.join(d, "cli.pem"), os.path.join(d, "cli.key"))
    return ctx


class H2:
    """One HTTP/2 connection."""

    def __init__(self, port, ctx=None, src="127.0.0.1"):
        sock = socket.create_connection(("127.0.0.1", port), timeout=10,
                                        source_address=(src, 0))
        if ctx:
            sock = ctx.wrap_socket(sock, server_hostname="localhost")
        self.sock = sock
        self.conn = h2.connection.H2Connection(
            h2.config.H2Configuration(client_side=True, header_encoding="utf-8"))
        self.conn.initiate_connection()
        self.flush()
        self.done = {}
        self.partial = {}
        self.order = []
        self.goaway = False
        self.closed = False

    def flush(self):
        self.sock.sendall(self.conn.data_to_send())

    def send(self, method, path, body=None, ctype=None, end=True, authority="localhost"):
        sid = self.conn.get_next_available_stream_id()
        h = [(":method", method), (":scheme", "https"), (":authority", authority),
             (":path", path)]
        if ctype:
            h.append(("content-type", ctype))
        self.conn.send_headers(sid, h, end_stream=end and body is None)
        self.partial[sid] = {"status": None, "headers": {}, "body": b""}
        self.flush()
        if body is not None:
            self.send_body(sid, body, end)
        return sid

    def send_body(self, sid, body, end):
        while body:
            n = min(self.conn.local_flow_control_window(sid),
                    self.conn.max_outbound_frame_size, len(body))
            if n == 0:
                if not self.pump() or sid in self.done:
                    return
                continue
            self.conn.send_data(sid, body[:n], end_stream=end and n == len(body))
            body = body[n:]
            self.flush()

    def pump(self):
        try:
            data = self.sock.recv(65535)
        except (ConnectionError, ssl.SSLError):
            data = b""
        if not data:
            self.closed = True
            return False
        for e in self.conn.receive_data(data):
            if isinstance(e, h2.events.ResponseReceived):
                p = self.partial[e.stream_id]
                p["headers"] = dict(e.headers)
                p["status"] = int(p["headers"][":status"])
            elif isinstance(e, h2.events.DataReceived):
                self.partial[e.stream_id]["body"] += e.data
                self.conn.acknowledge_received_data(e.flow_controlled_length, e.stream_id)
            elif isinstance(e, (h2.events.StreamEnded, h2.events.StreamReset)):
                if e.stream_id not in self.done:
                    self.done[e.stream_id] = self.partial[e.stream_id]
                    self.order.append(e.stream_id)
            elif isinstance(e, h2.events.ConnectionTerminated):
                self.goaway = True
        try:
            self.flush()
        except OSError:
            pass
        return True

    def wait(self, sid):
        while sid not in self.done:
            if not self.pump():
                return {"status": None, "headers": {}, "body": b""}
        return self.done[sid]

    def request(self, *a, **kw):
        return self.wait(self.send(*a, **kw))

    def close(self):
        self.sock.close()


def b64(msg):
    return base64.urlsafe_b64encode(msg).rstrip(b"=").decode()


def h1(port, method, path, body=None, headers=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    c._http_vsn, c._http_vsn_str = 10, "HTTP/1.0"
    c.request(method, path, body=body, headers=headers or {})
    r = c.getresponse()
    out = r.status, dict((k.lower(), v) for k, v in r.getheaders()), r.read()
    c.close()
    return out


class Apid:
    def __init__(self, binary, env=None):
        self.log = tempfile.NamedTemporaryFile("w+", delete=False)
        self.p = subprocess.Popen([binary], stdout=self.log, stderr=self.log,
                                  env=dict(os.environ, **(env or {})))

    def up(self, port):
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", port), timeout=1).close()
                return True
            except OSError:
                if self.p.poll() is not None:
                    return False
                time.sleep(0.1)
        return False

    def output(self):
        with open(self.log.name) as f:
            return f.read()

    def stop(self):
        alive = self.p.poll() is None
        if alive:
            self.p.terminate()
            self.p.wait(10)
        out = self.output()
        os.unlink(self.log.name)
        return alive, out


def common_cases(h2c, d):
    r = h2c.request("GET", "/health")
    check(r["status"] == 200 and r["body"] == b"ok\n", "HTTP/2 prior knowledge: /health")
    q = query("fast.example")
    r = h2c.request("POST", "/dns-query", body=q, ctype=DNS_TYPE)
    check(r["status"] == 200 and r["body"][:2] == q[:2] and r["body"][2] & 0x80
          and r["headers"].get("content-type") == DNS_TYPE
          and r["headers"].get("cache-control") == "max-age=0", "DoH POST, with cache-control")
    r = h2c.request("GET", "/dns-query?dns=" + b64(q))
    check(r["status"] == 200 and r["body"][:2] == q[:2], "DoH GET")
    check(h2c.request("DELETE", "/dns-query?dns=" + b64(q))["status"] == 405, "DELETE is 405")
    check(h2c.request("POST", "/dns-query", body=q, ctype="text/plain")["status"] == 415,
          "wrong POST content type is 415")
    check(h2c.request("GET", "/dns-query?dns=AAAA")["status"] == 400, "short dns= is 400")
    check(h2c.request("GET", "/dns-query")["status"] == 400, "missing dns= is 400")
    big = query("big.example", pad=20000)
    r = h2c.request("GET", "/dns-query?dns=" + b64(big))
    check(r["status"] == 200 and r["body"][:2] == big[:2], "a 27,000-character GET is not cut")
    big = query("big.example", pad=65000)
    r = h2c.request("POST", "/dns-query", body=big, ctype=DNS_TYPE)
    check(r["status"] == 200, "a 65,000-octet POST is relayed")
    r = h2c.request("POST", "/dns-query", body=b"\0" * 65536, ctype=DNS_TYPE)
    check(r["status"] == 413, "a 65,536-octet body is 413")
    r = h2c.request("POST", "/config", body=b"k" * 20000, ctype="text/plain")
    check(r["status"] == 413, "a 20,000-octet management body is 413")
    check(h2c.request("GET", "/health")["status"] == 200, "the connection survives refusals")

    slow = h2c.send("POST", "/dns-query", body=query("slow.example"), ctype=DNS_TYPE)
    fast = h2c.send("POST", "/dns-query", body=query("fast.example"), ctype=DNS_TYPE)
    t = time.time()
    r = h2c.wait(fast)
    check(r["status"] == 200 and time.time() - t < 1 and slow not in h2c.done,
          "a 2 s backend delay does not hold up another stream")
    check(h2c.wait(slow)["status"] == 200, "and the delayed answer arrives")
    r = h2c.request("POST", "/dns-query", body=query("lost.example"), ctype=DNS_TYPE)
    check(r["status"] == 502, "a relay failure is 502")


def public_doh_cases(binary, d):
    """config:doh_tls_port, first answering from dnsd (the stub), then from a
    real resolverd whose upstream is the stub."""
    vk("set", "config:doh_tls_port", str(DOH))
    vk("set", "config:doh_resolver_port", str(RESOLVER))
    vk("set", "config:doh3_enabled", "1")
    vk("set", "config:doh3_adn", "localhost")
    q = query("fast.example")
    apid = Apid(binary)
    try:
        if not apid.up(DOH):
            check(False, "apid starts with a public DoH port: " + apid.output())
            return
        c = H2(DOH, tls_ctx(d))
        r = c.request("POST", "/dns-query", body=q, ctype=DNS_TYPE)
        check(r["status"] == 200 and r["body"][:2] == q[:2],
              "public DoH works without a client certificate while a CA is set")
        check("alt-svc" not in r["headers"], "no alt-svc with the dnsd backend")
        check(c.request("GET", "/health")["status"] == 200, "public port: /health")
        for name, cc in (("without", c), ("with", H2(DOH, tls_ctx(d, client=True)))):
            got = [cc.request("GET", p)["status"] for p in
                   ("/list", "/config", "/update?hostname=a.b&key=probesecret", "/metrics",
                    "/zone/list", "/dns-query/sometoken")]
            got.append(cc.request("POST", "/zone", body=b"name=a.b&type=A&value=1.2.3.4",
                                  ctype="text/plain")["status"])
            check(got == [404] * 7,
                  "public port, %s a certificate: everything else is 404 %s" % (name, got))
        check(apid.p.poll() is None, "apid still running")
    finally:
        apid.stop()

    vk("set", "config:doh_backend", "resolverd")
    env = dict(os.environ, LISTEN_PORT=str(RESOLVER), RESOLVERD_ALLOW="127.0.0.1/32",
               ASAN_OPTIONS="detect_leaks=0")
    log = tempfile.TemporaryFile()
    res = subprocess.Popen([os.path.abspath("resolverd_debug"), "--upstream",
                            "127.0.0.1:%d" % DNS], env=env, stdout=log, stderr=log)
    apid = Apid(binary)
    try:
        time.sleep(1.5)
        check(apid.up(DOH), "apid starts with the resolverd backend")

        def rcode(r):
            return r["body"][3] & 15 if r["status"] == 200 else None

        c = H2(DOH, tls_ctx(d))
        r = c.request("POST", "/dns-query", body=query("external.zz-probe.net"), ctype=DNS_TYPE)
        check(rcode(r) == 0, "resolverd backend: an external name resolves")
        check(r["headers"].get("alt-svc") == 'h3=":8444"; ma=3600',
              "alt-svc names the HTTP/3 port for config:doh3_adn")
        r = c.request("POST", "/dns-query", body=query("external.zz-probe.net"), ctype=DNS_TYPE,
                      authority="other.example")
        check("alt-svc" not in r["headers"], "no alt-svc for another host name")
        out = H2(DOH, tls_ctx(d), src="127.1.0.1")
        r = out.request("POST", "/dns-query", body=query("external.zz-probe.net"), ctype=DNS_TYPE)
        check(rcode(r) == 5, "a client outside RESOLVERD_ALLOW gets REFUSED")
        r = c.request("POST", "/dns-query", body=query("x.test", pad=9000), ctype=DNS_TYPE)
        check(r["status"] == 413, "resolverd backend: 413 above 8,192 octets")
        r = c.request("GET", "/dns-query?dns=" + b64(query("x.test", pad=9000)))
        check(r["status"] == 414, "resolverd backend: 414 for a longer GET")
        r = c.request("POST", "/dns-query", body=query("lost.zz-probe.net"), ctype=DNS_TYPE)
        check(rcode(r) == 2, "a silent upstream gives 200 SERVFAIL")
        res.terminate()
        res.wait(10)
        check(c.request("GET", "/health")["status"] == 200, "/health with resolverd down")
        r = c.request("POST", "/dns-query", body=query("external2.zz-probe.net"), ctype=DNS_TYPE)
        check(r["status"] == 502, "DoH with resolverd down is 502")
    finally:
        apid.stop()
        if res.poll() is None:
            res.terminate()

    vk("set", "config:doh_backend", "both")
    apid = Apid(binary)
    try:
        rc = apid.p.wait(10)
    except subprocess.TimeoutExpired:
        rc = 0
    _, out = apid.stop()
    check(rc != 0 and "config:doh_backend" in out, "an unknown doh_backend refuses to start")
    for k in ("config:doh_tls_port", "config:doh_backend"):
        vk("del", k)


def main():
    binary = os.path.abspath(sys.argv[1])
    saved = {k: vk("get", k)[:-1] for k in KEYS if vk("exists", k).strip() == "1"}
    d = tempfile.mkdtemp()
    apid = None
    try:
        make_certs(d)
        stub()
        for k in KEYS:
            vk("del", k)

        def pem(n):
            with open(os.path.join(d, n)) as f:
                return f.read()

        vk("set", "config:http_port", str(H2C))
        vk("set", "config:http1_port", str(H1))
        vk("set", "config:https_port", str(TLS))
        vk("set", "config:dns_port", str(DNS))
        vk("set", "config:ddns_secret", "probesecret")
        vk("set", "config:tls_cert_pem", data=pem("srv.pem"))
        vk("set", "config:tls_key_pem", data=pem("srv.key"))
        vk("set", "config:mtls_ca_pem", data=pem("ca.pem"))

        apid = Apid(binary)
        if not (apid.up(H2C) and apid.up(H1) and apid.up(TLS)):
            check(False, "apid starts: " + apid.output())
            return

        h2c = H2(H2C)
        common_cases(h2c, d)
        seen_clients.clear()
        other = H2(H2C, src="127.1.0.1")
        other.request("POST", "/dns-query", body=query("fast.example"), ctype=DNS_TYPE)
        check(seen_clients == ["127.1.0.1"], "the relay carries the HTTP client's address")
        other.close()

        tls = H2(TLS, tls_ctx(d, client=True))
        check(tls.sock.selected_alpn_protocol() == "h2", "TLS negotiates h2")
        common_cases(tls, d)

        # authorisation on every port
        for name, c in (("http_port", h2c), ("https_port with certificate", tls)):
            mgmt = c is tls
            r = c.request("GET", "/list")
            check(r["status"] == (200 if mgmt else 403), "%s: /list %s" % (name, r["status"]))
            r = c.request("POST", "/config", body=b"key=probe_x&value=1", ctype="text/plain")
            check((r["status"] == 200) == mgmt, "%s: /config %s" % (name, r["status"]))
            r = c.request("POST", "/zone", body=b"name=a.b&type=A&value=1.2.3.4",
                          ctype="text/plain")
            check((r["status"] == 403) == (not mgmt), "%s: /zone %s" % (name, r["status"]))
        r = tls.request("POST", "/config", body=b"key=http1_port&value=0", ctype="text/plain")
        check(b"restart apid" in r["body"], "a port key change says restart apid")
        vk("del", "config:probe_x")
        vk("set", "config:http1_port", str(H1))
        check(h1(H1, "GET", "/list")[0] == 403, "http1_port: /list 403")
        check(h1(H1, "POST", "/config", body=b"key=probe_x&value=1")[0] != 200,
              "http1_port: /config refused")
        check(h1(H1, "GET", "/update?hostname=a.b")[0] == 403, "http1_port: DDNS needs the secret")
        try:
            r = H2(TLS, tls_ctx(d)).request("GET", "/health")
            refused = r["status"] is None
        except (OSError, h2.exceptions.ProtocolError):
            refused = True
        check(refused, "with a CA set, https_port refuses a client without a certificate")

        # ALPN
        def alpn_outcome(protos):
            sock = socket.create_connection(("127.0.0.1", TLS), timeout=10)
            try:
                w = tls_ctx(d, client=True, alpn=protos).wrap_socket(sock,
                                                                    server_hostname="localhost")
            except ssl.SSLError as e:
                return str(e)
            try:
                w.sendall(b"GET /health HTTP/1.0\r\n\r\n")
                return "answered" if w.recv(100) else "closed"
            except (ssl.SSLError, ConnectionError):
                return "closed"

        check("no application protocol" in alpn_outcome(("http/1.1",)).lower(),
              "ALPN without h2 gets no_application_protocol")
        check(alpn_outcome(()) == "closed", "no ALPN: closed after the handshake")

        # HTTP/1.0 and the cleartext HTTP/2 port
        s, hd, body = h1(H1, "GET", "/health")
        check(s == 200 and body == b"ok\n", "http1_port serves HTTP/1.0")
        q = query("fast.example")
        s, hd, body = h1(H1, "POST", "/dns-query", body=q, headers={"Content-Type": DNS_TYPE})
        check(s == 200 and body[:2] == q[:2] and hd.get("cache-control") == "max-age=0",
              "HTTP/1.0 DoH POST")
        big = query("big.example", pad=20000)
        s, hd, body = h1(H1, "GET", "/dns-query?dns=" + b64(big))
        check(s == 200 and body[:2] == big[:2], "HTTP/1.0 long GET is not cut")
        check(h1(H1, "GET", "/dns-query?dns=" + "A" * 90000)[0] == 414, "HTTP/1.0: 414")
        check(h1(H1, "DELETE", "/dns-query")[0] == 405, "HTTP/1.0: 405")
        s, hd, body = h1(H2C, "GET", "/health")
        check(s == 505 and b"config:http1_port" in body, "HTTP/1.0 on http_port gets 505")

        # rapid reset
        rr = H2(H2C)
        try:
            for _ in range(2000):
                sid = rr.send("POST", "/dns-query", body=query("slow.example"), ctype=DNS_TYPE,
                              end=False)
                rr.conn.reset_stream(sid)
                rr.flush()
                if rr.goaway or rr.closed:
                    break
            end = time.time() + 5
            while not (rr.goaway or rr.closed) and time.time() < end:
                rr.pump()
        except OSError:
            rr.closed = True
        check(rr.goaway or rr.closed, "a rapid-reset client is disconnected")
        r = H2(H2C).request("GET", "/health")
        check(r["status"] == 200, "/health still answers")

        # H2SPEC=<path>: the RFC 9113 / HPACK conformance suite on the cleartext port
        if os.environ.get("H2SPEC"):
            r = subprocess.run([os.environ["H2SPEC"], "-h", "127.0.0.1", "-p", str(H2C),
                                "-P", "/health", "-o", "5"], capture_output=True, text=True)
            print(r.stdout[-3000:])
            # listed exceptions (CLAUDE-apid-http2.md, Add 2 acceptance): the 505
            # of Add 3 step 6, and nghttp2's own handling of an old stream id
            known = {"Sends invalid connection preface",
                     "Sends stream identifier that is numerically smaller than previous"}
            # nghttp2 1.62 and later dropped RFC 7540 priorities and no longer
            # remembers closed streams, so frames for one are ignored
            known |= {
                "Sends PRIORITY frame that depend on itself",
                "Sends a PRIORITY frame with 0x0 stream identifier",
                "Sends multiple WINDOW_UPDATE frames increasing the flow control window to "
                "above 2^31-1 on a stream",
                "closed: Sends a DATA frame",
                "closed: Sends a DATA frame after sending RST_STREAM frame",
                "closed: Sends a HEADERS frame",
                "closed: Sends a HEADERS frame after sending RST_STREAM frame"}
            failures = r.stdout.partition("\nFailures:")[2]
            bad = {line.split(": ", 1)[1] for line in failures.splitlines()
                   if line.strip().startswith("\u00d7")}
            check(" tests, " in r.stdout and not bad - known,
                  "h2spec, unlisted failures: %s" % sorted(bad - known))

        # frames may follow a client's GOAWAY: they must not turn the close into
        # a reset, which can lose what the client has not read yet
        for port, ctx, how in ((H2C, None, "cleartext"), (TLS, tls_ctx(d, client=True), "TLS")):
            c = H2(port, ctx)
            c.pump()
            c.conn.close_connection()
            c.flush()
            time.sleep(0.2)
            ping = struct.pack("!I", 8)[1:] + b"\x06\x00" + b"\0" * 4 + b"h2spec  "
            try:
                c.sock.sendall(ping)
                time.sleep(0.2)  # a reset for it would be here by now
                clean = c.sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) == 0
                c.sock.sendall(ping)
                c.sock.settimeout(5)
                while c.sock.recv(4096):
                    pass
            except OSError:
                clean = False
            check(clean, "a PING after GOAWAY is not answered with a reset (%s)" % how)

        # an idle connection is sent GOAWAY after 30 s; a stalled request is reset
        idle = H2(H2C)
        idle.sock.settimeout(45)
        stalled = H2(H2C)
        stalled.sock.settimeout(45)
        sid = stalled.send("POST", "/dns-query", body=b"abc", ctype=DNS_TYPE, end=False)
        t = time.time()
        stalled.wait(sid)
        check(8 < time.time() - t < 14, "a request not finished in 10 s is reset")
        t = time.time()
        while not idle.goaway and idle.pump():
            pass
        check(idle.goaway and time.time() - t < 25, "an idle connection gets GOAWAY")

        alive, out = apid.stop()
        apid = None
        check(alive and "ERROR: AddressSanitizer" not in out and "runtime error" not in out,
              "apid is still running, with no sanitizer report")

        public_doh_cases(binary, d)

        # http1_port == http_port: HTTP/1.0 only there
        vk("set", "config:http1_port", str(H2C))
        apid = Apid(binary)
        check(apid.up(H2C) and h1(H2C, "GET", "/health")[0] == 200,
              "http1_port == http_port serves HTTP/1.0 there")
        apid.stop()
        apid = None

        # unset, http1_port follows http_port; 0 makes that port HTTP/2
        vk("del", "config:http1_port")
        apid = Apid(binary)
        check(apid.up(H2C) and h1(H2C, "GET", "/health")[0] == 200,
              "http1_port unset: http_port serves HTTP/1.0")
        apid.stop()
        vk("set", "config:http1_port", "0")
        apid = Apid(binary)
        check(apid.up(H2C) and H2(H2C).request("GET", "/health")["status"] == 200
              and h1(H2C, "GET", "/health")[0] == 505, "http1_port 0: http_port serves HTTP/2")
        apid.stop()
        apid = None

        # bad configuration refuses to start
        for key, val, names in (("config:doh_tls_port", str(TLS),
                                 ("config:doh_tls_port", "config:https_port")),
                                ("config:http1_port", str(TLS),
                                 ("config:http1_port", "config:https_port")),
                                ("config:http1_port", "80x", ("config:http1_port",)),
                                ("config:http1_port", "70000", ("config:http1_port",))):
            vk("set", key, val)
            apid = Apid(binary)
            try:
                rc = apid.p.wait(10)
            except subprocess.TimeoutExpired:
                rc = 0
            _, out = apid.stop()
            apid = None
            check(rc != 0 and all(n in out for n in names), "%s=%s refuses to start" % (key, val))
    finally:
        if apid:
            apid.stop()
        for k in KEYS + ["config:probe_x"]:
            vk("del", k)
        for k, v in saved.items():
            vk("set", k, data=v)


if __name__ == "__main__":
    main()
    print("  FAILED" if failed else "  OK  apid speaks HTTP/2 and HTTP/1.0, one protocol per port")
    sys.exit(1 if failed else 0)
