#!/usr/bin/env python3
"""tools/asnfeedd (make check-asnfeedd, CLAUDE-policy.md Add 8).

usage: test_asnfeedd.py ASNFEEDD EXTRACTOR

"online" runs against a local HTTPS server, "live" against two BIRD instances
on loopback with the shipped bird.conf and import policy. Uses the running
Valkey and restores the keys it changes.
"""
import bz2
import datetime
import functools
import gzip
import http.server
import os
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import time

import maxminddb

import mrt_make
from h2_probe import vk

ASNFEEDD, EXTRACTOR = (os.path.abspath(p) for p in sys.argv[1:3])
HERE = os.path.dirname(os.path.abspath(__file__))
TEMPLATES = os.path.join(HERE, "..", "tools", "asnfeed")
ISP_PORT, US_PORT = 17911, 17912
KEYS = ["config:policy_asn_priority", "config:policy_bgp_dir", "config:policy_bgp_live_interval",
        "config:policy_bgp_online_interval", "config:policy_bgp_online_min_peers",
        "config:policy_bgp_collectors", "config:policy_bgp_mrt_dir", "config:policy_bgp_own_asn",
        "config:policy_bgp_rpki_file", "config:policy_bgp_live_min_peers"]
failed = 0

os.environ.pop("https_proxy", None)
os.environ.pop("HTTPS_PROXY", None)


def check(ok, what, detail=""):
    global failed
    if not ok:
        failed += 1
    print("  %s  %s%s" % ("PASS" if ok else "FAIL", what, "" if ok else " (%s)" % detail))


def status(source, field):
    return vk("get", "stats:asnfeed:%s:%s" % (source, field)).rstrip("\n")


def lookup(path, addr):
    try:
        with maxminddb.open_database(path) as db:
            return db.get(addr)
    except OSError:
        return None


def asn(path, addr):
    return (lookup(path, addr) or {}).get("autonomous_system_number")


def wait(test, secs=30):
    end = time.time() + secs
    while time.time() < end:
        if test():
            return True
        time.sleep(0.3)
    return False


def content(path):
    try:
        with open(path, "rb") as f:
            return f.read()
    except OSError:
        return b""


# ── online ───────────────────────────────────────────────────────────────────

requests = []


class Handler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *args):
        requests.append(self.path)


def certificate(directory, name):
    key, cert = os.path.join(directory, name + ".k"), os.path.join(directory, name + ".c")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
                    "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
                    "-keyout", key, "-out", cert], check=True, capture_output=True)
    return key, cert


def serve(root, key, cert):
    server = http.server.ThreadingHTTPServer(
        ("127.0.0.1", 0), functools.partial(Handler, directory=root))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    server.handle_error = lambda *a: None
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return "https://localhost:%d" % server.server_address[1]


MONTH = datetime.datetime.now(datetime.timezone.utc).strftime("%Y.%m")


class Archive:
    """The two projects' directories under one root."""

    def __init__(self, root):
        self.rv = os.path.join(root, "bgpdata", MONTH, "RIBS")
        self.ris = os.path.join(root, "rrc00", MONTH)
        os.makedirs(self.rv)
        os.makedirs(self.ris)

    def put(self, project, stamp, routes, raw=None):
        when = int(time.time()) - 3600
        data = mrt_make.table(routes, when) if raw is None else raw
        if project == "ris":
            with open(os.path.join(self.ris, "bview.%s.gz" % stamp), "wb") as f:
                f.write(gzip.compress(data))
        else:
            with open(os.path.join(self.rv, "rib.%s.bz2" % stamp), "wb") as f:
                f.write(bz2.compress(data))

    def clear(self, project):
        d = self.ris if project == "ris" else self.rv
        for name in os.listdir(d):
            os.unlink(os.path.join(d, name))


def routes(origin, n=20):
    out = {"%d.0.0.0/8" % i: [[3320, origin]] for i in range(20, 20 + n)}
    out["2a00:1000::/32"] = [[3320, origin]]
    return out


def online(tmp, bgp_dir):
    root = os.path.join(tmp, "www")
    archive = Archive(root)
    key, cert = certificate(tmp, "stub")
    base = serve(root, key, cert)
    out = os.path.join(bgp_dir, "online.mmdb")
    work = os.path.join(tmp, "work-online")
    vk("set", "config:policy_asn_priority", "online")
    vk("set", "config:policy_bgp_online_min_peers", "1")

    def run(*extra, ca=cert, bases=None):
        cmd = [sys.executable, ASNFEEDD, "--once", "--allow-root", "--jitter", "0", "--work-dir",
               work, "--extractor", EXTRACTOR, "--ca-file", ca]
        for project in ("routeviews", "ris"):
            cmd += ["--test-base", "%s=%s" % (project, (bases or {}).get(project, base))]
        requests.clear()
        return subprocess.run(cmd + list(extra), capture_output=True, text=True, timeout=120)

    archive.put("routeviews", "20260101.0000", routes(3257))
    archive.put("ris", "20260101.0000", routes(3257))
    p = run()
    check(p.returncode == 0 and asn(out, "20.1.1.1") == 3257, "online: a table is built",
          p.stderr)
    check(status("online", "error") == "" and status("online", "build_epoch").isdigit()
          and status("online", "checked").isdigit(), "online: status is written")
    p = run()
    check(not [r for r in requests if r.endswith((".bz2", ".gz"))] and p.returncode == 0,
          "online: an unchanged table is not fetched again", requests)

    archive.put("routeviews", "20260101.0200", routes(8966))
    p = run()
    with maxminddb.open_database(out) as db:
        origins = {o["asn"] for o in db.get("20.1.1.1")["origins"]}
    check(p.returncode == 0 and origins == {3257, 8966}, "online: a newer table is taken",
          p.stderr)
    check([r for r in requests if r.endswith(".gz")] == [], "the other one is not fetched again")

    down = "https://localhost:1"
    archive.put("routeviews", "20260101.0400", routes(1299))
    p = run(bases={"ris": down})
    check(asn(out, "20.1.1.1") == 1299, "online: one collector down, the other is used", p.stderr)
    check("localhost:1" in status("online", "error"), "and the failure is reported")

    def refused(what, why, *extra, **kw):
        before = content(out)
        p = run(*extra, **kw)
        check(p.returncode == 1 and content(out) == before and why in p.stderr, what, p.stderr)

    def both(stamp, routes_, raw=None):
        archive.put("routeviews", stamp, routes_, raw)
        archive.put("ris", stamp, routes_, raw)

    both("20260101.0600", routes(174))
    refused("online: all down, the file stays", "Connection refused",
            bases={"ris": down, "routeviews": down})
    refused("online: an oversized download is refused", "larger than", "--max-download", "100")
    refused("online: an oversized unpacked table is refused", "unpacks to more",
            "--max-unpacked", "200")
    _, other = certificate(tmp, "other")
    refused("online: a certificate that does not verify is refused", "CERTIFICATE_VERIFY",
            ca=other)

    archive.clear("routeviews")
    archive.clear("ris")
    both("20260102.0000", None, raw=mrt_make.table(routes(174))[:-7])
    refused("online: a truncated table", "could not be read")
    both("20260102.0800", routes(174, 10))
    refused("online: a table that lost half its prefixes is not published", "not published")

    vk("set", "config:policy_bgp_collectors", "ris:../x,evil:host,ris:rrc00")
    archive.put("ris", "20260102.1600", routes(174))
    p = run()
    check(asn(out, "20.1.1.1") == 174 and "is not routeviews" in p.stderr
          and not any("evil" in r or ".." in r for r in requests),
          "online: only the two projects and plain collector names", p.stderr)
    vk("del", "config:policy_bgp_collectors")

    # offline only reports
    vk("set", "config:policy_asn_priority", "offline")
    p = run()
    check(status("offline", "error") == "no file", "offline: no file is reported", p.stderr)
    shutil.copy(out, os.path.join(bgp_dir, "offline.mmdb"))
    p = run()
    check(p.returncode == 0 and status("offline", "error") == ""
          and status("offline", "build_epoch").isdigit(), "offline: the age is reported",
          p.stderr)
    check(not requests, "offline: nothing is downloaded", requests)


# ── live ─────────────────────────────────────────────────────────────────────

def isp_config(path, n_routes=20, default_only=False):
    lines = ["router id 10.0.0.1;", "protocol device {}", "protocol static s4 { ipv4;",
             "  route 0.0.0.0/0 blackhole;"]
    if not default_only:
        lines += ["  route %d.0.0.0/8 blackhole;" % i for i in range(20, 20 + n_routes)]
        lines += [
            "  route 185.0.0.0/16 blackhole { bgp_path.prepend(3257); };",
            "  route 185.0.7.0/24 blackhole { bgp_path.prepend(666); };",
            "  route 10.0.0.0/8 blackhole;",
            "  route 45.0.0.0/8 blackhole { bgp_path.prepend(64512); };",
            "  route 46.0.0.0/8 blackhole { bgp_path.prepend(65540); };",
            "  route 47.0.0.0/8 blackhole {" + " bgp_path.prepend(3257);" * 51 + " };",
        ]
    lines += ["}", "protocol static s6 { ipv6;"]
    if not default_only:
        lines += ["  route 2a00:%d::/32 blackhole;" % i for i in range(1000, 1012)]
        lines += ["  route 2001:db8::/32 blackhole;", "  route fd00::/8 blackhole;"]
    lines += ["}",
              "protocol bgp us { local 127.0.0.1 port %d as 3320;" % ISP_PORT,
              "  neighbor 127.0.0.1 port %d as 64500; multihop; password \"test\";" % US_PORT,
              "  ipv4 { import all; export all; next hop address 192.0.2.1; };",
              "  ipv6 { import all; export all; next hop address 2a00::1; }; }"]
    with open(path, "w") as f:
        f.write("\n".join(lines) + "\n")


def us_config(tmp, mrt_dir):
    """The shipped template with loopback addresses."""
    with open(os.path.join(TEMPLATES, "bird.conf.example")) as f:
        text = f.read()
    for old, new in (
            ("local 192.0.2.2 as 64500;", "local 127.0.0.1 port %d as 64500;" % US_PORT),
            ("neighbor 192.0.2.1 as 64496;", "neighbor 127.0.0.1 port %d as 3320;" % ISP_PORT),
            ('password "CHANGE-ME";', 'password "test";'),
            ("ttl security on;", "multihop;"),
            ("/var/lib/asnfeedd/mrt/", mrt_dir + "/"),
            ("period 300;", "period 2;")):
        assert old in text, old
        text = text.replace(old, new)
    path = os.path.join(tmp, "bird.conf")
    with open(path, "w") as f:
        f.write(text)
    shutil.copy(os.path.join(TEMPLATES, "import-policy.conf.example"),
                os.path.join(tmp, "import-policy.conf"))
    return path


class Bird:
    def __init__(self, tmp, name, config):
        self.config = config
        self.sock = os.path.join(tmp, name + ".ctl")
        self.pid = os.path.join(tmp, name + ".pid")
        self.start()

    def start(self):
        subprocess.run(["bird", "-c", self.config, "-s", self.sock, "-P", self.pid], check=True)

    def ask(self, *words):
        return subprocess.run(["birdc", "-s", self.sock, *words], capture_output=True,
                              text=True).stdout

    def kill(self):
        with open(self.pid) as f:
            os.kill(int(f.read()), 9)

    def stop(self):
        self.ask("down")


def live(tmp, bgp_dir):
    mrt_dir = os.path.join(tmp, "mrt")
    os.mkdir(mrt_dir)
    isp_path = os.path.join(tmp, "isp.conf")
    isp_config(isp_path)
    us_path = us_config(tmp, mrt_dir)
    policy_path = os.path.join(tmp, "import-policy.conf")
    out = os.path.join(bgp_dir, "live.mmdb")
    vk("set", "config:policy_asn_priority", "live")
    vk("set", "config:policy_bgp_live_interval", "2s")
    vk("set", "config:policy_bgp_mrt_dir", mrt_dir)
    vk("set", "config:policy_bgp_own_asn", "64500")
    vk("del", "stats:asnfeed:live:session", "stats:asnfeed:live:error")
    isp = Bird(tmp, "isp", isp_path)
    us = Bird(tmp, "us", us_path)
    log = open(os.path.join(tmp, "asnfeedd.log"), "w+")
    feed = subprocess.Popen(
        [sys.executable, ASNFEEDD, "--allow-root", "--tick", "0.5", "--settle", "6", "--quiet",
         "1", "--work-dir", os.path.join(tmp, "work-live"), "--extractor", EXTRACTOR,
         "--birdc", shutil.which("birdc"), "--bird-socket", us.sock], stdout=log, stderr=log)
    try:
        check(wait(lambda: status("live", "session") == "loading", 20),
              "live: the session is seen, and first waited for")
        check(not os.path.exists(out), "live: nothing is built while the table loads")
        check(wait(lambda: os.path.exists(out), 40), "live: then the file is built",
              status("live", "error"))
        check(status("live", "session") == "established", "live: status says established")
        check(asn(out, "20.1.1.1") == 3320 and asn(out, "2a00:1000::1") == 3320
              and asn(out, "185.0.8.1") == 3257 and asn(out, "185.0.7.1") == 666,
              "live: IPv4 and IPv6 routes are there")
        check("0 of 0 routes" in isp.ask("show", "route", "protocol", "us", "count")
              or "0 of " in isp.ask("show", "route", "protocol", "us", "count"),
              "nothing is announced back", isp.ask("show", "route", "protocol", "us", "count"))
        kept = us.ask("show", "route")
        for prefix, why in (("0.0.0.0/0", "the default route"), ("10.0.0.0/8", "a bogon"),
                            ("45.0.0.0/8", "a private origin"),
                            ("46.0.0.0/8", "a reserved origin"),
                            ("47.0.0.0/8", "a path longer than 50"),
                            ("2001:db8::/32", "an IPv6 bogon"), ("fd00::/8", "non-global IPv6")):
            check(prefix not in kept, "import policy rejects %s" % why)

        # mark a route: its prefix is unknown, not the covering route's
        since = us.ask("show", "protocols", "isp").split()
        with open(policy_path) as f:
            text = f.read()
        text = text.replace(
            "  accept;\n}\n\nfilter isp_import6",
            "  if bgp_path.last = 666 then bgp_large_community.add((OWN_ASN, 1, 0));\n"
            "  accept;\n}\n\nfilter isp_import6")
        with open(policy_path, "w") as f:
            f.write(text)
        us.ask("configure")
        check(wait(lambda: lookup(out, "185.0.7.1") == {"prefix_len": 24}, 30),
              "a marked /24 inside a trusted /16 is unknown", lookup(out, "185.0.7.1"))
        check(us.ask("show", "protocols", "isp").split() == since,
              "editing the policy does not drop the session")

        isp_config(isp_path, n_routes=21)
        isp.ask("configure")
        check(wait(lambda: asn(out, "40.1.1.1") == 3320, 30),
              "live: a new route appears within an interval", status("live", "error"))
        time.sleep(3)
        check(len([n for n in os.listdir(mrt_dir) if n.startswith("master4")]) <= 4,
              "live: older dumps are removed", os.listdir(mrt_dir))

        def untouched(what):
            check(wait(lambda: status("live", "session") == "down", 20), what + ": seen as down")
            before = content(out)
            time.sleep(6)
            check(content(out) == before and asn(out, "20.1.1.1") == 3320,
                  what + ": the file stays")

        isp.ask("disable", "us")
        untouched("live: the ISP shuts the session down")
        check(len(os.listdir(mrt_dir)) <= 10, "live: dumps do not pile up meanwhile",
              len(os.listdir(mrt_dir)))
        isp.ask("enable", "us")
        check(wait(lambda: status("live", "session") == "established", 90),
              "live: the session comes back")

        isp.kill()
        untouched("live: the ISP router crashes")
        isp.start()
        check(wait(lambda: status("live", "session") == "established", 90), "live: and returns")

        us.stop()
        untouched("live: BIRD is restarted")
        us.start()
        check(wait(lambda: status("live", "session") == "established", 90), "live: BIRD is back")

        # BIRD keeping routes itself must not make them look current
        with open(us_path) as f:
            text = f.read().replace("graceful restart off;", "graceful restart on;").replace(
                "long lived graceful restart off;", "long lived graceful restart on;")
        with open(us_path, "w") as f:
            f.write(text)
        with open(isp_path) as f:
            text = f.read().replace("multihop;", "multihop; graceful restart on; "
                                    "long lived graceful restart on;")
        with open(isp_path, "w") as f:
            f.write(text)
        isp.ask("configure")
        us.ask("configure")

        def negotiated():
            text = us.ask("show", "protocols", "all", "isp")
            return "Established" in text and "Long-lived graceful restart" in text

        check(wait(negotiated, 90), "live: graceful restart is on")
        time.sleep(1)  # asnfeedd looks twice a second
        check(wait(lambda: status("live", "session") == "established", 60), "and it settles")
        isp.kill()
        check(wait(lambda: status("live", "session") == "down", 20),
              "live: the router crashes with graceful restart: seen as down")
        kept = us.ask("show", "route")
        check("20.0.0.0/8" in kept, "although BIRD keeps the routes",
              us.ask("show", "protocols", "all", "isp")[:900] + kept[:200])
        before = content(out)
        time.sleep(6)
        check(content(out) == before, "the file stays")
        isp.start()
        check(wait(lambda: status("live", "session") == "established", 90), "and returns")

        # an ISP that sends only a default route
        before = content(out)
        isp_config(isp_path, default_only=True)
        isp.ask("configure")
        check(wait(lambda: "empty" in status("live", "error"), 30),
              "a default route alone is reported", status("live", "error"))
        check(content(out) == before, "and leaves the file")
    finally:
        feed.terminate()
        feed.wait(10)
        us.stop()
        isp.stop()
        log.seek(0)
        text = log.read()
        log.close()
        check("Traceback" not in text, "asnfeedd raised nothing")
        if failed:
            print("\n".join(text.splitlines()[-30:]))


def main():
    saved = {k: vk("get", k)[:-1] for k in KEYS if vk("exists", k).strip() == "1"}
    with tempfile.TemporaryDirectory() as tmp:
        bgp_dir = os.path.join(tmp, "bgp")
        os.mkdir(bgp_dir)
        try:
            for k in KEYS + vk("keys", "stats:asnfeed:*").split():
                vk("del", k)
            vk("set", "config:policy_bgp_dir", bgp_dir)
            online(tmp, bgp_dir)
            if shutil.which("bird") and shutil.which("birdc"):
                live(tmp, bgp_dir)
            else:
                print("  SKIP  live: BIRD is not installed")
                if os.environ.get("CHECK_STRICT") == "1":
                    return 1
        finally:
            for k in KEYS + vk("keys", "stats:asnfeed:*").split():
                vk("del", k)
            for k, v in saved.items():
                vk("set", k, data=v)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
