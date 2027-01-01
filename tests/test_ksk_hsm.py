#!/usr/bin/env python3
"""The KSK of a zone in an HSM: SoftHSM (CLAUDE-ksk-hsm.md Adds 1 to 3; make check-ksk-hsm).

  test_ksk_hsm.py DNSD

Every rollover runs under validators that follow a parent zone. Starts its own Valkeys.
"""
import hashlib
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request

import dns.dnssec
import dns.name
import dns.rdatatype

import dnssec_keys as K
import sealing
import test_ksk_ds as P
from dnssec_keys import A, B, METRICS, check, until
from test_ksk_ds import HOLD, TTL, ZONE, Parent, Timer, Validator, ds_check, new_ds, phase

HERE = os.path.dirname(os.path.abspath(__file__))
SIGNER = os.path.join(HERE, "..", "tools", "ksk-signer")
SECRET = P.SECRET
RD = dns.rdatatype
MODULES = ("/usr/lib/softhsm/libsofthsm2.so", "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so",
           "/usr/lib64/pkcs11/libsofthsm2.so")
V2, PORT2, METRICS2 = K.VPORT + 1, K.PORT + 20, METRICS + 20
DAY = 86400


DASH = """
import os, sys
sys.path.insert(0, %r)
os.environ["DASHBOARD_PASSWORD"] = "x"
try:
    import app
except ImportError:
    sys.exit(77)
app.DNS_HOST, app.DNS_METRICS_PORT = "127.0.0.1", int(sys.argv[1])
app.vk = app.ValkeyClient("127.0.0.1", int(os.environ["DNS_VALKEY_PORT"]), "")
k = app.get_ksk_info()[0]
print(k["zone"], k["hsm"], k["days"], k["ds"])
app.configure_auth("k" * 32)
with app.app.test_request_context("/dnssec"):
    assert "HSM" in app.dnssec_page()
""" % os.path.join(HERE, "..", "dashboard")


class Hsm:
    """A token, and a signer with a state directory."""

    def __init__(self, tmp, name, keyfile):
        d = os.path.join(tmp, name)
        os.makedirs(d + "/tokens")
        os.makedirs(d + "/state")
        with open(d + "/softhsm2.conf", "w") as f:
            f.write("directories.tokendir = %s/tokens\nobjectstore.backend = file\nlog.level = ERROR\n" % d)
        with open(d + "/pin", "w") as f:
            f.write("4711\n")
        self.env = dict(os.environ, SOFTHSM2_CONF=d + "/softhsm2.conf", KSK_TOKEN=name, KSK_PIN_FILE=d + "/pin",
                        KSK_STATE_DIR=d + "/state", DNS_SECRETS_FILE=keyfile, DNS_VALKEY_HOST="127.0.0.1",
                        DNS_VALKEY_PORT=str(K.VPORT),
                        KSK_PKCS11_MODULE=next(m for m in MODULES if os.path.exists(m)))
        self.dir, self.out, self.on, self.thread = d, "", False, None
        subprocess.run(["softhsm2-util", "--init-token", "--free", "--label", name, "--pin", "4711", "--so-pin",
                        "0815"], env=self.env, check=True, capture_output=True)

    def __call__(self, *args, **env):
        r = subprocess.run([SIGNER, *args], env=dict(self.env, **env), capture_output=True, text=True, check=False)
        self.out = r.stdout + r.stderr
        return r.returncode

    def loop(self):
        """The timer."""
        self.on = True
        self.log = []

        def fn():
            while self.on:
                r = subprocess.run([SIGNER, "run"], env=self.env, capture_output=True, text=True, check=False)
                if r.returncode or r.stderr:
                    self.log.append(r.stderr)
                time.sleep(0.5)
        self.thread = threading.Thread(target=fn, daemon=True)
        self.thread.start()

    def pause(self):
        self.on = False
        self.thread.join()

    def tags(self):
        self("status")
        return {int(x.split("\t")[1][4:]): x.split("\t")[3] for x in self.out.splitlines() if "\tKSK " in x}


def shim(tmp):
    """time() that is $SHIFT seconds ahead, for dnsd and the signer."""
    with open(tmp + "/shift.c", "w") as f:
        f.write('#include <stdlib.h>\n#include <time.h>\ntime_t time(time_t *t) { struct timespec s;\n'
                'clock_gettime(CLOCK_REALTIME, &s); const char *e = getenv("SHIFT");\n'
                'time_t r = s.tv_sec + (e ? atol(e) : 0); if (t) *t = r; return r; }\n')
    subprocess.run(["cc", "-shared", "-fPIC", "-o", tmp + "/shift.so", tmp + "/shift.c"], check=True)
    os.chmod(tmp + "/shift.so", 0o755)
    return tmp + "/shift.so"


def sigs(d, t="DNSKEY"):
    return {s.key_tag: s for rs in d.ask(A, t, tcp=True).answer if rs.rdtype == RD.RRSIG for s in rs}


def expires():
    with urllib.request.urlopen("http://127.0.0.1:%d/metrics" % METRICS, timeout=5) as r:
        for x in r.read().decode().splitlines():
            if x.startswith('dns_ksk_sig_expires_seconds{zone="%s"} ' % A):
                return int(x.split()[-1])
    return None


class Zone:
    def __init__(self, d, v, parents, tmp):
        self.d, self.v, self.p, self.tmp = d, v, parents, tmp

    def watch(self):
        self.w = [Validator(self.d, self.p) for _ in range(3)]

    def good(self, what):
        time.sleep(TTL + 1)
        for x in self.w:
            x.end()
        n = sum(x.n for x in self.w)
        check(not any(x.bogus for x in self.w) and n > 50, "%s: no validator saw a bogus zone (%d checks)" % (what, n),
              [x.bogus[:2] for x in self.w])

    def parent_follows(self):
        """Valkey names a phase before dnsd serves its CDS: ask until they say something new."""
        def norm(ds):
            return {" ".join(x.split()[:3] + ["".join(x.split()[3:]).lower()]) for x in ds}
        got, why = None, ""

        def news():
            nonlocal got, why
            got, why = new_ds(self.d, self.p[0].ds, self.tmp)
            return bool(got) and norm(got) != norm(self.p[0].ds)
        check(until(news, 10), "the parent takes the CDS", why or got)
        for x in self.p:
            x.ds = list(got or x.ds)

    def roll(self, what):
        """The rest of a KSK rollover, from double on."""
        check(until(lambda: phase(self.v) == "double", 15), what + ": signed, so it is published", self.d.text()[-600:])
        self.parent_follows()
        check(until(lambda: phase(self.v) == "retire", 20), "  on to retire", self.d.text()[-600:])
        self.parent_follows()
        check(until(lambda: phase(self.v) == "none", 25), "  finished", self.d.text()[-600:])


def key_file(tmp):
    lines = "".join(subprocess.run([SECRET, "keygen", c, "k1"], capture_output=True, text=True, check=True).stdout
                    for c in ("dnssec", "tls", "acme", "auth", "token", "ksksign"))
    out = {}
    for name, text in (("all", lines), ("signer", lines.splitlines()[-1] + "\n"),
                       ("old", "\n".join(lines.splitlines()[:-1]) + "\n")):
        out[name] = tmp + "/" + name + ".keys"
        with open(out[name], "w") as f:
            f.write(text)
        os.chmod(out[name], 0o600)
    return out


def request(zone, t, records, by, at=None):
    """A request as dnsd writes it: (hash, text)."""
    n = dns.name.from_text(zone).to_wire()
    recs = sorted(records)
    h = hashlib.sha256(b"".join(n + bytes([0, t, 0, 1, 0, 0, 14, 16]) + len(r).to_bytes(2, "big") + r
                                for r in recs)).hexdigest()
    return h, "v1|%d|%s|%d|%s|%s" % (at or time.time(), zone, t, ",".join("%d/%d" % b for b in by),
                                     ",".join(r.hex() for r in recs))


def refusals(z, hsm, kf):
    v = z.v
    print("  -- what the signer does not sign")
    r = z.d.ask(A, "DNSKEY", tcp=True)
    keys = [k.to_wire() for rs in r.answer if rs.rdtype == RD.DNSKEY for k in rs]
    by = [(k.algorithm, dns.dnssec.key_id(k)) for rs in r.answer if rs.rdtype == RD.DNSKEY for k in rs if k.flags == 257]
    zsk = next(k for k in keys if k[1] == 0 and k[3] == 13)
    ksk = next(k for k in keys if k[1] == 1 and k[3] == 13)

    def other(k, i=1):
        return k[:-1] + bytes([k[-1] ^ i])

    def tried(what, h, stored, name=None):
        v("SET", "dnssec:%s:sigreq:%s" % (A, name or h), stored)
        rc = hsm("run")
        check(rc == 1 and "refused" in hsm.out and not v("GET", "dnssec:%s:sig:%s" % (A, name or h)), what, (rc, hsm.out))
        v("DEL", "dnssec:%s:sigreq:%s" % (A, name or h))

    def seal(h, text, name=None):
        return sealing.seal("dnssec:%s:sigreq:%s" % (A, name or h), text, "k1")
    with open(kf["signer"]) as f:
        sealing.KEYS["dnssec"] = bytes.fromhex(f.read().split()[2])  # the one it takes for dnssec:
    z.d.proc.send_signal(signal.SIGSTOP)  # it would clear these away
    good = keys + [other(zsk)]
    h, text = request(A, 48, good, by)
    tried("a request that is not sealed", h, text)
    sealed = seal(h, text)
    tried("an altered one", h, sealed[:-6] + ("AAAA" if sealed[-6:-2] != "AAAA" else "BBBB") + sealed[-2:])
    tried("one moved to another name", "0" * 64, sealed)
    tried("one under a hash that is not its own", "0" * 64, seal(h, text, "0" * 64))
    tried("an old one", h, seal(h, request(A, 48, good, by, time.time() - 3 * DAY)[1]))
    tried("one from the future", h, seal(h, request(A, 48, good, by, time.time() + DAY)[1]))
    for what, t, recs in (("a foreign KSK", 48, keys + [other(ksk)]),
                          ("three ZSKs of one algorithm", 48, keys + [other(zsk), other(zsk, 2)]),
                          ("a key with other flags", 48, keys + [b"\x01\x81" + zsk[2:]]),
                          ("a key of another algorithm", 48, keys + [zsk[:3] + b"\x08" + zsk[4:]]),
                          ("a CDNSKEY for a foreign KSK", 60, [other(ksk)]),
                          ("a CDNSKEY for a ZSK", 60, [zsk]),
                          ("a CDS for a foreign key", 59, [b"\x12\x34\x0d\x02" + b"x" * 32]),
                          ("an address", 1, [b"\x7f\0\0\1"])):
        h, text = request(A, t, recs, by)
        tried(what, h, seal(h, text))
    h, text = request(A, 48, good, [(13, 1)])
    v("SET", "dnssec:%s:sigreq:%s" % (A, h), seal(h, text))
    check(hsm("run") == 1 and "does not have KSK 1" in hsm.out, "a key that it does not have", hsm.out)
    h, text = request(A, 48, good, by)
    v("SET", "dnssec:%s:sigreq:%s" % (A, h), seal(h, text))
    check(hsm("run") == 0 and "signed DNSKEY" in hsm.out, "and it signs one that is right", hsm.out)
    z.d.proc.send_signal(signal.SIGCONT)
    check(until(lambda: not v("GET", "dnssec:%s:sigreq:%s" % (A, h)) and not v("GET", "dnssec:%s:sig:%s" % (A, h)), 5),
          "dnsd drops what it did not ask for")
    # what stands in Valkey, but not from the signer
    before = z.d.tags(A)
    pub = v("GET", "dnssec:%s:ksk_pub" % A)
    v("SET", "dnssec:%s:ksk_pub" % A, subprocess.run(
        ["openssl", "ec", "-pubout"], input=subprocess.run(
            ["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout"], capture_output=True, check=True).stdout,
        capture_output=True, check=True).stdout.decode())
    check(until(lambda: "not a sealed P-256 public key" in z.d.text(), 5) and z.d.tags(A) == before,
          "a public key that is not sealed is not used")
    v("SET", "dnssec:%s:ksk_pub" % A, pub)
    v("DEL", "dnssec:%s:ksk_source" % A)
    check(until(lambda: "ksk_source is not" in z.d.text(), 5) and z.d.tags(A) == before and
          not v("GET", "dnssec:%s:ksk" % A), "ksk_source deleted: no KSK is made")
    v("SET", "dnssec:%s:ksk_source" % A, "hsm")
    for k in v("KEYS", "dnssec:%s:sig:*" % A):
        x = v("GET", k)
        v("SET", k, x[:-1] + ("0" if x[-1] != "0" else "1"))
    time.sleep(1.5)
    check(len(sigs(z.d)) == 2 and K.validates(z.d, A), "a wrong stored signature is not served")
    check(hsm("run") == 0 and hsm.out.count("signed") == 3, "and made again", hsm.out)


def secondary(z, exe, kf, tmp):
    print("  -- a secondary")
    main_port, K.VPORT = K.VPORT, V2
    try:
        s = K.Valkey(V2)
        K.running.append(s.proc)
        s.setup(zone_role="secondary", primary_host="127.0.0.1", primary_port=K.PORT, primary_tls=0, soa_refresh=3600,
                soa_retry=1, metrics_port=METRICS2, dot_port=K.DOT + 20)
        s("DEL", "zone_table:" + B)
        for k in s("KEYS", "zone:*"):
            s("DEL", k)
        s("SET", "schema:version", "2.3")

        def copy():
            e = dict(os.environ, DNS_VALKEY_HOST="127.0.0.1", DNS_VALKEY_PORT=str(main_port), DNS_SECRETS_FILE=kf["all"])
            r = subprocess.run([SECRET, "copy", "127.0.0.1:%d,127.0.0.1:%d" % (V2, PORT2)], env=e, capture_output=True,
                               text=True, check=False)
            copy.out = r.stdout + r.stderr
            return r.returncode
        d = K.Dnsd(exe, tmp + "/second0", port=PORT2, metrics=METRICS2, DNS_SECRETS_FILE=kf["old"])
        check(copy() == 1 and "cannot cope" in copy.out and s("GET", "schema:version") == "2.3",
              "a dnsd without the ksksign key gets nothing", copy.out)
        d.stop()
        d = K.Dnsd(exe, tmp + "/second", port=PORT2, metrics=METRICS2, DNS_SECRETS_FILE=kf["all"])
        until(lambda: d.ask("www." + A, "A").answer, 20)
        check(copy() == 0, "dns-secret copy", copy.out)
        check(d.tags(A) == z.d.tags(A) and K.validates(d, A) and s("GET", "schema:version") == "3.3",
              "it validates there", (d.tags(A), z.d.tags(A)))
        check(not [k for k in s("KEYS", "dnssec:%s:*" % A) if k.rsplit(":", 1)[1] in ("ksk", "ksk_ed25519") or "sigreq" in k],
              "  without a KSK, or a request")
        check(copy() == 0 and copy.out == "", "again: nothing to do", copy.out)
        return s, d, copy
    finally:
        K.VPORT = main_port


def main():
    if not shutil.which("softhsm2-util") or not any(os.path.exists(m) for m in MODULES):
        print("  SKIP  no SoftHSM (apt install softhsm2)")
        sys.exit(1 if os.environ.get("CHECK_STRICT") == "1" else 0)
    exe = os.path.abspath(sys.argv[1])
    tmp = tempfile.mkdtemp(prefix="kskhsm-")
    os.chmod(tmp, 0o755)
    kf = key_file(tmp)
    v = K.Valkey()
    K.running.append(v.proc)
    t = None
    try:
        p = [Parent(), Parent()]
        v.setup(ksk_publish_hold=HOLD, ksk_commit_hold=HOLD, ksk_wait_ds=1, rollover_publish_hold=HOLD,
                rollover_commit_hold=HOLD, parent_servers=" ".join("127.0.0.1:%d" % x.port for x in p))
        v("DEL", "zone_table:" + B)
        hsm = Hsm(tmp, "one", kf["signer"])
        d = K.Dnsd(exe, tmp + "/dnsd", DNS_SECRETS_FILE=kf["all"])
        z = Zone(d, v, p, tmp)
        first = d.tags(A)
        for x in p:
            x.ds = [str(c) for rs in d.ask(A, "CDS").answer if rs.rdtype == RD.CDS for c in rs]

        print("  -- into the HSM")
        check(hsm("create", A) == 0 and "Back up the HSM" in hsm.out, "create", hsm.out)
        check(hsm("create", A) == 1 and "never used" in hsm.out, "not twice", hsm.out)
        check(hsm("start", A) == 1 and "encryption is off" in hsm.out, "not without encryption", hsm.out)
        e = dict(os.environ, DNS_VALKEY_HOST="127.0.0.1", DNS_VALKEY_PORT=str(K.VPORT), DNS_SECRETS_FILE=kf["all"])
        r = subprocess.run([SECRET, "enable"], env=e, capture_output=True, text=True, check=False)
        check(r.returncode == 0, "dns-secret enable", r.stderr)
        d.stop()
        z.d = d = K.Dnsd(exe, tmp + "/dnsd-old", DNS_SECRETS_FILE=kf["old"])
        check(hsm("start", A) == 1 and "does not have the ksksign key" in hsm.out, "nor with a dnsd without its key", hsm.out)
        d.stop()
        z.d = d = K.Dnsd(exe, tmp + "/dnsd1", DNS_SECRETS_FILE=kf["all"])
        check(d.tags(A) == first, "the same KSK so far")
        check(hsm("start", "nowhere.test") == 1 and phase(v) == "none", "nor for a zone that is not here", hsm.out)
        z.watch()
        t = Timer()
        check(hsm("start", A) == 0 and v("GET", "schema:version") == "3.3", "start", hsm.out)
        check(hsm("start", A) == 1 and "under way" in hsm.out, "  only once", hsm.out)
        time.sleep(4)
        check(phase(v) == "prepare" and d.tags(A) == first and v("KEYS", "dnssec:%s:sigreq:*" % A),
              "nothing is published before it is signed")
        hsm.loop()
        z.roll("software to HSM")
        mine = sorted(hsm.tags())
        check(until(lambda: d.tags(A) == mine, 5) and set(sigs(d)) == set(sigs(d, "CDS")) == set(mine),
              "the KSKs of the HSM alone, and they sign DNSKEY and CDS", (d.tags(A), mine))
        check(not v("GET", "dnssec:%s:ksk" % A) and not v("GET", "dnssec:%s:ksk_ed25519" % A),
              "the old private keys are gone from Valkey")
        check(until(lambda: len(v("KEYS", "dnssec:%s:sig:*" % A)) == 3, 5), "three signatures are kept",
              v("KEYS", "dnssec:%s:sig*" % A))
        z.good("software to HSM")
        with open(hsm.dir + "/state/state") as f:
            check("software" not in f.read() and not hsm.log, "the signer has forgotten the old KSK", hsm.log[:3])
        left = min(s.expiration for s in sigs(d).values()) - time.time()
        check(13.9 * DAY < left <= 14 * DAY and abs(expires() - left) < 60, "valid for 14 days, and /metrics says so", left)

        print("  -- without the HSM")
        hsm.pause()
        v("SET", "config:zone:%s:ksk_rollover_request" % A, "7")
        check(until(lambda: "only ksk-signer starts" in d.text(), 5) and phase(v) == "none",
              "ksk_rollover_request does nothing")
        v("DEL", "config:zone:%s:ksk_rollover_request" % A)
        d.stop()
        z.d = d = K.Dnsd(exe, tmp + "/dnsd2", DNS_SECRETS_FILE=kf["all"])
        check(d.tags(A) == mine and K.validates(d, A), "dnsd starts and serves without it")
        z.watch()
        old = d.ask(A, "DNSKEY", tcp=True).answer[0]
        v("SET", "config:zone:%s:zsk_rollover_request" % A, "1")
        zp = "dnssec:%s:zsk_rollover" % A
        until(lambda: v("GET", zp), 10)
        time.sleep(4)
        check(v("GET", zp).startswith("prepare") and d.ask(A, "DNSKEY", tcp=True).answer[0] == old,
              "a ZSK rollover waits, with the old keys")
        hsm.loop()
        check(until(lambda: (v("GET", zp) or "").startswith("commit"), 20) and K.validates(d, A), "the HSM is back: it goes on")
        check(until(lambda: not v("GET", zp), 20) and K.validates(d, A), "and ends", d.text()[-500:])
        new = d.ask(A, "DNSKEY", tcp=True).answer[0]
        check(len(new) == 4 and len(set(new) & set(old)) == 2, "with new ZSKs")
        z.good("ZSK rollover")
        hsm.pause()
        refusals(z, hsm, kf)

        s, d2, copy = secondary(z, exe, kf, tmp)

        print("  -- from one HSM key to the next")
        check(hsm("retire-key", A, str(mine[0])) == 1 and "it is the zone's KSK" in hsm.out, "the key in use is not deleted",
              hsm.out)
        z.watch()
        both = [Validator(d2, p)]
        # as the timer of the secondary does
        going = [True]

        def copies():
            while going[0]:
                copy()
                time.sleep(0.5)
        c = threading.Thread(target=copies, daemon=True)
        c.start()
        v("SET", "config:notify_targets", "127.0.0.1:%d" % PORT2)
        check(hsm("create", A) == 0 and hsm("start", A) == 0, "create and start", hsm.out)
        hsm.loop()
        z.roll("HSM to HSM")
        hsm.pause()
        going[0] = False
        c.join()
        z.good("HSM to HSM")
        time.sleep(1)
        check(copy() == 0 and d2.tags(A) == d.tags(A), "the secondary has followed", copy.out)
        for x in both:
            x.end()
            check(not x.bogus and x.n > 20, "  and was never bogus (%d checks)" % x.n, x.bogus[:3])
        d2.stop()
        s.proc.kill()
        v("DEL", "config:notify_targets")
        now = d.tags(A)
        check(not set(now) & set(mine), "new KSKs", (now, mine))
        for alg in (13, 15):
            p[0].ds.append("%d %d 2 %s" % (mine[0], alg, "00" * 32))
        p[1].ds = list(p[0].ds)
        time.sleep(1.5)
        gone = [hsm("retire-key", A, str(x)) for x in mine]
        check(gone == [1, 0], "an old key stays while the parent has a DS with its tag; the other is deleted", hsm.out)
        for x in p:
            del x.ds[-2:]
        t.end()
        ds_check()
        for x in mine:
            hsm("retire-key", A, str(x))
        check(sorted(hsm.tags()) == now, "then it is deleted", hsm.out)

        print("  -- time")
        so = shim(tmp)
        hsm("run")
        d.stop()
        asan = subprocess.run(["cc", "-print-file-name=libasan.so"], capture_output=True, text=True, check=True).stdout.strip()

        def later(days):
            if z.d.alive():
                z.d.stop()
            z.d = K.Dnsd(exe, tmp + "/dnsd-%d" % days, DNS_SECRETS_FILE=kf["all"], SHIFT=str(days * DAY),
                         LD_PRELOAD="%s:%s" % (asan, so))
            time.sleep(2.5)
            return z.d
        d = later(3)
        check(hsm("run", SHIFT=str(3 * DAY), LD_PRELOAD=so) == 0 and "signed" not in hsm.out, "after 3 days: nothing to renew",
              hsm.out)
        d = later(10)
        check(expires() < 5 * DAY and "nobody renews them" in d.text(), "after 10 days without a signer: an error in the log",
              expires())
        check(hsm("status", SHIFT=str(10 * DAY), LD_PRELOAD=so) == 1 and "NOT RENEWED" in hsm.out, "  and in status", hsm.out)
        d = later(15)
        check(d.tags(A) == now and expires() < 0 and "have ended" in d.text(), "after 15: still served, and said")
        check(hsm("run", SHIFT=str(15 * DAY), LD_PRELOAD=so) == 0 and hsm.out.count("signed") == 3, "the signer is back: renewed",
              hsm.out)
        check(until(lambda: expires() > 13 * DAY, 5), "  and in use without a restart")
        for k in v("KEYS", "dnssec:%s:sig:*" % A):
            v("DEL", k)
        time.sleep(1.5)
        check(set(sigs(d)) == set(now), "signatures deleted: the ones in memory are served")
        d.stop()
        x = K.Dnsd(exe, tmp + "/dnsd-none", DNS_SECRETS_FILE=kf["all"], wait=False, DNS_DNSSEC_KEY_ERROR="servfail")
        check(until(lambda: "there is no signature by the KSK in the HSM" in x.text(), 20) and
              not until(lambda: x.answers() and x.ask(A, "DNSKEY").answer, 3), "after a restart: no zone without them", x.text()[-300:])
        # the clock of the signer goes on being right
        until(lambda: hsm("run") == 0 and "signed" in hsm.out, 40, 1)
        x.stop()

        print("  -- the HSM is lost")
        z.d = d = K.Dnsd(exe, tmp + "/dnsd3", DNS_SECRETS_FILE=kf["all"])
        check(K.validates(d, A) and d.tags(A) == now, "still served")
        t = Timer()
        z.watch()
        r = subprocess.run([SECRET, "ksk-replace", A], env=e, capture_output=True, text=True, check=False)
        ds = [x.split(" DS ")[1] for x in r.stdout.splitlines() if x.startswith("  ")]
        check(r.returncode == 0 and len(ds) == 2, "dns-secret ksk-replace", r.stdout + r.stderr)
        time.sleep(5)
        check(phase(v) == "replace" and d.tags(A) == now, "waits for the new DS", d.text()[-300:])
        for x in p:
            x.ds += ds
        check(until(lambda: phase(v) == "none", 30), "changes over", d.text()[-400:])
        want = sorted(int(x.split()[0]) for x in ds)
        check(until(lambda: d.tags(A) == want and K.validates(d, A), 10), "to a KSK in dnsd", (d.tags(A), ds))
        time.sleep(TTL)
        for x in p:
            x.ds = list(ds)
        z.good("HSM lost")
        check(not v("GET", "dnssec:%s:ksk_source" % A) and not v("GET", "dnssec:%s:ksk_pub" % A) and
              until(lambda: not v("KEYS", "dnssec:%s:sig*" % A), 5), "nothing of the HSM is left", v("KEYS", "dnssec:%s:*" % A))

        print("  -- into another one, and that is lost too, with a third at hand")
        two = Hsm(tmp, "two", kf["signer"])
        z.watch()
        two.loop()
        check(two("create", A) == 0 and two("start", A) == 0, "create and start", two.out)
        z.roll("software to HSM")
        two.pause()
        three = Hsm(tmp, "three", kf["signer"])
        check(three("create", A) == 0 and three("start", "--replace", A) == 0 and " DS " in three.out, "start --replace", three.out)
        ds = [x.split(" DS ")[1] for x in three.out.splitlines() if x.startswith("  ")]
        was = list(p[0].ds)
        for x in p:
            x.ds = was + ds
        three.loop()
        check(until(lambda: phase(v) == "none", 40), "changes over", (d.text()[-400:], three.log[:2]))
        check(until(lambda: d.tags(A) == sorted(three.tags()) and K.validates(d, A), 10), "to the third")
        time.sleep(TTL)
        for x in p:
            x.ds = list(ds)
        z.good("another HSM")
        three.pause()
        t.end()

        print("  -- backup and dashboard")
        env = dict(e, DNS_STORE_ID="")
        r = subprocess.run([SECRET, "check"], env=env, capture_output=True, text=True, check=False)
        pubs = [x.split("\t") for x in r.stdout.splitlines() if "_pub\t" in x]
        check(r.returncode == 0 and sorted(int(x[5]) for x in pubs) == d.tags(A), "dns-secret check", r.stdout + r.stderr)
        os.makedirs(tmp + "/backup")
        r = subprocess.run([sys.executable, os.path.join(HERE, "..", "tools", "dns-backup"), "take", "--plain",
                            tmp + "/backup"], env=env, capture_output=True, text=True, check=False)
        check(r.returncode == 0 and "in an HSM: not in this backup" in r.stdout, "dns-backup", (r.stdout + r.stderr)[-600:])
        dash = subprocess.run([os.environ.get("DASH_PY") or sys.executable, "-c", DASH, str(METRICS)], env=env, capture_output=True,
                              text=True, check=False)
        if dash.returncode == 77:
            print("  SKIP  dashboard: no Flask")
        else:
            check(dash.stdout.startswith("%s True 13 " % A), "the dashboard says where the KSK is, and for how long",
                  dash.stdout + dash.stderr)
        d.stop()
        for f in os.listdir(tmp):
            if f.startswith(("dnsd", "second")):
                with open(os.path.join(tmp, f), "rb") as g:
                    text = g.read().decode(errors="replace")
                i = max(text.find("Sanitizer"), text.find("runtime error"))
                check(i < 0, "no sanitizer report in " + f, text[max(i - 200, 0):i + 1500])
    finally:
        for x in K.running:
            if x.poll() is None:
                x.kill()
        shutil.rmtree(tmp, ignore_errors=True)
        shutil.rmtree(v.dir, ignore_errors=True)
    print("  OK" if not K.fails else "  %d FAILED" % K.fails)
    sys.exit(1 if K.fails else 0)


if __name__ == "__main__":
    main()
