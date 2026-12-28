#!/usr/bin/env python3
"""Policy storage and the apid management endpoints (make check-policy-store,
CLAUDE-policy.md Add 2).

  test_policy_store.py POLICY_TEST_BINARY APID_BINARY

Uses the running Valkey. Refuses to run if it already holds policy:* keys, and
removes the ones it makes.
"""
import json
import os
import subprocess
import sys
import tempfile

from h2_probe import H2, Apid, make_certs, tls_ctx, vk

H2C, TLS = 18571, 18573
KEYS = ["config:http_port", "config:http1_port", "config:https_port", "config:tls_cert_pem",
        "config:tls_key_pem", "config:mtls_ca_pem", "config:policy_default",
        "config:dnsd_policy_default"]
failed = False


def check(ok, what):
    global failed
    print("  %s  %s" % ("PASS" if ok else "FAIL", what))
    if not ok:
        failed = True


def policy_keys():
    return sorted(vk("keys", "policy:*").split())


GOOD = """policy guests
  identify net=10.0.0.0/8 net=list:office
  refuse zone=corp.example.com
  default allow
policy everyone
  identify any
  allow
%list office
192.0.2.0/24
"""
BAD = "policy a\n identify any\n permit\n"


def tool(binary, *args, text=None):
    p = subprocess.run([binary] + list(args), input=text, capture_output=True, text=True)
    return p.returncode, p.stdout, p.stderr


def store_cases(binary):
    rc, out, err = tool(binary, "check", "-", text=GOOD)
    check(rc == 0 and "OK: 2 policies" in out, "check accepts a good bundle")
    rc, out, err = tool(binary, "check", "-", text=BAD)
    check(rc != 0 and "line 3" in err, "check names the bad line")
    check(policy_keys() == [], "check stores nothing")

    rc, out, err = tool(binary, "put", "-", text=GOOD)
    check(rc == 0 and "stored version 1" in out, "put stores version 1")
    check(vk("get", "policy:active").strip() == "", "put does not activate")
    check(tool(binary, "show", "1")[1] == GOOD, "show returns the bundle unchanged")
    rc, out, err = tool(binary, "put", "-", text=BAD)
    check(rc != 0 and tool(binary, "versions")[1].split() == ["1"], "a bad bundle is not stored")
    rc, out, err = tool(binary, "activate", "1")
    check(rc == 0 and vk("get", "policy:active").strip() == "1", "activate")

    rc, out, err = tool(binary, "eval", "--client", "10.1.2.3", "a.corp.example.com", "A")
    check("policy guests" in out and "refuse (line 3)" in out, "eval names policy and rule")
    rc, out, err = tool(binary, "eval", "--client", "192.0.2.9", "a.corp.example.com", "A")
    check("policy guests" in out, "eval reads the stored list")

    # a version larger than one chunk
    big = "policy big\n identify net=list:big\n refuse\n%list big\n" + "".join(
        "%d.%d.%d.0/24\n" % (11 + i // 65536, i // 256 % 256, i % 256) for i in range(9000))
    rc, out, err = tool(binary, "put", "-", text=big)
    ver = out.split()[-1]
    check(rc == 0 and len([k for k in policy_keys() if ":list:big:" in k]) >= 2,
          "a list over 60 KB is split into chunks")
    check(tool(binary, "show", ver)[1] == big, "and read back whole")
    chunk = "policy:%s:list:big:1" % ver
    saved = vk("get", chunk)[:-1]
    vk("set", chunk, data=saved[:-5])
    rc, out, err = tool(binary, "activate", ver)
    check(rc != 0 and "missing or cut" in err, "a cut chunk is an error, not a shorter policy")
    vk("set", chunk, data=saved[:-1] + "9")
    rc, out, err = tool(binary, "activate", ver)
    check(rc != 0 and "manifest" in err, "a changed chunk fails the SHA-256")
    vk("del", chunk)
    check(tool(binary, "activate", ver)[0] != 0, "a missing chunk is an error")
    check(vk("get", "policy:active").strip() == "1", "the active version is unaffected")
    big_ver = int(ver)

    for _ in range(14):
        rc, out, err = tool(binary, "put", "-", text=GOOD)
    latest = int(out.split()[-1])
    check(tool(binary, "activate", str(latest))[0] == 0, "activate the newest")
    held = {int(k.split(":")[1]) for k in policy_keys() if k.endswith(":manifest")}
    check(held == set(range(latest - 9, latest + 1)), "the last 10 versions are kept: %s" %
          sorted(held))
    check(not any(k.startswith("policy:%d:" % big_ver) for k in policy_keys()),
          "and nothing of a dropped one remains")

    vk("set", "config:dnsd_policy_default", "deny")
    rc, out, err = tool(binary, "check", "-", text="policy a\n identify any\n refuse\n")
    check(rc == 0 and "nothing allows anything" in out, "warns: deny and nothing allows")
    vk("del", "config:dnsd_policy_default")


def apid_cases(binary, d):
    apid = Apid(binary)
    try:
        if not (apid.up(H2C) and apid.up(TLS)):
            check(False, "apid starts: " + apid.output())
            return
        mgmt = H2(TLS, tls_ctx(d, client=True))
        plain = H2(H2C)
        for path in ("/policy/check", "/policy/put", "/policy/activate?version=1"):
            r = plain.request("POST", path, body=b"x", ctype="text/plain")
            check(r["status"] == 403, "without a certificate %s is 403" % path)
        r = plain.request("POST", "/policy/put", body=b"#" * 100000, ctype="text/plain")
        check(r["status"] == 413, "without a certificate a large body is 413")

        def post(path, text=b""):
            r = mgmt.request("POST", path, body=text or None, ctype="text/plain")
            try:
                return r["status"], json.loads(r["body"])
            except ValueError:
                return r["status"], {}

        st, j = post("/policy/check", GOOD.encode())
        check(st == 200 and j.get("ok"), "/policy/check")
        st, j = post("/policy/check", BAD.encode())
        check(st == 400 and "line 3" in j.get("error", ""), "/policy/check names the line")
        st, j = post("/policy/check", b'policy "x"\n identify any\n')
        check(st == 400 and "error" in j, "a quote in the text stays valid JSON")
        big = (GOOD + "#" + "x" * 100 + "\n") + "# pad\n" * 30000
        st, j = post("/policy/put", big.encode())
        ver = j.get("version", 0)
        check(st == 200 and ver > 0, "/policy/put takes a 180 KB bundle")
        st, j = post("/policy/activate?version=%d" % ver)
        check(st == 200 and vk("get", "policy:active").strip() == str(ver),
              "/policy/activate: %s %s active=%s" % (st, j, vk("get", "policy:active").strip()))
        st, j = post("/policy/activate?version=999999")
        check(st == 400 and vk("get", "policy:active").strip() == str(ver),
              "activating a missing version fails and changes nothing")
        st, j = post("/policy/activate?version=x")
        check(st == 400, "version must be a number")
        r = mgmt.request("GET", "/policy/check")
        check(r["status"] == 405, "GET is 405")
        mgmt.close()
        plain.close()
    finally:
        alive, out = apid.stop()
        check(alive and "ERROR: AddressSanitizer" not in out and "runtime error" not in out,
              "apid stayed up, no sanitiser report")


def main():
    tool_bin, apid_bin = (os.path.abspath(a) for a in sys.argv[1:3])
    if policy_keys():
        print("  SKIP  Valkey already holds policy:* keys; not touching them")
        return 0
    saved = {k: vk("get", k)[:-1] for k in KEYS if vk("exists", k).strip() == "1"}
    d = tempfile.mkdtemp()
    try:
        make_certs(d)
        for k in KEYS:
            vk("del", k)

        def pem(n):
            with open(os.path.join(d, n)) as f:
                return f.read()

        store_cases(tool_bin)
        vk("set", "config:http_port", str(H2C))
        vk("set", "config:http1_port", "0")
        vk("set", "config:https_port", str(TLS))
        vk("set", "config:tls_cert_pem", data=pem("srv.pem"))
        vk("set", "config:tls_key_pem", data=pem("srv.key"))
        vk("set", "config:mtls_ca_pem", data=pem("ca.pem"))
        apid_cases(apid_bin, d)
    finally:
        for k in policy_keys():
            vk("del", k)
        for k in KEYS:
            vk("del", k)
        for k, v in saved.items():
            vk("set", k, data=v)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
