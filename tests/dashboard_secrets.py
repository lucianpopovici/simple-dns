#!/usr/bin/env python3
"""The dashboard never shows a stored secret and stores new ones through
tools/dns-secret (make check-dashboard-secrets, CLAUDE-key-custody.md Add 5).
Exit 77 without Flask. Starts its own Valkey."""
import html
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
TOOL = os.path.join(ROOT, "tools", "dns-secret")
sys.path.insert(0, os.path.join(ROOT, "dashboard"))
os.environ.update(DASHBOARD_PASSWORD="test-only", DASHBOARD_INSECURE_COOKIE="1",
                  DASHBOARD_ENABLE_EXPLORER_WRITE="1")
os.environ.pop("DNS_SECRETS_FILE", None)
try:
    import app as dash
except ImportError:
    sys.exit(77)

PORT, ZONE = 16392, "alpha.test"
fails = 0


def check(ok, what, detail=""):
    global fails
    print("  %s  %s%s" % ("PASS" if ok else "FAIL", what, "" if ok else "  [%s]" % (detail,)))
    fails += not ok


def pem():
    return subprocess.run(["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt",
                           "ec_paramgen_curve:P-256"], capture_output=True, text=True).stdout


def tool(*args):
    env = dict(os.environ, DNS_VALKEY_HOST="127.0.0.1", DNS_VALKEY_PORT=str(PORT))
    p = subprocess.run([TOOL] + list(args), env=env, capture_output=True, text=True)
    return p.returncode, p.stdout + p.stderr


def main():
    exe = shutil.which("valkey-server") or shutil.which("redis-server")
    if not exe:
        print("  SKIP  no valkey-server/redis-server on PATH")
        return 0
    tmp = tempfile.mkdtemp(prefix="dashsec-")
    srv = subprocess.Popen([exe, "--port", str(PORT), "--bind", "127.0.0.1", "--save", "", "--dir",
                            tmp], stdout=subprocess.DEVNULL)
    try:
        dash.vk = vk = dash.ValkeyClient("127.0.0.1", PORT, "")
        for _ in range(50):
            if vk.ping():
                break
            time.sleep(0.1)
        run(vk, tmp)
    finally:
        srv.terminate()
        srv.wait()
        shutil.rmtree(tmp, ignore_errors=True)
    print("  %d FAILED" % fails if fails else "  OK")
    return 1 if fails else 0


def run(vk, tmp):
    assert dash.configure_auth("k" * 32) is None
    c = dash.app.test_client()

    def token(page="/config"):
        text = c.get(page).get_data(as_text=True)
        return re.search(r'name="csrf_token" value="([^"]+)"', text).group(1)

    def post(path, **form):
        form.setdefault("csrf_token", token())
        return html.unescape(c.post(path, data=form, follow_redirects=True).get_data(as_text=True))
    c.post("/login", data=dict(username="admin", password="test-only", csrf_token=token("/login")))

    # every name that holds a secret, as the C code lists them, and hashes of passwords
    with open(os.path.join(ROOT, "secret.c")) as f:
        fixed = re.findall(r'\{"([a-z:0-9_]+)", SEC_[A-Z]+\}', f.read())
    pems = [n for n in fixed if "key_pem" in n or n in ("cert:current", "acme:account_key")]
    pems += ["dnssec:%s%s" % (z, k) for z in ("", ZONE + ":") for k in
             ("zsk", "ksk", "zsk_ed25519", "ksk_ed25519", "ksk_next")]
    secret = {n: pem() for n in pems}
    secret["config:lb_probe_secret:web"] = "Pr0be&'secret"
    secret.update({n: "S3cret<%d>&\"'" % i for i, n in enumerate(fixed) if n not in secret})
    hashes = {"config:dashboard_password_hash": "scrypt:hash-A",
              "config:eppd_registrar_pw:reg1": "scrypt:hash-B"}
    setting = {"config:zone_name": ZONE, "config:zone_serial": "100", "config:soa_refresh": "3600",
               "config:nsid": "ns1", "schema:version": "1.3",
               "zone:%s:A:www.%s" % (ZONE, ZONE): "300|192.0.2.1"}
    check(len(fixed) == 13, "(13 fixed names in secret.c)", fixed)
    for k, x in list(secret.items()) + list(hashes.items()) + list(setting.items()):
        vk.set(k, x)

    def shown():
        """Secrets found in any page."""
        pages = [r.rule for r in dash.app.url_map.iter_rules()
                 if "GET" in r.methods and not r.arguments and r.endpoint not in ("logout",)]
        pages += ["/explorer?pattern=*", "/explorer?pattern=cert:*"] + \
                 ["/config?group=" + g for g in dash.GROUP_META]
        found, seen = [], 0
        stored = {k: vk.get(k) for k in secret}
        for page in pages:
            text = c.get(page).get_data(as_text=True)
            seen += len(text)
            text = text + html.unescape(text)
            for k, x in list(secret.items()) + list(stored.items()) + list(hashes.items()):
                # of a PEM the second line: all P-256 keys begin alike
                piece = x.split("\n")[2] if "-----BEGIN" in x else x[:60]
                if piece in text:
                    found.append((page, k))
            if "PRIVATE KEY-----" in text and page != "/pki":
                found.append((page, "PEM"))
        return found if seen > 100000 else ["the pages are empty"]

    def everything():
        return {k: vk.get(k) for k in vk.keys("*")}

    def form(page="/config"):
        """The configuration form as a browser would send it back."""
        text = c.get(page).get_data(as_text=True)
        text = text[text.index('action="/config/save"'):]
        out = {}
        for tag in re.findall(r"<input\b[^>]*>", text[:text.index("</form>")]):
            a = dict(re.findall(r'([a-z]+)="([^"]*)"', tag))
            out[a["name"]] = html.unescape(a.get("value", ""))
        return out

    print("  -- plaintext (schema 1.x)")
    found = shown()
    check(not found, "no page contains a secret", found[:6])
    text = c.get("/config").get_data(as_text=True)
    check(text.count("is set") == 3, "the configuration page says which are set", text.count("is set"))
    before = everything()
    post("/config/save", **form())
    check(everything() == before, "saving an untouched form changes nothing",
          [k for k in before if before[k] != vk.get(k)])
    f = form()
    vk.set("config:zone_serial", "105")  # the zone changes while the page is open
    f["nsid"] = "ns2"
    post("/config/save", **f)
    check((vk.get("config:zone_serial"), vk.get("config:nsid")) == ("105", "ns2"),
          "saving one field does not turn the serial back", vk.get("config:zone_serial"))
    f = form()
    f["ddns_secret"] = "new & <secret>"
    out = post("/config/save", **f)
    check(vk.get("config:ddns_secret") == "new & <secret>" and "new & <secret>" not in out,
          "a new secret is stored, and not shown", vk.get("config:ddns_secret"))
    secret["config:ddns_secret"] = "new & <secret>"
    vk.set("config:policy_x", "1")
    for k in list(secret) + list(hashes):
        post("/explorer/set", key=k, value="x")
        post("/explorer/delete", key=k)
    post("/explorer/set", key="config:policy_x", value="2")
    check(all(vk.get(k) == x for k, x in list(secret.items()) + list(hashes.items())) and
          vk.get("config:policy_x") == "2", "the Explorer writes no secret even when writable")
    out = post("/dnssec/save", nsec3_iters="0", nsec3_salt="")
    check("Plaintext" in out and "encryption off" in out.lower(), "the DNSSEC page shows the state")

    print("  -- encrypted (schema 2.x)")
    lines = {x: tool("keygen", x, "k1")[1] for x in ("dnssec", "tls", "acme", "auth", "token")}

    def key_file(name, classes):
        path = os.path.join(tmp, name)
        with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
            f.writelines(lines[x] for x in classes)
        os.environ["DNS_SECRETS_FILE"] = path
    key_file("all", lines)
    rc, out = tool("enable")
    check(rc == 0, "enable succeeds while the dashboard is connected", out)
    key_file("dashboard", ("tls", "auth"))  # D4: never dnssec
    found = shown()
    check(not found, "no page contains a secret, sealed or not", found[:6])
    before = everything()
    post("/config/save", **form())
    check(everything() == before, "saving an untouched form changes nothing")
    f = form()
    f["tsig_secret_b64"] = "bmV3"
    post("/config/save", **f)
    check(vk.get("config:tsig_secret_b64").startswith("enc:v1:k1:") and
          tool("get", "config:tsig_secret_b64")[1] == "bmV3\n", "a new secret is stored encrypted")
    key = pem()
    out = post("/pki/upload-pem", pem_key="tls_key_pem", pem_value=key)
    check(vk.get("config:tls_key_pem").startswith("enc:v1:k1:") and "Stored" in out, "so is a key")
    was = vk.get("config:tls_key_pem")
    out = post("/pki/upload-pem", pem_key="tls_key_pem", pem_value="-----BEGIN nothing")
    check(vk.get("config:tls_key_pem") == was and "no unencrypted private key" in out and
          "Stored" not in out, "what is no key is refused")
    out = post("/dnssec/save", nsec3_iters="0", nsec3_salt="")
    check("encryption on" in out.lower() and "Encrypted" in out and "Missing" not in out,
          "the DNSSEC page shows the state without the dnssec key")

    print("  -- not able to encrypt")
    was = vk.get("config:ddns_secret")
    for what, prepare, needle in (
            ("no key file", lambda: os.environ.pop("DNS_SECRETS_FILE"), "no key for class auth"),
            ("no tool", lambda: setattr(dash, "SECRET_TOOL", "/nonexistent"), "dns-secret")):
        prepare()
        f = form()
        f.update(ddns_secret="must not be stored", nsid="ns-" + what)
        out = post("/config/save", **f)
        check(vk.get("config:ddns_secret") == was and needle in out and
              vk.get("config:nsid") == "ns-" + what, "%s: refused with a reason, the rest is saved" % what,
              out[out.find("flash"):][:300])
        check(not shown(), "  and nothing is shown")


if __name__ == "__main__":
    sys.exit(main())
