#!/usr/bin/env python3
"""The dashboard's policy page (make check-policy-store): settings, check, save,
activate and token creation through tools/policy-test. Exit 77 without Flask.
Removes the policy:* and config:*policy* keys it makes."""
import os
import re
import sys

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, os.path.join(ROOT, "dashboard"))
os.environ["DASHBOARD_PASSWORD"] = "test-only"
os.environ["DASHBOARD_INSECURE_COOKIE"] = "1"
try:
    import app as dash
except ImportError:
    sys.exit(77)

failed = False


def check(ok, what):
    global failed
    print("  %s  %s" % ("PASS" if ok else "FAIL", what))
    if not ok:
        failed = True


def main():
    dash.vk = dash.ValkeyClient(os.getenv("DNS_VALKEY_HOST", "127.0.0.1"),
                                int(os.getenv("DNS_VALKEY_PORT", "6379")),
                                os.getenv("DNS_VALKEY_PASSWORD", ""))
    names = list(dash.POLICY_SETTINGS)
    if dash.vk.get("policy:seq") or any(dash.vk.get("config:" + k) for k in names):
        print("  SKIP  Valkey already holds policy settings or versions")
        return 0
    assert dash.configure_auth("k" * 32) is None
    c = dash.app.test_client()

    def token():
        m = re.search(r'name="csrf_token" value="([^"]+)"', c.get("/policy").get_data(as_text=True))
        if m:
            return m.group(1)
        m = re.search(r'name="csrf_token" value="([^"]+)"', c.get("/login").get_data(as_text=True))
        return m.group(1)

    def post(path, **form):
        form["csrf_token"] = token()
        return c.post(path, data=form, follow_redirects=True).get_data(as_text=True)

    try:
        check(c.get("/policy").status_code == 302, "the page needs a session")
        post("/login", username="admin", password="test-only")
        check(c.post("/policy/save", data={"bundle": "x"}).status_code == 400, "CSRF token required")
        post("/policy/settings", policy_enabled="1", policy_default="deny",
             dnsd_policy_default="bogus", resolverd_policy_default="")
        check(dash.vk.get("config:policy_default") == "deny"
              and not dash.vk.get("config:dnsd_policy_default"), "settings are validated")
        text = "policy staff\n  identify user=a verified=yes\n  default allow\n"
        check("OK: 1 policies" in post("/policy/save", bundle=text, do="check"), "check")
        check("line 2" in post("/policy/save", bundle="policy a\n  permit\n", do="check"),
              "a bad line is reported")
        out = post("/policy/save", bundle=text, do="token", token_policy="staff",
                   token_as="alice/phone")
        m = re.search(r"/dns-query/([A-Za-z0-9_-]{32})", out)
        line = re.search(r"identify token=(sha256:[0-9a-f]{64}) as=alice/phone", out)
        check(bool(m and line), "a token is shown once and its hash added")
        saved = text + "  identify token=" + (line.group(1) if line else "") + " as=alice/phone\n"
        check("stored version 1" in post("/policy/save", bundle=saved, do="put"), "save")
        check(m and m.group(1) not in dash.policy_tool("show", "1")[1], "the token is not stored")
        check("version 1 is active" in post("/policy/activate", version="1")
              and dash.vk.get("policy:active") == "1", "activate")
        # hit counts come from dnsd's /metrics, here stood in for
        dash.fetch_metrics = lambda: {"ok": True, "raw": {
            'policy_hits_total{policy="staff",line="2",action="refuse"}': "7",
            'policy_hits_total{policy="<b>",line="1",action="allow"}': "1",
            "policy_loaded": "1"}}
        page = c.get("/policy").get_data(as_text=True)
        check("<td>staff</td><td>2</td><td>refuse</td><td>7</td>" in page
              and "<td>&lt;b&gt;</td>" in page, "hit counts are shown, escaped")
        dash.vk.set("config:policy_asn_priority", "live,offline,db")
        dash.vk.set("stats:policy:dnsd", "version=1;source=offline")
        dash.vk.set("stats:asnfeed:live:build_epoch", "1000")
        dash.vk.set("stats:asnfeed:live:error", "<the session is down>")
        dash.vk.set("stats:asnfeed:live:session", "down")
        page = c.get("/policy").get_data(as_text=True)
        check("<code>live,offline,db</code>" in page and "dnsd <code>offline</code>" in page
              and "<td>expired</td>" in page and "&lt;the session is down&gt;" in page
              and "<td>offline</td><td>in use</td>" in page, "the ASN sources are shown")
        text = ("instances paris,rome\npolicy south\n  only-on rome\n  identify any\n"
                "  refuse\npolicy all\n  identify any\n  allow\n")
        check("stored version 2" in post("/policy/save", bundle=text, do="put"), "only-on saved")
        post("/policy/activate", version="2")
        dash.vk.set("config:policy_instance", "paris")
        page = c.get("/policy").get_data(as_text=True)
        check("<code>paris</code>" in page and "<code>south</code>" in page
              and "not listed in instances" not in page, "the skipped policies are shown")
        dash.vk.set("config:policy_instance", "oslo")
        check("not listed in instances" in c.get("/policy").get_data(as_text=True),
              "an unknown instance name is shown")
    finally:
        for k in ("config:policy_asn_priority", "config:policy_instance", "stats:policy:dnsd",
                  "stats:asnfeed:live:build_epoch", "stats:asnfeed:live:error",
                  "stats:asnfeed:live:session"):
            dash.vk.delete(k)
        for k in list(dash.vk.keys("policy:*")):
            dash.vk.delete(k)
        for k in names:
            dash.vk.delete("config:" + k)
    return 1 if failed else 0


sys.exit(main())
