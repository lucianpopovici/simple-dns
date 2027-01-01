#!/usr/bin/env python3
"""Views on the dashboard's records page (CLAUDE-views.md Add 3; make check-views). Own
Valkey. Exit 77 without Flask."""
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

import dnssec_keys as K
from dnssec_keys import A, B, check

V = "inside._view." + A


def main():
    v = K.Valkey()
    K.running.append(v.proc)
    v.setup()
    dash.vk = dash.ValkeyClient("127.0.0.1", K.VPORT, "")
    assert dash.configure_auth("k" * 32) is None
    c = dash.app.test_client()

    def token(page):
        return re.search(r'name="csrf_token" value="([^"]+)"', c.get(page).get_data(as_text=True)).group(1)

    def post(path, page="/records", **form):
        form["csrf_token"] = token(page)
        return c.post(path, data=form, follow_redirects=True).get_data(as_text=True)

    def upsert(**form):
        return post("/records/upsert", **dict(dict(ns="zone", rtype="A", ttl="300"), **form))

    def keys():
        return {k: v("GET", k) for k in v("KEYS", "zone:*") + v("KEYS", "ddns:*")}

    post("/login", page="/login", username="admin", password="test-only")
    check('name="view"' not in c.get("/records").get_data(as_text=True), "no view: no selector")
    v("SET", "zone_table:" + V, "a|b|1|3600|900|604800|300||")
    check('<option value="%s">inside (%s)</option>' % (V, A) in c.get("/records").get_data(as_text=True),
          "the view can be chosen")
    www = "zone:%s:A:www.%s" % (V, A)
    upsert(name="www." + A, value="10.0.0.1", view=V)
    check(v("GET", www) == "300|10.0.0.1" and v("TTL", www) == "-1" and v("GET", "config:zone:%s:serial" % V),
          "a record in it: does not expire, and steps its serial")
    check(v("GET", "zone:%s:A:www.%s" % (A, A)) == "300|192.0.2.1", "the public one is as before")
    before = keys()
    for what, form in (("a view that does not exist", dict(view="lab._view." + A)),
                       ("a view that is a zone", dict(view=A)),
                       ("a view of another zone", dict(name="www." + B)),
                       ("a dynamic record", dict(ns="ddns")),
                       ("NS at the zone's name", dict(name=A, rtype="NS"))):
        page = upsert(**dict(dict(name="x." + A, value="10.0.0.9", view=V), **form))
        check(keys() == before and "Set zone:" not in page, "refused: " + what)
    upsert(name="srv." + A, rtype="SRV", value="60|1|2|443|www." + A, view=V)
    check(v("GET", "zone:%s:SRV:srv.%s" % (V, A)) == "60|1|2|443|www." + A, "SRV with its own TTL")

    v("SET", "zone:%s:AAAA:www.%s" % (A, A), "300|2001:db8::1")
    v("SET", "zone:%s:TXT:%s" % (A, A), "300|public")
    v("SET", "zone:%s:TXT:%s" % (V, A), "300|private")
    recs = {r["key"]: r for r in dash.get_zone_records()}
    marked = {k for k, r in recs.items() if r["replaced"]}
    check(marked == {"zone:%s:A:www.%s" % (A, A), "zone:%s:AAAA:www.%s" % (A, A), "zone:%s:TXT:%s" % (A, A)},
          "marked: every type of a name in the view, and at the zone's name only that type", marked)
    page = c.get("/records").get_data(as_text=True)
    check(page.count("replaced in view inside") == 3 and "view inside</span>" in page, "and shown")
    post("/records/delete", key=www)
    check(v("GET", www) is None and v("GET", "config:zone:%s:serial" % V) == "3", "deleted")
    upsert(name="www." + V, value="192.0.2.9")
    check("zone:%s:A:www.%s" % (A, V) in keys(), "without a view, a name never gets into one")

    def serials():
        return [int(v("GET", k) or 0) for k in ("config:zone_serial", "config:zone:%s:serial" % B)]

    print("  -- public records")
    for zone, n in ((A, 0), (B, 1)):
        was, k = serials(), "zone:%s:%%s:p.%s" % (zone, zone)
        upsert(name="p." + zone, value="192.0.2.5")
        check(v("GET", k % "A") == "300|192.0.2.5" and v("TTL", k % "A") == "-1", "kept, with its TTL: " + zone)
        post("/records/delete", key=k % "A")
        now = serials()
        check(v("GET", k % "A") is None and now[n] == was[n] + 2 and now[1 - n] == was[1 - n],
              "each change steps the serial of its zone only", (was, now))
    for rtype, value, want in (("A", "60|192.0.2.5", None), ("A", "192.0.2.5|192.0.2.6", "300|192.0.2.5|192.0.2.6"),
                               ("MX", "10|mx.test", "300|10|mx.test"), ("SRV", "1|2|443|x.test", "300|1|2|443|x.test"),
                               ("TXT", "5|x", "300|5|x")):
        upsert(name="t." + A, rtype=rtype, value=value)
        check(v("GET", "zone:%s:%s:t.%s" % (A, rtype, A)) == (want or value), "stored: %s %s" % (rtype, value))
    was = serials()
    upsert(ns="ddns", name="d." + A, value="192.0.2.6")
    check(0 < int(v("TTL", "ddns:%s:A:d.%s" % (A, A))) <= 300 and v("GET", "ddns:%s:A:d.%s" % (A, A)) == "192.0.2.6"
          and serials()[0] == was[0] + 1, "a dynamic record is still a lease")
    before = keys(), serials()
    v("ACL", "SETUSER", "default", "resetkeys", "%R~*")
    page = upsert(name="no." + A, value="192.0.2.7")
    v("ACL", "SETUSER", "default", "allkeys")
    check("Valkey error" in page and (keys(), serials()) == before, "refused by Valkey: an error, nothing stored")
    upsert(name="yes." + A, value="192.0.2.7")
    check("zone:%s:A:yes.%s" % (A, A) in keys(), "and it works again afterwards")


try:
    main()
finally:
    for p in K.running:
        if p.poll() is None:
            p.kill()
sys.exit(1 if K.fails else 0)
