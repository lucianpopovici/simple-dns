#!/usr/bin/env python3
"""tools/bgp-rib-extract and tools/bgp-asn-build (CLAUDE-policy.md Add 8).

usage: test_bgp_asn.py EXTRACTOR BUILDER
"""
import json
import os
import subprocess
import sys
import tempfile

import maxminddb

import mrt_make

EXTRACTOR, BUILDER = (os.path.abspath(p) for p in sys.argv[1:3])
tmp = tempfile.mkdtemp()
failed = 0


def check(name, ok, detail=""):
    global failed
    if not ok:
        failed += 1
    print(f"{'PASS' if ok else 'FAIL'}: {name}{'' if ok else f' ({detail})'}")


def path(name):
    return os.path.join(tmp, name)


def extract(data, *args):
    with open(path("in.mrt"), "wb") as f:
        f.write(data)
    return subprocess.run([EXTRACTOR, *args, path("in.mrt")], capture_output=True, text=True)


def build(out, *args):
    cmd = [sys.executable, BUILDER, "--allow-root", "--extractor", EXTRACTOR]
    return subprocess.run([*cmd, "--out", path(out),
                           *args], capture_output=True, text=True)


def lookup(out, addr):
    with maxminddb.open_database(path(out)) as db:
        return db.get(addr)


def asn(out, addr):
    return (lookup(out, addr) or {}).get("autonomous_system_number")


def mrt(name, routes, when=1700000000):
    mrt_make.write(path(name), routes, when)
    return path(name)


# ── Extractor ────────────────────────────────────────────────────────────────
ROUTES = {
    "185.0.0.0/16": [[3320, 1299, 3257], [174, 3257]],
    "185.0.7.0/24": [[3320, 666, 666, 666]],
    "2a00:1000::/32": [[3320, 4200000001]],
    "31.0.0.0/8": [[3320, 3257], [174, 8966]],
    "41.0.0.0/8": [[3320, {3257, 8966}]],
}
r = extract(mrt_make.table(ROUTES))
lines = r.stdout.splitlines()
check("time of the table", "# time 1700000000" in lines, r.stdout)
check("two peers, two upstreams", "P 185.0.0.0/16 0 3257:2:1299,174" in lines, r.stdout)
check("prepends are passed over", "P 185.0.7.0/24 0 666:1:3320" in lines, r.stdout)
check("32-bit ASN, IPv6", "P 2a00:1000::/32 0 4200000001:1:3320" in lines, r.stdout)
check("two origins", "P 31.0.0.0/8 0 3257:1:3320 8966:1:174" in lines, r.stdout)
check("an AS_SET origin is none", "P 41.0.0.0/8 0" in lines, r.stdout)

marked = mrt_make.table({"185.0.7.0/24": [([666], {"mark": 3320})]})
check("mark", "P 185.0.7.0/24 1 666:1:" in extract(marked, "--mark-asn", "3320").stdout)
check("mark of another network", "P 185.0.7.0/24 0" in extract(marked, "--mark-asn", "1").stdout)

# one peer with two paths (ADD-PATH) counts once
addpath = mrt_make.rib("185.0.0.0/16", [mrt_make.entry(0, [1299, 3257], path_id=1),
                                        mrt_make.entry(0, [174, 3257], path_id=2)], addpath=True)
check("ADD-PATH counts a peer once",
      "P 185.0.0.0/16 0 3257:1:1299,174" in extract(addpath).stdout)

whole = mrt_make.table(ROUTES)
check("cut inside a header", extract(whole + b"\0\0\0").returncode == 1)
check("cut inside a record", extract(whole[:-5]).returncode == 1)
check("another record type",
      extract(mrt_make.record(16, 4, b"\0" * 20, 0)).returncode == 1)
check("trailing bytes in a record",
      extract(mrt_make.record(13, 2, mrt_make.rib("185.0.0.0/16", [])[12:] + b"\0", 0))
      .returncode == 1)
check("prefix longer than the address",
      extract(mrt_make.record(13, 2, b"\0\0\0\0\x21\1\1\1\1\1\0\0", 0)).returncode == 1)

r = extract(b"# mine\n185.0.0.0/16 3257\n2a00:1000::/32 AS3320 # x\n", "--text")
check("text lines", r.returncode == 0 and "P 185.0.0.0/16 0 3257:0:" in r.stdout
      and "P 2a00:1000::/32 0 3320:0:" in r.stdout, r.stdout + r.stderr)
for bad in (b"185.0.0.1/16 3257\n", b"185.0.0.0/16\n", b"185.0.0.0/16 -1\n",
            b"185.0.0.0/16 0\n", b"x 1\n"):
    check(f"bad text line {bad!r}", extract(bad, "--text").returncode == 1)

# ── Builder: what goes in ────────────────────────────────────────────────────
table = dict(ROUTES)
table.update({
    "0.0.0.0/0": [[3320]],
    "10.0.0.0/8": [[3320, 3257]],
    "62.0.0.0/8": [[3320, 64512]],
    "77.0.0.0/8": [[3320, 3257]],
    "77.1.0.0/28": [[3320, 8966]],
    "80.0.0.0/8": [[3320, 3257], [174, 3257], [1299, 3257], [3320, 8966]],
    "2001:db8::/32": [[3320, 3257]],
})
r = build("a.mmdb", mrt("t.mrt", table))
check("build", r.returncode == 0, r.stderr)
check("/24 inside /16", asn("a.mmdb", "185.0.7.1") == 666 and asn("a.mmdb", "185.0.8.1") == 3257)
check("32-bit ASN", asn("a.mmdb", "2a00:1000::1") is None, "4200000000 up is private")
check("no default route", lookup("a.mmdb", "9.9.9.9") is None, lookup("a.mmdb", "9.9.9.9"))
check("no reserved addresses", lookup("a.mmdb", "10.1.1.1") is None)
check("no documentation addresses", lookup("a.mmdb", "2001:db8::1") is None)
check("no private origin", lookup("a.mmdb", "62.1.1.1") is None)
check("too long is left out", asn("a.mmdb", "77.1.0.1") == 3257)
rec = lookup("a.mmdb", "80.1.1.1")
check("most seen origin first", rec["autonomous_system_number"] == 3257
      and [o["asn"] for o in rec["origins"]] == [3257, 8966], rec)
check("upstreams", sorted(rec["upstreams"]) == [174, 1299, 3320], rec)
check("no RPKI file, no state", all("rpki" not in o for o in rec["origins"]), rec)
with maxminddb.open_database(path("a.mmdb")) as db:
    check("build time is the table's", db.metadata().build_epoch == 1700000000)

r = build("p.mmdb", "--min-peers", "2", path("t.mrt"))
check("min_peers", r.returncode == 0 and asn("p.mmdb", "80.1.1.1") == 3257
      and len(lookup("p.mmdb", "80.1.1.1")["origins"]) == 1
      and lookup("p.mmdb", "185.0.7.1")["autonomous_system_number"] == 3257, r.stderr)
r = build("l.mmdb", "--allow-long", path("t.mrt"))
check("--allow-long", r.returncode == 0 and asn("l.mmdb", "77.1.0.1") == 8966, r.stderr)

# a marked route is unknown, not the wider route's
r = build("m.mmdb", "--mark-asn", "3320",
          mrt("m.mrt", {"185.0.0.0/16": [[3320, 3257]],
                        "185.0.7.0/24": [([3320, 666], {"mark": 3320})]}))
check("marked prefix is unknown", r.returncode == 0 and lookup("m.mmdb", "185.0.7.1") == {"prefix_len": 24}
      and asn("m.mmdb", "185.0.8.1") == 3257, r.stderr)

# the oldest table gives the time, peers add up
r = build("two.mmdb", mrt("o.mrt", {"185.0.0.0/16": [[1299, 3257]]}, 1600000000),
          mrt("n.mrt", {"185.0.0.0/16": [[174, 3257]]}, 1700000000))
with maxminddb.open_database(path("two.mmdb")) as db:
    check("oldest table", db.metadata().build_epoch == 1600000000)
    check("peers of two collectors", db.get("185.0.0.1")["origins"] == [{"asn": 3257, "peers": 2}])

# ── RPKI ─────────────────────────────────────────────────────────────────────
with open(path("rpki.json"), "w") as f:
    json.dump({"roas": [
        {"asn": "AS3257", "prefix": "185.0.0.0/16", "maxLength": 20},
        {"asn": 3257, "prefix": "31.0.0.0/8", "maxLength": 8},
        {"asn": "AS0", "prefix": "80.0.0.0/8", "maxLength": 24},
        {"asn": 3320, "prefix": "2a00:1000::/32", "maxLength": 48}]}, f)
rpki = dict(ROUTES)
rpki.update({"185.0.32.0/20": [[3257]], "185.0.64.0/24": [[3257]], "77.0.0.0/8": [[3257]],
             "80.0.0.0/8": [[3257]], "2a00:1000::/32": [[3320]]})
r = build("r.mmdb", "--rpki", path("rpki.json"), mrt("r.mrt", rpki))


def state(addr, origin):
    return {o["asn"]: o.get("rpki") for o in lookup("r.mmdb", addr)["origins"]}.get(origin)


check("RPKI build", r.returncode == 0, r.stderr)
check("valid", state("185.0.1.1", 3257) == "valid")
check("valid at maxLength", state("185.0.32.1", 3257) == "valid")
check("longer than maxLength", state("185.0.64.1", 3257) == "invalid")
check("another origin", state("185.0.7.1", 666) == "invalid")
check("not-found", state("77.1.1.1", 3257) == "not-found")
check("AS0 never validates", state("80.1.1.1", 3257) == "invalid")
check("one of two origins", state("31.1.1.1", 3257) == "valid"
      and state("31.1.1.1", 8966) == "invalid")
check("IPv6", state("2a00:1000::1", 3320) == "valid")

for name, text in (("broken", "{"), ("empty", '{"roas": []}'),
                   ("wrong", '{"roas": [{"asn": 1, "prefix": "185.0.0.0/16", "maxLength": 8}]}')):
    with open(path("bad.json"), "w") as f:
        f.write(text)
    r = build("bad.mmdb", "--rpki", path("bad.json"), path("r.mrt"))
    check(f"{name} RPKI file", r.returncode == 1 and not os.path.exists(path("bad.mmdb")), r.stderr)
r = build("bad.mmdb", "--rpki", path("missing.json"), path("r.mrt"))
check("missing RPKI file", r.returncode == 1, r.stderr)

# ── What is refused ──────────────────────────────────────────────────────────
ten = {f"{n}.0.0.0/8": [[3320, 3257]] for n in range(20, 30)}
ten["2a00:1000::/32"] = [[3320]]
r = build("g.mmdb", mrt("g.mrt", ten))
check("baseline", r.returncode == 0, r.stderr)
before = open(path("g.mmdb"), "rb").read()


def refused(name, *args):
    r = build("g.mmdb", *args)
    check(name, r.returncode == 3 and open(path("g.mmdb"), "rb").read() == before,
          f"{r.returncode} {r.stderr}")


refused("an empty table", mrt("e.mrt", {"0.0.0.0/0": [[3320]]}))
refused("a family gone", mrt("f.mrt", {p: v for p, v in ten.items() if ":" not in p}))
fewer = dict(ten)
del fewer["20.0.0.0/8"], fewer["21.0.0.0/8"]
refused("20 % fewer prefixes", mrt("w.mrt", fewer))
refused("a wrong --expect", "--expect", "22.1.0.0/16=666", path("g.mrt"))
refused("an --expect of nothing", "--expect", "99.0.0.0/8=3257", path("g.mrt"))
with open(path("cut.mrt"), "wb") as f:
    f.write(open(path("g.mrt"), "rb").read()[:-3])
r = build("g.mmdb", path("cut.mrt"))
check("a truncated table", r.returncode == 1 and open(path("g.mmdb"), "rb").read() == before,
      r.stderr)
r = build("g.mmdb", "--expect", "22.1.0.0/16=3257", path("g.mrt"))
check("a right --expect", r.returncode == 0, r.stderr)
before = open(path("g.mmdb"), "rb").read()
check("nothing left behind",
      not [n for n in os.listdir(tmp) if ".tmp" in n], os.listdir(tmp))

r = build("g.mmdb", "--accept-next")
check("--accept-next", r.returncode == 0 and os.path.exists(path("g.mmdb.accept")))
r = build("g.mmdb", path("w.mrt"))
check("accepted once", r.returncode == 0 and asn("g.mmdb", "20.1.1.1") is None, r.stderr)
r = build("g.mmdb", path("g.mrt"))
check("and only once", r.returncode == 3, r.stderr)

# ── --publish ────────────────────────────────────────────────────────────────
r = build("off.mmdb", "--publish", path("g.mmdb"))
check("publish a built file", r.returncode == 0 and asn("off.mmdb", "22.1.1.1") == 3257, r.stderr)
r = build("off.mmdb", "--expect", "22.0.0.0/8=666", "--publish", path("g.mmdb"))
check("publish checks --expect", r.returncode == 3, r.stderr)
r = build("off.mmdb", "--publish", path("a.mmdb"))
check("publish checks the change", r.returncode == 3, r.stderr)
r = build("off.mmdb", "--publish", path("g.mrt"))
check("publish rejects what is no database", r.returncode == 1, r.stderr)

print(f"{failed} failed" if failed else "all passed")
sys.exit(1 if failed else 0)
