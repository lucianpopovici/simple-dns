# Wildcards (RFC 4592) and NAPTR (RFC 3403) — fixes, and several records per name

Spec for `dnsd`, `libdnswire` and `apid`. Anchors are against `main` @ `fd8dfa8`.
**Status: Fixes 1–3 and Add 1 built 2027-01-01** (`make check-wildcard`). D1 was decided
2027-01-01; of Add 2, only the decoding in the dashboard is built.

| Item | What | Component | Status |
|-----:|------|-----------|--------|
| Fix 1 | NAPTR with empty FLAGS or SERVICES, or a bad field | dnsd | Done |
| Fix 2 | NAPTR canonical form (RRSIG does not validate) | libdnswire | Done |
| Fix 3 | RRSIG label count at a wildcard owner | dnsd | Done |
| Add 1 | Wildcards: every type, every depth, CNAME, NODATA | dnsd | Done |
| Add 2 | Several SRV/NAPTR records at one name, written as text | apid, dashboard, dnsd UPDATE | Specced; decoding in the dashboard done |

Order: Fixes 1–3, Add 1, Add 2. The fixes do not depend on each other. Add 1 needs
Fixes 1 and 2 for NAPTR, as it serves NAPTR from wildcards.

---

## Read this first

1. **RFC 3263 needs no code.** It binds SIP clients, servers and domain owners. What it asks
   of `dnsd` is that a domain can publish several NAPTR and SRV records: Add 2.
2. **Answers change for existing zones.** A zone that has a wildcard with a type other than
   A/AAAA, or names more than one label below a wildcard, gets answers where it got
   NXDOMAIN. This is what the RFC says, but it **needs a release note**: an apex `*` now
   covers `a.b.<zone>` too.
3. **CNAME chains are followed further.** Today the chain stops after the first CNAME and
   looks only for A/AAAA at the target. A wildcard CNAME needs the full restart, so both
   callers get it.

---

## What is wrong today (measured on `fd8dfa8`)

| Stored | Query | Today | Correct |
|---|---|---|---|
| `NAPTR 100\|10\|\|SIP+D2U\|\|next…` | NAPTR | flags `SIP+D2U`, service `next…` | flags `""` |
| NAPTR, replacement with a label > 63 octets | NAPTR | malformed message | no record |
| NAPTR, regexp of 300 octets | NAPTR | cut to 255, served | no record |
| NAPTR, replacement `_SIP._UDP…` | NAPTR, DO | both RRSIGs fail | valid |
| `A *.w` | `*.w` A, DO | RRSIG labels 4, fails | 3 |
| `MX`/`TXT`/`SRV`/`NAPTR`/`CNAME` at `*.w` | `q.w` | NXDOMAIN | the record |
| `A *.w` | `p.q.w` A | NXDOMAIN | the record |
| `A *.w` | `q.w` AAAA | NXDOMAIN | NODATA |
| UPDATE adds a NAPTR | – | NOERROR, nothing stored | stored, or refused |
| UPDATE adds two SRV at one name | SRV | only the second | both |

Right today, and must stay so: a name with other records, and an empty non-terminal, are
not covered by a wildcard (§2.2.1); `x.here.w` is NXDOMAIN if `here.w` exists; `y.*.w` is
NXDOMAIN.

---

## Fix 1: NAPTR fields

`dns_server.c:8012`, `case DNS_TYPE_NAPTR` in `stored_rdata()`.

`strtok_r` skips a run of `|`, so an empty field disappears and the next ones move up.
RFC 3403 §4.1 allows empty FLAGS (a non-terminal rule). Three more faults in the same case:

- `safe_strcpy` into `flags2[64]`, `svc2[64]` and `re2[256]` (from line 8027) cuts long
  fields without a word. A cut regexp is a different rule.
- `if (nn2 > 0)` (line 8068) returns rdata **without** the replacement when the name cannot be
  encoded, so the whole message is malformed.
- `rdcap` is not checked before the fields are written.

```c
/* Not strtok_r: FLAGS and SERVICES can be empty (RFC 3403 4.1). */
char *f[4], *p2 = pipe;
for (int i = 0; i < 4; i++) {
    char *bar = strchr(p2, '|');
    if (!bar) return -1;
    *bar = 0;  f[i] = p2;  p2 = bar + 1;
}
/* the rest is "regexp|replacement": split at the LAST '|', as now */
if (any of flags, service, regexp > 255 || 7 + their lengths >= rdcap) return -1;
...
if (nn2 <= 0) return -1;
return rp2 + nn2;
```

### Guardrails

- **Do NOT** change the stored format. Every value that is served correctly today reads the
  same.
- **Do NOT** lose the split at the last `|`: ENUM regexps contain `|` (`make check-enum`).
- **Do NOT** change the other `strtok_r` cases here. None of their fields can be empty,
  except the CAA value, and that is the last one.

---

## Fix 2: NAPTR canonical form

`dns_wire.c:2116`, `canon_rdata()`. RFC 4034 §6.2 lists NAPTR among the types whose names are
lowercased before signing. There is no case for it, so the default copies the name as it is.
`dnsd` then signs the wrong bytes (`dns_server.c:4794`).

From the code, not tried: `resolverd.c:1187` uses the same function, so `resolverd`
should also reject a **correctly signed** NAPTR with capitals from anyone's zone.

Add a case before `DNS_TYPE_SOA`:

```c
case DNS_TYPE_NAPTR:
    q = 4;                       /* order, preference */
    3 times: if (q >= rdlen || q + 1 + pkt[rdoff + q] > rdlen) return -1;
             q += 1 + pkt[rdoff + q];
    if (q >= rdlen || q > outsz) return -1;
    memcpy(out, pkt + rdoff, q); /* flags, services, regexp: case kept */
    name_from_wire (lowercases) + name_to_wire, as in the SRV case
```

Callers at `dns_server.c:11617` (ZONEMD), `:12060` and `:12826` (transfers) get the fix too.
The ZONEMD digest of a zone with such a name changes, to the right one.

**Do NOT** lowercase flags, services or regexp: they are not names.

---

## Fix 3: RRSIG label count

`dns_server.c:4666`, `label_count()`. RFC 4034 §3.1.3: a leftmost `*` is not counted.
Its only caller is `make_rrsig_set()` (`:4712`).

```c
if (start[0] == '*' && (start[1] == '.' || !start[1]))
    c--;
```

`resolverd.c:1071` already counts this way. **Do NOT** change `zone_label_count()`
(`dns_server.c:7547`): that is ZONEVERSION.

---

## Add 1: wildcards

### How

The RFC gives one candidate: `*.` plus the **closest encloser**, the longest existing
ancestor of the name (§3.3.1). If that wildcard does not exist, there is no other.

Three functions after `zone_types_at()` (`dns_server.c:8710`), where `name_types_present()`
and `k_served_types` are in scope:

```c
/* 1: *out is the source of synthesis. 0: qname exists, or no wildcard. -1: Valkey. */
static int synth_source(const char *qname, char *out, size_t cap) {
    if (!t_zone || qname is the apex) return 0;
    ce = apex;
    for each name from the one below the apex down to qname:
        n = name_types_present(name, t, NAME_TYPES_MAX, &ent);
        if (n < 0) return -1;
        if (n == 0 && !ent) break;            /* nothing below it exists either */
        if (name is qname) return 0;          /* exists: RFC 4592 2.2.1 */
        ce = name;
    out = "*." + ce;
    n = name_types_present(out, ..., &ent);
    if (n > 0 || ent) return 1;               /* can be an empty non-terminal: 4.9 */
    out[0] = 0;  return n;
}

/* Answer qtype from the records at `look`, with the owner name `owner`. */
static int answer_at(emit_ctx_t *c, const char *look, const char *owner, uint16_t qtype);
    A, AAAA:  zkey + emit_addr_rrset     (rotation and health checks as now)
    CNAME MX TXT SRV CAA SSHFP TLSA LOC URI NAPTR SVCB HTTPS PTR:
              zkey + stored_each("zone", type, owner, val, emit_stored_cb, c)

/* CNAME at `look`: emit it under `owner`, and start again at its target. */
static int answer_cname(emit_ctx_t *c, const char *look, const char *owner, uint16_t qtype);
    at most 8 times:
        emit the CNAME; stop if the target was seen before (a loop),
        is outside the zone, or is at or below a delegation (zone_delegation_cut)
        answer_at(target, target) -> done if there was one
        else synth_source(target) -> answer_at(wildcard, target)
        else go on with the CNAME there, if any
```

**Why from the apex down.** It stops at the first name that does not exist, so a query with
100 random labels costs one probe, not 100. `name_types_present()` is cached (`types:`
entries), and a changed record already drops the entries of all its ancestors
(`rcache_invalidate`, `:2319`). Measured, Valkey commands per random NXDOMAIN, before and
after: the same, 34 for one label and 40 for six.

### Changes in `build_query_inner()`

1. **Lines 9777–9837**, CNAME synthesis: replace the body with
   `if (answer_cname(&c, qname, qname, qtype)) found = 1;`. The condition stays.
2. **Lines 9839–9938**, wildcard lookup: remove `QNAME_EXISTS` and the one-label `wname`.

   ```c
   int synth = found ? 0 : synth_source(qname, wname, sizeof(wname));
   if (synth < 0) t_vk_failed = 1;            /* SERVFAIL, not a denial */
   if (synth == 1) {
       found = 1;                             /* the name exists: never NXDOMAIN */
       static zone loop as now, with this wname
       if (!answer_at(wname, qname) && answers == 0 && qtype is not CNAME or ANY)
           answer_cname(wname, qname);
   }
   ```

   Declare `char wname[256] = "";` next to `found`, at the top: step 3 reads it after
   `finish_answer:`, and some `goto`s would jump over a declaration here.
3. **Lines 9976–9985**, the NODATA bitmap: it now looks only in the static zone. Use
   `name_types_present(wname, …)` if `wname[0]` (RFC 9824 §3.3).
4. Remove `zidx_name_exists()` (`:4188`): no caller is left.

The prefetch of `zone:<z>:<type>:*.<parent>` (in `build_query_inner`, PERF-003) stays; it
still serves the usual case of one label.

### Views

`zkey` picks the view's record if the view has the name, as now. The order in
`CLAUDE-views.md` (P2, item 6) changes in one way: names of the view and of the public zone
form **one tree** for a client of the view, so the closest encloser comes first, and
only then "view before public" for that one wildcard. Update that item.

### Not synthesized

NS and DS (the RFC leaves NS at a wildcard undefined), SOA, DNAME, ZONEMD, CSYNC. `ddns:` and
`srp:` records at a `*` owner are not used either, as now.

### Guardrails

- **Do NOT** try the next wildcard up if the first does not exist. `x.here.w` is
  NXDOMAIN although `*.w` exists.
- **Do NOT** answer with the owner name `*.…` unless that was the name asked.
- **Do NOT** put the wildcard's label count into the RRSIG of a synthesized answer. `dnsd`
  signs each answer under the name asked, like its compact denials; a lower count would
  oblige it to prove that the name does not exist, which it does not do.
- **Do NOT** walk from the query name up: one probe per label, chosen by the client.
- **Do NOT** treat a Valkey failure as "no wildcard": SERVFAIL (CSA-PROTO-001).

---

## Add 2: several records at one name

Only A, AAAA, NS and DS hold several values (`stored_each()`, `many`, `:8148`). For
the other types there is the raw form `ttl|\#|<hex>|<hex>`, which `dnsd` reads
(tried: three NAPTRs, served in full, signatures valid) but only a secondary writes.

Also, `POST /zone` in `apid` refuses any `|` in `value` (`api_value_ok`, `apid.c:549`,
CSA-AUTH-004), so it cannot write even one SRV or NAPTR.

### D1 — stored in the raw form (decided 2027-01-01)

It is in the schema already, and all readers must accept it (`CLAUDE.md`, "Raw form, any
type"). Nothing changes for a `dnsd` that reads the same Valkey, or a replica of it, with an
older version. Cost: unreadable in `valkey-cli`; the dashboard decodes it.

**Rejected: a newline between records in the text form**, `60|10|5|5060|a…\n20|5|5060|b…`.
Readable, but a `dnsd` without the change misreads it. Tried on `fd8dfa8`: one SRV with the
target `a.rt.test\01020`, one MX that is just as wrong, a malformed message for NAPTR, and no error in
the log. So it would need a new major schema version, with all daemons upgraded together. TXT
would need an escape, as a newline is legal there. Secondaries that fetch by AXFR are not
concerned in either case.

### How

1. **libdnswire:** move `stored_rdata()`, `xfr_rdata_text()` and the choice text/raw of
   `xfr_set_value()` (`dns_server.c:12158`) there, so that `apid` and `dnsd` share them. The
   ENUM warning stays in `dnsd`, as it reads `g_enum_apex`.
2. **apid:** for SRV and NAPTR, accept `value` more than once, each as the text after the
   TTL (`10|5|5060|sip.example.com`). One request **replaces the whole set**: one SET and one
   serial step (ADR-004), no read-modify-write. Check each by encoding it; 400 if that fails.
   One record is stored as text, several as raw.
3. **dashboard:** decoding for display is written (`dashboard/stored_rdata.py`,
   `make check-dashboard-rdata`). Open: one record per line in the form, sent as in step 2. Until
   then, "Add / Update" on such a name replaces all its records with one.
4. **UPDATE** (`dns_server.c:11144`–`:11235`): an add joins the set (RFC 2136 §3.4.2.2) for MX,
   SRV, TXT and NAPTR, through `xfr_set_*` and `xfr_set_value()`. Until then, answer an add of a
   type that is not stored with REFUSED **before** anything is applied. Today the client
   gets NOERROR and the record is lost.

### Guardrails

- **Do NOT** relax `api_value_ok` for other types: `|` adds a field (CSA-AUTH-004).
- **Do NOT** write hex by hand in `apid`: only through the shared function, which reads its own
  result back.
- **Do NOT** journal these types for IXFR. A gap in the serials makes secondaries fall back to
  AXFR, as now.

### Acceptance

- Two SRVs and three NAPTRs through `POST /zone`: served, signed, and the same after AXFR.
- `|` in a TXT value is still refused.
- UPDATE: two SRVs in one message are both served; a type that is not stored gets
  REFUSED, and no other record of that message is stored.

---

## Tests

`make check-wildcard`: `tests/test_wildcard.py` stores a zone, asks 23 questions, validates
seven answers with dnspython and checks the NODATA bitmap. Add it to `.PHONY`, `help` and
`ci.yml` after `check-ent`.

```sh
valkey-cli SET 'zone:wild.test:MX:*.w.wild.test'    '60|10|mx.wild.test'
valkey-cli SET 'zone:wild.test:CNAME:*.c.wild.test' '60|sip.wild.test'
dig @127.0.0.1 -p 5353 p.q.w.wild.test MX      # 10 mx.wild.test., owner p.q.w
dig @127.0.0.1 -p 5353 q.c.wild.test A         # the CNAME, then the A of sip
dig @127.0.0.1 -p 5353 q.w.wild.test AAAA      # NOERROR, no answer
```

Also: a view's wildcard and a closer name in the public zone (`make check-views`);
`canon_rdata` for NAPTR, truncated input included (`make check-dnssec`). A wildcard in the
static zone has no test, as the built-in zone has none; it was tried with a temporary entry.

### What was tried (prototype, 2027-01-01)

- `check-wildcard`: 31 of 31 with the prototype; 8 of 31 on `fd8dfa8`.
- Still pass with it: `check-ent`, `check-enum`, `check-rr-rotate`, `check-views`,
  `check-enum-zone`, `check-enum-provision`, `check-dnssec-validate`,
  `check-negttl`, `check-2317`, `check-lb`, `check-policy-dnsd`, `check-record-cache` and
  `check-zonemd`.
- `check-xfr-types` passed without its BIND part (no `named` there). Not run: the rest of CI,
  the fuzzers, and load tests.

---

## Documents to change with the code

- `dns_server.c:32`, `README.md:249`: say what the wildcards cover.
- `README.md:262`, `CLAUDE-ENUM.md:138` and `:157`, `CLAUDE-index.md:32`, `CLAUDE-roadmap.md:48`:
  wildcards for number ranges work now.
- `CLAUDE-views.md:102`: the order, as above.
- `CLAUDE-index.md`: a row for this file. `SECURITY_AUDIT.md`: IDs for Fixes 1–3 if they
  are to be in the ledger.

## Checklist

- [x] Fix 1 — NAPTR fields
- [x] Fix 2 — NAPTR canonical form
- [x] Fix 3 — RRSIG label count
- [x] Add 1 — wildcards, `make check-wildcard` in CI, release note
- [x] D1 — raw form, 2027-01-01
- [x] Add 2 — dashboard display (`make check-dashboard-rdata`)
- [ ] Add 2 — apid, dashboard form, UPDATE
- [x] Documents (for Fixes 1–3, Add 1 and the display; no `SECURITY_AUDIT.md` IDs)

## Seen on the way, out of scope

DNAME records are served, but names below one are not redirected (from the code, not tried).
