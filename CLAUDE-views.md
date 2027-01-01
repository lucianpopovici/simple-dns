# Split-horizon views — different records for different clients

Feature spec for `dnsd`. D1–D4 and P1–P4 were decided by the owner 2026-12-31.
**Status: all built 2026-12-31 (`make check-views`).**

| Add | Feature | Component | Status |
|----:|---------|-----------|--------|
| 1 | View zones, and answers from them | dnsd | **Done** |
| 2 | `view` in a policy | libpolicy, `policy-test` | **Done** |
| 3 | Writing records into a view | apid, dashboard | **Done** |
| 4 | Views on the secondaries | dnsd, `anycastd` | **Done** |

A zone with secondaries: set them up in the order that the README gives.

---

## Read this first: what it does and does not do

1. **`dnsd` sees the resolver, not the person** (`CLAUDE-policy.md`). Everyone behind one
   resolver gets the view of that resolver, and it caches the answers. An internal and a
   public audience must not share one, `resolverd` included.
2. **It is not a secret store.** A client in the view sees the internal names; so does
   anyone who can read Valkey.
3. **The default is public.** No policy, no match, or a policy that cannot be loaded: the
   public answer. An internal client may then miss names; nothing leaks.

---

## Decisions (2026-12-31)

- **D1 — a view holds only the differences.** The normal zone is the public one.
- **D2 — the client policies choose the view** (network, person, device).
- **D3 — secondaries have the views too.**
- **D4 — `resolverd` counts as one client.**

## How (accepted 2026-12-31)

### P1 — one `view` line per policy, not an option on a rule

```
policy staff
  identify net=10.0.0.0/8
  view inside
  default allow
```

A rule can depend on the name asked, so a client could get `www` from one view and the
CNAME target from another. One line per policy gives a client one view, or none.

### P2 — a view replaces a whole name

If the view has any record at a name, that name's public records are not used for these
clients. So `www` with only an A record in the view has no public AAAA there: mixing the
two would send half the clients to the wrong side.

Exceptions, always from the public zone: SOA, NS, DNSKEY, CDS, CDNSKEY and DS at the apex.
At the apex, the other types are replaced one by one.

To hide a public name inside, use a policy rule (`nxdomain`), not the view.

### P3 — same keys, same serial

View answers are signed with the zone's own keys, so there is one DS. `dnsd` signs when it
answers, and its denials name only the name asked: neither says what the other side has.

### P4 — secondaries fetch a view as a zone, only with TSIG

See Add 4. Only `dnsd` secondaries can use it. Others keep getting the public zone, and
must not be given to internal clients.

---

## Add 1: view zones, and answers from them

### Storage

A view `inside` of `example.com` is a zone entry of its own named
`inside._view.example.com`, with its own `zone_table:` entry, serial, journal and transfer
list. Its records keep their real owner names:

```
zone_table:inside._view.example.com
zone:inside._view.example.com:A:www.example.com     300|10.0.0.5
```

Serials, `zidx:`, IXFR, backup and `xfr_apply` work by zone name and need no change. View
names: 1–32 of `a-z 0-9 -`. A view whose base zone is not served is ignored, and logged.

### What to build

1. `zone_entry_t`: `is_view`, set where zones are loaded. Raise `MAX_ZONES` from 16 to 64, as each view takes a slot, and the matching
   limits in `certd.c`, `eppd.c` and `apid.c`.
2. `zone_for_qname` never returns a view. Transfers and NOTIFY look a
   view up by its exact name. A query for `*._view.example.com` is an ordinary query for a
   name that does not exist.
3. No keys, CDS, ZONEMD, catalog membership or rollover for a view.
4. After the policy verdict in `build_query_inner`: find the view of `t_zone`. None for
   this zone → public. Then ask which types it has at qname (`name_types_present` with the
   view's name). Any → answer from the view: `zone:` records only, no `ddns:` or `srp:`.
   None → the public zone.
5. Negative answers: the name exists if it exists in either, or a name below it does.
6. Wildcards: the names of the view and of the public zone form one tree for these clients
   (`CLAUDE-wildcard-naptr.md`). An exact name comes first, view before public; then the
   one wildcard below the closest encloser, view before public.
7. Delegations: look for the cut in the view first. A name that the view replaces and that
   has no NS there is not a cut for these clients.
8. EDNS Client Subnet: if the subnet would change the view, do not use the subnet. The
   scope in the answer would otherwise let a resolver give one side's data to the other.
9. `/metrics`: `dns_view_answers_total{view=}`.

### Guardrail (do NOT)

- **Do NOT fall back to the public answer when the view cannot be read.** Valkey error,
  view not transferred yet: SERVFAIL. A resolver would cache the wrong address.
- **Do NOT copy the public zone into the view.** It is then out of date at once.
- **Do NOT put the view's name into an answer, an EDE text or NSID.**
- **Do NOT merge record sets of the two sides.**

### Acceptance

- Inside and outside get different A records for one name; both validate with one DS.
- A name only in the view: an answer inside, NXDOMAIN outside, with a valid signed denial.
- A name only in public: the same answer for both.
- An empty name above a view-only name: NODATA inside, NXDOMAIN outside.
- With no view configured, the query path makes no extra Valkey request.

### As built

- `rec_zone()` decides, for each name and type, whether a record key is read from the view or
  from the zone. `zkey`, `dkey` and `skey` all use it, so CNAME targets, glue, wildcards and
  DS follow the same rule. `view_types()` asks once per name and request.
- If the view cannot be asked, `t_view_failed` turns the answer into SERVFAIL at
  `finish_answer`, whatever was collected. Serve-stale also keeps which names the view had.
- At the apex, ZONEMD and CSYNC are public too: they describe the public zone.
- A view is dropped while running when its `zone_table:` entry is deleted, and only if Valkey
  says so and still has its `store:id`. An entry that cannot be read keeps the view, so its
  clients get SERVFAIL.
- A transfer is answered only for the exact name of a zone. Before, any name below a zone
  returned the whole zone; for a view's name that would have been the public one.
- A secondary that lists a view and has not loaded it answers SERVFAIL in it.

---

## Add 2: `view` in a policy

- `view NAME` inside a policy, at most once. `pol_verdict_t` gets `view` (NULL = none).
  `policy.c` checks the form of the name only.
- `policy-test` prints the view for a client. When a version is activated, it warns if no
  served zone has that view, and if `identify` relies on a source address without
  `verified=yes`.
- `resolverd` accepts the line and ignores it.
- **An older daemon rejects a policy with an unknown word.** Upgrade every daemon, on every
  server, before the first `view` line; `sync-policy.sh` must say which peer refuses it.

---

**As built:** `view` counts for the policy, not for a rule, so it does not depend on the
question. A policy with `mode=log` gives no view. The warning about an address is left out for
`token=`, `cert=` and `any`. `sync-policy.sh` needed no change: it already names a peer whose
daemon refuses to load the version.

---

## Add 3: writing records into a view

- `apid`: `view=` on `POST`/`DELETE /zone` and the bulk calls. The owner name must lie in
  the base zone. `POST /zone/add` with `view=` creates the view; `/zone/delete` of a zone
  is refused while it has views.
- `resolve_zone` in `apid`, `certd` and `eppd` never picks a view by suffix.
- Dashboard: a view selector on the zone page, and a mark on public names that a view
  replaces.
- RFC 2136 UPDATE changes the public zone only.
- ACME challenges go to the public zone: the CA is outside.

**As built:**

- There are no bulk calls in `apid`; `view=` works on `/zone`, `/zone/add` and `/zone/del`.
  Anywhere else, empty, malformed, or different in body and query, it is a 400. A `view=`
  that was only ignored would publish an internal record.
- The zone is found first, then its view. So a name in a child zone needs a view of the child.
- The types that are always public at the apex are refused there.
- A view is made with no transfer list and no NOTIFY targets. It is refused if `dnsd` has no
  room for it (64 zones and views), as its clients would get the public answers.
- A write steps the view's own serial, not the zone's.
- `DELETE /zone` without a type now takes URI, NAPTR, SVCB, HTTPS, PTR and DS as well. One
  that stayed would have kept the whole public name replaced.
- Dashboard: static records, public ones too, no longer expire in Valkey; the TTL is stored in
  the value. Each change steps the serial in the same transaction.

---

## Add 4: views on the secondaries

- A secondary lists the view in its own `zone_table:`, and transfers
  `inside._view.example.com` like a zone. SOA, AXFR, IXFR and NOTIFY use that name; the
  records in it have their real names.
- The primary answers SOA and transfers for a view only with **valid TSIG and** an address
  in the view's own `axfr_allow`. An empty list means nobody; the global list does not
  apply. Everyone else gets what a name that does not exist gets.
- The secondary accepts owner names outside the transfer's apex only for a view, and only
  inside the base zone.
- Policies reach the secondaries with `sync-policy.sh`, as today.
- Until the view is loaded, its clients get SERVFAIL from that secondary.
- `RUNBOOK.md`: add the view when a secondary is added.
- **Anycast:** clients cannot choose the node, so every node needs the same views and
  policies. `anycastd` must not announce a node that lacks one (`CLAUDE-anycast.md`).

`dnsd` has one TSIG key. A third-party secondary that shares it must not be in the view's
`axfr_allow`.

**As built:**

- **An SOA query for the view's name is not answered**, not even with TSIG. `dnsd` pulls with
  IXFR, which carries the serial, so nothing needs it.
- Without a TSIG key the primary gives out no view, and a secondary does not ask for one.
- The refusal is byte for byte that of a view that does not exist. The log has the reason.
- Records with a name outside the zone are ignored and logged, for ordinary zones as well.
- `/zone/add` with `view=` and `axfr_allow=` or `notify=` also changes a view that exists.
- `dns_view_ready{view,zone}` is 1 if the zone and the view are loaded and a policy in force
  gives the view. `anycastd` announces a node only with all of the `views` in its settings
  ready. They have to be listed there: a node cannot know what it lacks.

---

## Test

`make check-views` (own Valkeys): one primary, one `dnsd` secondary, clients on two loopback addresses in different policies. Every acceptance line above, on both servers;
the validator as each client; Valkey stopped, and a view not loaded yet, never give the
public answer inside; a transfer without TSIG, from a wrong address, and with a view name
that does not exist look the same. ThreadSanitizer run while views come and go.

## Out of scope

- Views in `resolverd` (one cache per view), DDNS and SRP into a view, different keys per
  view, transfer of views to BIND or Knot.
