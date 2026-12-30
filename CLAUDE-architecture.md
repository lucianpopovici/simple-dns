# CLAUDE-architecture.md — system-level decisions

The other spec files are protocol/feature-shaped. This one captures the
**system** properties that decide whether the decomposed design runs in
production. These are decisions for the repo owner; each ADR starts out
**Proposed** with a recommended option and trade-offs, not a fait accompli —
individual ADRs below move to Accepted/Implemented as they're settled/built.

Two of them (ADR-003 schema contract, ADR-004 atomicity) needed settling
**before** the monolith is split, because the split makes the Valkey schema a
real cross-process API and turns torn-read bugs into multi-writer bugs. Both
are now done — ADR-003 Accepted+implemented, ADR-004 Implemented (2026-07-07).

## How these interlock

```
ADR-003 schema contract ──┐
                          ├─> ADR-004 atomicity / snapshot ──> ADR-005 data access / cache
ADR-006 key custody ──────┘                                         │
        │                                                           v
        └──────────────> ADR-007 HA / persistence / DR <────────────┘
                 (in-process cache doubles as Valkey-outage survival;
                  key backup must be encrypted; snapshots need durability)

ADR-008 embedded store (objectdb) ──> candidate *implementation* of ADR-005's
                 in-process cache and ADR-007's degraded mode; never replaces
                 the Valkey bus (ADR-003 contract stays authoritative)
```

---

# ADR-003: Valkey schema is a versioned inter-daemon contract

**Status:** **Accepted (2026-06-26)** — option **C** (hybrid). Implemented in
Phase 1: a compiled `SCHEMA_VERSION` (1.0) + a `schema:version` Valkey key with a
startup gate in every daemon (`schema_version_check()` in `libdnswire`; dnsd
seeds, all daemons fail closed on a major mismatch / warn on minor), the
length-prefixed **TLV codec** (`tlv_*` in `dns_wire.{c,h}`) as the structured
encoding for complex values, and the **format registry** in `CLAUDE.md`. Simple
stable scalars keep the pipe format. See the registry for the per-namespace
encoding and the compatibility rule.

## Context

The decomposition's true API is **not** `libdnswire` — it is the Valkey
key/value formats. `certd` writes `zone:<zone>:TXT:_acme-challenge…` and `tls:cert`;
`eppd` writes `zone:NS/DS/…`; `dnsd` reads them; `resolverd` shares `cache:`.
Today these are pipe-delimited strings across many namespaces (`config:`,
`zone:`, `zone_table:`, `ddns:`, `dnssec:`, `ixfr:journal`, `stale:`, `cache:`,
`domain_route:`, `tls:`, `epp:`) with **no version and no compatibility
discipline**. The `|`-delimiter fragility already bit us (NAPTR/ENUM regexp).
Once daemons ship independently, a single format change silently breaks the bus.

## Decision

Treat the schema as a versioned contract:

1. A `schema:version` key (major.minor). Every daemon checks it on startup and
   refuses (or warns + read-only) on a major mismatch.
2. A documented **format registry** in-repo (every key namespace, its value
   grammar, its owning daemon).
3. Compatibility rule: additive (new optional trailing fields) within a major;
   readers tolerate unknown trailing fields; any breaking change bumps major and
   ships a migration.

## Options

- **A — keep pipe-delimited, version + document, forbid `|` in fields.**
  Cheap; preserves current parsers; but extensible records (NAPTR, SVCB
  SvcParams, ENUM rules, EPP objects) keep straining a flat delimiter.
- **B — structured encoding (JSON or length-prefixed TLV) for all values.**
  Robust and self-describing; a migration and added C parsing cost everywhere.
- **C — hybrid (recommended).** Keep pipe for simple, stable scalars
  (`config:*`, `ddns:A`); use a structured encoding for complex/extensible
  values (NAPTR, SVCB, ENUM, ZONEMD, EPP). Versioned + registered either way.

## Recommendation

**C** + the version key + the format registry. The simple formats are fine and
fast; the complex ones are exactly where the delimiter breaks and where new
fields keep arriving.

## Consequences

- The `|`-guardrail from earlier specs becomes a formal rule, not a per-RFC note.
- Startup gains a schema-version gate; mixed-version fleets degrade predictably.
- The format registry is a maintained artifact (a natural section of `CLAUDE.md`).

---

# ADR-004: Zone-change atomicity and AXFR snapshot consistency

**Status:** **Implemented (2026-07-07).** Option **A** (write atomicity) landed
as decided. AXFR consistency landed as a **fourth option the ADR didn't
enumerate** — a native Valkey MULTI/EXEC snapshot read — rather than **C**
(journal-anchored replay); see "Implementation" below for why and what that
means relative to the original Options list. `KEYS` → `SCAN` landed everywhere
as decided.

## Context

A zone change is currently `vk_set(key,…)` followed by a **separate**
`serial_bump()` — no transaction. A multi-record update is several independent
`vk_set` calls plus a bump. Two correctness problems:

1. A reader on the `select()` loop can observe a torn zone (some records new,
   some old, serial not matching the data).
2. **AXFR** reads records key-by-key from Valkey; RFC 5936 requires a transfer
   to be a **consistent snapshot at one serial**. A concurrent UPDATE during an
   AXFR violates that.

`zones_load_from_valkey` also uses blocking `KEYS zone_table:*` (the dashboard
uses `SCAN`); on a shared/large Valkey, `KEYS` stalls the server.

## Decision

Make zone writes atomic, and serve AXFR/IXFR from a pinned, consistent snapshot.

## Options

- **A — `MULTI`/`EXEC` around record writes + `serial_bump`.** Cheap, immediate
  win for *write* atomicity. Does not by itself give a *reader* a consistent
  multi-key view.
- **B — versioned / copy-on-write zone.** Write a new version under
  `zone:v<serial>:…`, flip a pointer atomically; AXFR reads a pinned version;
  GC old versions. Clean snapshot semantics; more storage + GC complexity.
- **C — journal-anchored snapshot.** You already keep an IXFR journal; serve a
  transfer as "base snapshot at serial S + replay journal." Reuses existing
  infra; bounded by journal retention.
- **D — per-zone RW lock.** AXFR takes a read view; coarse, stalls writes during
  large transfers — avoid.

## Recommendation

Do **A now** (wrap writes + bump in `MULTI`/`EXEC`) for immediate write
atomicity, and adopt **B or C** for AXFR snapshots — **B** if you want clean
general snapshot reads (also helps the cache in ADR-005), **C** if you prefer to
lean on the journal you already have. Replace `KEYS` with `SCAN` regardless.

## Consequences

- `serial_bump` moves inside the write transaction (serial and data never
  diverge).
- AXFR threads pin a serial; this interacts with ADR-005 (an in-process zone
  snapshot is the natural place to pin) and ADR-007 (snapshot durability).

## Implementation (2026-07-07)

**Option A (write atomicity) — done as decided.** New transaction helpers wrap
the shared RESP clients: `resp_txn_t` + `resp_txn_begin/queue/commit` in
`dns_server.c` (its own client), `vkc_txn_t` + `vkc_txn_begin/queue/commit` in
`dns_wire.c`/`.h` (shared by `apid.c` and `eppd.c`). Every zone-record write +
its SOA `serial_bump` now commits as one `MULTI`/`EXEC`: `dns_server.c`'s
`handle_update` (RFC 2136, all A/AAAA/TXT/CNAME/MX/SRV add and delete
branches), `auto_ptr_apply`, `srp_handle_update`'s 8 write sites, ZSK/KSK
rollover phase transitions (`rollover_{start,to_commit,finish}`,
`ksk_rollover_{start,to_retire,finish}`), and `cert_publish_tlsa`;
`apid.c`'s `/update`, `/delete`, `/zone` POST/PUT/DELETE, `/reverse/classless`,
`/enum/provision`; `eppd.c`'s `epp_publish_domain`/`epp_retract_domain`. IXFR
journal writes (`ixfr_journal_append`) stay a separate step *after* commit,
since a journal entry needs the transaction's real committed serial, which
isn't known until `EXEC` returns — a missed journal write on a crash between
the two is indistinguishable from the pre-existing non-journaled-type gap
`ixfr_journal_fetch` already falls back to AXFR for.

Fixed one real, previously-undiscovered bug while wiring this up: apid's
`/reverse/classless` bumped the delegated zone's serial **twice** per request
(once for the CNAME block, once more in the `delegate_to` branch) — two
independent, non-atomic round trips. It's now one transaction, one bump;
regression-guarded by `make check-classless-atomic`.

**AXFR consistency — a fourth option, not B or C.** Investigation found Option
C as written doesn't actually work standalone: the IXFR journal only records
A/AAAA/PTR/SRP diffs, so "replay the journal" can't reconstruct
TXT/MX/SRV/CNAME/TLSA-on-cert-change/DNSSEC-rollover history. Once Option A's
transaction primitive existed, a cleaner path opened that the ADR's Options
list didn't consider: **queue every AXFR GET inside one Valkey MULTI/EXEC
instead of reading live.** Valkey guarantees no other client's writes
interleave with a queued transaction, so this gives a true per-instant
snapshot for *every* record type, with no journal-coverage gap and no new
storage/GC (unlike B). `axfr_send_runtime` (dns_server.c) now does this
**per record type**: SCAN-discover that type's keys (racy discovery is fine,
same as before), then queue a GET for every key of that one type inside a
single transaction, using a compact reply struct (`axfr_reply_t`, 768B) rather
than an array of full `resp_reply_t` (64KB each) since a type can have
thousands of keys. This is a deliberate scope reduction from the
whole-zone-with-per-type-fallback hybrid originally sketched during design:
per-type batching alone already closes the actual bug (a concurrent UPDATE
tearing one type's data mid-scan) and is far simpler to get right; the
residual gap — two different *types'* snapshots can differ by the
milliseconds between their two transactions — is logged (comparing the
envelope serial captured at transfer start against the zone's serial after
`axfr_send_runtime` returns) rather than retried, since a secondary that
lands on a torn cross-type boundary still reconverges via its next
refresh/IXFR cycle, same as any other missed-generation gap.

Security-gate evidence: `make check-axfr-concurrency` flips 6000 A records
between two "generations" using the test harness's *own* real Valkey
MULTI/EXEC (so the write side is atomic by construction, isolating the test
to the reader), transfers the zone with a deliberately slow AXFR client
during continuous flipping, and asserts every record captured in one transfer
shows the same generation. Verified this reproduces a mixed-generation read
against the pre-fix code (confirming the test has teeth) and is clean against
the fix.

**KEYS → SCAN — done everywhere.** New `vk_scan_keys`/`vk_scan_keys_strict`
(dns_server.c, same malloc'd-array shape as the functions they replaced) and
a shared `vkc_scan_keys` (dns_wire.c/.h, used by `apid.c`/`certd.c`/
`eppd.c`/`mdnsd.c`) — cursor loops, mechanical renames at every call site, no
signature changes. Regression: `make check-scan-equivalence`.

---

# ADR-005: Data-access and caching model (the QPS path)

**Status:** **Accepted and implemented (2026-12-29)** — options **B + C + D** in `dnsd`:
UDP workers (`config:udp_workers`), pipelined reads (PERF-003), and a record cache
that is on by default (`config:record_cache_ttl`). See "Implementation" below.

## Context (as of 2026-06)

The known ceiling (~3k–8k QPS authoritative UDP) is: single-threaded `select()`
+ **per-query synchronous Valkey GET** (README: "zone records are read every
request") under one global `g_vk_mutex`. Knowing the bottleneck is not the same
as deciding the data-access model — which is currently "hit Valkey on every
query, serialized by one mutex."

## Decision

Choose how `dnsd` accesses zone data on the query hot path.

## Options

- **A — status quo.** Per-query sync GET under the global mutex. Simple, always
  fresh; caps QPS and puts Valkey RTT + mutex contention in every answer.
- **B — in-process read-through cache + invalidation (recommended core).**
  Cache zone data in `dnsd`; invalidate on change via Valkey keyspace
  notifications / pub-sub on `serial_bump`. Large QPS win; introduces
  cache-invalidation correctness (ties to ADR-004) and a bounded staleness
  window.
- **C — async / pipelined Valkey.** Remove the blocking GET from the event loop;
  keeps Valkey in the path. Bigger rewrite; already on the perf roadmap.
- **D — `SO_REUSEPORT` multi-process workers.** N processes, kernel
  load-balances UDP; scales the `select()`/mutex bottleneck horizontally on one
  host. Each worker still needs A/B/C for data.

## Recommendation

**B + D**: an in-process read-through cache (the single biggest lever, and it
doubles as Valkey-outage survival — see ADR-007) plus `SO_REUSEPORT` workers for
CPU scaling; **C** on the roadmap. B's invalidation correctness depends on
ADR-003/004, which is why those come first.

## Consequences

- Cache invalidation becomes a first-class concern; staleness window must be
  bounded and documented.
- Per-worker memory grows with zone size; the global mutex stops being the
  serialization point for reads.
- A read-through cache is also your degraded-mode data source when Valkey is
  down (ADR-007).

## Implementation (2026-12-29)

The cache existed since 2026-06 but was off by default, and since PERF-003 it saved
nothing on A and AAAA queries: the pipelined read asked Valkey for every key without
looking in the cache. What it does now:

- **What is cached.** `zone:`, `ddns:` and `srp:` values, "no such key", and which
  types exist at a name (the 27 `EXISTS` + 1 index lookup behind every negative
  answer). A repeated query sends Valkey no command at all, except a `TTL` for a
  `ddns:` lease. Keys that are absent at one name share one entry, so a name costs
  about two entries, not six.
- **Only queries use it.** UPDATE and its prerequisites, SRP and transfers read Valkey.
- **A change shows at once.** A thread with a subscription of its own drops changed
  keys, so an import or a config reload does not hold it up. `dnsd`'s own writes drop
  their key before the client gets its answer. After a write by another daemon the
  old answer can be served until the notification arrives, normally under 1 ms.
- **No change is lost.** While the subscription is down the cache is not used, and it
  starts empty when the subscription is back. A value read before a change and
  stored after it is refused. If Valkey does not allow `CONFIG SET
  notify-keyspace-events`, the cache stays off and the log says so.
- **A failed read is not an absence.** It is never cached, and a negative answer that
  rests on one is SERVFAIL. Before, a read that failed just before Valkey
  answered again was taken for "no such record".
- **Bound.** `record_cache_ttl` (30 s) limits what remains: a subscription that dies
  without closing. TCP keepalive notices that after about 15 s.

Valkey stays the only source of truth; the cache is not the outage store. That is
the serve-stale table (PERF-007), which still answers while Valkey is unreachable.

Numbers are in `CLAUDE-perf.md`, "Record cache". Test: `make check-record-cache`.

**Why on by default.** It is 4–6 times faster on repeated names, costs at most about
16 MB, is no slower on names never asked before, and falls back to reading Valkey
whenever it cannot be told of changes. `config:record_cache_ttl 0` turns it off.

**Not done:** a full in-process zone image. Nothing measured asks for it; names not
in the cache still cost one or two round trips.

---

# ADR-006: DNSSEC key custody and secrets at rest

**Status:** **Accepted (2026-12-28)** — option **B**, with one key per class of
secret instead of a single master key. `CLAUDE-key-custody.md`: every daemon can read
and write sealed secrets; `tools/dns-secret` switches it on, and the dashboard stores secrets through it. KSK in an HSM (option C) deferred there as Add 6.

## Context

`dnssec_init_key` stores **KSK/ZSK private keys as PEM in Valkey** (`dnssec:ksk`,
`dnssec:zsk`, …). TSIG secret (`config:tsig_secret_b64`) and cookie secret
(`config:cookie_secret`) live there too. So the most sensitive material is
readable by anything with Valkey access, sitting beside the data it protects,
with no isolation. KSK loss (Valkey data loss, ADR-007) is a chain-of-trust
catastrophe requiring a DS rollover at the parent.

## Decision

Define a custody model commensurate with the KSK's blast radius.

## Options

- **A — status quo.** Plaintext PEM in Valkey. Worst posture.
- **B — encrypt at rest.** Keys/secrets encrypted in Valkey with a master key
  sourced **outside** Valkey (env/file/KMS), decrypted in-process. Mitigates
  "Valkey dump ⇒ keys"; master-key management is the new problem.
- **C — keys out of Valkey.** Private keys loaded from a file/secret store, or a
  **PKCS#11 / HSM** for the KSK; Valkey holds only public DNSKEY/DS. Strongest.
- **D — dedicated signer process.** Keys isolated to one process that signs on
  request; adds latency/complexity.

## Recommendation

Adopt the standard DNSSEC split: **KSK offline/HSM (C), ZSK online**. Near-term
floor: **B** for everything still in Valkey (KSK, ZSK, TSIG, cookie). Target:
KSK via PKCS#11/HSM, ZSK encrypted-at-rest or in a signer process (D) if you
want isolation. The KSK is the only key whose loss is unrecoverable without
parent action — protect it accordingly.

## Consequences

- Signing path and key-rollover procedures change (ties to reference RFCs
  6781/7583).
- Multi-instance/anycast (3258) must distribute/share keys securely.
- Key backups (ADR-007) must be encrypted; a plaintext backup re-creates the
  problem off-box.

---

# ADR-007: Valkey HA, persistence, and disaster recovery

**Status:** **Accepted and implemented (2026-12-30)**, except automatic failover
(Sentinel: D2, Add 5), which is still proposed. Spec: `CLAUDE-ha-dr.md`, which replaces the
recommendations below where they differ: durability and restore come before failover,
and queries are kept up by secondaries, not by Valkey replication.

## Context

A single Valkey is a SPOF for both **availability** and **durability**, holding
zones, certs, DNSSEC keys, and (future) EPP registry objects. Unreviewed:
replication/failover, persistence (RDB/AOF — possibly off), and
backup/restore/DR. The in-process stale table gives partial resilience but no DR
design. If Valkey loses data, you lose the zone *and* the keys.

## Decision

Specify HA, durability, and DR as three explicit dimensions.

## Options / recommendation

- **Availability:** Valkey replica(s) + **Sentinel** for failover (sufficient for
  this read-heavy, modest-dataset workload); Cluster only if sharding is needed.
- **Durability:** enable **AOF (`appendfsync everysec`) + periodic RDB**. Without
  AOF a crash loses recent zone changes and freshly issued certs.
- **DR / backup:** scheduled **encrypted** export (RDB/AOF or keyspace dump) to
  offsite, with a *tested* restore. DNSSEC keys and EPP objects need explicit
  backup discipline (for `eppd`, this overlaps registry data escrow 8909/9022).
- **Degraded mode:** promote the ADR-005 in-process cache into a defined
  "serve last-known-good" mode when Valkey is unreachable, rather than only the
  current first-boot config portal.

## Consequences

- An operational runbook (failover, restore, key recovery) becomes a deliverable.
- The in-process cache (ADR-005) is your Valkey-outage survival path — design the
  two together.
- Anycast nodes (3258) each need a consistent, durable Valkey view; document the
  replication topology per site.

---

# ADR-008: Role of the embedded object store (objectdb) relative to Valkey

**Status:** **Accepted — option C pilot implemented (2026-07-04)**:
`resolverd`'s cache tier is selectable via `RESOLVERD_CACHE_BACKEND`
(`valkey` default | `objectdb` | `none`). The objectdb backend embeds the
vendored engine (`object_graph.{c,h}`, pinned) behind the existing async
persist-writer: batched single-fsync transactions off the resolve path,
capped entry count with expired/tombstone purge + GC, periodic WAL
checkpoint, opened with `POG_OPEN_NO_VLOG` (upstream flag added for this —
the never-pruned change log would otherwise grow without bound under cache
churn), post-chroot open as the privdrop user, and a `SANDBOX_SYS_FILEWRITE`
seccomp group (re-harvest with `seccomp_mode=audit` before enforce).
Guarded by `make check-resolverd-pog`. **D later** (dnsd's in-process zone
store, co-designed with ADR-005/ADR-007) remains open; option A (full
Valkey replacement) is **rejected**. Feasibility study 2026-07-03.

## Context

`objectdb` (`lucianpopovici/objectdb`, `object_graph.{c,h}`) is an embedded,
WAL-backed persistent object-graph engine that has been deliberately evolved
toward DNS workloads: an ordered index in RFC 4034 §6.1 canonical DNS-name
order (`index_succ`/`index_pred`/`index_range` — the NSEC-chain primitive), a
durable per-transaction change log (`store_changes_since`, IXFR-style
diffing), `dns.ancestors`/`dns.wildcards` virtual lists (the zone-match and
wildcard-synthesis ladders), `OBJ_BYTES` blobs, crash recovery, and a
thread-safe rwlock. Its test suite passes clean (1308/1308) under this
project's hardening flags.

The question is whether it can replace Valkey. It cannot, wholesale, for
structural reasons:

1. **It is single-process by design.** `store_open()` takes an exclusive
   `flock(LOCK_EX|LOCK_NB)`; there is no server, wire protocol, or shared
   read-only mode. Valkey's role here is precisely the thing an embedded
   library cannot do: the integration bus between six processes (design
   principle 2), which exists for privilege separation.
2. **No pub/sub.** `dnsd`/`apid`/`mdnsd` live-reload via keyspace
   notifications; objectdb's change log is poll-based and in-process only.
3. **No Python access.** The dashboard talks to Valkey directly.
4. **No TTL.** `ddns:*` leases and `stale:*` shadows use `SET … EX`.
5. **Data remodel, not rename.** Field keys and root names cap at 64 bytes
   (< a 255-byte DNS name); the flat `zone:<zone>:<type>:<name>` keyspace
   would become class-tagged objects with indexed `name` fields.

## Decision

Define what role, if any, objectdb plays relative to Valkey.

## Options

- **A — full replacement.** Requires building a network daemon around
  objectdb (protocol, auth, notifications, HA) — re-implementing Valkey and
  placing new, unproven code in the most trusted position. Rejected.
- **B — status quo.** Valkey everywhere; objectdb unused. Foregoes a
  DNS-tailored engine for the hot path and leaves ADR-005 B / ADR-007
  degraded mode as bespoke cache code.
- **C — per-daemon embedded store for single-owner namespaces.** Adopt
  objectdb only where the ownership table shows one writer *and* one reader,
  both the same process: `resolverd`'s `cache:*` (and potentially `certd`'s
  `acme:*`, though certd still needs Valkey for `zone:`/`cert:`). Removes
  resolverd's Valkey dependency and a network round-trip per cache op; the
  inter-daemon contract is untouched.
- **D — dnsd materialized zone store, alongside Valkey.** Valkey remains the
  control-plane bus and source of truth; objectdb becomes dnsd's durable
  in-process copy, fed by the existing keyspace notifications. The ordered
  index serves NSEC denial, the change log maps onto the `ixfr:*` journal,
  and durability turns ADR-005's cache into ADR-007's "serve
  last-known-good" degraded mode (superseding the `stale:` shadow hack).

## Recommendation

**C now, D later, never A.** Pilot with `resolverd`'s cache: self-contained,
one owner, measurable win, and it exercises the sandbox interplay cheaply.
Take up D only together with ADR-005's invalidation design and ADR-004's
snapshot pinning (a pinned store snapshot is a natural AXFR anchor).

## Consequences

- **Sandbox:** the store's snapshot/WAL/vlog files must live inside the
  daemon's chroot, writable by the privdrop user; `fsync`/`rename`-class
  syscalls join the seccomp whitelist (re-harvest via the documented
  audit-then-enforce procedure). The trusted core gains a durable-file
  write path it currently does not have.
- **Ownership table / ADR-003:** any namespace moved into an embedded store
  leaves the Valkey schema contract; the ownership table and format registry
  must record that move in the same change. Embedded-store layout gets its
  own version discipline (objectdb snapshots carry a format version).
- **TTL semantics** must be replaced by explicit sweeps wherever an adopted
  namespace relied on `EX` expiry.
- **Dependency:** objectdb is vendored/pinned and held to this repo's bar —
  its parser/loader surface (snapshot + WAL replay) is untrusted-input-adjacent
  and needs fuzz coverage before it backs the trusted core (security-sensitive
  change gate applies to D).

---

## Open architectural issues (named, not yet decided)

Lower-tier than the ADRs above but real; track and decide before GA.

1. **Cross-daemon observability.** Per-instance NSID/`syslog_ident` and
   `/metrics`/`/health` exist, but there's no query tracing across
   `resolverd → dnsd → Valkey`, no metrics aggregation across instances, and the
   known single-Valkey dashboard limit. Decide a tracing/metrics story.
2. **Process security model.** Run-as UID (the process holds Valkey creds +
   signing keys), capability dropping, seccomp/sandbox, and the
   **unauthenticated config portal on 8080** when Valkey is unreachable. Per-
   feature security is strong; process posture is unreviewed.
3. **Threading & resource bounding.** `select()` + detached AXFR/mDNS/PKI
   threads. Are TCP/DoT/DoH accept loops bounded (connection/FD/thread/memory
   caps)? RRL caps query floods, not connection/thread exhaustion.
4. **Time/clock dependency.** RRSIG inception/expiry, TSIG fudge, and cookie
   timestamps require clock sync; across anycast nodes, skew causes validation
   and TSIG failures. NTP is an unstated hard dependency — make it explicit.
5. **Config versioning & consistent rollout.** Config is part live-read, part
   SIGHUP; across instances/daemons there's no atomic, versioned rollout. Pair
   with ADR-003 (the schema version should cover `config:` too).
6. **Failure-mode matrix.** Document, per daemon, what happens when each
   dependency fails (Valkey down, upstream down, CA unreachable, cert expired,
   key missing) — as one matrix, replacing the current piecemeal handling.

---

## Suggested decision order

1. **ADR-003** (schema contract) and **ADR-004** (atomicity) — before the split.
2. **ADR-006** (key custody) — at least the encrypt-at-rest floor — before any
   production signing or off-box backup.
3. **ADR-007** (HA/DR) — done 2026-12-30, except Sentinel (not decided).
4. **ADR-005** (caching/QPS) — done 2026-12-29.
5. **ADR-008** (embedded store) — pilot (option C, resolverd cache) any time;
   the dnsd zone-store role (option D) only together with ADR-005/004.
6. Open issues 1–6 — before GA.
