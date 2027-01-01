# Valkey failure, failover and restore (ADR-007)

Implementation spec for `CLAUDE-architecture.md` ADR-007. Anchors are against `main` @
`6051a24` (2026-12-29). **Status: D1–D6 accepted by the owner 2026-12-30. All
built.**

| Item | Feature | Component | Status |
|-----:|---------|-----------|--------|
| Fix 1 | A write that failed is reported as failed (CSA-DATA-001) | dnsd, apid, eppd, certd | **Done** 2026-12-29 (`make check-write-failure`) |
| Fix 2 | An emptied Valkey is not an empty zone, nor a reason for new keys (CSA-KEY-002) | dnsd, libdnswire, certd, eppd, apid | **Done** 2026-12-29 (`make check-store-lost`) |
| Fix 3 | A secondary gets every record, whole (CSA-PROTO-007) | dnsd, certd | **Done** 2026-12-29 (`make check-xfr-types`) |
| Add 1 | Valkey configuration for durability, and a check of it | docs, dashboard, dnsd | **Done** 2026-12-30 (`make check-store-durable`) |
| Add 2 | `tools/dns-backup`: take, check, restore | tools, dnsd, dashboard | **Done** 2026-12-30 (`make check-backup`) |
| Add 3 | A zone serial never goes back | dnsd | **Done** 2026-12-30 (`make check-zone-serial`) |
| Add 4 | DNSSEC keys reach the secondaries | tools | **Done** 2026-12-30 (`make check-key-sync`) |
| Add 5 | Failover: Sentinel support in the shared client | libdnswire, dashboard, tools | **Done 2026-12-30** |
| Add 6 | Runbook and drill | `RUNBOOK.md`, `make check-dr`, dnsd | **Done** 2026-12-30 |

Order: Fixes 1–3, then Adds 1–3 and 6, then 4, then 5. **The fixes are live bugs; release
them on their own, first.** Failover (Add 5) comes last on purpose: without Fix 2 it turns
the loss of one Valkey into a signed denial of every name.

---

## What happens today

Measured on `6051a24` with Redis 7.0.15 in place of Valkey, one `dnsd`, one signed zone.
Rows marked † are by reading only.

| Event | Result |
|-------|--------|
| Valkey down | Names asked before (up to 4096 records, 7 days), SOA and DNSKEY are still answered. Everything else is SERVFAIL: names not asked before, NODATA, NXDOMAIN |
| `dnsd` restarted while Valkey is down | Exits with status 1 after 60 s |
| RFC 2136 UPDATE while Valkey is down or read-only | Answered **NOERROR**; nothing is stored (Fix 1) |
| EPP create or update, `POST /zone`, on a failed write † | **Success**; nothing is stored (Fix 1) |
| Valkey emptied under a running `dnsd` | Every name becomes a **signed denial**, at once or when its record cache entry ends (30 s). The keys survive only in `dnsd`'s memory (Fix 2) |
| `dnsd` started on an empty Valkey | **New KSK and ZSK**, reported as an ordinary start. With a DS at the parent the zone is bogus for validators (Fix 2) |
| Valkey is a read-only replica | Reads and signing work, also at start |
| Restore from a backup | The serial goes back (7 → 1 in the test). A secondary that compares serials (RFC 1982) ignores the zone until it has caught up; a `dnsd` secondary takes the lower serial, but misses the changes if the numbers happen to match (Add 3) |
| Primary restarts at once with persistence off | Its replica copies the empty data set: both are empty |
| `appendonly yes` set in the file, then restart with only `dump.rdb` present | The server starts **empty** |
| Sentinel failover, daemons on a fixed address | Sentinel is done in 4.4 s (`down-after` 3 s). The daemons stay with the old address: down, or read-only once it is back (Add 5) |
| The old primary comes back | It accepts writes until Sentinel demotes it; those are lost |

And on a secondary, with nothing broken (Fix 3, Add 4):

| What the primary has | What the secondary answers |
|----------------------|----------------------------|
| CAA, PTR, TLSA, SSHFP | NXDOMAIN, or NODATA if the name has another type |
| DS, SVCB, HTTPS, NAPTR, URI, LOC, CSYNC † | the same |
| TXT of 401 characters (a DKIM key) | the first 255 |
| DNSSEC keys | none: they have to be copied by hand, and again after each rollover |

---

## Read this first: two different problems

**Answering queries** does not need Valkey HA. It needs a second name server that shares
nothing with the first: another host with its own `dnsd` and its own Valkey, fed by zone
transfer. That covers Valkey, `dnsd`, host and site failures alike, and RFC 2182 asks for
it anyway. It exists already, apart from Fix 3 and Add 4.

**Accepting changes** (UPDATE, ACME, EPP, the dashboard) needs the primary's Valkey. An
outage there delays changes. Losing its *data* is the disaster: zones, registry objects
and the KSK are nowhere else.

So: durability and a tested restore first, failover second.

### What must survive

| Data | If lost | Copy |
|------|---------|------|
| `dnssec:*` | New KSK, new DS at the parent; bogus until then | Backup at every key change |
| `epp:*` | The registry's only record of who owns what | AOF, hourly backup |
| `zone:*`, `zone_table:*`, `config:*` | Zones have to be re-entered | AOF, hourly backup; secondaries hold most of `zone:*` |
| `acme:*`, `cert:*` | Issue again; CA rate limits | Hourly backup |
| `ddns:*`, `srp:*`, `policy:bind:*` | Clients register again | none needed |
| `zidx:*`, `ixfr:*`, `xfr:*`, `stats:*`, `cache:*` | Rebuilt | none; `ixfr:*` must **not** be restored (Add 3) |

---

## Decisions

All accepted 2026-12-30.

### D1 — query availability comes from secondaries, not from Valkey replication

Each public name server has its own Valkey. Do not put a `dnsd` in front of a Valkey
replica of another site: `REPLICAOF` copies every secret and setting, and one bad write
or `FLUSHALL` reaches all sites within milliseconds. Transfers carry zone data only.

### D2 — Sentinel, inside the shared client

`vkc_connect_once` (`dns_wire.c`) is the one place where every C daemon and tool
connects, except `simple_dns.c`: that reference program has a client of its own and gets
no Sentinel support. It asks Sentinel for the primary and checks the role. Rejected: HAProxy or a
floating address (another component on every host, which needs the same role check, and
drops nothing when it moves), and Valkey Cluster (no need to shard, and `MULTI` across
slots would break ADR-004).

Decided with it:

- **Three hosts, each with a Valkey and a Sentinel**: a primary and two replicas. Valkey's
  documentation asks for three Sentinels on three hosts; two hosts cannot do it. Two
  replicas, so that a cut-off primary can be made to stop taking writes
  (`min-replicas-to-write 1`) without one failed replica stopping them too.
- **Critical writes wait for a replica**, always, when Sentinel is configured. For one of
  the two: waiting for both would stop these writes whenever one replica is down.
- **No Sentinel answers: stay with the last known primary**, as long as it still says that
  it is one. Losing the Sentinels must not take a healthy Valkey out of use.
- **A VPN between the hosts, or TLS** (`CLAUDE-valkey-tls.md`). The traffic carries the
  password and registry data.

### D3 — an emptied store: SERVFAIL, and no new keys

SERVFAIL makes resolvers try another server. A denial is believed and cached, the more so
when it is signed. Always on; there is no setting.

### D4 — backups are RDB files, encrypted by a filter the operator names

RDB is one consistent point in time, needs no lock, and keeps expiry times. Sealing
(ADR-006) covers private keys only: registry contacts and the zone are in clear, so the
file is encrypted as a whole. The tool runs `DNS_BACKUP_FILTER` (for example
`age -r <recipient>`) and refuses to write without it, unless `--plain` is given. No
cryptography of our own.

### D5 — targets

| | One Valkey | With Sentinel |
|---|---|---|
| Changes lost, process or host crash | 1 s (AOF `everysec`) | usually none, at most what was not replicated |
| Changes lost, site or disk | 1 h (backup interval) | 1 h |
| Changes refused for | until restarted or restored | about 10 s |
| Queries | not affected: secondaries (D1) | not affected |

### D6 — secondaries sign, so they need the keys

`dnsd` signs at query time and its transfers carry no RRSIG. Pre-signed transfers would
give up compact denial (`CLAUDE-dnssec-denial.md`). So the keys are copied (Add 4).
Consequence: a secondary that does not sign with the same keys (a hosting service, or BIND
and Knot as set up by default) can serve only unsigned zones. State this in `README.md`.

---

## Fix 1: a write that failed is reported as failed (CSA-DATA-001, High)

**Defect.** `txn_set_and_bump` and `txn_del_and_bump` return 0 when nothing was stored
(`dns_server.c:3142`, `:3173`). `handle_update` skips the journal entry and carries on
(`:9829`–`:9974`), then answers NOERROR. The same in the SRP handler (`:9477`–`:9605`).
`eppd` ignores `vk_set` in 15 places (`eppd.c:2104` … `:4294`) and answers 1000;
`apid` in 3 (`apid.c:1108`, `:1170`, `:1335`) and answers 201 or 200.

An ACME client then waits for a challenge that was never published. A registrar has a
receipt for a domain that does not exist.

**Change.**

1. `handle_update`: collect all changes of a message and commit them in **one** `MULTI`; if it fails, answer SERVFAIL. RFC 2136 wants a change stored
   before the reply (§3.5) and a message applied whole (§3.7): a half-applied "delete,
   then add" is an outage.
2. SRP: the same; the lease option is sent only on success.
3. `eppd`: store the object, the published `zone:*` keys and the serial in one
   transaction; on failure answer 2400. Log only after it.
4. `apid`: 503, and no "Added" line in the log.
5. `certd`: a certificate that cannot be stored counts as a failed renewal: retry, do
   not record it as current.
6. Mark `vk_set`, `vk_del`, `sec_vk_set` and the transaction helpers
   `__attribute__((warn_unused_result))` in every daemon. Calls that may fail say so with
   a comment. This keeps the next one out.

**Do NOT** retry inside the daemon beyond what `vkc_call_to` does: `INCR` is not
idempotent, and the client retries.

**Acceptance** — `make check-write-failure`: a Valkey turned read-only (`REPLICAOF` to a
dead address), one refusing by ACL, and a stopped one; for UPDATE (add, delete, a mix),
SRP, `/update`, `/zone`, `/enum/provision`, EPP create, update and transfer. None reports
success, and afterwards the store is as before. A message with one bad change of three
changes nothing.

### Notes from the implementation

- **`vkc_batch_t`** (`dns_wire.h`) is shared by `dnsd`, `eppd` and `certd`: collect, look up
  what is pending, commit in one round trip. In `eppd` the handlers did not change:
  `vk_set` and `vk_del` collect, and the dispatcher commits before it answers.
- **Each replicated change keeps its own `INCR`**, all in the one transaction. An IXFR
  journal entry so still holds one change, and older secondaries understand it.
- **A read that failed counts too.** "No such object", "no such zone", "not bound to a
  certificate" and a prerequisite are not decided on it: 2400, 503, SERVFAIL. Failed
  logins during an outage no longer lock a registrar out.
- If the connection breaks after `EXEC` was sent, the change may have been stored; it is
  answered as failed. Repeating it is harmless.
- **Found on the way:** the DNS-01 challenge was stored where `dnsd` does not look
  (CSA-PROTO-008).

---

## Fix 2: an emptied store (CSA-KEY-002, High)

**Defect.** Since CSA-KEY-001, `dnsd` creates a key only when Valkey says that there is
none. An empty Valkey says exactly that. `name_types_present` likewise turns "nothing
here" into NXDOMAIN. `FLUSHALL` sends no keyspace events, so nothing else notices.

**Change.**

1. **`store:id`**: 128 random bits in hex, written once by `dnsd` with `SETNX`, together
   with `schema:version`. Owner: `dnsd`. Additive, so `schema:version` 1.3 / 2.3. It is
   replicated and backed up with the rest, so it survives failover and restore.
2. **A store without it that has data** is one from before this fix: `dnsd` adds the id.
   "Has data" = `schema:version` exists.
3. **Running:** `dnsd` remembers the id. `name_types_present` adds `GET store:id` to the
   pipeline that it sends anyway, so no answer costs another round trip. Missing or
   different → the store is *lost*: SERVFAIL with EDE 14 for every zone, no positive
   answers from the record cache or the stale table either (they would run out one by
   one), no transfers, no UPDATE, no key creation, no rollover step.
   `dns_store_lost 1` in `/metrics`, one log line at ERR. It ends when the id is back.
4. **Starting:** `DNS_STORE_ID` in the environment names the id to expect. If it is set
   and the store has another or none, exit 1 before anything is written. If it is not
   set and the store is empty, `dnsd` starts as today and logs
   `new store <id>: set DNS_STORE_ID to refuse any other`.
5. `certd` and `eppd` read `DNS_STORE_ID` too and exit likewise. Running, they check the
   id before they write: `certd` would otherwise register a new account, `eppd` accept
   registrations into an empty registry.
6. The remembered id is per process. **Do NOT** store it in a file: `dnsd` is chrooted,
   and a stale file would keep it from starting after a deliberate change of store.

**Guardrail:** an unreachable Valkey is not a lost store. Serve-stale goes on as today.

**Acceptance** — `make check-store-lost`: `FLUSHALL` under load → no answer ever is
NXDOMAIN or NODATA, `dnssec:*` is not written; the data restored → answers resume without
a restart, key tags unchanged. Start with `DNS_STORE_ID` on an empty store → exit 1,
store still empty. A store from before the fix gets an id and works. A Sentinel failover
does not trigger it.

**As implemented:**

- The shared part is `vkc_store_check()` in `libdnswire`. `apid` uses it too (503 for a
  change), and `eppd` asks before every command, not only before writes: an empty registry
  would call every object available.
- `FLUSHALL` sends no event, so `dnsd` also looks once a second. Until it has noticed, an
  answer from the record cache is still the right one, and a denial is checked in its own
  round trip.
- Ending: `store:id` is back → the record cache is emptied, and everything is read again
  as after a lost connection. **A restore must therefore write `store:id` last** (Add 2).
- If `store:id` cannot be written at the first start (a read-only replica), `dnsd` runs
  without the check and says so.
- Not covered: `resolverd` drops its policy if `policy:active` disappears, and the
  dashboard writes to whatever Valkey it finds. An UPDATE that is being processed at the
  very moment of the loss may still be stored.

---

## Fix 3: a secondary gets every record, whole (CSA-PROTO-007, High)

**Defect.** `xfr_rdata_to_store` (`dns_server.c:10833`) handles 8 of the types that
`dnsd` serves and returns -1 for the others, which are dropped without a log line. For
TXT it keeps the first string only. A dropped CAA lets any CA issue; a dropped DS makes a
signed delegation look unsigned; a dropped TLSA breaks DANE; a cut DKIM key fails mail.

**Change.**

1. Convert every `zone` type in `k_served_types` (`:7361`). The codecs for the TLV types
   are in `dns_wire.c`; add the wire → TLV direction next to each.
2. TXT: join all strings, as the primary splits them.
3. ZONEMD: decide during implementation. The digest covers DNSKEY and depends on what is
   transferred, so first check that the primary's value verifies on what a secondary
   receives. Until then a secondary with `zonemd` on goes on computing its own.
4. A type that still cannot be stored: transfer the rest, log type and count at WARNING,
   and show `dns_xfr_skipped_records{zone,type}` in `/metrics`. DNSSEC types are expected.
5. Buffers: `xfr_rec_t.val` and the grouping buffer (`char val[1024]`) must hold the
   largest value, or the transfer fails. **Never** cut a value short.
6. `xfr_store_loaded` lists the 8 types by hand: use the same table.
7. Secondaries hold incomplete zones now. Store `v2:<serial>` in `xfr:<zone>:serial`;
   the old form counts as loaded but not as current, so each zone is transferred in full
   once after the upgrade.

**Acceptance** — `make check-xfr-types`: loops over `k_served_types`, so a type added
later without a converter fails it. Each answer of the secondary equals the primary's,
over AXFR and IXFR; TXT of 255, 256 and 3700 bytes; a BIND primary as well.

**As implemented:**

- No wire → TLV converters. A value has a **raw form** for any type, `ttl|\#|<hex>|<hex>…`.
  After converting, the secondary reads its value back; if that is not exactly what was
  received, it stores the raw form. So several MX, TXT, SRV or CAA records at one name,
  TXT of several short strings and unknown SvcParams are kept as well.
- `stored_each()` is the one reader of values, for answers, transfers and ZONEMD.
  `zone_each_rr()` lists a zone for both AXFR and ZONEMD, which had drifted apart: the
  digest left out NS, DS and CSYNC, the transfer left out `srp:*`.
- The primary was at fault too: values were cut at 511 bytes, a PTR or SRP change was
  missing from an IXFR (it now falls back to AXFR), and a transfer during which Valkey
  failed looked complete (it is now broken off).
- ZONEMD is not copied: it covers the DNSKEYs, and the secondary may not have the same ones at
  that moment (Add 4).
- One record can have 4096 bytes of rdata, an RRset about 4 KB (8 KB of hex). An answer
  still has to fit in 4096 bytes, so a signed TXT ends at about 3800. An RRset that is too
  long is left out, logged and counted; the rest of the zone is transferred.
- `certd` reads the raw form of a CAA record.

---

## Add 1: Valkey configuration

Into `README.md`, with the reasons:

```
appendonly yes
appendfsync everysec
# RDB as well: AOF problems, faster restart
save 3600 1 300 100
# an evicted key is a lost record
maxmemory-policy noeviction
# or deny it to every user by ACL
rename-command FLUSHALL ""
rename-command FLUSHDB ""
```

- **Switching AOF on:** `CONFIG SET appendonly yes` on the running server, wait until
  `aof_rewrite_in_progress` is 0 and `aof_last_bgrewrite_status` is `ok`, then
  `CONFIG REWRITE`. Editing the file and restarting starts an empty server.
- **Never** run a replicated primary without persistence: if it restarts quickly it comes
  back empty as the primary, and its replicas empty themselves.
- Memory: the RDB fork needs room; `vm.overcommit_memory=1`.
- The links are not encrypted. Replication and Sentinel between hosts go through a VPN;
  sealing (ADR-006) protects the keys in it, not the rest.

`dnsd` reads `INFO persistence` and `CONFIG GET maxmemory-policy` at start and once an
hour. It warns if AOF is off, the last AOF write or RDB save failed, or keys can be
evicted. `/metrics`: `dns_store_durable 0|1`. The dashboard shows the same, with the age
of the last backup. A refusal by ACL is reported as "unknown", not as a fault.

**As implemented:** `INFO memory` has the policy, so `CONFIG` is not needed. `dnsd` asks
every 10 seconds, not hourly: a failed write should not wait. Eviction counts only if
`maxmemory` is set. The README takes `FLUSHALL` away by ACL, which can be done on a
running server. The age of the last backup comes with Add 2, which writes it. Not
detectable: AOF switched on without `CONFIG REWRITE` (the next start is empty).

---

## Add 2: `tools/dns-backup`

A shell script like `sync-policy.sh`; needs `valkey-cli` and, for `check` and `restore`,
`valkey-server`.

| Command | Does |
|---------|------|
| `take DIR` | `valkey-cli --rdb` through the filter into `DIR/<store id>-<UTC time>.rdb.<ext>`, mode 0600, written under a temporary name and renamed. Writes `backup:last` (epoch, size) |
| `check FILE` | Loads it into a private server on a Unix socket, then tests it (below). Never touches the live one |
| `restore FILE` | `check`, then prepares the data and copies it to the server in `DNS_VALKEY_*` |

**`check`** fails on: no `store:id`, an unknown schema major, no zone, a sealed value
that the key file cannot open, a `dnssec:*` value that is not a private key, a zone with
one half of a key pair, and a zone whose KSK matches no DS at the parent (a warning if
the parent cannot be asked). It prints zones, records, registry objects, serials and key
tags. A backup that has not passed `check` is not a backup: `take --check` runs both.

**`restore`**

1. Refuses if the target holds any key, or a daemon is connected (`CLIENT LIST`, names
   `simple-dns.sec1:*`). `--into-nonempty` does not exist.
2. Deletes `ixfr:*`, `stats:*`, `cache:*`, `zidx:*` and expired leases.
3. Moves every serial forward: the highest SOA serial among the zone's NOTIFY targets
   plus 1, or, if none can be asked, the restored one plus 100000. RFC 1982 arithmetic;
   refuse a step above 2^31-1.
4. Copies with `DUMP`/`RESTORE … ABSTTL`, `store:id` last, so that an interrupted restore
   is recognised as a lost store.
5. Prints what to do next: start `dnsd`, compare key tags with the parent, force a full
   transfer.

**When:** hourly by a systemd timer, plus after every key change: `dnsd` sets
`backup:wanted` when a rollover stores a key, and `take --if-wanted` in a one-minute
timer clears it. Keep 48 hourly, 30 daily.

**Guardrails.** The secrets key file never goes into the same place as the backups; the
tool refuses if it lies in `DIR`. Keep each old sealing key as long as the oldest
backup that needs it: say so in the README's rotation steps. `RESTORE` does not
accept data from a newer server version: record the version in the file name's
companion `.txt`, and say so on failure.

**Acceptance** — `make check-backup`: take under write load, check, damage a byte, wrong
key file, restore into an empty server; the zone answers with the same key tags, a
secondary that was ahead gets the next change; a restore stopped half-way is refused by
`dnsd`.

**As implemented**, where it differs:

- Python 3 without modules, not shell: a `DUMP` is binary. The key checks are in C, in a
  new `dns-secret check` (algorithm, key tag, DS digest of each key), so that no private
  key passes through the script.
- `take` checks by default, before the encryption: the server does not need the key that
  opens its backups. The plain copy is in `/dev/shm`. A backup with a problem is kept, but
  the exit status is 1, `backup:last` stays, and nothing old is deleted.
- `restore` does not mind connected daemons: a `dnsd` that lost its store writes nothing
  and should not be restarted. An empty target is what matters. It sets `store:restoring`
  first and removes it together with writing `store:id`; `dnsd` does not start while it is
  there, with or without `DNS_STORE_ID`, and a second `restore` starts over.
- The step of 100000 is also used if only some of the secondaries answer.
- The serials of a secondary's store are left alone.
- An answer with the AA bit is not taken for the parent's DS: `dnsd` answers DS for its own
  zones from the same keys.

---

## Add 3: a zone serial never goes back

A failover can lose the last writes, and an operator can restore while `dnsd` runs. The
store then has a lower serial than `dnsd` handed out, and will hand out the same numbers
again for other content: a secondary at 107 sees 107 and keeps the old data.

- On the primary, when the counter that `dnsd` reads (`zone_serial_load`,
  `serial_key_apply`, a transaction's `INCR` reply) is behind the one in memory by
  `serial_lt`: set the counter to memory + 1 with a compare-and-set, delete
  `ixfr:<zone>:journal`, send NOTIFY, log at WARNING.
- Never on a secondary: its serial is the master's.
- An operator who wants a lower serial stops `dnsd` first. The dashboard says so.

**Acceptance** — in `check-zone-serial`: the counter set back while running; a secondary
that had the higher serial ends with the new content.

**As implemented:**

- `serial_take()` is the one place that accepts a serial from Valkey. A value is "gone
  back" if it is lower than the serial that was in memory *before* the command; compared
  with the one after it, a change made by another thread meanwhile would look the same.
- `serial_repair()` runs once a second. It uses `INCRBY` by the difference, in one
  transaction with the `DEL` of the journal, not a compare-and-set: a change made by
  another daemon at that moment still counts. Until then the old serial is served, no
  IXFR is sent and nothing is journaled.
- A serial that is more than 2^31 ahead counts as gone back too (RFC 1982): secondaries
  would refuse it.
- `dnsd` knows this only while it runs. After a restore with `dnsd` stopped, the serial is
  moved by the restore tool (Add 2, step 3).

---

## Add 4: DNSSEC keys reach the secondaries

`tools/sync-dnssec PEER…`, modelled on `sync-policy.sh`: copies `dnssec:*` (current,
`_next`, rollover state) from the primary to each peer in one transaction per zone, then
asks the peer's `dnsd` for its DNSKEY tags and compares.

- Sealed values are copied as they are; both sides need the same `dnssec` key (ADR-006).
  If the source is not sealed, refuse a peer that is not on loopback unless `--plain`.
- A rollover must not outrun the copy. The primary may sign with a new ZSK, or drop an old
  key, only when all peers publish the new set. `dnsd` holds the next phase until each
  NOTIFY target answers with the expected DNSKEY RRset; `config:zone:<z>:roll_wait_peers`
  (default 1 when there are NOTIFY targets) turns it off. A held rollover is logged and
  shown in `/metrics`.
- Run by a path unit or a one-minute timer. A push from `dnsd` itself was rejected: it
  would need credentials for every peer in the process that faces the network.

**Acceptance** — `make check-key-sync`: a ZSK and a KSK rollover with two servers and
short timers; a validator that alternates between them never sees a bogus answer; with one
peer unreachable the rollover waits.

**As implemented**, where it differs:

- `dns-secret copy SECONDARY…`, not a tool of its own: the code that opens a sealed key and
  knows its public side is there. It refuses a target that is not a secondary, a source
  without `store:id`, and an incomplete or damaged set of keys.
- A look at the DNSKEY RRset is not enough: it is the same in the publish and the commit
  phase. `dnsd` also compares the key tags that sign the SOA. The question goes over TCP
  (`dns_served_keys()` in `libdnswire`, used by both).
- The hold time counts from when all of them had the keys, not from the start of the phase.
  That is kept in memory: a restart makes a phase longer, never shorter.
- A secondary with the keys went on with the rollover by itself, since the engine ran on it
  too. It no longer does.
- Without keys a secondary answers unsigned (it never makes its own).

---

## Add 5: Sentinel support

**Configuration.** `DNS_VALKEY_SENTINELS=host:port,host:port,host:port` and
`DNS_VALKEY_PRIMARY` (default `dns`). Not set: everything as today. If set, `DNS_VALKEY_HOST`
and `_PORT` are ignored. `DNS_VALKEY_SENTINEL_PASSWORD` if Sentinel has one.

**In `vkc_connect_once`:**

1. Ask the Sentinels in order, `SENTINEL GET-MASTER-ADDR-BY-NAME`, 300 ms each; put the
   one that answered first for next time (shared by the process, under a mutex).
2. Connect, `AUTH`, then `ROLE`. Not `master` → close, treat as a failed connect. The
   back-off (1 s) applies to the whole sequence.
   No Sentinel answers → use the last address that passed this check, and check it again.
   None yet (just started) → a failed connect. Log the change to and from this state once.
3. A reply that starts with `READONLY` or `NOREPLICAS`, to any command, drops the
   connection: the next call resolves again. In `vkc_parse`, so that no caller has to know.
   `NOREPLICAS` is what a cut-off primary answers to a write; its `ROLE` is still `master`.
   The write itself is reported as failed (Fix 1).
4. Addresses only, no names, from Sentinel: a chroot may have no resolver.
5. While a reply from the primary does not come, ask the Sentinels after each second of
   silence, in `vkc_fill`. Another server named → drop the connection. Else a command sent to
   a hung primary, or its `AUTH`, waits the full 4 s, and after a failover that takes longer
   than that the next one waits another 4 s: changes came back after 8 s instead of 6.

Existing behaviour then does the rest: a failed write is reported (Fix 1), queries are
served from the stale table, and each subscriber runs its full catch-up on reconnect, so
nothing published in between is missed. `notify-keyspace-events` is set by each subscriber
on the server that it reaches, so a promoted replica gets it too.

- **Writes that must not be lost.** After storing a key pair, a rollover state or an EPP
  object, send `WAIT 1 1000` on the same connection. Always with Sentinel, never without;
  no setting. No acknowledgement: a rollover does not go on; EPP answers 2400 and says in
  the log that the object may exist (`WAIT` does not undo the write). An acknowledged
  write survives the loss of the primary. It can still be lost if the replica that has it
  fails at the same time.
- **Split brain.** `min-replicas-to-write 1` and `min-replicas-max-lag 10` on all three: a
  cut-off primary stops taking writes after about 10 s. Those it took before that are lost
  when it rejoins. Also limits what the last known primary can do when no Sentinel
  answers. Both replicas down: no writes at all; say so in `RUNBOOK.md`. Extend the check
  of the Valkey settings (Add 1): with Sentinel, warn if either is not set.
- **Password.** All three servers need the same one, as `requirepass` and `primaryauth`:
  each can become the primary.
- `simple_dns.c`: not supported (D2); say so in `README.md`.
- `RUNBOOK.md`: planned failover, and restore with Sentinel. Replicas do not replace the
  backup: they copy a deletion too.
- Python: the same logic once, in a module used by the dashboard, `asnfeedd` and
  `policy-bind`. Shell tools get the address from `tools/vk-primary`.
- Containers with mapped ports need `sentinel announce-ip` and `announce-port`.

**Acceptance** — `make check-sentinel`: three Sentinels, a primary and two replicas,
every C daemon except `simple_dns` under light load. Kill the primary; bring it back;
`SENTINEL FAILOVER`. No name
that was asked before gets SERVFAIL or a denial; every UPDATE answered NOERROR is in the
store at the end, except those within the replication gap, which are counted and printed;
writes work again within `down-after` + 5 s; all daemons are on the new primary, also
after the old one has returned; no daemon restarted. No critical write that was reported
as done is missing.

Then, each on its own: all Sentinels stopped → reads and writes go on, also after a
dropped connection; one replica stopped → everything works; both stopped → writes are
refused and reported, queries are answered; without the Sentinel settings → no `ROLE`, no
`WAIT`, nothing changes.

**As implemented** — where it differs from the above, and what the tests showed:

- **A planned `SENTINEL FAILOVER` loses acknowledged writes.** The old primary stays a
  primary for about 10 s, and the replica that is not promoted yet still confirms its
  writes. So the runbook first stops writes (`CLIENT PAUSE 15000 WRITE`).
- **One connection that notices moves all of them.** A primary that hangs, or whose host
  is gone, costs each connection its 4 s timeout, one after the other. Now the first one
  that finds another primary makes the others reconnect (`vkc_primary_changed`), the
  subscribers too (`vkc_wait_event`). All connections have TCP keepalive.
- `vkc_confirm` sends a `PUBLISH` before the `WAIT`: `WAIT` alone covers only what the same
  connection wrote. ACL users need `+role +wait +publish` and the channel `store:confirm`.
- A rollover asks for the confirmation *before* each step, so that a step never builds on
  one that a failover can undo. A new key pair is not used before it is confirmed.
- After `READONLY` or `NOREPLICAS` a connection is dropped at most once a second.
- `certd` connects only when it has something to do, so it moves then.
- A list in `DNS_VALKEY_SENTINELS` that cannot be read: no connection at all, not the fixed
  address, which could be a replica.
- Restore needs no stop of the Sentinels: `dns-backup restore` writes to the primary.
- `dns-secret copy` and `sync-policy.sh` reach the *other* servers directly, as before.

---

## Add 6: runbook and drill

A section in `README.md`, one screen for each case: what you see, what to do, how to know
that it worked.

| Case | In short |
|------|----------|
| Valkey down | Queries go on. Start it again. **Do not restart `dnsd`** |
| Valkey came back empty (`dns_store_lost 1`) | **Do not restart `dnsd`**, stop `certd` and `eppd`; look for the AOF or RDB on disk before anything else; else `dns-backup restore` |
| Host lost | New host, `DNS_STORE_ID` and key files from the offline copy, `restore`; secondaries answer meanwhile, for `soa_expire` at most |
| KSK lost, no backup | Remove the DS at the parent, wait for its TTL, start with new keys, publish the new DS. In this order |
| Key file lost | As above for `dnssec`; reissue certificates, new TSIG and DDNS secrets |
| Bad change replicated everywhere | `restore` to a scratch server, copy the zone back by key |
| Planned maintenance | `SENTINEL FAILOVER dns`, check, then stop the old one |

`soa_expire` of 604800 (7 days) is how long the secondaries can cover for the primary. It
is the real deadline of a restore.

`make check-dr` runs the drill in CI: primary and secondary, backup, primary's Valkey
destroyed, restore, a change, and a validating client that asks both servers all along.
Nothing it gets may be bogus, or deny a name that exists. In production: every quarter,
with the newest real backup, through `check` at least.

**As implemented:** a file of its own, `RUNBOOK.md`, to print or keep elsewhere. The drill
takes the marked command blocks out of it and runs them, so the two cannot drift apart.
Added: a secondary becomes the primary; keys back from a secondary. Not played through:
new keys and DS at the parent (6 b), a lost key file (7), and Sentinel maintenance, which
comes with Add 5.

Found on the way: `dnsd` made a new key at once when one was deleted from Valkey under it,
although it still had the old one in memory. It now keeps that one and logs an error.

---

## Not part of this

- Encrypted Valkey connections: `CLAUDE-valkey-tls.md`, done 2026-12-31.
- Several primaries for one zone. One writer per zone stays.
- Registry data escrow (RFC 8909, RFC 9022): a duty towards others, not a backup.
- Starting `dnsd` without Valkey from a local copy (ADR-008, option D). With D1 another
  server answers meanwhile.

## Sources

Valkey documentation: [Sentinel](https://valkey.io/topics/sentinel),
[replication](https://valkey.io/topics/replication/),
[persistence](https://valkey.io/topics/persistence/). The table "What happens today" was
measured; repeat it on the Valkey release in use before relying on the timings.
