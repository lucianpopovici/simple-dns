# Key custody: secrets encrypted at rest (ADR-006)

Implementation spec for `CLAUDE-architecture.md` ADR-006, option B: private keys
and shared secrets are encrypted in Valkey with keys kept outside it. Anchors are
against `main` @ `55f93e2` (2026-12-28), before Fixes 1 and 2. **Status: done 2026-12-29,
Add 6 on 2026-12-31 (`CLAUDE-ksk-hsm.md`); D1, D3, D4 and D6 decided by the owner 2026-12-28. D2 and D5 are the spec's own defaults.**

| Item | Feature | Component | Status |
|-----:|---------|-----------|--------|
| Fix 1 | A key that cannot be read is never replaced (CSA-KEY-001) | dnsd, certd | **Done** 2026-12-28 (`make check-dnssec-key-safety`) |
| Fix 2 | Key reload must not free keys in use (CSA-CONC-003) | dnsd | **Done** 2026-12-28 (`make check-dnssec-reload-race`) |
| Add 1 | Sealed-value format, key file, `secret.{c,h}` | libsecret (new) | **Done** 2026-12-28 (`make check-secret`, `fuzz-secret`); read by every daemon since Add 2 |
| Add 2 | Every reader opens sealed values | all daemons | **Done** 2026-12-28 (`make check-secret-live`) |
| Add 3 | Every writer seals; schema 2.x switches it on | dnsd, certd, apid, libdnswire | **Done** 2026-12-29 (`make check-secret-write`); off until `dns-secret enable` |
| Add 4 | `tools/dns-secret` | tools, libdnswire | **Done** 2026-12-29 (`make check-dns-secret`) |
| Add 5 | Dashboard | dashboard | **Done** 2026-12-29 (`make check-dashboard-secrets`) |
| Add 6 | KSK in an HSM | dnsd, tools | **Done** 2026-12-31, in `CLAUDE-ksk-hsm.md` |

Order: Fix 1, Fix 2, then Adds 1–5. **Fixes 1 and 2 were live bugs in the shipped
daemon; release them on their own, first.** Sealing without them can destroy the KSK
(Fix 1) and crash `dnsd` (Fix 2: sealing one zone causes up to eight key reloads).

---

## Read this first: what sealing does and does not protect

**Protects against reading:** an RDB/AOF file, a backup, a replica, `MONITOR`, or
a Valkey login that can only read. None of them yields a usable key.

**Does not protect against:**

1. **Anyone who can write to Valkey.** They need no key: `dnsd` signs whatever
   `zone:*` says. Limit writes with Valkey ACLs; that is separate work.
2. **A compromised daemon.** It holds its own keys in memory. D1 limits which.
3. **Replay.** An old sealed value put back under its own name opens. Sealing
   binds a value to its name, not to a point in time.
4. **What has already leaked.** Existing dumps and backups hold the plaintext
   keys. Sealing them now does not help, so the rollout ends with new keys.

**New risk:** losing the key file loses every sealed value, including the KSK,
which means a DS change at the parent. Back the file up, and never next to a
Valkey backup.

---

## Decisions (2026-12-28)

### D1 — one key per class, not one master key (decided)

`doqd`, `doh3d` and `apid` face the network and need the TLS key. With one master
key, a compromise of any of them would also open the KSK. Each daemon's file holds
only its own classes:

| Class | Valkey keys | Held by |
|-------|-------------|---------|
| `dnssec` | `dnssec:[<zone>:]{zsk,ksk}[_ed25519][_next]` | dnsd |
| `tls` | `cert:current`, `config:tls_key_pem`, `config:eppd_tls_key_pem`, `config:xfr_client_key_pem` | dnsd, certd, apid, doqd, doh3d, eppd, mdnsd, dashboard |
| `acme` | `acme:account_key`, `acme:star_key_pem`, `config:acme_client_key_pem`, `config:est_client_key_pem` | certd |
| `auth` | `config:tsig_secret_b64`, `config:ddns_secret`, `config:cookie_secret`, `config:lb_radius_secret`, `config:lb_probe_secret:<name>` | dnsd, apid, dashboard |
| `token` | `config:policy_token_key` | dnsd, resolverd, apid, doh3d |

Not sealed: `config:eppd_registrar_pw:*` and the dashboard password (already
hashed), and EPP authInfo inside `epp:*` (own TLV format; separate work if wanted).

### D2 — the key comes from a file (spec default)

`DNS_SECRETS_FILE` names it, for every daemon. This works with systemd
`LoadCredential=`, a mounted secret, or a file written by a KMS agent.

Rejected: the key in an environment variable (visible in `/proc/<pid>/environ` and
inherited by children), and a KMS client in every daemon (network code and a new
dependency at boot).

### D3 — a zone whose keys cannot be read stops `dnsd` at startup, by default (decided)

With a DS at the parent, serving unsigned is not a softer failure: validators
return SERVFAIL for the zone. Exiting lets other name servers answer. The owner
asked for a parameter, because one bad key otherwise stops every zone:

| `config:dnssec_key_error` | At startup, if a zone's keys cannot be read |
|---------------------------|---------------------------------------------|
| `exit` (default) | log the key and exit 1 |
| `servfail` | start; that zone alone answers SERVFAIL, the others are served normally |

- `config:zone:<z>:dnssec_key_error` overrides it for one zone (same lookup
  order as `zone_str_cfg`, `dns_server.c:4315`, but read with `vk_get3`). Env `DNS_DNSSEC_KEY_ERROR` overrides both. `dnsd` exits if
  any affected zone resolves to `exit`.
- An unknown value, or a setting that cannot be read, means `exit`, and is logged.
- There is no "serve unsigned" value. SERVFAIL makes a resolver try another name
  server; an unsigned answer looks like an attack to a validator.
- A zone in this state refuses AXFR and IXFR and sends no NOTIFY, so secondaries
  keep their last good copy. It is retried on every rollover tick and `dnssec:*`
  event, and recovers without a restart. `/metrics` shows
  `dnssec_key_error{zone="…"} 1`.

While running, the setting does not apply: `dnsd` always keeps the keys already in
memory and logs an error.

Exceptions: a catalog member added at runtime is always treated as `servfail`, and a
secondary with **no** keys keeps today's behaviour (`dns_server.c:4014`).

### D4 — the dashboard holds `tls` and `auth`, never `dnssec` (decided)

It writes those values today (`dashboard/app.py:255-263`, `:2241`), so it must be
able to seal them. It calls `tools/dns-secret`, as it already does `policy-test`,
so no second implementation and no Python crypto dependency.

### D5 — sealing is switched on by the schema version (spec default)

`dns-secret enable` moves `schema:version` from 1.x to 2.x. Daemons built before
this spec then refuse to start, which is the point: they would read a sealed KSK
as damaged and overwrite it. Nothing changes until the operator runs it.

### D6 — HSM later (decided)

ADR-006 targets the KSK in an HSM. Every DNSKEY answer is signed by the KSK at
query time (`dns_server.c:7618`), and rollover generates KSKs itself (`:4477`), so
that needs signature caching and a manual rollover path. See Add 6.

---

## Fix 1: never replace a key that cannot be read (CSA-KEY-001, High)

**Defect.** `dnssec_init_key` (`dns_server.c:3999`) generates a key and stores it
whenever `*out` is still NULL (`:4025`). `vk_get` returns 0 for "no such key",
"Valkey refused" and "Valkey unreachable" alike (`:2104`), and a PEM that does not
parse also leaves NULL. So any of these replaces the zone's KSK, logged only as
`Generating …`. Validators then reject the zone until the parent has a new DS.

Reproduced on `55f93e2`:

| Stored KSK | Result |
|------------|--------|
| Unparseable, at startup | Overwritten; key tag 59524 → 65531 |
| Unparseable, written while running | Overwritten within 2 s |
| Intact, `GET` refused by a Valkey ACL | Overwritten |

By reading, not reproduced:

- `rollover_finish` (`:4403`) and `ksk_rollover_finish` (`:4558`) delete `*_next`
  and the phase even when the incoming key could not be read (`have1`/`have2` = 0).
  In the KSK case the parent has already dropped the old DS.
- `zone_rollover_load` (`:4114`) abandons the phase in memory on a failed read.
- `acme_account_key_ensure` in certd (`certd.c:639`) has the same flaw: it makes a
  new ACME account key.

**What to build**

1. `vk_get3(key, out, olen)` → 1 found, 0 no such key, -1 cannot tell. A reply of
   type 4 (nil) is the only 0. `get_setting` in `policy_live.c:111` already works
   this way. `vk_get` stays as it is for other callers.
2. `dnssec_init_key` returns a status:

```
r = vk_get3(vk_key)
if r == 0 and legacy_key:  r = vk_get3(legacy_key); adopt = (r == 1)
if r < 0:                  return KEY_UNKNOWN        # do not generate
if r == 1:
    parse; on failure:     log ERR with the Valkey key name; return KEY_BAD
    check the algorithm matches `alg`; else KEY_BAD
    if adopt: SET vk_key value NX
    return KEY_OK
# r == 0: truly absent
if g_zone_secondary:       return KEY_ABSENT         # unchanged
generate; SET vk_key pem NX
    nil reply (another instance won): read it back and use that one
    error:                 discard the new key; return KEY_UNKNOWN
```

3. Startup: `KEY_UNKNOWN` or `KEY_BAD` for any zone → log which key, then follow
   `config:dnssec_key_error` (D3). Retry `KEY_UNKNOWN` for up to 30 s first, like
   the connection loop at `:13250`.
4. Reload: anything but `KEY_OK` → keep the whole previous set (needs Fix 2).
5. Finish functions: unless **both** incoming keys were read and parsed, change
   nothing, log an error, try again on the next tick.
6. certd: the same three-way read. Only a nil reply creates an account key.

**Guardrail (do NOT)**

- Do not treat an empty or short value as absent: `strlen(pem) <= 10` is
  `KEY_BAD`. An operator who wants a new key deletes the old one.
- With `servfail`, do not answer any query for the zone from its records, signed
  or not, and do not fall through to forwarding.
- Do not make `vk_get` itself three-way: hundreds of callers test it as a boolean.
- Do not log the value, or any part of it.

**Acceptance** — `make check-dnssec-key-safety`

- Each table row above: the stored value is unchanged byte for byte. At startup
  `dnsd` exits non-zero; while running it keeps answering with the original tag.
- `dnssec_key_error=servfail`, two zones, one with a damaged KSK: that zone answers
  SERVFAIL over UDP and TCP and refuses AXFR; the other validates. Restoring the
  key recovers it without a restart. The per-zone and environment overrides work,
  and an unknown value exits.
- Key deleted while running: a new one is generated (behaviour kept).
- Two `dnsd` started together on an empty Valkey end with the same key tags.
- Rollover finish with an unreadable `ksk_next`: nothing deleted, completes once
  the key is readable again.

---

## Fix 2: reload must not free keys in use (CSA-CONC-003, High)

**Defect.** Query threads copy raw `EVP_PKEY` pointers out of the zone without a
reference (`dns_server.c:7452-7468`; also `:6157-6167`, where the lock is dropped
before signing, `:10062` and `:11475`). `zone_dnssec_reload` (`:4233`) frees those
keys at once, and `zone_rollover_load` does the same for the `_next` set
(`:4167`, `:4226`). Every `dnssec:*` event triggers a reload (`:3487`), including
those from `dnsd`'s own rollover writes.

The production build crashed in 6 of 6 runs with 8 clients asking for DNSKEY and
CDS: within 7 rewrites of an unchanged key, and on the **first ordinary ZSK
rollover** in 3 of 3 runs (`zsk_rollover_request`, 1 s holds). ASan reports it in
`ec_pub_xy` (`:3628`).

The reload also sets all four pointers to NULL while it reads Valkey, so a query
in that window gets an unsigned answer.

**What to build**

1. `zone_keys_t`: the eight keys, their tags, both phases and their times, and an
   atomic reference count. Immutable once published.
2. `zone_entry_t` holds one `zone_keys_t *keys` in place of the fields at
   `:470-500`. Access only through `zone_keys_get(z)` (takes a reference under
   `g_zsk_mutex`) and `zone_keys_put(k)` (frees at zero).
3. One reference per request, held in a thread-local next to `t_zone` and released
   where `t_zone` is reset. AXFR, IXFR and ZONEMD take their own. All signing in
   one answer then uses one set, even across a rollover step.
4. Reload builds a complete new set from Valkey, then swaps the pointer. If any key
   fails (Fix 1), drop the new set and keep the old.
5. If the new set equals the current one (`EVP_PKEY_eq`, phases, times), do not
   swap or log.

**Guardrail (do NOT)**

- Do not hold `g_zsk_mutex` while signing: it serialises every UDP worker.
- Do not delay the free with a timer. A slow AXFR outlives any timer.
- Do not copy keys per query.

**Acceptance** — `make check-dnssec-reload-race` (ASan and TSan builds, in CI)

- 8 clients asking for DNSKEY, CDS and signed A for 30 s while one key is rewritten
  every 100 ms: no crash, no sanitizer report, no unsigned answer to a DO query.
- The same load across a complete ZSK rollover and a complete KSK rollover: every
  answer validates against the DNSKEY RRset served at that time.
- `check-reload-tsan` also drives key reloads. UDP throughput within 2 % of `main`.

### Notes from the implementation (Fixes 1 and 2)

- `t_keys` is never NULL: without a zone or keys it points at an empty set, so
  request code needs no extra checks.
- `dns_process` releases the set when the reply is built, so an idle worker does not
  keep a retired key in memory.
- One load at a time (`load_mutex` in `zone_dnssec_reload`): the keyspace and
  rollover threads could otherwise publish an older read over a newer one.
- A failed reload sets `keys_stale`; the next rollover tick retries before it steps
  any rollover. All keys are also re-read after a Valkey reconnect, since changes
  made meanwhile send no event.
- A stored key must be of the expected algorithm and curve, and an encrypted PEM is
  an error instead of a passphrase prompt on the terminal.
- SERVFAIL for a zone without keys carries EDE 14 (Not Ready).
- Found on the way: a config reload wrote the global NSEC3 settings into each zone and
  then the zone's own, so a query in between could use the wrong ones (rest of
  CSA-CONC-002). `zone_apply_config` now writes final values, and only changes.
- TSan writes its report after the privilege drop: its log directory must be writable
  by `nobody`, or the report is lost and the process only exits with status 66.
- Found on the way: `certd` ran its schema check before reading `DNS_VALKEY_*`, so
  with Valkey elsewhere it asked the default address first and its first renewal
  check found no configuration (the next is a day later). Fixed.

---

## Add 1: format, key file, `secret.{c,h}`

### Sealed value

```
enc:v1:<kid>:<base64( nonce[12] || ciphertext || tag[16] )>
```

- AES-256-GCM, random nonce from `RAND_bytes`, standard base64 with padding.
- Associated data: `enc:v1:<kid>:<valkey key>`. A value moved to another zone,
  or from `zsk_next` to `zsk`, does not open.
- `<kid>`: 1–32 characters of `[A-Za-z0-9._-]`.
- Text, because every Valkey helper handles C strings. A plaintext secret that
  itself starts with `enc:` is refused; `dns-secret status` reports one before
  `enable`. Only a hand-typed DDNS secret could.
- The 64 KB reply limit (`VKC_BUF`, `dns_wire.h`) leaves about 49,000 bytes of
  plaintext. Refuse anything longer. Only a very long `cert:current` chain could
  reach that.

**Test vector** (produced by a C prototype on OpenSSL 3.0 and by Python
`cryptography`, byte-identical):

```
key        000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
kid        k1
name       dnssec:ex.test:zsk
nonce      242424242424242424242424
plaintext  hello
sealed     enc:v1:k1:JCQkJCQkJCQkJCQkbpTVo4iGX8dQdBxhjaU7KOZF1Pgk
```

### Key file

```
# class  kid    key (64 lowercase hex)
dnssec   2027a  <hex>
dnssec   2026b  <hex>
tls      2026a  <hex>
require  dnssec
```

- The first key of a class seals; every key of the class opens. That is rotation.
- `require <class>` refuses plaintext for that class, on reading and on writing.
  It lives here, not in Valkey, where whoever plants a plaintext key could also
  switch the check off.
- Must be a regular file, mode 0400 or 0600, owned by root or the daemon's user.
  Any malformed line rejects the whole file.
- The checks are on the opened file, so a symlink to a good file is accepted:
  Kubernetes mounts secrets as symlinks. Set `defaultMode: 0400` there; the default
  0644 is refused.
- Mode 0440 is accepted on root's files only: a systemd credential for a `User=`
  service shows it because of its ACL.
- The same key on two lines is refused, since it would undo D1. So is `require` for
  a class without a key.
- Read once, **before** `sandbox_apply` (`dns_server.c:13509`): a chroot may hide
  it. A new key therefore needs a restart.
- `DNS_SECRETS_FILE` set but unusable: exit 1. Unset: no keys, plaintext only.

### API

```c
sec_class_t sec_class_of(const char *vk_key);         /* SEC_NONE: not a secret */
int sec_load_file(const char *path, char *err, size_t errsz);
int sec_load_env(char *err, size_t errsz);           /* DNS_SECRETS_FILE; 0 = unset */
int sec_can_seal(const char *vk_key);
int sec_required(const char *vk_key);
int sec_seal(const char *vk_key, const char *plain, char *out, size_t outsz);
int sec_open(const char *vk_key, const char *stored, char *out, size_t outsz);
/* SEC_OK 1, SEC_PLAIN 2; negative: FORMAT, NOKEY, AUTH, SPACE, PLAIN_REFUSED, CRYPTO */
```

`sec_class_of` is the only list of secrets in C. No Valkey access in this file.

**Guardrail (do NOT)**

- Do not decode with `b64std_dec` or `hex_dec` (`dns_wire.c:110`, `:122`): both
  accept invalid input. `EVP_DecodeBlock` alone is not enough either: it skips
  white space and ignores stray bits before the padding. Encode the result again
  and compare.
- Do not return any output unless the tag verified; clear the buffer.
- Do not fall back to treating a value that starts with `enc:` as plaintext.

**Acceptance** — `make check-secret`, `make fuzz-secret`

- The test vector, both ways. Every one-character change and every truncation is
  refused. Moving a value to another name is refused.
- Two keys in a class: the old kid opens, the new one seals.
- File mode 0644, a symlink to such a file, duplicate kid, short or long key:
  refused.
- `sec_open` fuzzed under ASan/UBSan, 60 s in CI, with a seed corpus.

---

## Add 2: readers

One shared reader, `sec_vk_get` in `secret_vk.{c,h}`, with a thin wrapper in each
daemon. Results: 1 found, 0 absent, -1 Valkey cannot be asked (may pass), -2 there
but cannot be opened (will not pass, so `dnsd` does not wait 30 s for it at startup).
It logs the Valkey key, the kid and the reason, once per change of state.

| Daemon | Sites | If it cannot be opened |
|--------|-------|------------------------|
| dnsd | `:3999`, `:4087`, finish functions | Fix 1, D3 |
| dnsd | `config:tsig_secret_b64` `:2641` | `g_tsig_secret_invalid = 1` (refuses UPDATE and transfers, as today) |
| dnsd | `config:cookie_secret` `:2669` | keep the current secret; at startup a random one |
| dnsd | `config:xfr_client_key_pem` `:2439`, `config:tls_key_pem` `:2699`, `cert:current` `:3109` | keep the previous value |
| dnsd | `config:ddns_secret` `:2388` | the global is loaded but never used: delete it |
| certd | `:318`, `:643`, `:1573`, `:1970`, `:1977` | no issuance; never a new account key |
| apid | `:420`, `:431`, `:850` | keep the certificate; `ddns_secret` → 403 |
| eppd | `:204`, `:211` | keep the previous certificate |
| mdnsd | `:1319` | keep the previous context |
| doqd, doh3d | `doqd.c:170`, `:176`; `doh3d.c:145`, `:149` | keep the previous certificate |
| all with policy | `policy_live.c:261` | tokens ignored, as today |

- `cert_current_reload` (`:3106`) must compare the **opened** text with
  `g_cert_last`. Comparing sealed text would republish TLSA and bump the serial on
  every re-seal.
- Buffers holding a private key are cleared with `OPENSSL_cleanse`. That is missing
  in `dnssec_init_key`, `dnssec_load_existing` and the four rollover functions.
- `mdnsd` reads `cert:current` into 24 KB (`mdnsd.c:1318`). Sealed text is a third
  longer: read into `VKC_BUF`, open into the existing buffer.

**Guardrail (do NOT)**

- Never pass sealed text on as the secret. As a DDNS secret it would become a
  password that anyone who can read Valkey knows.
- Do not hide opening inside `vk_get`: callers must see the difference between
  absent and unreadable.

**Acceptance** — `make check-secret-live`: every row, with a sealed value that
opens, one with an unknown kid, and one altered. No secret or sealed value in any
log at debug level.

### Notes from the implementation

- `sec_startup` comes first in every `main()`: a `DNS_SECRETS_FILE` that cannot be
  used stops the daemon.
- A sealed key that changes its name (rollover finish, legacy adoption) is sealed
  again for the new one: `secret_to_store` in `dns_server.c`. Add 3 item 4 is
  therefore done for values that are already sealed.
- `cert:current` that cannot be read is no reason to fall back to `config:tls_*`:
  that pair may be long out of date.
- Found on the way, all fixed:
  - A config reload while Valkey refused reads switched TSIG off, and transfers were
    then open to any address in `axfr_allow` (CSA-AUTH-008). `dnsd` now keeps the
    secret it has.
  - `certd` took an unreadable `cert:current` for no certificate and ordered one.
  - `mdnsd` and `doqd` did not ignore SIGPIPE: a client that hung up on the Push
    port ended `mdnsd` (CSA-DOS-010).

---

## Add 3: writers and the schema switch

1. `SCHEMA_VERSION` keeps its minor. Major 2 means "major 1, and secrets may be
   sealed". `schema_version_check` (`dns_wire.c:2893`) accepts majors 1 and 2 and
   compares minors as before; 3.x and up stays `SCHEMA_MAJOR_DIFF`. `schema_gate`
   (`dns_server.c:13196`) still seeds 1.x, and when raising an older minor keeps
   the stored major. Update `tests/test_name_from_wire.c:191`.
2. `vk_set_secret(key, plain)`: with schema 2.x and a key for the class, seal.
   With 1.x, write plaintext as today. If the class is `require`d and cannot be
   sealed, fail: never write it in plaintext.
3. Writers: `dnssec_init_key`, `rollover_start` (`:4326`), `ksk_rollover_start`
   (`:4477`), certd `:335`, `:668`, `:1479`.
4. **Promotion.** `rollover_finish` and `ksk_rollover_finish` copy the stored
   `_next` value to the current name. A sealed value would not open there. Open it,
   seal it under the new name, and only then queue the transaction.
5. Legacy adoption: seal under the per-zone name.
6. `vkc_connect_once` (`dns_wire.c:2713`) sends `CLIENT SETNAME simple-dns.sec1`
   and ignores an error. Add 4 uses it to find old daemons.

**Guardrail (do NOT)**

- Do not seal inside `vkc_txn_queue`: a sealing failure must stop the transaction
  before `MULTI`.
- Do not let `dnsd` seal existing values by itself at startup. That belongs to the
  operator, after every daemon has been upgraded.

**Acceptance**

- Schema 1.x with a key file present: Valkey contents exactly as before.
- Schema 2.x: full ZSK and KSK rollovers with no `BEGIN` in any `dnssec:*` value
  at any step, and answers that validate throughout (`check-dnssec-validate`).
- A daemon built from `55f93e2` refuses to start on schema 2.x.

### Notes from the implementation

- `vk_set_secret` is `sec_vk_set` in `secret_vk.c`; writers that need NX or a
  transaction call `sec_vk_prepare` first and store its result. Both read
  `schema:version` for each write: secrets are written rarely, and `enable` then takes
  effect without a restart. If it cannot be read, nothing is stored.
- **`apid` is a writer too**, which items 1–6 missed: `POST /config` accepts any
  `config:` key. It now seals secrets, and answers 409 if one may not be stored (503
  if Valkey does not take it).
- On 2.x without a key for the class, the value is stored in plaintext with a warning.
  Only `require` forbids that. `require` while still on 1.x: nothing is stored, and the
  log says why, so run `enable` first, also on an empty Valkey.
- `certd` asks whether the result could be stored before it orders a certificate, does
  not use an account key that it could not store, and cancels a recurring order whose
  key it could not store. It ignored these failures before.
- An empty value means "not set" and is never sealed.
- **For Add 4:** a writer that read 1.x just before `enable` can still store plaintext
  just after it. `enable` must go over all secrets a second time. If `schema:version` is
  deleted, `dnsd` seeds 1.x again: `status` should report sealed values on 1.x.
- A Valkey ACL that denies `CLIENT SETNAME` makes a current daemon look like an old one
  to `enable`.

---

## Add 4: `tools/dns-secret`

| Command | Does |
|---------|------|
| `keygen <class> [kid]` | prints one key-file line (default id: the date) |
| `status` | per secret: name, class, plaintext or kid, whether it opens. Never a value |
| `enable` | checks below, then schema 2.x, then seals everything it holds keys for |
| `reseal [class]` | re-seals with the first key of the class; run again if interrupted |
| `set <key>` | reads the value on stdin and stores it (sealed on 2.x) |
| `get <key>` | prints one opened value; refuses `dnssec`, `tls` and `acme` |
| `disable` | writes plaintext back, then schema 1.x; for a downgrade. Asks first |

- `enable` stops if `CLIENT LIST` shows a client without the Add 3 name, and prints
  its address. Replicas are skipped; `--force` for monitoring tools. A daemon that
  is not running is not seen here, but the schema version stops it at startup.
- `enable` also stops if a secret exists whose class has no key in the file.
- One key at a time: `WATCH`, `GET`, `MULTI`, `SET`, `EXEC`, retried if `dnsd`
  changed it meanwhile. Schema version first, so a stop half-way is safe: readers
  accept both forms.
- Scan both `dnssec:<zone>:*` and the legacy names (`dnssec:ksk`, …). `dnsd` copies
  legacy keys but leaves the original (`:4005`), so they are plaintext copies.
- Secrets never appear in arguments. `keygen` runs with umask 077.

**Acceptance** — `make check-dns-secret`: enable on a populated store, interrupt it
half-way and rerun, rotate each class, disable; `redis-cli --rdb` output searched
for each plaintext after enable; an old client blocks `enable`.

### Notes from the implementation

- **The connection name carries the key ids.** The Add 3 name proves only that a daemon
  *can* open sealed values. One without a key file, or with the wrong one, would have
  passed, and `dnsd` would not have started again after `enable`. `sec_startup()` now
  names connections `simple-dns.sec1:<daemon>:<class>=<kid>/<check>+…,…`, with `!`
  before a class under `require`. `<check>` is 32 bits of a hash of the key: two files
  may use one id for different keys. `enable` and `reseal` refuse if a connected daemon
  lacks the key that is about to seal a class it reads; `disable` if one requires it.
  Which daemon reads what is the table `g_readers` in `tools/dns_secret.c`: extend it
  with a new daemon or class.
- `enable`, `reseal` and `disable` make a second pass 2 s after the first, for a writer
  that had read `schema:version` or an old value just before.
- `disable` writes the plaintext first and changes the schema last; `enable` the other
  way round. Interrupted, both leave 2.x, which keeps older daemons out.
- Every sealed value is opened and compared before it replaces the plaintext.
- `keygen` refuses to write into a file that others can read. A umask in the tool would
  not help: the shell creates the file.
- `set` refuses an empty value (a failed command at the other end of a pipe would
  otherwise switch TSIG off), and for the classes of private keys anything that holds
  none in PEM format.
- `status` prints tab-separated lines for Add 5; exit status 1 if something is wrong.
- **For Add 5:** the dashboard's own connection must be named `simple-dns.sec1`, or
  `enable` refuses while it runs. That name says that it no longer reads or writes
  secrets itself.

---

## Add 5: dashboard

1. `config_save` (`dashboard/app.py:1951`) and `pki_upload_pem` (`:2241`) write
   secrets through `dns-secret set`.
2. The configuration page puts current secrets into the HTML (`:1911`,
   `value="{{ values.get(key, '') }}"`; type `password` only hides them on screen).
   Send an empty field and "set" or "not set" instead. Empty already means
   unchanged (`:1955`). **Worth doing even without the rest of this spec.**
3. `get_dnssec_info` (`:440`): drop `preview`. No page shows it, and it holds the
   start of the private key. Show the state from `dns-secret status`.
4. ~~`README.md` uses `valkey-cli GET config:tsig_secret_b64`~~ (done with Add 4).

**Acceptance** — no response body contains a stored secret; saving an untouched
form changes no secret.

### Notes from the implementation

- **The Explorer showed `cert:current`** (certificate and private key), which its filter
  did not name, and the password hashes. With writes enabled it could also overwrite
  them. The test reads the names from `secret.c`, so a new secret that the filter misses
  fails it. Secrets are not fetched at all now; "is set" comes from `STRLEN`.
- **Saving the configuration page wrote every field back** as it was when the page was
  loaded, `zone_serial` included: a zone that had changed since got its old serial, and
  secondaries ignored the changes. Only fields that differ from what the page was sent
  with are stored.
- There is no fallback without the tool: a secret is then refused, other fields are saved.
- `dns-secret set` refuses on 2.x if the key file has no key for the class. A daemon
  stores plaintext with a warning in that case; a person can fix the key file.

---

## Rollout (goes into `README.md`)

1. Upgrade every daemon and tool on every host. Nothing changes yet.
2. Make one key file per daemon with its classes (D1). Store copies offline, away
   from Valkey backups. Restart. Instances that share or copy `dnssec:*` need the
   same `dnssec` key.
3. `dns-secret status`, then `dns-secret enable`.
4. Remove old plaintext: `BGREWRITEAOF`, `BGSAVE`, then expire old backups.
5. Replace what was exposed: roll the ZSK and KSK, reissue the certificate, change
   the TSIG and DDNS secrets.
6. Add `require` lines and restart.

**Rotation:** add the new key **below** the old one in every file and restart
everything; move it to the top and restart; `reseal`; remove the old key and
restart. Any other order leaves a daemon unable to open a new value.

**Release notes:** after `enable`, older builds refuse to start; run `disable`
before a downgrade. `dnsd` now exits at startup when a zone's key is
unreadable; `config:dnssec_key_error=servfail` limits that to the zone (Fix 1).

---

## Add 6: KSK in an HSM

**Replaced by `CLAUDE-ksk-hsm.md` (2026-12-31).** The outline below is kept for its reasons.

Outline only. Trigger: a requirement for hardware custody, or a zone whose parent
makes DS changes slow.

- `dnssec:<zone>:ksk` may hold `uri:pkcs11:…`, loaded with `OSSL_STORE_open`
  through the pkcs11 provider before `sandbox_apply`. The PIN comes from the key file.
- Signed DNSKEY RRsets are cached and renewed in the background. Today each DNSKEY
  answer costs two KSK signatures, which an HSM cannot sustain under load.
- `ksk_rollover_start` takes the new key's URI from the operator.
- To verify first: provider threads and system calls under the seccomp filter.

Fully offline KSKs (signatures imported on a schedule) would be a separate spec.

---

## Out of scope, observed

- The dashboard's "delete key" buttons (`dashboard/app.py:2028`) act on the legacy
  names only, so on a current installation they do not cause a new key. The text
  says "on next start", but deleting a per-zone key takes effect at once.
- `simple_dns.c` stores plaintext keys (`:1723`, `:3547`). It is not a production
  daemon.
- Valkey ACLs per daemon would limit who can write. `CLAUDE.md` has the ownership
  table to build them from.
