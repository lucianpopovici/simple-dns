# KSK in an HSM (ADR-006, `CLAUDE-key-custody.md` Add 6)

Spec for keeping a zone's KSK in a PKCS#11 device. Anchors are against `main` @ `5ab1194`
(2026-12-30). **Status: decided by the owner and built 2026-12-31 (`make check-ksk-hsm`,
`make check-ksk-ds`). Tried with SoftHSM only.**

| Item | Feature | Component | Status |
|-----:|---------|-----------|--------|
| Fix 1 | CDS and CDNSKEY signed by the KSK (CSA-DNSSEC-003) | dnsd | **Done** 2026-12-31 (`make check-ksk-ds`) |
| Fix 2 | A KSK rollover waits for the parent's DS (CSA-KEY-004) | dnsd, tools | **Done** 2026-12-31 (`make check-ksk-ds`) |
| Add 1 | Stored signatures over DNSKEY, CDS, CDNSKEY | dnsd, libsecret | **Done** |
| Add 2 | `tools/ksk-signer` | tools (PKCS#11) | **Done** |
| Add 3 | Rollover to and between HSM keys | dnsd, tools | **Done** |
| Add 4 | Secondaries, dashboard, runbook | tools, dashboard, docs | **Done** |

---

## Read this first

**It protects** the key that the parent's DS points at: nobody can copy it, from Valkey, a
backup or a daemon. After a break-in, a new ZSK is enough; the DS stays.

**It does not protect** the records. The ZSK is online and signs whatever `zone:*` says.

**New risk:** if the HSM and its backup are lost, a new KSK and a DS change at the parent
are needed before the stored signatures end (7 to 14 days).

---

## Decisions (2026-12-31)

- **H1** — the KSK only.
- **H2** — a separate signer talks to the HSM; `dnsd` never does.
- **H3** — signatures are valid for 14 days and renewed when 7 are left.
- **H4** — the operator creates a KSK and starts its rollover. No automatic KSK rollover
  for such a zone (`ksk_validity` is ignored, and logged).
- **H5** — PKCS#11, tested with SoftHSM. No real device has been tried.

## How (accepted 2026-12-31)

### P1 — the HSM must hold both keys, P-256 and Ed25519

Every zone is signed with both algorithms. With a KSK for only one, RFC 4035 §2.2 is not
met. Some HSMs lack Ed25519; dropping an algorithm from a zone is a rollover of its own,
to be specced if a real device needs it.

### P2 — sealing (`dns-secret enable`) is required

The signer must not sign a set that somebody wrote into Valkey: one signature over a
foreign ZSK lets its owner forge the zone offline for 14 days. So requests are sealed, with
a new class `ksksign` that only `dnsd` and the signer hold.

### P3 — the wait for the DS (Fix 2) is on by default, for every zone

---

## Evidence (2026-12-31, `main` @ `5ab1194`)

| What | Result |
|------|--------|
| BIND's `dnssec-cds` on what `dnsd` publishes | Refuses: the CDS and CDNSKEY signatures are by the ZSKs, "no matching (C)DS" |
| KSK rollover with the holds set to 2 s, parent not involved | The old KSK is gone after a few seconds. Nothing asks whether the DS has changed |
| SoftHSM 2.6.1, `pkcs11-provider` 0.3, OpenSSL 3.0.13 | Creates and signs with P-256 and Ed25519 keys |
| The same with OpenSSL 4.0 | Not tried. The signer is a separate program and can use the distribution's OpenSSL |

---

## Fix 1: CDS and CDNSKEY signed by the KSK (CSA-DNSSEC-003, High)

**Defect.** `emit_ds_like` (`dns_server.c:4462`) and `emit_cdnskey` (`:4475`) use `emit_rr`,
which signs with the ZSK. RFC 7344 §4.1: the signer must be a key that the parent's DS
points at. A parent that checks ignores every CDS, so the DS never changes.

**Fix.** Sign both sets like DNSKEY: with each KSK, old and new during a rollover.

**Test.** `dnssec-cds` accepts the zone at rest and in both rollover phases, given the old
DS; with the new one in `retire`.

## Fix 2: a KSK rollover waits for the parent's DS (CSA-KEY-004, High)

**Defect.** `rollover_tick` moves on after `ksk_publish_hold` and `ksk_commit_hold` (one
hour each). If the parent has not changed the DS by then, `ksk_rollover_finish` removes the
only key it points at, and the zone is **bogus for every validator**. With Fix 1 missing
too, that is what happens at a parent that checks CDS. Only zones whose KSK is rolled, by
request or `ksk_validity`, are affected.

**Fix.**

- `dns-secret ds-check`, from a timer (outside the sandbox of `dnsd`), asks every name
  server of the parent for the DS and stores the key tags, digests and the time in
  `dnssec:<zone>:ds_seen` (see below).
- `double` → `retire` only when all of them have a DS for each new KSK, plus the DS's TTL.
  `retire` → finish only when none has the old one, plus its TTL. The holds stay as minimum.
- A result older than an hour does not count. No DS at all, for either key: there is no
  chain to break, and the holds alone decide.
- `config:zone:<z>:ksk_wait_ds = 0` goes back to time alone. While waiting: a log line, a
  metric.

**As implemented:**

- The result is in `parent_ds:<zone>`, not under `dnssec:`: a write there makes `dnsd` load
  its keys again. It is not restored from a backup.
- `double` → `retire` needs no TTL: the old KSK still signs in `retire`.
- One new DS on every server is enough, not one per algorithm: some parents take only one.
- One server of the parent without an answer means no result, so the rollover waits.
- The parent is found with the resolver of the host, or named in `config:parent_servers`.
- Nothing on the dashboard yet.

**Do NOT** ask one server only, or a resolver: old and new DS are seen side by side.

---

## Add 1: stored signatures

- `dnssec:<zone>:ksk_source = hsm`; `ksk_pub` and `ksk_ed25519_pub` hold the public keys.
- **`dnsd` never makes a KSK for such a zone.** A missing public key is `KEY_UNKNOWN`
  (`dnssec_init_key`, `:4903`).
- `schema:version` moves to 3.0 with the first such zone. An older `dnsd` would find no KSK
  and make one.
- For each set that it serves or is about to serve, `dnsd` writes a request,
  `dnssec:<zone>:sigreq:<hash>`: zone, type, TTL and the records, sealed. `<hash>` is the
  SHA-256 of the canonical set.
- The signer writes `dnssec:<zone>:sig:<hash>`: the RRSIGs. `dnsd` verifies them with the
  public key before use, keeps them in memory, and serves the ones that match the set.
- **A ZSK rollover asks first.** New phase `prepare`: the next ZSK exists and is not
  published. Each step waits until the set after it has its signatures.
- Fewer than 5 days left: error in the log, metric `dns_ksk_sig_expires_seconds`, mark on
  the dashboard. Expired: keep serving it; the rest of the zone may still be in caches.
- Sets of finished phases are deleted, so that no old set is renewed.

**Do NOT** sign with a software KSK if the HSM signature is missing, and do NOT publish a
set without its signature.

## Add 2: `tools/ksk-signer`

A C program with OpenSSL's `pkcs11` provider, run by a systemd timer every minute, under
its own user. It is not a daemon.

| Command | |
|---------|---|
| `create ZONE` | make both keys in the HSM, not extractable; store the public ones as `*_next` |
| `run` | sign what is asked, renew what has 7 days left |
| `status` | keys, sets, days left |
| `start ZONE` / `retire-key ZONE TAG` | begin a rollover (Add 3) / delete an old key from the HSM |

- PIN and `ksksign` key from files (`LoadCredential=`), never from arguments or the
  environment.
- It signs a set only if: the request opens; the type is DNSKEY, CDS or CDNSKEY; every key
  with flags 257 is a KSK it knows (or the old software KSK of a rollover it started); there
  are at most 4 others, all with flags 256; CDS and CDNSKEY name only those KSKs.
- Each new set is logged with its key tags. Inception is one hour back.

## Add 3: rollover

`create`, then `start`: the usual double-signature rollover, with Fix 2's wait.

- **From software to the HSM:** the old KSK signs in `dnsd`, the new one through the
  signer; both are needed until the end. Then the old key is deleted from Valkey. It stays
  in old backups: they are only worthless once the parent's old DS is gone.
- **HSM to HSM:** the same, both through the signer. `retire-key` refuses while the parent
  or a served set still has the key.
- **Back to software** (HSM lost): `dns-secret` makes a software KSK. In `RUNBOOK.md`, with
  the DS change and the number of days left.

## Add 4: secondaries, dashboard, runbook

- `dns-secret copy` also sends the public keys and `sig:*`. No KSK leaves the primary.
- `dns-backup` keeps public keys and signatures. The HSM needs a backup of its own.
- Dashboard: where the KSK is, days left, DS seen at the parent.
- `RUNBOOK.md`: HSM not reachable (how long there is), HSM lost, PIN changed.

---

## As built (Adds 1–4)

- **`ksk-signer` calls PKCS#11 itself**, not through OpenSSL's provider: that one cannot delete a
  key, and nothing then depends on its version or on OpenSSL's.
- `ksksig.c` holds what both sides must agree on: the hash of a set, the request, the check of a
  stored signature.
- **The public keys are sealed too** (`ksk_pub`, `ksk_next_pub`, class `ksksign`). Otherwise
  whoever can write to Valkey could have `dnsd` publish and sign a KSK of his own.
- `dnsd` loads a zone's keys only together with the signatures over what they make up. If one is
  missing it keeps the state that it has; at startup it asks for the signature and does not
  serve the zone without it.
- It asks for the sets of the present state and of the next step of each rollover, and deletes
  the rest. Requests are written anew every 12 hours.
- The signer keeps three things on its own disk: which HSM keys were used, that a rollover from a
  software KSK has begun, and the old KSK of that rollover. That KSK is learned from the first
  sealed request that has the new HSM keys in it.
- **HSM lost:** a rollover is not possible, as the old KSK would have to sign the new set. So the
  DS goes to the parent first, and the zone changes over in one step (phase `replace`,
  RFC 6781 "Double-DS"): `dns-secret ksk-replace`, or `ksk-signer start --replace`. It waits
  for the DS even with `ksk_wait_ds = 0`.
- `schema:version` 3 on a secondary is set by `dns-secret copy`, after it has looked whether the
  `dnsd` there has the `ksksign` key.
- `dns-secret disable` is refused while the schema is 3.
- **Limit:** somebody who controls `dnsd` itself, or has the `ksksign` key and can write to
  Valkey, can have a ZSK of his own signed, for 14 days.

## Test

- `make check-ksk-ds` (Fixes 1 and 2, with two servers of a parent and `dnssec-cds`).
- `make check-ksk-hsm` with SoftHSM: software to HSM, a ZSK rollover, HSM to HSM, each
  validated all the way under queries. HSM away: nothing changes, and the rollover waits.
  Clock moved past renewal and past the end. A forged, an altered and an old request are
  refused. A secondary without any KSK validates. An old `dnsd` refuses to start.

## Out of scope

The ZSK in an HSM, one algorithm only, offline signing ceremonies, several signers.
