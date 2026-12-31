# CLAUDE-roadmap.md — execution order for the spec set

The migration (`specs/CLAUDE-migration.md`) is complete: the monolith is fully
decomposed into `dnsd` / `resolverd` / `apid` / `certd` / `mdnsd` +
`libdnswire` / `libsandbox`. What remains is a backlog of **security fixes**,
**architecture decisions**, and **feature specs** spread across the
`CLAUDE-*.md` files and `SECURITY_AUDIT.md`. This file is the single ordering
for that backlog. `CLAUDE-index.md` maps *what* each spec is; this file says
*when* to do it and *why that order*.

Keep both in sync: when an item lands, tick it here and update its status in
`CLAUDE-index.md`.

## How to read this

The backlog files are not all the same kind of work. Sort before sequencing:

| Kind | Files | Where it goes |
|------|-------|---------------|
| **Live code vulnerabilities** | `SECURITY_AUDIT.md` (2026-06-23/25 run) | Phase 0 — **done** |
| **Live code vulnerabilities (2026-11-15 audit)** | `SECURITY_AUDIT.md` (2026-11-15 section) → fix specs `CLAUDE-update-auth.md`, `CLAUDE-dnssec-denial.md`, `CLAUDE-tcp-transport.md`, `CLAUDE-resolverd-cache.md` | Phase 0b — first, ahead of all remaining Phase 2 work |
| **System decisions (no/low code)** | `CLAUDE-architecture.md` (ADR-003…007) | Phase 1 — before new record types |
| **Feature specs** | `CLAUDE-rfc-additions-batch3.md`, `CLAUDE-ENUM.md`, `CLAUDE-libdnswire.md`, `CLAUDE-eppd.md` | Phase 2 |
| **Encrypted transports + client policy (2026-12-27)** | `CLAUDE-doq-fixes.md`, `CLAUDE-DoH3.md`, `CLAUDE-apid-http2.md`, `CLAUDE-policy.md` | Phase 3 |
| **Feature specs — done, archived untracked** | `specs/CLAUDE-rfc-additions.md`, `specs/CLAUDE-rfc-additions-batch4.md`, `specs/CLAUDE-discovery.md`, `specs/CLAUDE-hidden-master.md`, `specs/CLAUDE-loadbalance.md`, `specs/CLAUDE-mdnsd.md`, `specs/CLAUDE-resolverd.md`, `specs/CLAUDE-DoQ.md`, `specs/CLAUDE-certd.md` | Done — see below |
| **Key custody (2026-12-28)** | `CLAUDE-key-custody.md` | Phase 4 — **done** 2026-12-29, except the HSM (Phase 6) |
| **Skill edits (not codebase)** | `c-security-audit-improvements.md`, `c-security-audit.patch.md` | Out-of-band — Settings → Capabilities |
| **Research playbook (not code)** | `CLAUDE-sec.md` | Background, parallel |
| **Triage / exclusion record** | `CLAUDE-rfc-skipped.md` | Read-and-track only (no code) |
| **The maps** | `CLAUDE-index.md`, `CLAUDE.md` (master), `README.md` | Keep in sync as items land |
| **Decision tracker** | `CLAUDE-roadmap.md` (this file) | — |

In-flight on their own track (do not re-sequence) — feature plans landed (PRs
#7–#19); **corrected 2026-07-01: all three were already complete, this section
was stale.** `specs/CLAUDE-hidden-master.md` says outright "All hidden-master gaps
(1–8) are complete," including the master-side NOTIFY-sender TSIG hardening
this file used to list as a tail (independently reconfirmed this session via
`make check-notify`: TSIG-signed, retried until ACK). `specs/CLAUDE-loadbalance.md`
marks Gap 2 (health checks) done. `specs/CLAUDE-discovery.md` says gaps 1–4 done,
nothing outstanding. Nothing left on this track. **2026-07-01 (plan audit):**
these three, plus `specs/CLAUDE-rfc-additions.md` (batch 1–2) and
`specs/CLAUDE-rfc-additions-batch4.md`, were moved from repo root into `specs/`
(already gitignored) and untracked from git, matching the existing
`specs/CLAUDE-{fixes,migration}.md` archival convention for fully-done specs.
`CLAUDE-libdnswire.md`, `CLAUDE-ENUM.md`, and `CLAUDE-rfc-additions-batch3.md`
were considered for the same move but kept at root on purpose — each has a
real remaining item (libdnswire: the libFuzzer harness never moved into the
lib's own test tree; ENUM: NAPTR wildcards and the number-portability/EPP-
federation roadmap items are still open — the one item that *was* closed,
the `+E.164`→reversed-name provisioning writer, landed 2026-07-06 as `POST
/enum/provision` in `apid.c`, `make check-enum-provision`; batch3: Add 11
compact denial is an intentionally-deferred forward item — Add 8 glue-in-
referrals has since landed, 2026-07-06) — not just a stale checkbox like the
five that moved. `CLAUDE-mdnsd.md`, `CLAUDE-resolverd.md`, and `CLAUDE-DoQ.md`
were each moved on their own completion dates (all "done" per
`CLAUDE-index.md`). **2026-07-06:** `CLAUDE-certd.md` moved too — its last
open item, RFC 8659 CAA pre-flight, landed the same day, followed immediately
by RFC 8739 STAR; its entire checklist is now closed.
`CLAUDE-rfc-skipped.md` also stays at root: it's a permanent decision record
(why things were *not* built), not a spec of something implemented, so
"archived" doesn't apply to it.
- Remaining, not stale: the `resolverd` seccomp `audit`→`enforce` flip after
  whitelist harvest (not a spec file; tracked in `CLAUDE.md`) — already
  `enforce` by default per `CLAUDE.md`, re-harvest only needed when porting to
  a different libc/kernel.

---

## Phase 0 — Security audit fixes (2026-06-23 audit — done; re-verified 2026-11-15)

`SECURITY_AUDIT.md` documents live vulnerabilities in already-shipped code.
Small, no design needed, highest priority. Every item here touches DNS wire /
TLS / crypto / resolver anti-spoofing paths, so the **security-sensitive change
gate** applies (second reviewer + hostile-input test evidence in the PR), and
the parser/crypto changes pull in the relevant `make check-*` + fuzz corpus
entry per the Definition of Done.

Order:

1. **CSA-TLS-001** — certd performs no TLS server-cert verification on the
   system-trust path. *High.* MITM CA impersonation → forged certs land in
   `cert:current` and are served by dnsd/apid. Move `SSL_CTX_set_verify(…,
   SSL_VERIFY_PEER, …)` out of the `if (ca_pem)` branch; fail closed.
2. **CSA-TLS-002** — no TLS hostname verification on any outbound connection
   (resolverd DoT, certd, dnsd XFR client, rsyslog). *High.* `SSL_set1_host()` /
   `X509_VERIFY_PARAM_set1_host()` after `SSL_new`. (`SSL_set_tlsext_host_name`
   is SNI only — it does not verify.)
3. **CSA-NET-001 + CSA-RAND-001** — fix together. resolverd never checks the
   response transaction ID or question section (*High*), and draws IDs/source
   ports from `rand()`/`srand(time())` (*Medium*). Together they make off-path
   cache poisoning of unsigned zones practical. Reject any response whose
   header ID ≠ query ID or whose question doesn't case-insensitively match;
   switch IDs + source ports to a CSPRNG (`RAND_bytes`/`getrandom` — already in
   the seccomp allowlist). Consider 0x20 case randomisation as defense-in-depth.
4. **Constant-time comparisons** — `CRYPTO_memcmp` for the DDNS secret
   (CSA-TIME-001, *Medium*), TSIG MAC (CSA-TIME-002, *Low*), DNS cookie
   (CSA-TIME-003, *Low*).
5. **Remaining Low/Info** — apid HTTP read-to-Content-Length loop + slow-loris
   deadline (CSA-DOS-001), `name_to_wire` reject labels > 63 (CSA-WIRE-001),
   NOTIFY/outbound IDs to CSPRNG (CSA-RAND-002), default rsyslog verify on +
   XFR-client chain/host verify (CSA-TLS-003).
6. **libFuzzer harness over resolverd's *response* parser** under ASan+UBSan,
   seeded from real upstream replies. This is the audit's stated highest-value
   next step and the DoD fuzz requirement for the Phase-0 parser changes.
   **DONE** (PR #31): `fuzz/fuzz_response.c` / `make fuzz-response` over
   `response_opt_parse` / `response_matches_query` / `parse_response_to_entry`,
   CI job + seed corpus. **Phase 0 complete.**

> Coverage caveat from the audit: resolverd cache concurrency (rwlock/UAF under
> reload), dnsd dynamic-UPDATE + AXFR/IXFR memory handling, and the mdnsd
> multicast parser were **not** line-by-line reviewed. Fold a dedicated pass on
> these into Phase 2 when the owning daemon's feature work comes up.

**Decision (sequencing):** finish the in-flight branch (ddns-expiry-sweeper,
merged as PR #19), then start Phase 0 before any new feature spec.

---

## Phase 0b — 2026-11-15 audit fixes (do first)

Source: `SECURITY_AUDIT.md`, section 2026-11-15 (@ `b0a6b32`). The 12 Phase-0
findings were re-verified **Fixed, none regressed**; this run adds **28 new
findings** (Critical 1 · High 9 · Medium 12 · Low 6), all fixed by 2026-11-16. Per-finding
status lives in `CLAUDE-index.md` → "Audit fixes — 2026-11-15"; this section
only orders them. Everything here is behind the security-sensitive change gate.

Ordering rule: authentication first (remote write/read with no credentials),
then the answers every validator and resolver sees, then memory safety and
availability, then defense-in-depth.

1. **UPDATE / TSIG authentication** — `CLAUDE-update-auth.md` Fix 1 + Fix 2.
   CSA-AUTH-001 (*Critical*, unsigned UPDATE accepted by default) and
   CSA-AUTH-002 (*High*, TSIG time/fudge/key/algorithm unchecked → replay).
   **DONE 2026-11-15** — `make check-update-auth` (in CI). Fix 3's strict
   CIDR parse landed with it; Fix 3's transfer-TSIG requirement stays in
   step 7.
2. **apid authentication** — CSA-AUTH-003 (*High*, `/list` dumps `zone:*`/
   `ddns:*` unauthenticated) and CSA-AUTH-004 (*High*, `/zone` write accepts
   the DDNS shared secret for any type/name). Same severity class as step 1.
   **DONE 2026-11-15** — `CLAUDE-apid-auth.md`, `make check-apid-auth` (in
   CI). Also: DDNS suffix ACL enforced in apid via the hoisted
   `dns_name_in_suffix` (libdnswire, shared with dnsd), name/value charset
   checks, `qs_get` matching on `&` boundaries.
3. **DNSSEC / response correctness** — `CLAUDE-dnssec-denial.md`, build order
   Fix 1 → 2a → 3: CSA-DNSSEC-001 (KSK key tag), CSA-PROTO-001 (NODATA vs
   NXDOMAIN), CSA-DNSSEC-002 (invalid denial proof → RFC 9824 compact denial,
   promotes batch3 Add 11). **DONE 2026-11-15** (Fix 1, 2a, 3; D1 = keep
   the `dnssec_nsec_mode` selector, both forms implemented) —
   `make check-dnssec-validate` (in CI). Fix 2b **DONE 2026-11-15** (D2 = A:
   dnsd-owned `zidx:*` name index, schema 1.1, `make check-ent`).
   Verifying surfaced pre-existing defects, all fixed in the follow-up
   commit: multi-RR RRsets signed per record, DNSKEY/CDS/DS answered at any
   name, resolverd picking the first DNSKEY for every RRSIG (now SECURE
   end-to-end in `check-dnssec-validate`), ZONEMD drift with live ddns
   leases, non-primary zone serial reset on reload (`check-ixfr-client`
   flake). CI blockers (cppcheck, clang-format) cleared in their own commits.
4. **Transport confusion** — `CLAUDE-tcp-transport.md` Fix 1 (CSA-PROTO-002,
   *High*, plain TCP/53 speaks TLS once a cert loads) + Fix 2 (CSA-DOS-002,
   connection cap / handshake timeout / checked `pthread_create`). **DONE
   2026-11-15** — `make check-tcp-plain` (in CI).
5. **resolverd cache UAF** — `CLAUDE-resolverd-cache.md` Fix 1 (CSA-CONC-001,
   *High*, reproduced) + Fix 2 (TSan build + stress target in CI). **DONE
   2026-11-15** — `make check-resolverd-stress` + `check-resolverd-tsan`
   (blocking in CI); dnsd's TSan run recorded the CSA-CONC-002 reload races
   for step 8.
6. **Client identity** — CSA-NET-003 (*High*, IPv6 client address collapses to
   0.0.0.0 — RRL, cookies, ACLs all key on it), with CSA-AUTH-006 (DoH/DoQ
   clients reach dnsd as 127.0.0.1) and CSA-DOS-004 (RRL keyed on qname)
   because all three change what dnsd treats as "the client". **DONE
   2026-11-15** — `CLAUDE-client-identity.md`, `make check-client-identity`
   (in CI).
7. **Remaining Medium** — CSA-AUTH-005 (transfers without TSIG, fail-open
   CIDR; `CLAUDE-update-auth.md` Fix 3, *Complementary*), CSA-AUTH-007
   (resolverd no client ACL; `--no-dnssec`/`--no-mdns` no-ops), CSA-DOS-003
   (apid single connection per listener), CSA-DOS-005 + CSA-INJ-001 (mdnsd
   SCAN-per-query with qname in the MATCH glob — fix together), CSA-INJ-002
   (raw qname in JSON log), CSA-SBX-001 (seccomp without TSYNC; threads start
   before the filter — `libsandbox`, all three callers), CSA-SBX-002 (apid/
   certd/mdnsd/doqd unsandboxed — extend `libsandbox`), CSA-WEB-001 (dashboard
   CSRF). **DONE 2026-11-15** — `CLAUDE-medium-fixes.md` (7a–7h), one
   `make check-*` per item, all in CI.
8. **Low** — CSA-MEM-001 (certd EST-202 double free — small, do early if
   convenient), CSA-MEM-002 (OOB reads: TSIG alg-name, IXFR authority scan,
   forwarder RRL truncation), CSA-CONC-002 (config reload races workers),
   CSA-DOS-006 (secondary NOTIFY: blocking `getaddrinfo`, no TSIG),
   CSA-WEB-002 (login throttle trusts `X-Forwarded-For`), CSA-CRYPTO-001 (EPP
   password/authInfo plaintext + `strcmp`), and the Phase-0 residual:
   `csprng_u16` falling back to `rand()` when `RAND_bytes` fails
   (`dns_server.c:1054`, `resolverd.c:2281`) — fail closed instead.
   **DONE 2026-11-16** — `CLAUDE-low-fixes.md` (8a–8g), each with a check in
   CI; CI scan-build now also covers certd/apid/mdnsd/eppd.
9. **Tooling the audit asked for** — a libFuzzer harness over `dns_process`
   (QUERY + UPDATE + `tsig_find`/`sig0_find`); a TSan CI job for resolverd
   **and** dnsd (step 5 covers resolverd); a CI step validating dnsd's positive
   and negative answers with an independent validator (would have caught
   DNSSEC-001/002 and PROTO-001 — land it with step 3). **DONE 2026-11-16**:
   - `make fuzz-dnsd` (`fuzz/fuzz_dnsd.c`, CI job "Fuzz smoke (dnsd …)"):
     libFuzzer over `dns_process` (QUERY/UPDATE/NOTIFY over UDP and TCP
     framing, EDNS, cookies) plus `tsig_find`/`tsig_verify`/`sig0_present`;
     dnsd's Valkey client points at a closed port so no input reaches Valkey.
     Seeds from `fuzz/gen_corpus_dnsd.py`, minimised corpus in
     `fuzz/corpus_dnsd`. Its first minute found an out-of-bounds read in the
     UPDATE parser (prerequisite and update sections checked `a + 9 > plen`
     before reading the RR header's RDLENGTH at `a + 8..a + 9`); fixed, input
     kept as `fuzz/corpus_dnsd/regress-update-prereq-rr-header`. 5.3 M further
     runs (120 s) found nothing.
   - dnsd TSan in CI: `check-reload-tsan` (step 8) now also drives a stream of
     dynamic UPDATEs alongside UDP queries, serial bumps and a config edit;
     resolverd's TSan job is `check-resolverd-tsan` (step 5).
   - Independent validator: `check-dnssec-validate` (step 3), in CI.

**Release notes these fixes require** (breaking for operators): unsigned
UPDATE stops working by default (step 1); `hmac-sha1`/`hmac-md5` TSIG clients
are rejected (step 1); advertised KSK key tags change by +1 (step 3); online
NSEC3 is no longer produced if D1 = Option A (step 3).

**Performance observations (PERF-001..007, not security):** sequence after
Phase 0b, not inside it. **DONE 2026-11-16 (except PERF-004, see
`CLAUDE-perf.md` P7) together with the `vkc_` repoint of dnsd and resolverd —
`CLAUDE-perf.md`; about 3–5× UDP and 14× TCP throughput.** PERF-001 (PING before every Valkey command) and
PERF-002 (64 KB reply zeroing per command) are two small edits worth ~2× on
dnsd, but both sit in `dns_server.c`'s private RESP client — fold them into
the deferred `vkc_` repoint of `dns_server.c` rather than patching the copy
that's slated for removal. PERF-004 (cache signed negatives) depends on step
3. PERF-003/005/007 (pipelined/in-process zone image, shared TCP Valkey conn,
serve-stale living in the Valkey it should outlive) are ADR-005 / ADR-007
inputs; ADR-005 is done (2026-12-29). PERF-006 (thread per forwarded query) is standalone.

**Decision (sequencing):** Phase 0b blocks the remaining Phase 2 items (ENUM
deployment/ops, ADR-005/006/007, `vkc_` repoint of dnsd/resolverd). Open
owner decisions: none (D1 = keep the NSEC/NSEC3 selector, D2 = Option A — both done).

---

## Phase 1 — Architecture decision: ADR-003 / ADR-004

`CLAUDE-architecture.md` ADR-003 (Valkey schema as a versioned inter-daemon
contract) and ADR-004 (atomicity / snapshot) are marked "blocking for
decomposition." The split is already done, so they are now a **retrofit
decision** — but they must be settled **before** Phase 2 adds new record types.
The feature specs ahead (SVCB SvcParams, ENUM rules, ZONEMD, EPP objects) are
exactly the "complex, extensible values that strain a flat `|` delimiter" that
ADR-003 calls out. Decide now so those records land on a versioned/structured
format instead of more unversioned pipe-delimited values you'd later migrate.

**Decision:** decide ADR-003/004 before new record types (recommended option
C — hybrid: keep pipe for simple stable scalars, structured encoding for
complex/extensible values; add a `schema:version` key + an in-repo format
registry). This is mostly a decision + a registry doc, not much code.
ADR-005/006/007 (data access/cache, key custody, HA/DR): skim and defer; revisit
when their trigger arrives. *(Since then: ADR-006 done 2026-12-29,
ADR-005 done 2026-12-29; ADR-007 is Phase 5.)*

**DONE (2026-06-26):**
- **ADR-003 — Accepted (option C), implemented.** `schema:version` key (1.0) +
  `schema_version_check()` startup gate in all five daemons (dnsd seeds; major
  mismatch fatal, minor warns); length-prefixed **TLV codec** (`tlv_*` in
  `libdnswire`) as the structured encoding (unit-tested via `make check-wire`,
  fuzzed via `make fuzz-tlv`); **format registry** added to `CLAUDE.md`. New
  Phase-2 complex record types must land on TLV, not pipe.
- **ADR-004 — Implemented (2026-07-07).** Write atomicity (A): every
  zone-record write + its SOA serial bump across `dnsd`/`apid`/`eppd` now
  commits as one Valkey MULTI/EXEC (new `resp_txn_t`/`vkc_txn_t` helpers) —
  found and fixed a real bug along the way (apid's `/reverse/classless` was
  double-bumping the serial on the delegate path). AXFR consistency landed as
  a **native MULTI/EXEC snapshot read**, not journal-replay (option C) — the
  IXFR journal doesn't cover every record type, so replay-only couldn't have
  given full consistency; `axfr_send_runtime` now fetches each record type's
  keys inside one transaction instead of reading live. KEYS → SCAN done
  everywhere. See `CLAUDE-architecture.md` ADR-004's "Implementation" section
  for the full writeup, and `make check-txn-atomicity` / `check-rollover-txn`
  / `check-classless-atomic` / `check-axfr-concurrency` / `check-scan-
  equivalence` for the regression coverage.

---

## Phase 2 — Feature specs

Per `CLAUDE-index.md`'s build order, with correctness ahead of new features. New
record formats here use the Phase-1 schema decision.

1. **libdnswire conformance** (`CLAUDE-libdnswire.md`) — lock the shared
   sign/validate canonical-form gate; move RFC 1982 serial arithmetic here
   (dnsd Add 9). Unblocks everything downstream.
   **Canonical-form gate CLOSED (2026-06-26):** `canon_rdata`/`canon_rr_cmp`
   are single-source in `dns_wire.c`; dnsd's `make_rrsig` no longer copies rdata
   verbatim but canonicalizes through the shared codec (fixed a latent
   mixed-case name-bearing-rdata BOGUS bug across the dnsd↔resolverd boundary).
   Interop KAT + negative added to `make check-dnssec` (`run_canon_mx`, alg
   13 + 15). 9267/8906 conformance now gated in CI (`make check-conformance` in
   the unit-tests step). Remaining libdnswire tail (low value, deferred): move
   the `name_from_wire` fuzz harness into the lib test tree.
2. **dnsd — correctness first, then features**
   (`CLAUDE-rfc-additions*.md`, `CLAUDE-ENUM.md`):
   - Correctness of existing behavior: 9077 (NSEC/NSEC3 negative-TTL), 1982
     (serial arithmetic, via libdnswire), ~~9715 (UDP fragmentation
     avoidance)~~ **DONE 2026-06-26** — effective UDP size capped at 1232 +
     TC fallback (`make check-frag`, in CI). **1982 DONE 2026-06-26** — the IXFR
     ordering compare now uses `serial_lt` (was a raw `<` that mis-decides across
     the 2^32 wrap → needless AXFR); `make check-ixfr-wrap` guards it (in CI).
     **9077 DONE 2026-06-26** — added a real per-zone SOA-record TTL
     (`config:soa_ttl`, `config:zone:<z>:soa_ttl`, optional `zone_table` trailing
     field); the SOA RR is served at that TTL while negative-response NSEC/NSEC3
     + authority SOA are capped at `min(soa_ttl, soa_minimum)` per RFC 9077.
     `make check-negttl` (both min() arms) in CI. **Phase 2.2 correctness done
     (9715 + 1982 + 9077).**
   - Feature record types: **9460 (SVCB/HTTPS) DONE 2026-06-26** — types 64/65
     on TLV per ADR-003 (`svcb_present_to_tlv` + `svcb_tlv_to_wire` in
     libdnswire; keys mandatory/alpn/no-default-alpn/port/ipv4hint/ech/ipv6hint).
     dnsd serves over query + AXFR, DNSSEC-signed; `make check-svcb` (codec KAT +
     dig integration) in CI. **Follow-up:** apid/dashboard presentation→TLV
     writer (operators currently store the hex TLV directly; the encoder is
     shared in libdnswire ready to adopt). Generic `keyNNNNN` SvcParams deferred.
   - **7477 CSYNC DONE 2026-07-01** — type 62, `csync_encode_rdata` in libdnswire;
     stored as `serial|flags|NS,A,AAAA`; dnsd serves+AXFR, DNSSEC-signed;
     `make check-csync` (6 KATs + dig integration). In CI.
   - **5782 DNSxL DONE 2026-07-01** — `dnsxl_try` synthesis handler in dnsd;
     `config:dnsxl_zones` (comma-separated suffixes); per-IP in Valkey as
     `dnsxl:<zone>:<ip>` → `low_octet|reason`; listed→A 127.0.0.x + TXT,
     unlisted→NXDOMAIN; RFC 5782 §5 mandatory test points in `make check-dnsxl`. In CI.
   - **1794 RR rotation DONE 2026-07-01** — `config:rr_rotate`; per-name djb2
     counter array `g_rr_rot[1024]` mutex-guarded; `rr_rotate_offset()` in dnsd;
     applied at all three A/AAAA emit paths via `emit_addr_rrset()` (main zone +
     CNAME-chain hop now refactored to call `emit_addr_rrset`, wildcard Valkey
     path likewise); lb_mode takes precedence when set; `make check-rr-rotate`
     (3 distinct first-addrs in 6 queries + RRSIGs intact + disabled is stable).
   - **6116/6117/6118 ENUM DONE 2026-07-01** — `config:enum_apex` (tree root);
     NAPTR `|`-in-regexp parser fix (split at LAST `|` after first 4 fields so
     ENUM regexps with alternation survive round-trip); Enumservice warning when
     service field is not `E2U+...`; RFC 6116/6117/6118 in header comment +
     mislabelled "9250" corrected to "3403"; `make check-enum` in CI.
   - **2317 classless reverse delegation DONE 2026-07-01** — `dnsd` was already
     wire-capable (CNAME chain in the `/24` + PTR in a co-hosted classless
     subzone, both DNSSEC-signed) so no `dns_server.c` change was needed; added
     `POST /reverse/classless` (mgmt-only) to `apid` to provision a CIDR
     (`/25`-`/31`) as a `/24`-zone CNAME per address plus either a co-hosted
     subzone in `zone_table` or an NS delegation; `make check-2317` drives the
     wire path directly against Valkey (CNAME→subzone PTR, RRSIG present). In CI.
   - **9660 ZONEVERSION DONE 2026-07-01** — EDNS option 19 (`EDNS_OPT_ZONEVERSION`
     in libdnswire): `edns_parse` records a bare-length-0 request, `dnsd_edns_opt`
     sources LABELCOUNT (label count of `t_zone->name`) + the zone's SOA serial
     from `t_zone`, `edns_append_opt` gains `zv_labels`/`zv_serial` params and
     emits TYPE=0 (SOA-SERIAL) only when both the client asked and a zone
     actually matched (`zv_labels >= 0` — never echoed on REFUSED/no-zone-match);
     `make check-zoneversion` decodes the wire OPT bytes via `dig +ednsopt=19`
     and checks LABELCOUNT/TYPE/serial plus the opt-in-only and
     not-authoritative-omits-it cases. In CI.
   - **9103 XoT DONE 2026-07-01** — while verifying ALPN negotiation for the
     conformance pass, found the DoT/XoT listener was never actually
     *selecting* "dot": the old code called `SSL_CTX_set_alpn_protos` on the
     server `SSL_CTX`, which is the client-side API and a silent no-op for a
     server (confirmed empirically with `openssl s_client -alpn dot` — "No
     ALPN negotiated" despite the code and its comment claiming otherwise).
     Fixed with `SSL_CTX_set_alpn_select_cb` (`dot_alpn_select_cb`, using
     `SSL_select_next_proto`), which shares the port with plain DoT queries.
     Per-message EDNS padding (the batch3 doc's other conformance target) was
     deliberately **not** added: RFC 9103 §7.9.1 states padding
     recommendations are out of scope of the RFC itself (not a MUST), and this
     codebase's AXFR/IXFR path streams one RR per DNS message, so padding
     every message would be a large invasive change for a non-required nicety
     — a conscious scope decision, not an oversight. `make check-xot` (needs
     openssl s_client) confirms "dot" is selected when offered, an unrelated
     protocol is correctly left unselected (not a handshake failure), and an
     ordinary DoT query still works. In CI.
   - **9859 generalized NOTIFY DONE 2026-07-01** — `notify_job_t` gained a
     `qtype` field (part of the job's dedup identity, so a pending SOA notify
     and a pending CDS notify to the same target never coalesce);
     `notify_build_packet`/`notify_enqueue`/`notify_zone_type` thread it
     through; `notify_parent()` (new) NOTIFYs
     `config:[zone:<z>:]parent_notify_target` with CDS then CDNSKEY — hooked
     into `ksk_rollover_start` and `ksk_rollover_to_retire` (the two KSK
     rollover phase transitions where the advertised CDS/CDNSKEY RRset
     actually changes; `ksk_rollover_finish` doesn't change the advertised
     set, so it deliberately does not fire one). CSYNC-triggered parent
     NOTIFY was considered but not implemented: CSYNC records are written
     directly by the control plane (apid/dashboard) via the ordinary
     `zone:*` namespace, which dnsd only subscribes to for record-cache
     invalidation and only when the record cache is enabled — not a reliable
     trigger to hang a parent-NOTIFY on, so this stays a control-plane
     concern rather than a dnsd one. `make check-parent-notify` (Python stub
     parent listener) confirms NOTIFY(CDS)+NOTIFY(CDNSKEY) fire on a KSK
     rollover start. In CI.
   - **9567 error reporting DONE 2026-07-01** — EDNS0 Report-Channel option
     (`EDNS_OPT_REPORT_CHANNEL` = 18) carrying `config:error_report_agent` in
     uncompressed wire format; unconditional (unlike EDE, not gated on an
     error code in *this* response — the resolver may only discover the
     error later, from its own cache); the RFC 9567 §4 MUST NOT (agent must
     not be a subdomain of the zone it reports on) is enforced per-response
     against `t_zone`, failing closed (option omitted) rather than just
     logged. `make check-error-reporting` checks the option appears with the
     configured domain, is omitted when unset, and is omitted for a
     subdomain-of-zone agent. In CI.
   - **Batch 3 is now fully closed** — every item in
     `CLAUDE-rfc-additions-batch3.md` is Done.
   - **Superseded by `CLAUDE-anycast.md`** (listen addresses, announcing and
     withdrawing, runbook; built 2026-12-31).
   - **3258 anycast deployment note DONE 2026-07-01** (batch4) — mostly
     operational guidance, not a wire feature: run N identical `dnsd` nodes on
     a shared service IP, keep their zone data at the same serial (shared or
     replicated Valkey, or per-node Valkey kept in sync via the existing
     AXFR/IXFR+NOTIFY path — pick one and hold nodes at the same serial), set a
     distinct `config:nsid` per node, and keep AXFR/IXFR on each node's
     *unicast* management address rather than the anycast service IP (a
     re-route mid-transfer must not sever it). The one concrete optional code
     add the note names — CHAOS-class `id.server`/`hostname.bind` (RFC 4892 /
     the BIND convention) — is implemented: `qclass`/`qtype` gate a new
     early-return branch in `build_query_resp` (ahead of the zone-authority
     check, since these names aren't part of any zone) that answers `CH TXT`
     with `config:nsid` (already discloses the same identity over EDNS NSID,
     so no new config knob). An `IN`-class query for the same literal name
     (`id.server A`) is unaffected — the branch is class-gated, not
     name-gated. `make check-id-server` covers both names, the IN-class
     non-interception case, and that ordinary queries still work. In CI.
   - This closes out both RFC-addition batches (3 and 4) entirely; remaining
     spec work is items 3–6 below plus the in-flight-plan tails in
     `CLAUDE.md`.
3. **certd ARI DONE 2026-07-01** (`CLAUDE-certd.md` Add 1, RFC 9773) — the CA
   now drives renewal timing instead of a fixed threshold. `ari_cert_id`
   computes the RFC 9773 §4.1 CertID (base64url AKI keyIdentifier + "." +
   base64url serial value bytes, both unpadded) from the active cert;
   `acme_needs_renewal` refreshes the ACME directory (populating
   `g_acme_dir_renewalinfo` even on a freshly started certd that has never
   run `acme_issue`) and, when the CA offers `renewalInfo`, fetches the
   suggested window via `ari_fetch_window` (unauthenticated GET, RFC 3339
   `start`/`end` parsed with `timegm` since the window is always UTC) and
   renews at a randomized point inside it — never exactly at window start,
   per the §4.1 anti-thundering-herd guardrail. Falls back to the existing
   fixed-threshold check whenever ARI is absent, unreachable, or malformed;
   ARI availability never blocks renewal. `make check-ari` spins up a local
   CA + a minimal Python HTTPS stub (ACME directory + `/renewal-info` only —
   full issuance still needs a real/staging CA per this file's own test
   section) and confirms a future window suppresses renewal while a past
   window triggers it, via the ARI decision log line. In CI.
4. **mdnsd Discovery Proxy** (`CLAUDE-mdnsd.md`, RFC 8766) and **resolverd
   Option A** (`CLAUDE-resolverd.md` / `-1.md`: 9156 QNAME-min, 8198 aggressive
   NSEC, 8767+9520 serve-stale, 5452 anti-spoof, 8914 EDE, 9462/9463 DDR/DNR,
   6147 DNS64).
   - **5452 anti-spoof DONE 2026-07-01** — coordinated with the Phase-0
     resolver anti-spoofing work as planned: transaction ID (CSPRNG) and
     per-query source port randomization were already in place from that
     pass, so this added the missing third leg, 0x20 QNAME case
     randomization. `dns0x20_mix` lowercases then flips a random subset of
     letters to uppercase (fresh `RAND_bytes` per query — replaying an old
     pattern doesn't help a forger); `dns0x20_active_for` gates it globally
     (`DNS0X20_ENABLED`, default on) with a per-upstream opt-out
     (`DNS0X20_DISABLE`, comma-separated hostnames) per the RFC's own
     guardrail for upstreams that break on it. The verification side needed
     a new `qname_from_wire_case_preserving` in resolverd.c specifically:
     libdnswire's shared `name_from_wire` always lowercases (correct for
     cache keys/comparisons everywhere else), which would silently defeat
     0x20 if reused for the case check, so `response_matches_query` gained
     an `enforce_case` path using the case-preserving decode instead — any
     mismatch is treated as a forged/stray packet and dropped, same as an
     ID or QNAME-content mismatch. `make check-dns0x20` (a Python stub
     upstream with "echo" vs "corrupt" modes) confirms the case pattern
     varies across queries, a case-mismatched reply is rejected by default,
     and both `DNS0X20_ENABLED=0` and the per-upstream opt-out correctly
     restore acceptance. In CI.
   - **8767+9520 serve-stale/SERVFAIL-caching DONE 2026-07-01.** 9156 QNAME-min
     was skipped — it's genuinely inapplicable to a single-hop forwarder (no
     delegation chain to hide labels from; would require pulling forward
     Option B's iterative resolver), user chose to defer it rather than force
     it. For serve-stale: `cache_lookup`/`cache_load_valkey` gained an
     `allow_stale` parameter — the normal live-lookup path (`allow_stale=0`)
     now returns NULL on any expired entry (previously it served stale data
     unconditionally within a hardcoded 30s window as a latency
     optimization, regardless of upstream health, which the plan's own
     guardrail flagged as wrong: stale must be a failure fallback, not a
     default). `dns_resolve`'s upstream-failure branch (`rlen<12` **or** a
     real upstream response with `rcode==SERVFAIL` — RFC 8767 §3 treats both
     as the same failure condition, so a live SERVFAIL response no longer
     falls through and gets cached as a bogus empty-positive entry) now
     retries the same lookup with `allow_stale=1`, serving an already-expired
     entry if it's within `config SERVE_STALE_MAX` (default 3600s). Falling
     back to Valkey's persisted cache too, so the resilience survives a
     resolverd restart mid-outage, not just an in-memory hit. New
     `entry_expired_for()` computes how long ago an entry passed its TTL,
     shared by both cache layers. `serve_cached_entry()` factors out the
     ~45-line "populate result from a cache entry" block that used to be
     inlined in `dns_resolve`, since both the live-hit path and the new
     stale-fallback path need it. RFC 9520: `cache_servfail()` inserts a
     short-TTL (`SERVFAIL_CACHE_TTL`, default 30s) synthetic negative entry
     (same shape as an NXDOMAIN entry) when neither a fresh nor a stale
     answer exists, so a persistently failing name doesn't retrigger the
     failing upstream query on every subsequent lookup. Caught one bug along
     the way while wiring this up: `serve_cached_entry` fires
     `prefetch_async` in the background on every stale-serve — but that's
     precisely the moment upstream is known to be down, so `prefetch_worker`
     would almost always get back another SERVFAIL and (before this fix)
     cache *that* as a positive-but-empty entry, clobbering the good stale
     data it was trying to refresh. Fixed by having `prefetch_worker` skip
     the cache write when the refresh itself came back SERVFAIL (or no
     response at all). Test: `make check-serve-stale`
     (`tests/servfail_upstream.py`, a stub that answers the first query for a
     "primed" name with a real short-TTL answer then SERVFAILs everything
     after) confirms (a) a stale answer is served once the upstream starts
     SERVFAILing, and (b) an immediate repeat query for a name that only ever
     got SERVFAIL is answered without a second upstream query at all (log
     shows exactly one `QUERY` line for it) — proving the RFC 9520 cache
     suppressed the retry, not just resolverd happening not to ask. Gotcha:
     the stub's name-match had to be case-insensitive — resolverd's 0x20
     QNAME case randomization (previous item) mixes the case of what it
     sends upstream by default, which silently broke the "is this the primed
     name" check on the first attempt. In CI. The remaining resolverd items
     (8198 aggressive NSEC, 8914 EDE, 9462/9463 DDR/DNR, 6147 DNS64) and the
     mdnsd Discovery Proxy remain.
5. **DoQ** (`CLAUDE-DoQ.md`) — new transport, larger effort. **Landed
   2026-07-03; does not build on its documented OpenSSL floor since 2026-11-15
   — fixed by Phase 3, step 1.**
6. **eppd** (`CLAUDE-eppd.md`) — separate program. Gate on the
   public-vs-private-registry decision before starting phase 1 (core EPP).

---

## Phase 3 — Encrypted transports and client policy (specced 2026-12-27)

Goal: DoH that ordinary clients can use, in front of the resolver as well as the
authoritative server, with answers that depend on who is asking. Four specs,
interleaved here because each needs parts of the others. All of it is behind the
security-sensitive change gate.

Ordering rule: repair what is broken, then make every daemon see the real client,
then add transports, then add rules that depend on the client.

| Step | Work | Spec | Needs |
|-----:|------|------|-------|
| 1 | **Done** — `doqd` builds again (OpenSSL 4.0 floor); DoQ job in CI | doq-fixes, Fixes 1 + 2 | — |
| 2 | **Done** — resolverd accepts PROXY v2 | DoH3, Add 1 | — |
| 3 | **Done** — `relay_pool` and `dns_relay_loopback_to` only | DoH3, Add 2 (relay half) | — |
| 4 | **Done** — apid: split I/O, HTTP/2, one protocol per port, existing callers | apid-http2, Adds 1–3, 5, 6 | 3 |
| 5 | **Done** — apid: public DoH port, `doh_backend` | apid-http2, Add 4 | 2, 4 |
| 6 | **Done** — Policy engine, storage, tools | policy, Adds 1 + 2 | — |
| 7 | **Done** — Policy in dnsd, then resolverd | policy, Adds 3 + 4 | 6; 2 for relayed clients |
| 8 | **Done** — People and devices: bindings, tokens, certificates | policy, Add 6 | 5, 7 |
| 9 | **Done** — Remaining DoQ fixes: IPv6, certificate reload, streams, protocol errors | doq-fixes, Fixes 3–6 | 1 |
| 10 | **Done** — QUIC helpers, `doh3d` | DoH3, Add 2 (QUIC half) + Add 3 | 1–3, 9 |
| 11 | **Done** — `dohpath`, DDR for HTTP/2 and HTTP/3 | DoH3, Adds 4 + 5 | 5, 10 |
| 12 | **Done** — ASN and location | policy, Add 5 | 7 |
| 13 | **Done** — EDNS Client Subnet (optional; `filter` rules only, off by default) | policy, Add 7 | 12 |
| 14 | **Done** (real-table run open) — ASN from BGP routing data, with RPKI: lookup and `offline` first, then `online`, then `live` | policy, Add 8 | 12 |
| 15 | **Done** — Several instances: sync checks first (step 7 of the Add), then `only-on` | policy, Add 9 | 7; 14 only for ASN data |

Steps 1, 2, 3 and 6 are independent and can run in parallel. Step 9 may move
earlier; nothing before step 10 waits for it.

**Milestones**

- **After 5:** recursive DoH over HTTP/2 for clients inside `RESOLVERD_ALLOW`.
- **After 7:** different answers for different networks.
- **After 8:** phones and laptops identified by token, from any network. Until
  then, clients on public addresses are refused by `RESOLVERD_ALLOW`. Do not open
  that list as a stopgap: it would create an open resolver.
- **After 11:** HTTP/3, and automatic discovery.

**Release notes these steps require** (breaking for operators):

- `doqd` needs OpenSSL 4.0 (step 1).
- `apid`'s HTTPS port is HTTP/2 only (step 4). Port 8053 still speaks HTTP/1.0;
  `config:http1_port 0` makes it cleartext HTTP/2.
- All name servers of a zone need the same policy, and a daemon from before step 7
  ignores policy and answers everyone (step 7).

**Dated item:** OpenSSL 4.0 support ends **2027-05-14**. Move `doqd` and `doh3d`
(CI pin and deployments) to 4.2 LTS when it is released, planned for April 2027.

**Decision (sequencing):** Phase 3 does not block, and is not blocked by, the
remaining Phase 2 items. Step 1 goes first regardless: a shipped daemon does not
build (step 1 has since landed). Open owner decisions: none.

**Status 2026-12-28:** all 15 steps are implemented and merged (PRs #47–#53).
Open: the real-table run of step 14.

---

## Phase 4 — Key custody (specced 2026-12-28)

Spec: `CLAUDE-key-custody.md` (ADR-006, option B). Behind the security-sensitive
change gate.

| Step | Work | Spec | Needs |
|-----:|------|------|-------|
| 1 | **Done** — Never replace a key that cannot be read (CSA-KEY-001) | Fix 1 | — |
| 2 | **Done** — Key reload must not free keys in use (CSA-CONC-003) | Fix 2 | — |
| 3 | **Done** — Sealed format, key file, `secret.{c,h}` | Add 1 | — |
| 4 | **Done** — Readers in every daemon | Add 2 | 1, 3 |
| 5 | **Done** — Writers, schema 2.x switch | Add 3 | 2, 4 |
| 6 | **Done** — `tools/dns-secret` | Add 4 | 3, 5 |
| 7 | **Done** — Dashboard | Add 5 | 6 |
| 8 | KSK in an HSM — moved to Phase 6 | Add 6 | 5 |

**Release steps 1 and 2 on their own, before the rest.** Builds without them overwrite
an unreadable KSK, and crash when keys are reloaded under load, including during an
ordinary ZSK rollover. Open owner decisions: none.

**Release note:** `dnsd` no longer starts when a zone's DNSSEC key cannot be read;
`config:dnssec_key_error=servfail` limits that to the zone.

---

## Phase 5 — Valkey failure and recovery (specced 2026-12-29)

Spec: `CLAUDE-ha-dr.md` (ADR-007). Behind the security-sensitive change gate.

| Step | Work | Spec | Needs |
|-----:|------|------|-------|
| 1 | **Done** — A failed write is reported as failed (CSA-DATA-001) | Fix 1 | — |
| 2 | **Done** — An emptied Valkey: SERVFAIL, no new keys (CSA-KEY-002) | Fix 2 | — |
| 3 | **Done** — Secondaries get every record type, whole (CSA-PROTO-007) | Fix 3 | — |
| 4 | **Done** — Durable Valkey settings, and a check of them | Add 1 | — |
| 5 | **Done** — A serial never goes back | Add 3 | — |
| 6 | **Done** — `tools/dns-backup` | Add 2 | 2, 5 |
| 7 | **Done** — Runbook and drill | Add 6 | 3, 6 |
| 8 | **Done** — DNSSEC keys to the secondaries | Add 4 | 3 |
| 9 | **Done** — Sentinel | Add 5 | 1, 2, 5 |

**Release steps 1–3 on their own, before the rest.** Step 9 needs three hosts
to be of use. D1–D6 were accepted 2026-12-30.

---

## Phase 6 — Views, and the KSK in an HSM (specced 2026-12-31)

Specs: `CLAUDE-views.md`, `CLAUDE-ksk-hsm.md`. Behind the security-sensitive change gate.

| Step | Work | Spec | Needs |
|-----:|------|------|-------|
| 1 | **Done** — CDS and CDNSKEY signed by the KSK (CSA-DNSSEC-003) | ksk-hsm Fix 1 | — |
| 2 | **Done** — A KSK rollover waits for the parent's DS (CSA-KEY-004) | ksk-hsm Fix 2 | 1 |
| 3 | **Done** — View zones, and answers from them | views Add 1 | — |
| 4 | **Done** — `view` in a policy | views Add 2 | 3 |
| 5 | **Done** — Writing records into a view | views Add 3 | 3 |
| 6 | **Done** — Views on the secondaries | views Add 4 | 3 |
| 7 | **Done** — Stored signatures, `ksk-signer`, rollover | ksk-hsm Adds 1–3 | 1, 2 |
| 8 | **Done** — Secondaries, dashboard, runbook | ksk-hsm Add 4 | 7 |

**Release steps 1 and 2 on their own, first.**

---

## Phase 7 — TLS to Valkey (specced 2026-12-31)

Spec: `CLAUDE-valkey-tls.md`. Behind the security-sensitive change gate. T1–T6 accepted
2026-12-31.

| Step | Work | Spec | Needs |
|-----:|------|------|-------|
| 1 | **Done** — TLS in the shared client | Add 1 | — |
| 2 | **Done** — The Python client and the tools | Add 2 | 1 |
| 3 | Warning before a certificate expires | Add 3 | 1, 2 |
| 4 | Setup, switch-over, renewal, drill | Add 4 | 1–3 |

Release steps 1 and 2 together. Do not switch a site over before step 3.

---

## Out-of-band (not part of the sequence)

- **Skill edits:** apply `c-security-audit-improvements.md` and
  `c-security-audit.patch.md` to the `c-security-audit` skill via Settings →
  Capabilities (the skill can't be edited from a session). Anytime.
- **Research:** `CLAUDE-sec.md` is a DNS-security literature-review playbook;
  run it in parallel, it gates nothing. Outputs land under `research/`.

---

## Definition of Done (applies to every Phase 0/2 item)

From `CLAUDE.md` (Phase 3 items included):
- Tests added/updated (unit + fuzz-corpus entry for any parser change).
- `make debug` (ASan/UBSan) and `make` build clean with `-Werror`.
- The relevant `make check-*` runs and its output is shown, not asserted.
- Docs in sync: RFC-coverage list, Valkey schema, `CLAUDE.md` ownership table,
  `CLAUDE-index.md` status, and this file.
- Security-sensitive gate satisfied where applicable (all of Phase 0; any
  wire/crypto/TLS/sandbox/Valkey-boundary change in Phase 2).
