# CLAUDE-*.md index — spec map

Single front page for the spec set. Maps every file to its component, lists each
feature by Add-number and status, and gathers the cross-cutting roadmap and
reference-only RFCs. Keep this in sync when adding or promoting items.

## Status legend

- **Specced** — full spec: exact-location anchors, guardrails, acceptance, tests.
- **Complementary** — lighter spec (anchor + intent), same file.
- **Conditional** — a forward requirement; not actionable against current code.
- **Follow-on** — design-heavy, deliberately deferred behind other Adds.
- **Roadmap** — deferred future work with a stated trigger.
- **Reference** — no code; read-and-track only.
- **Done** — already implemented in the monolith / `dns_client`.

## File map

| File | Component | Covers |
|------|-----------|--------|
| `CLAUDE.md` | (root) | Master instructions *(pre-existing)* |
| `specs/CLAUDE-fixes.md` | dnsd | Code-defect fixes — **done**, archived untracked |
| `specs/CLAUDE-migration.md` | all | Monolith → daemons decomposition checklist *(pre-existing)* |
| `specs/CLAUDE-hidden-master.md` | dnsd | Hidden-master / public-secondary — **done**, archived untracked |
| `specs/CLAUDE-loadbalance.md` | dnsd | A/AAAA rotation + health checks — **done**, archived untracked |
| `specs/CLAUDE-forwarder.md` | dnsd | Out-of-zone forwarding — **done**, archived untracked |
| `specs/CLAUDE-discovery.md` | dnsd | Automatic FQDN registration — **done**, archived untracked |
| `CLAUDE-architecture.md` | all | System-level ADRs: 003 schema, 004 atomicity, 005 data access and cache, 006 keys, 007 HA/DR (`CLAUDE-ha-dr.md`) — **accepted and built**; 008 embedded store — pilot in resolverd |
| `specs/CLAUDE-rfc-additions.md` | dnsd | Batch 1–2: Adds 1–5 + doc reconciliations — **done**, archived untracked |
| `specs/CLAUDE-rfc-additions-batch3.md` | dnsd (+libdnswire) | Batch 3: Adds 7–10 done (Add 8/9471 done 2026-07-06, alongside eppd's dnsd prerequisites); Add 11 (9824) deliberately deferred as a follow-on — archived untracked |
| `specs/CLAUDE-rfc-additions-batch4.md` | dnsd | Batch 4: Add 12 (2317, Done) + 3258 anycast note (Done) — archived untracked |
| `CLAUDE-ENUM.md` | dnsd + apid | ADR-001 (ratified), Add 6 (ENUM, done) + provisioning helper (done 2026-07-06, `POST /enum/provision` in apid, `make check-enum-provision`); ENUM in its own zone (`make check-enum-zone`); two instances **dropped** 2026-12-31. Open: number portability, EPP federation |
| `CLAUDE-eppd.md` | eppd | ADR-002, registry back-end (phased) — **Phase 1+2+3 ALL DONE** 2026-07-06 (session shell + domain/host/contact/org check/create/info/update/delete + zone:* publish pipeline incl. DS; registrar ownership + association guards; RFC 9154 secure authInfo; RFC 5910 DS mapping; RFC 5731 transfer+renew; RFC 3915 RGP + background sweep; RFC 5730 poll + RFC 8590 changePoll; RFC 8748 fee (flat informational); RFC 8543 org object; also required three dnsd prerequisites: RFC 9471 referrals + multi-value NS + signed DS-at-cut read path, plus an unrelated pre-existing dnsd RRSIG signer-name bug fixed along the way — see CLAUDE.md's eppd section); only RDAP/escrow/EPP-for-ENUM remain open (not required for a private/internal registry) |
| `specs/CLAUDE-libdnswire.md` | libdnswire | Shared wire codec extraction + conformance — **done** (fuzzer-harness-location cleanup optionally remains), archived untracked |
| `specs/CLAUDE-certd.md` | certd | PKI: ACME/EST extraction (done) + ARI (Add 1, done) + tls-alpn-01/RFC 8738 IP identifiers (Add 2/3, done 2026-07-06, `make check-acme-challenges`) + RFC 8659 CAA pre-flight (done 2026-07-06, `make check-caa`; TLSA integration was already done elsewhere — dnsd, mistracked here) + RFC 8739 STAR recurrent orders (done 2026-07-06, `make check-star`) — **entire checklist closed**, archived untracked |
| `specs/CLAUDE-mdnsd.md` | mdnsd | mDNS/DNS-SD extraction + Discovery Proxy (Add 1) + DSO/Push (Add 2) + SRP (Add 3, registration handler lives in dnsd) — **done**, archived untracked |
| `specs/CLAUDE-resolverd.md` | resolverd | Forwarding/validating cache, Option A — **done** (Add 1 skipped, Adds 2–7 done), archived untracked |
| `specs/CLAUDE-DoQ.md` | doqd | RFC 9250 DNS-over-QUIC sidecar — **done** (Gaps 1–3; Gap 4, resolverd outbound DoQ client, deferred by the plan itself), archived untracked |
| `CLAUDE-rfc-skipped.md` | (triage) | Exclusion record with reasons |
| `CLAUDE-roadmap.md` | all | Execution order (Phase 0 security → 1 ADRs → 2 features → 3 encrypted transports + client policy) |
| `CLAUDE-update-auth.md` | dnsd | Audit fixes: UPDATE fails closed, TSIG time/key/algorithm, transfers require TSIG — **done 2026-11-15** |
| `CLAUDE-dnssec-denial.md` | dnsd (+libdnswire, resolverd check) | Audit fixes: KSK key tag, NODATA vs NXDOMAIN, RFC 9824 compact denial (promotes Add 11) — **done 2026-11-15** |
| `CLAUDE-tcp-transport.md` | dnsd | Audit fixes: plain TCP vs DoT per listener; stream-listener bounds — **done 2026-11-15** |
| `CLAUDE-apid-auth.md` | apid (+libdnswire) | Audit fixes: `/list` + `/zone` mTLS-only, DDNS suffix ACL + key/value hygiene — **done 2026-11-15** |
| `CLAUDE-resolverd-cache.md` | resolverd | Audit fixes: cache/LRU locking, TSan build + stress target — **done 2026-11-15** |
| `CLAUDE-client-identity.md` | dnsd, apid, doqd (+libdnswire) | Audit fixes: real v4/v6 client, PROXY v2 from front-ends, RRL keying — **done 2026-11-15** |
| `CLAUDE-medium-fixes.md` | dnsd, resolverd, apid, mdnsd, certd, doqd, dashboard, libsandbox | Audit fixes: Phase 0b step 7, the remaining Medium findings — **done 2026-11-15** |
| `CLAUDE-low-fixes.md` | certd, dnsd, resolverd, dashboard, eppd | Audit fixes: Phase 0b step 8, the Low findings — **done 2026-11-16** |
| `CLAUDE-perf.md` | libdnswire, dnsd, resolverd (+ sidecars' Valkey wrappers) | PERF-001..007 + the `vkc_` repoint of dnsd/resolverd — **done 2026-11-16** (PERF-004 decided against) |
| `CLAUDE-doq-fixes.md` | doqd (+Makefile, CI) | OpenSSL 4.0 floor, DoQ in CI, IPv6, certificate reload, stream handling, protocol errors — **done** |
| `CLAUDE-DoH3.md` | doh3d (new), resolverd, libdnswire, libquicsrv + relay_pool (new) | PROXY v2 in resolverd, DoH over HTTP/3 to resolverd, `dohpath`, DDR — **done 2026-12-28** |
| `CLAUDE-apid-http2.md` | apid (+dashboard) | HTTP/2 over TLS, HTTP/1.0 cleartext, public DoH port with `doh_backend` — **done** |
| `CLAUDE-policy.md` | libpolicy (new), dnsd, resolverd, apid, doh3d, dashboard | Answers filtered by network, ASN, location, person or device — **done 2026-12-28**; not yet run with full-size BGP tables |
| `CLAUDE-key-custody.md` | libsecret (new), all daemons, tools, dashboard | ADR-006: two key-handling fixes (CSA-KEY-001, CSA-CONC-003), then private keys and shared secrets encrypted in Valkey — **done**: fixes and Adds 1–5 2026-12-29, Add 6 (HSM) 2026-12-31 in `CLAUDE-ksk-hsm.md` |
| `CLAUDE-ha-dr.md` | dnsd, libdnswire, eppd, apid, certd, tools | ADR-007: three fixes (CSA-DATA-001, CSA-KEY-002, CSA-PROTO-007), **done 2026-12-29**, durability, backup and restore, serials, key copy, runbook (Adds 1–4, 6), **done 2026-12-30**. D1–D6 accepted 2026-12-30. Sentinel (Add 5) **done 2026-12-30** |
| `CLAUDE-views.md` | dnsd, libpolicy, apid, dashboard | Split-horizon views, Adds 1–4 — **done** 2026-12-31 (`make check-views`) |
| `CLAUDE-ksk-hsm.md` | dnsd, tools, dashboard | KSK in an HSM (PKCS#11), and two bugs in KSK rollovers (CSA-DNSSEC-003, CSA-KEY-004), **fixed 2026-12-31**. Adds 1–4, the HSM, **done** 2026-12-31 (`make check-ksk-hsm`) |
| `CLAUDE-valkey-tls.md` | libdnswire, dnsd, dashboard, tools | TLS to Valkey and Sentinel, Adds 1–4 **done** 2026-12-31 (`make check-valkey-tls`, `check-sentinel-tls`, `check-tls-switch`) |
| `CLAUDE-resolver-types.md` | resolverd, libdnswire | Records of every type, UDP sizes, RFC 8198 wildcard proof — **built** 2027-01-02 (`make check-resolver-types`). |
| `CLAUDE-resolver-validate.md` | resolverd | Signature times, denials that fit the question, validated refresh — **built** 2027-01-02 (`make check-resolver-validate`) |
| `CLAUDE-resolver-anchors.md` | resolverd | Anchors with a zone: unsigned answers refused, DS chain, wildcard proof, `--flush` — **built** 2027-01-02 (`make check-resolver-anchors`) |
| `CLAUDE-ksk-revoke.md` | dnsd, dns-secret | The replaced KSK is published with the REVOKE bit for 30 days (RFC 5011) — **built** 2027-01-02 (`make check-ksk-revoke`). Open: KSKs in an HSM |
| `CLAUDE-resolver-ad.md` | resolverd | AD flag, RFC 5011 anchors, validation status of stored records — **built** 2027-01-02 (`make check-resolver-ad`) |
| `CLAUDE-ds-parent.md` | dnsd | DS of child zones from the parent, proofs for delegations without a DS — **built** 2027-01-02 (`make check-ds-parent`) |
| `CLAUDE-dname.md` | dnsd, apid, dashboard, resolverd | RFC 6672 DNAME: redirection, input checks, validation, owner names in the resolver cache — **built** 2027-01-02 (`make check-dname`) |
| `CLAUDE-wildcard-naptr.md` | dnsd, libdnswire, apid, dashboard | RFC 4592 wildcards, RFC 3403 NAPTR fields, several SRV/NAPTR at one name — **built** 2027-01-01 (`make check-wildcard`, `check-rrset-write`, `check-dashboard-rdata`) |
| `CLAUDE-anycast.md` | dnsd, resolverd, doqd, doh3d, apid, eppd, mdnsd, certd, tools | Listen addresses and anycast, Adds 1–8 — **specced and built 2026-12-31**; the internet announcement waits for address space (D11). D6, D9, D10 are proposals |
| `SECURITY_AUDIT.md` | all | Finding ledger (stable `CSA-*` IDs); last full audit 2026-11-15 @ `b0a6b32`; all findings are fixed, the last ones 2026-12-29 |
| `CLAUDE-index.md` | (this file) | The map |

---

## Audit fixes — 2026-11-15 (`SECURITY_AUDIT.md` @ `b0a6b32`)

Keyed by finding ID, numbered "Fix N" per file — not part of any Add sequence.
Suggested order: top to bottom (authentication first, then the answers every
validator and resolver sees, then availability).

| Finding | Sev | Fix | Status | File |
|---------|-----|-----|--------|------|
| CSA-AUTH-001 | Critical | Unsigned UPDATE refused unless allow-listed | **Done** 2026-11-15 | update-auth, Fix 1 |
| CSA-AUTH-002 | High | TSIG time window, key name, single algorithm | **Done** 2026-11-15 | update-auth, Fix 2 |
| CSA-AUTH-003 | High | `/list` mTLS-only | **Done** 2026-11-15 | apid-auth, Fix 1 |
| CSA-AUTH-004 | High | `/zone` mTLS-only; DDNS suffix ACL + name/value hygiene in apid | **Done** 2026-11-15 | apid-auth, Fix 2 + 3 |
| CSA-AUTH-005 | Medium | Transfers require TSIG when configured; strict CIDR | **Done** 2026-11-15 | update-auth, Fix 3; medium-fixes 7a |
| CSA-INJ-002 | Medium | JSON-escape the query log | **Done** 2026-11-15 | medium-fixes 7b |
| CSA-SBX-001 | Medium | seccomp TSYNC; threads start after the sandbox | **Done** 2026-11-15 | medium-fixes 7c |
| CSA-AUTH-007 | Medium | resolverd client ACL; working `--no-dnssec`/`--no-mdns` | **Done** 2026-11-15 | medium-fixes 7d |
| CSA-DOS-003 | Medium | apid thread per connection, capped | **Done** 2026-11-15 | medium-fixes 7e |
| CSA-DOS-005 + CSA-INJ-001 | Medium | mdnsd direct GETs, scheduled delay, on-link only | **Done** 2026-11-15 | medium-fixes 7f |
| CSA-WEB-001 | Medium | Dashboard CSRF token + hardened session cookie | **Done** 2026-11-15 | medium-fixes 7g |
| CSA-SBX-002 | Medium | apid/certd/mdnsd/doqd on libsandbox (seccomp audit by default) | **Done** 2026-11-15 | medium-fixes 7h |
| CSA-DNSSEC-001 | High | KSK key tag from the KSK encoding (+ whole-RRset DNSKEY signature) | **Done** 2026-11-15 | dnssec-denial, Fix 1 |
| CSA-PROTO-001 | High | Name existence decides NODATA vs NXDOMAIN; empty non-terminals via the dnsd-owned `zidx:*` index | **Done** 2026-11-15 (2a + 2b, D2 = A) | dnssec-denial, Fix 2 |
| CSA-DNSSEC-002 | High | RFC 9824 compact denial (= dnsd Add 11), NSEC or NSEC3 per `dnssec_nsec_mode` | **Done** 2026-11-15 (D1: keep selector) | dnssec-denial, Fix 3 |
| CSA-PROTO-002 | High | Listener sets the transport for `dot_thread` | **Done** 2026-11-15 | tcp-transport, Fix 1 |
| CSA-DOS-002 | Medium | Connection cap, handshake timeout, checked `pthread_create` | **Done** 2026-11-15 | tcp-transport, Fix 2 |
| CSA-NET-003 | High | Real v4/v6 client (`client_addr_t`) through dnsd; IPv6 ACL entries; v6-aware cookies | **Done** 2026-11-15 | client-identity, Fix 1 |
| CSA-AUTH-006 | Medium | PROXY v2 on the apid/doqd → dnsd loopback hop, honoured only from loopback | **Done** 2026-11-15 | client-identity, Fix 2 |
| CSA-DOS-004 | Medium | RRL keyed on client prefix + zone (negative) / qname+qtype (positive); no bucket reset | **Done** 2026-11-15 | client-identity, Fix 3 |
| CSA-CONC-001 | High | Single cache mutex for hash + LRU + count | **Done** 2026-11-15 | resolverd-cache, Fix 1 |
| — | — | TSan build + stress target + CI job | **Done** 2026-11-15 | resolverd-cache, Fix 2 |

Found while fixing, not in the ledger, **fixed 2026-11-15**: multi-RR RRsets signed per record; DNSKEY/CDS/DS answered at any name; resolverd validator picked the first DNSKEY for every RRSIG; ZONEMD drift with live ddns leases; non-primary zone serial reset on reload (see `CLAUDE-dnssec-denial.md` implementation notes).

Also found while fixing step 7, **fixed**: the dashboard's Valkey client hung on
any bulk reply already buffered with its header; dnsd's query log moved to
stderr after the first config reload when started as root; and CI had no
`valkey-cli`, so ~50 integration checks had been skipping (see
`CLAUDE-medium-fixes.md`).

| Finding | Sev | Fix | Status | File |
|---------|-----|-----|--------|------|
| CSA-MEM-001 | Low | certd EST 202 retry double free | **Done** 2026-11-16 | low-fixes 8a |
| — | Phase-0 residual | `csprng_u16` fails closed (no `rand()` fallback) | **Done** 2026-11-16 | low-fixes 8b |
| CSA-MEM-002 | Low | TSIG alg name / IXFR authority / forwarder TC bounds | **Done** 2026-11-16 | low-fixes 8c |
| CSA-WEB-002 | Low | Login throttle: trusted proxies only, bounded table | **Done** 2026-11-16 | low-fixes 8d |
| CSA-DOS-006 | Low | Secondary NOTIFY: cached primary, TSIG, rate limit | **Done** 2026-11-16 | low-fixes 8e |
| CSA-CRYPTO-001 | Low | EPP: hashed passwords, constant-time compare, cert binding, lockout | **Done** 2026-11-16 | low-fixes 8f |
| CSA-CONC-002 | Low | No full reload on serial bumps; reset-free config load | **Done** 2026-11-16 (struct swap not done — see 8g) | low-fixes 8g |

Also found while fixing step 8, **fixed**: dnsd regenerated an unset cookie
secret on every reload (BADCOOKIE after any UPDATE); `zone_upsert` rewrote
unchanged fields under query threads; certd crashed on a STAR refresh in a
fresh process (NULL account key) and sent empty ACME nonces to a private CA
(see `CLAUDE-low-fixes.md`).

Step 9 (tooling), **done 2026-11-16**: `make fuzz-dnsd` (libFuzzer over
`dns_process` + TSIG/SIG(0) parsers, in CI) — it found and we fixed an
out-of-bounds read in the UPDATE parser (RR header length check off by one);
dnsd TSan under UPDATE + query + reload load (`check-reload-tsan`, in CI).

Not yet specced (open in the ledger): none — PERF-001..007 are in `CLAUDE-perf.md`.

Release notes required by these fixes: unsigned UPDATE stops working by
default (update-auth Fix 1); `hmac-sha1`/`hmac-md5` TSIG clients are rejected
(update-auth Fix 2); advertised KSK key tags change by +1 (dnssec-denial
Fix 1); online NSEC3 is no longer produced if D1 = Option A (dnssec-denial
Fix 3). Signed zone transfers changed on the wire (CSA-PROTO-003): with a TSIG
key set, a `dnsd` from before 2026-12-29 and a later one refuse each other's
transfers. Upgrade primary and secondaries together; until then a secondary keeps
answering from what it holds, up to the SOA expire time. A query signed with a wrong
key now gets NOTAUTH instead of an answer. Secondaries transfer every zone in full
once after the upgrade (CSA-PROTO-004). A zone whose serial had already fallen behind
its `zone_table` entry is reported in `dnsd`'s log at start: set its counter above the
serial that the secondaries hold. Secondaries may have missed changes for good
(CSA-PROTO-005): after upgrading the primary, delete `xfr:<zone>:serial` on each secondary
once, for a full transfer. A secondary answers SERVFAIL for a zone it has never loaded
(CSA-PROTO-006); one that its primary does not serve stays that way.

---

## dnsd — authoritative server

Feature Adds are a single 1–12 sequence **spread across four files** — note Add 6
lives in `CLAUDE-ENUM.md`, not the additions files.

| Add | RFC | Feature | Status | File |
|----:|-----|---------|--------|------|
| 1 | 1794 | Round-robin RRset rotation | **Done** (config:rr_rotate; per-name djb2 counters; emit_addr_rrset + CNAME-hop + wildcard paths; `make check-rr-rotate`) | rfc-additions |
| 2 | 5782 | DNSxL (DNSBL/DNSWL) synthesis | **Done** (dnsxl_try synthesis handler; config:dnsxl_zones; `make check-dnsxl`) | rfc-additions |
| 3 | 9460 | SVCB / HTTPS records (64/65) | **Done** (TLV; dnsd serves; apid writer TODO) | rfc-additions |
| 4 | 9077 | NSEC/NSEC3 + negative-response TTL | **Done** | rfc-additions |
| 5 | 7477 | CSYNC record (62) | **Done** (pipe serial\|flags\|NS,A,AAAA; dnsd serves+AXFR; DNSSEC-signed; `make check-csync`) | rfc-additions |
| 6 | 6116/6117/6118 | ENUM profile over NAPTR | **Done** (config:enum_apex; NAPTR `\|`-in-regexp parser fix; Enumservice warning; `make check-enum`) | ENUM |
| 7 | 8976 | ZONEMD (63) | **Done** (SIMPLE/SHA-384, `zonemd_compute` reuses the AXFR encoders; PR #39, 2026-06-30) | batch3 |
| 8 | 9471 | Glue in referrals | **Done** (dnsd zone-cut/referral engine; done 2026-07-06 as an eppd prerequisite) | batch3 |
| 9 | 1982 | Serial-number arithmetic | **Done** (libdnswire + IXFR uses serial_lt) | batch3 |
| 10 | 9715 | UDP fragmentation avoidance | **Done** | batch3 |
| 11 | 9824 (+4470) | Compact denial of existence | **Done** 2026-11-15 as the fix for CSA-DNSSEC-002 (NSEC + NSEC3 forms) | `CLAUDE-dnssec-denial.md`, Fix 3 |
| 12 | 2317 | Classless reverse delegation | **Done** (dnsd already wire-capable — CNAME chain + co-hosted subzone PTR, DNSSEC-signed; `POST /reverse/classless` provisioning in apid; `make check-2317`) | batch4 |

Complementary (batch3) — **all Done, batch 3 fully closed 2026-07-01**:
- **9103 XoT Done** — server-side ALPN was a latent conformance bug
  (`SSL_CTX_set_alpn_protos` is the client-side API and is a silent no-op on a
  server `SSL_CTX`; fixed via `SSL_CTX_set_alpn_select_cb`); `make check-xot`.
- **9859 generalized NOTIFY Done** — `notify_job_t`/`notify_build_packet` carry
  a qtype; `notify_parent()` NOTIFYs a configured
  `config:[zone:<z>:]parent_notify_target` with CDS/CDNSKEY on KSK rollover
  phase transitions; `make check-parent-notify`.
- **9660 ZONEVERSION Done** — EDNS option 19; echoes the answering zone's
  LABELCOUNT + SOA serial, opt-in only, omitted when no zone matched;
  `make check-zoneversion`.
- **9567 error reporting Done** — EDNS0 Report-Channel option 18
  (`config:error_report_agent`), unconditional (not gated on EDE), omitted when
  unset or when the agent would be a subdomain of the answering zone (§4 MUST
  NOT); `make check-error-reporting`.

Deployment note (batch4): **3258 Done** — mostly operational guidance (no
protocol code: zone-data consistency choice, per-node `config:nsid`, keep
AXFR off the anycast service IP), plus the one concrete optional add it names:
CHAOS-class `id.server`/`hostname.bind` (RFC 4892 / BIND convention) so
`dig CH TXT id.server` reveals which anycast node answered, reusing
`config:nsid`; class-gated (an `IN`-class query for the same name is
unaffected); `make check-id-server`.
Doc reconciliations (rfc-additions): 8484 Done, 2671→6891, 3833/7626
coverage matrix, 8499/9499, **NAPTR = 3403** (header mislabels it 9250).

---

## resolverd — forwarding/validating cache (Option A) — **fully closed 2026-07-02**

| Add | RFC | Feature | Status |
|----:|-----|---------|--------|
| 1 | 9156 | QNAME minimisation | **Skipped** 2026-07-01 — inapplicable to a single-hop forwarder (no delegation chain to hide labels from); would require pulling forward Option B's iterative resolver, so deferred rather than forced |
| 2 | 8198 | Aggressive use of DNSSEC-validated cache | **Done** (`make check-aggressive-nsec`) |
| 3 | 8767 + 9520 | Serve-stale + failure caching | **Done** (`make check-serve-stale`) |
| 4 | 5452 | Resilience to forged answers (port + 0x20) | **Done** (port + transaction ID were already CSPRNG from the Phase-0 security pass; 0x20 QNAME case randomization added — `dns0x20_mix`/`dns0x20_active_for` in resolverd, case-sensitive verification via a case-preserving question decode, per-upstream opt-out; `make check-dns0x20`) |
| 5 | 8914 | Extended DNS Errors (generation) | **Done** (`make check-ede`) |
| 6 | 9462 / 9463 | DDR / DNR | **Done** (`make check-ddr`); RFC 9463 DNR explicitly out of scope (host-side, not resolver-side) |
| 7 | 6147 | DNS64 (NAT64 AAAA synthesis) | **Done** (`make check-dns64`; DNSSEC guardrail: synthesis skipped whenever the AAAA NODATA validated SECURE — this also surfaced and fixed a `serve_cached_entry` bug that was losing `dnssec_status` on cache hits) |

Roadmap (Option B — iterative): 8109 priming, 8806 root-on-loopback, full
delegation following, 5011 trust-anchor rollover. Full detail archived at
`specs/CLAUDE-resolverd.md`.

---

## certd — PKI (ACME + EST)

Done: 8555 (ACME DNS-01), 7030 (EST).

| Add | RFC | Feature | Status |
|----:|-----|---------|--------|
| 1 | 9773 | ACME Renewal Information (ARI) | **Done** (`ari_cert_id`/`ari_fetch_window` in certd; falls back to the fixed-threshold check when unavailable; `make check-ari`) |
| 2 | 8737 | ACME TLS-ALPN-01 | **Done** 2026-07-06 (`make check-acme-challenges`) |
| 3 | 8738 | ACME for IP identifiers | **Done** 2026-07-06 (`make check-acme-challenges`) |

Integration, all done: TLSA/DANE (6698/7671) for issued certs (published by dnsd),
CAA pre-flight (8659), STAR short-term certs (8739).

---

## mdnsd — multicast DNS / DNS-SD

Done: 6762 (mDNS), 6763 (DNS-SD).

| Add | RFC | Feature | Status |
|----:|-----|---------|--------|
| 1 | 8766 | Discovery Proxy (mDNS ↔ unicast DNS-SD) | **Done** 2026-07-02 (`make check-dp`) |
| 2 | 8490 + 8765 | DSO + DNS Push Notifications | **Done** 2026-07-03 (`make check-dso`) |
| 3 | 9665 + 9664 | SRP + UPDATE leases | **Done** 2026-07-03 (`make check-srp`; registration handler lives in dnsd, not mdnsd) |

References: 8882, 7558, 8552/8553.

---

## doqd — DNS-over-QUIC sidecar

| Gap | RFC | Feature | Status |
|----:|-----|---------|--------|
| 1 + 2 | 9250 | `doqd` binary + QUIC↔loopback bridge (relays framed messages to dnsd's loopback DNS port, same pattern as apid's DoH) | **Done** (needs OpenSSL ≥ 4.0; CI job `doq`) |
| 3 | 9250 | `_853._udp` TLSA on dnsd's side (cert_publish_tlsa sibling to DoT's `_853._tcp`) | **Done** |
| 4 | 9250 | resolverd outbound DoQ client | Roadmap (ship when an actual DoQ upstream is needed) |

Needs OpenSSL ≥ 4.0 in practice: the server-side QUIC API (`SSL_new_listener` /
`SSL_accept_connection` / `SSL_accept_stream`) exists from 3.5, but
`SSL_get_peer_addr` only from 4.0, which is what the `doqd-ossl-sanity`
Makefile gate requires. The rest of the fleet stays on the 3.0+ floor.

| Fix | Problem | Status |
|----:|---------|--------|
| 1 | Build broken on 3.5/3.6; raise the floor to 4.0 (D1 decided) | **Done** |
| 2 | Not in CI; `check-doq` cannot build out of tree and skips silently | **Done** |
| 3 | IPv4 only | **Done** |
| 4 | Certificate chain grows on each reload | **Done** |
| 5 | One unfinished stream blocks the connection | **Done** |
| 6 | Non-zero message ID accepted | **Done** |

Full detail: `CLAUDE-doq-fixes.md`.

---

## doh3d — DNS-over-HTTP/3 sidecar for resolverd (new)

| Add | RFC | Feature | Component | Status |
|----:|-----|---------|-----------|--------|
| 1 | — | PROXY v2 on loopback listeners | resolverd | **Done** |
| 2 | — | Shared QUIC helpers and relay pool | libquicsrv, relay_pool | **Done** |
| 3 | 9114, 9204, 8484 | HTTP/3 listener relaying to resolverd | doh3d | **Done** (`make check-doh3`) |
| 4 | 9461 | `dohpath` SvcParamKey | libdnswire | **Done** (`make check-svcb`) |
| 5 | 9462 | DoH over HTTP/2 and HTTP/3 in DDR | resolverd | **Done** (`make check-ddr`) |

Full detail: `CLAUDE-DoH3.md`.

---

## apid — HTTP/2 and public DoH

| Add | RFC | Feature | Status |
|----:|-----|---------|--------|
| 1 | — | Separate request handling from HTTP/1.0 I/O | **Done** |
| 2 | 9113 | HTTP/2 front end (nghttp2) | **Done** |
| 3 | 9113 | One protocol per port; `config:http1_port` | **Done** |
| 4 | 8484 | `config:doh_tls_port`, `config:doh_backend` | **Done** |
| 5 | 8484 | DoH request-handling fixes | **Done** |
| 6 | — | Existing HTTP/1.x callers | **Done** |

Full detail: `CLAUDE-apid-http2.md`.

---

## Client policy — dnsd and resolverd

| Add | Feature | Component | Status |
|----:|---------|-----------|--------|
| 1 | Policy engine | libpolicy | **Done** (`make check-policy`, `make fuzz-policy`) |
| 2 | Storage, activation, rollback, test tool | Valkey, apid, dashboard | **Done** (`make check-policy-store`) |
| 3 | Enforcement in dnsd | dnsd | **Done** (`make check-policy-dnsd`) |
| 4 | Enforcement in resolverd | resolverd | **Done** (`make check-policy-resolverd`); including the token exception |
| 5 | ASN and location (MMDB) | libpolicy | **Done** (`make check-policy-geo`) |
| 6 | People and devices: bindings, tokens, certificates | apid, doh3d, dnsd, libdnswire | **Done** (`make check-policy-identity`, `check-doh3`) |
| 7 | EDNS Client Subnet (7871) | dnsd | **Done** (`make check-policy-geo`) |
| 8 | ASN from BGP routing data, with RPKI (6811, 6396); `live`, `online` and `offline` sources in a configurable priority, or named per policy | asnfeedd + tools (new), libpolicy | **Done**; real-table run open |
| 9 | Several instances: `only-on`, sync checks | libpolicy, tools, dashboard | **Done** |

Full detail: `CLAUDE-policy.md`.

---

## eppd — registry back-end (phased)

| Phase | RFCs | Status |
|-------|------|--------|
| 1 (core) | 5730, 5734, 5731, 5732, 5733 | **Done** 2026-07-06 |
| 2 (security + lifecycle) | 9154, 3915, 5910 | **Done** 2026-07-06 |
| 3 (extensions) | 8748, 8543, 8590 | **Done** 2026-07-06 |
| Companion | 9082/9083 (RDAP), 8909/9022 (escrow) | Conditional (public TLD) |
| ENUM | 4114, 5076 | Roadmap |

---

## libdnswire — shared codec

Owns (identical for all daemons): 1035, 3597, 4034, 6891, 4343, 2181, **1982**
(moved from dnsd Add 9). Conformance tests: 9267, 8906. Critical contract: the
canonical-form (4034 §6) code is shared so `dnsd` signing and `resolverd`
validation never diverge.

---

## Cross-cutting roadmap

| Item | RFCs | Where |
|------|------|-------|
| ENUM number portability | 4769 | ENUM |
| ENUM EPP federation | 4114, 5076 | ENUM / eppd |
| resolverd iterative (Option B) | 8109, 8806, 5011 | resolverd |
| resolverd outbound DoQ client | 9250 | resolverd / doqd |
| OpenSSL 4.2 LTS for doqd + doh3d (4.0 support ends 2027-05-14) | — | roadmap, Phase 3 |
| eppd public-registry obligations | 9082/9083, 8909/9022 | eppd |
| Parked dnsd candidates | 9432, 9276, 8020, 7766, 9250, 7314 | skipped (borderline) |

## Reference-only (no code)

9199, 9210, 8624, 6781, 7583, 9905, 9906, 9499, 9076, 3833, 7626, 8499, 1912,
2182, 1536, 3425, 7129, 8552, 8553, 8882, 7558, 6471, 9267, 8906. Full skip
rationale: `CLAUDE-rfc-skipped.md`.

---

## Suggested build order

1. **libdnswire** — unblocks the rest; lock the sign/validate canonical-form gate.
2. **certd** — smallest, mostly extraction; add ARI.
3. **mdnsd** / **resolverd** — extract, then Option A / Discovery Proxy.
4. **dnsd** batches — ongoing on the monolith; correctness items (9077, 1982,
   9715) first, features (9460, 8976) next.
5. **eppd** — separate program; gate on the public-vs-private decision.

## Conventions

- "Add N" numbering is **per component**, except dnsd's single 1–12 sequence
  that spans the four dnsd files (Add 6 = ENUM, in `CLAUDE-ENUM.md`).
- Every specced entry carries: exact-location anchor, `do NOT` guardrails,
  acceptance criteria, shell test.
- Promoting an item from `CLAUDE-rfc-skipped.md` updates both that file and this
  index.
