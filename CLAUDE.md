# CLAUDE.md — Target architecture for the dns_server project

This document describes the **target** architecture and the migration path to
reach it. The current code is a single ~5000-line `dns_server.c` that bundles
the authoritative server, an mDNS responder, ACME and EST PKI clients, an
embedded HTTP/HTTPS management plane, a DoH endpoint, and a first-boot config
portal. Those concerns have different trust models, lifecycles, and failure
modes and must be separated.

Use this file to guide refactoring. Do not attempt the whole split in one pass —
follow the migration order at the bottom. Each step must leave the system
buildable and passing `make check`.

> `specs/CLAUDE-migration.md` is the step-by-step tracker. The prerequisite defect
> fixes (DNSSEC validation, `strtok` thread-safety, etc.) are **complete** —
> their spec is archived untracked at `specs/CLAUDE-fixes.md`; the work itself
> is documented in the migration tracker's Step 0 and the git history.

> Feature work plans (independent of the process split, coordinated with it):
> hidden-master / public-secondary deployment, A/AAAA rotation + health checks,
> out-of-zone forwarding, and automatic FQDN registration for VMs/containers
> are all **complete** — their specs are archived untracked at
> `specs/CLAUDE-{hidden-master,loadbalance,forwarder,discovery}.md`; the work
> itself is documented in `CLAUDE-roadmap.md` and the git history.

---

# Working in this repo (read first)

## Prerequisites

- **OpenSSL 3.0+ is required.** The crypto uses 3.x-only APIs (`EVP_MAC_fetch`,
  `OSSL_PARAM_construct_*`, `EVP_PKEY_fromdata`, `EVP_PKEY_CTX_new_from_name`).
  Building against 1.1.x fails with confusing errors. Verify with
  `openssl version` before debugging a build.
- A running **Valkey** for anything beyond compiling (default
  `127.0.0.1:6379`, no password): `valkey-server &`.
- `gcc` or `clang`, `make`, `pkg-config`, and for tests `dig` (dnsutils).

## Build / run / test (canonical commands)

The `Makefile` derives `OSSL_INC`/`OSSL_LIB` via `pkg-config` (correct
per-platform: Debian multiarch, Fedora `/usr/lib64`, Homebrew, …) and fails
fast with a clear message if the paths are wrong, so a bare `make` works on a
fresh checkout. Override only for a non-standard OpenSSL:
`make OSSL_INC=/opt/openssl/include OSSL_LIB=/opt/openssl/lib`.

```bash
# Debug build — ASan + UBSan, full symbols. Use this while iterating.
make debug

# Production binary WITHOUT signing (no GPG key needed; for local/CI builds).
make dns_server

# Full production build (optimised, stripped, GPG-signed). Needs a signing key.
make

# Run (binds 5353/udp+tcp, 8853 DoT, 8443 DoH/mgmt, 8053 HTTP). Valkey must be up.
./dns_server

# Smoke test (needs Valkey + dig).
make check

# DNSSEC known-answer + negative unit tests.
make check-dnssec

# Run under sanitizers with leak detection.
ASAN_OPTIONS=detect_leaks=1 ./dns_server_debug
```

(The CI workflow hardcodes Debian/Ubuntu paths because the runner image is
fixed; for local work rely on the Makefile's `pkg-config` derivation.)

Relevant env vars: `DNS_VALKEY_HOST`, `DNS_VALKEY_PORT`, `DNS_VALKEY_PASSWORD`,
`DNS_VALKEY_SENTINELS` / `DNS_VALKEY_PRIMARY` / `DNS_VALKEY_SENTINEL_PASSWORD` (all but `simple_dns`),
`DNS_VALKEY_TLS_CA` (TLS to Valkey and Sentinel; all but `simple_dns`),
`DNS_STORE_ID` (dnsd, eppd, apid, certd), `CONFIG_PORT` (first-boot portal), `LISTEN_PORT`. On first boot with Valkey
unreachable the server opens a config portal on `CONFIG_PORT` (default 8080).

## Repository map

| Path | What it is |
|---|---|
| `dns_wire.{c,h}` | **`libdnswire`** — the single shared wire-format implementation (migration Step 1, done). Fix parser bugs here, never per-binary. |
| `object_graph.{c,h}` | Vendored **objectdb** engine (pinned — see file headers; fix upstream, never here) backing `resolverd`'s optional embedded cache tier (ADR-008 pilot, `RESOLVERD_CACHE_BACKEND=objectdb`). |
| `lb_load.{c,h}` | How loaded a server is: SNMP 2c/3 client and reader of Prometheus pages, for `config:lb_mode=load`. Only `dnsd` links it (`make check-lb-load`, `fuzz-lb-load`). |
| `sandbox.{c,h}` | **`libsandbox`** — the single shared privilege-drop / chroot+mountns / seccomp implementation, linked by `dnsd`, `resolverd`, `eppd`, and (CSA-SBX-002) `apid`, `certd`, `mdnsd`, `doqd` — the last four seccomp `audit` by default. The caller fills a `sandbox_config_t` (daemon-scoped config + log callback + seccomp default + extra syscall groups) and calls `sandbox_apply()`. Fix sandbox bugs here, never per-binary. |
| `dns_server.c` | **`dnsd`** — the authoritative core (~3600 lines). ACME/EST extracted in Step 2, mDNS in Step 3, the HTTP/DoH/portal surface in Step 4. Now: DNS/DoT + localhost `/health`+`/metrics` only. |
| `certd.c` | **`certd`** — ACME + EST certificate sidecar (migration Step 2, done). Talks only to Valkey and the CA. |
| `mdnsd.c` | **`mdnsd`** — mDNS/DNS-SD responder (migration Step 3, done). Link-local only; explicit interface allowlist via `config:mdns_interfaces`. |
| `policy.{c,h}` | **libpolicy** — compiles a response policy and answers which rule a client and question get. No I/O, no packets (`make check-policy`, `make fuzz-policy`). |
| `policy_store.{c,h}` | The one place that knows the `policy:*` key layout: put, check, load, activate (`make check-policy-store`). `tools/policy-test` is its command line. |
| `policy_geo.{c,h}` | Location lookups from MaxMind DB files (`CLAUDE-policy.md` Add 5, `make check-policy-geo`). libmaxminddb is optional; only `dnsd`, `resolverd` and `policy-test` link it. |
| `tools/mrt.{c,h}`, `tools/bgp-rib-extract.c` | Reader of MRT `TABLE_DUMP_V2` routing tables (`make fuzz-mrt`); no daemon links it. |
| `tools/dns-secret` (`tools/dns_secret.c`) | Encrypts the secrets in Valkey, rotates their keys, goes back to plaintext (`CLAUDE-key-custody.md` Add 4, `make check-dns-secret`). |
| `tools/bgp-asn-build`, `tools/asnfeedd`, `tools/asnfeed/` | BGP ASN databases (`CLAUDE-policy.md` Add 8): the builder, the daemon that keeps the `online`, `live` and `offline` files (`make check-bgp-asn`, `check-asnfeedd`), and the BIRD templates. |
| `policy_live.{c,h}` | The policy runtime `dnsd` and `resolverd` share: load, poll, evaluate, apply to an answer (`make check-policy-dnsd`, `check-policy-resolverd`). |
| `svc_listen.{c,h}` | The listen address lists every daemon uses: parse, bind, warn (`CLAUDE-anycast.md`, `make check-svc-listen`, `check-listen-*`). |
| `tools/anycastd`, `tools/anycast/` | Announces a service address through BIRD only while its daemon answers rightly, and the BIRD and checker settings (`make check-anycastd`, `check-anycast`). |
| `relay_pool.{c,h}` | Worker threads that run loopback DNS relays for an event loop (bounded queue, eventfd completion). |
| `apid.c` (+ `apid_req.{c,h}`, `apid_h2.{c,h}`) | **`apid`** — HTTP/2 front for DoH + management (migration Step 4, done). Forwards DoH to `dnsd`; all writes go to Valkey. |
| `resolverd.c` | **`resolverd`** — recursive/forwarding resolver + cache + DNSSEC **validation** (the recursive role; formerly `dns_client.c`). Distinct daemon from `dnsd`; own `make resolverd` target + `make check-resolverd`. |
| `doqd.c` | **`doqd`** — DNS-over-QUIC sidecar (RFC 9250, done). Relays framed messages to `dnsd`'s loopback DNS port; writes nothing. |
| `doh3d.c` (+ `doh3_req.{c,h}`) | **`doh3d`** — DNS over HTTP/3 in front of `resolverd` (`CLAUDE-DoH3.md`, `make check-doh3`, `fuzz-doh3`); writes nothing. |
| `quic_srv.{c,h}` | The QUIC server code `doqd` and `doh3d` share. Nothing else may link it. |
| `eppd.c` | **`eppd`** — EPP registry front-end (RFC 5730/5734/5731/5732/5733, Phase 1+2 done; Phase 3 extensions open). Registrar mTLS sessions; writes `epp:*` + delegation `zone:*` (NS/A/AAAA/DS) records; RFC 3915 RGP lifecycle + RFC 5731 transfer. Own `make eppd`/`make check-eppd`/`make fuzz-eppd`. |
| `simple_dns.c` | Smaller reference implementation; links `libdnswire` (Step 1 decision), uses non-compressing `append_rr_plain`. |
| `tests/` | Unit tests: `make check-dnssec` (DNSSEC known-answer + negative), `make check-wire` (name parser). |
| `fuzz/` | libFuzzer harnesses + corpora: `make fuzz-wire` (`name_from_wire`), `make fuzz-keys` (`dns_keyset_add`, a secondary's answers), `make fuzz-dnsd` (dnsd's `dns_process` + TSIG/SIG(0) parsers), `make fuzz-response`, `fuzz-tlv`, `fuzz-doq`, `fuzz-eppd` (60s smokes; need clang). |
| `dashboard/app.py` | Flask control-plane UI; talks to Valkey directly. |
| `Makefile` | Build/sign/install. |
| `keys/` | Code-signing key material. **Do not read, modify, or commit anything here.** |

Source-of-truth specs — ground protocol decisions in these, do not guess:
- RFC-coverage list and the full Valkey schema: header comment at `dns_server.c:1`.
- Valkey namespace ownership (who may write what): the table in this file.

## Do NOT

- **Do not edit the three parser copies independently.** Fix wire helpers once,
  in `libdnswire` (migration Step 1). Diverging copies are how past bugs spread.
- **Do not weaken or remove a bounds check** while refactoring. Preserve the
  `-1`-on-overflow convention in every wire helper and check it at call sites.
- **Do not introduce `strtok`** (use `strtok_r`) or any bare fixed-buffer copy
  (use `safe_strcpy` with a real `sizeof`).
- **Do not continue on a parse/alloc/crypto failure.** Fail closed: drop the
  request or return SERVFAIL; never serve partially-parsed data.
- **Do not write a Valkey namespace you do not own** (see the ownership table).
- **Do not generate, echo, commit, or hard-code signing keys or secrets**, and
  do not touch `keys/`. Secrets live in Valkey and are provisioned out of band.
- **Do not reformat unrelated code** inside a logic change. The clang-format
  reflow is a single isolated no-logic commit.
- **Do not claim a task is done on a clean compile alone** — run the
  verification protocol below.

## Verification protocol (run before reporting any task complete)

1. `make debug …` builds with no new warnings.
2. Run the relevant check and **show its output**, do not just assert success:
   - parser/wire change → the `libdnswire` unit tests + the `name_from_wire`
     fuzz target for ≥60s, and add the case to `fuzz/corpus` if it found one;
   - crypto change (TSIG/DNSSEC) → known-answer tests **and** the negative test
     (flipped byte must fail);
   - anything else → `make check`.

   > The targets (created in migration Step 1): `make check-wire` (parser unit
   > tests), `make fuzz-wire` (60s libFuzzer smoke on `name_from_wire`; needs
   > clang), `make check-dnssec` (DNSSEC/TSIG known-answer + negative tests).
3. Confirm the relevant **Acceptance** boxes in `specs/CLAUDE-migration.md` are
   satisfied.
4. Update any spec that changed: RFC list, Valkey schema, ownership table.

## When working on… read first

| Change type | Read |
|---|---|
| Wire parsing / record encoding | `libdnswire` (`dns_wire.*`), `tests/test_name_from_wire.c`, `fuzz/` |
| TSIG / DNSSEC | the crypto sections of `dns_server.c` / `resolverd.c`, `tests/test_dnssec_verify.c` |
| Process split / new daemon | this file (architecture + Valkey boundary), `specs/CLAUDE-migration.md` |
| Config / control plane | Valkey ownership table, `dashboard/app.py`, README schema |
| Build / CI | `Makefile`, `.github/workflows/ci.yml` |

---

## Design principles

1. **One responsibility per process.** A bug in a low-trust path (mDNS, an HTTP
   parser, an ACME JSON response) must not be a bug in the privileged
   authoritative daemon.
2. **Valkey is the integration bus.** Processes do not call each other
   directly. They communicate by reading and writing well-defined Valkey
   namespaces. This is the only contract between components.
3. **The authoritative daemon is the trusted core and stays small.** Everything
   that can live outside it, does.
4. **Least privilege.** Bind privileged resources, then drop. Sandbox the
   request-handling paths.
5. **One wire-format implementation.** No duplicated parsers.

---

## Target process topology

```
                         ┌─────────────────────────────┐
                         │           Valkey             │
                         │   (source of truth + bus)    │
                         └─────────────────────────────┘
        writes/reads          ▲     ▲     ▲     ▲          reads/writes
   ┌──────────────────────────┘     │     │     └──────────────────────────┐
   │                                 │     │                                 │
┌──┴───────┐   ┌──────────┐   ┌──────┴──┐  │   ┌──────────────┐   ┌──────────┴───┐
│  dnsd    │   │  mdnsd   │   │  certd  │  │   │  dashboard   │   │  resolverd   │
│ (auth.)  │   │ (mDNS)   │   │ (PKI)   │  │   │  (Flask UI)  │   │ (recursive)  │
└──────────┘   └──────────┘   └─────────┘  │   └──────────────┘   └──────────────┘
   ▲  ▲                                     │          ▲
   │  │ DoH / mgmt                          │          │ authenticated
   │  └──────────────────── apid ──────────────────────┘
   │ DNS / DoT (53, 853)         (HTTP/HTTPS front; writes Valkey,
 clients                          forwards DoH to dnsd's DNS port)

   ▲
   │ DNS-over-QUIC (853/udp, opt-in)
   └──────────────────── doqd ──── reads config:*/cert:current from Valkey;
 clients                           forwards the framed message to dnsd's
                                    loopback DNS port, same relay pattern
                                    apid uses for DoH. Writes nothing.

   ▲
   │ DNS-over-HTTP/3 (8444/udp, opt-in)
   └──────────────────── doh3d ─── reads config:*/cert:current from Valkey;
 clients                           forwards to resolverd's loopback port.
                                    Writes nothing.

   ▲
   │ EPP (700/tcp, RFC 5734, mTLS mandatory — no plain-TLS fallback)
   └──────────────────── eppd ──── registrar provisioning (Phase 1: domain/
registrars                         host/contact check+create+info). Writes
                                    epp:* (its own object store) and, on a
                                    domain's NS delegation, zone:<parent>:
                                    NS/A/AAAA — the same publish-to-Valkey
                                    pattern certd uses for challenge TXT.
```

Shared code: **`libdnswire`** (`dns_wire.c` / `dns_wire.h`) linked by `dnsd`,
`mdnsd`, `resolverd`, and `eppd`. `doqd` also links it but does **not** share
`dns_wire.c`'s TLS helper (`tls_server_ctx_from_pem`) — that would force an
unconditional `#include <openssl/quic.h>` into a file every other daemon
compiles against the lower OpenSSL 3.0+ floor, so `doqd` carries its own
small QUIC-specific context constructor instead (documented in `doqd.c`).
`eppd` *does* use `tls_server_ctx_from_pem` directly (RFC 5734's transport is
plain TLS, no QUIC floor issue) and was the first caller of the shared
Valkey RESP client + keyspace-notification watcher (`vkc_*` /
`keyspace_watch_loop`, `dns_wire.{c,h}`) — hoisted out of what were
previously five-plus near-identical per-daemon copies. **`certd`, `apid`,
`mdnsd`, and `doqd` are now repointed at it too** (2026-07-06): each dropped
its own `resp_conn_t`/`resp_reply_t`/`resp_fill`/`resp_readline`/
`resp_readbytes`/`resp_parse`/`resp_send`/`resp_cmd`/`resp_send_cmd`/
`valkey_connect`/`valkey_ensure` copy in favor of `vkc_conn_t`/`vkc_reply_t`/
`vkc_cmd`/`vkc_ensure_to`/`vkc_connect_to`, and (`apid`/`mdnsd`/`doqd`, which
each had their own hand-rolled subscriber loop) their own keyspace-watch
thread in favor of `keyspace_watch_loop` + a small per-daemon
`on_reconnect`/`on_key` pair. This is also the fix for a real, previously
undiscovered bug: mdnsd's own copy sized its reply buffer at 4096 bytes
(every other copy used 65536) — large enough to silently truncate a
multi-intermediate-CA `cert:current` chain read through its own `vk_get`;
confirmed live with a >4096-byte RSA chain before and after the repoint.
**`resolverd.c` and `dns_server.c` are repointed too** (2026-11-16,
`CLAUDE-perf.md` P2): every daemon now uses the one shared client. dnsd keeps
its thread-private UDP-worker connections (`t_vk_conn`, plain `vkc_conn_t`s)
plus a small read pool for other threads. The same pass removed the PING
before every command (a zero-RTT `poll` liveness check plus `vkc_call_to`'s
retry-once take its place), the 64 KB reply memset, and a descriptor leak on
every failure path (`vkc_drop` closes; `fd = -1` did not).

---

## Components and ownership

### `dnsd` — authoritative DNS server (trusted core)

The minimal authoritative daemon. This is what `dns_server.c` becomes after the
other concerns are extracted.

Owns:
- UDP + TCP listeners (53), DNS-over-TLS (853).
- Query resolution against zone data, wildcards (4592), minimal-ANY (8482),
  QDCOUNT enforcement (9619).
- DNSSEC **signing** (ZSK/KSK, alg 13 + 15), NSEC/NSEC3 authenticated denial.
- Dynamic UPDATE (2136) + TSIG (8945) + zone-authority check (3007).
- AXFR/IXFR (5936/1995, journal-based) + NOTIFY (1996).
- EDNS (6891), cookies (9018), padding, EDE (8914), NSID.
- Client Subnet (7871) for policy `filter` rules, from `config:ecs_allow` only
  (empty by default; `CLAUDE-policy.md` Add 7).

Does **not** contain: mDNS, ACME, EST, the embedded HTTP/HTTPS management API,
the config portal, or DoH HTTP parsing.

Reads from Valkey: `config:*`, `zone:*`, `ddns:*`, DNSSEC key material, current
TLS `cert:*` blobs. Hot-reloads on Valkey keyspace notifications (see below).

Privilege: bind sockets as root, then `setuid`/`setgid` to an unprivileged
service account; confine the filesystem (`config:isolation_mode`: `chroot`
default, or `mountns` = private mount namespace + `pivot_root`); apply a
`seccomp` filter to worker threads. No outbound network except to Valkey.

### `mdnsd` — mDNS / DNS-SD responder (link-local, low trust)

**Done (migration Step 3):** `mdnsd.c`. Separate process. Joins IPv4/IPv6
multicast groups, answers `.local` queries and `_services._dns-sd._udp.local`
browse requests.

Reads from Valkey: `mdns:*`, `config:mdns_*`, and `zone:*` **read-only**
(shared records are served over both unicast DNS and mDNS — the pre-split
behavior). Never writes anything; never touches DNSSEC keys. Runs only on
interfaces it is explicitly configured for (`config:mdns_interfaces`:
comma-separated names, or `"all"` as an explicit opt-in) — never implicitly
all interfaces; it refuses to start unconfigured.

### `certd` — certificate manager sidecar (network-facing, low trust)

**Done (migration Step 2):** `certd.c`. All ACME and EST client code is out of
`dnsd`.

Owns: ACME directory/JWS/order flow, dns-01 **and** tls-alpn-01 challenge
orchestration (RFC 8737, 2026-07-06 — `config:acme_challenge_type`, forced to
tls-alpn-01 for an RFC 8738 IP identifier since dns-01 has no defined meaning
for the "ip" type), EST mTLS enrollment, CSR generation (DNS **or** IP
identifiers, RFC 8738), renewal scheduling (daemon mode checks daily; `certd
--once` for cron/manual runs; RFC 9773 ARI lets the CA drive the renewal
window instead of a fixed threshold). Per-domain opt-in RFC 8739 STAR
(`config:acme_star_enabled`, 2026-07-06): one recurrent order/authorization
yields a stream of short-lived certs fetched from a fixed URL — a genuinely
different renewal model from the fixed-cadence path above, not a variant of
it, so `renewal_check` branches to a dedicated `acme_star_tick` (establish /
lightweight refresh with no reauthorization / cancel-on-disable) for any
domain that's STAR-enabled or still has a recorded recurrent order.

Integration is entirely through Valkey:
- Before requesting any cert: a CAA (RFC 8659, 2026-07-06) pre-flight —
  `zone:<zone>:CAA:<name>` read directly off Valkey (tree-climbing to the
  zone apex per RFC 8659 §5.3), refusing to even contact the CA if a found
  CAA RRset doesn't authorize it. Read-only; `certd`'s only zone-namespace
  *write* is still the dns-01 challenge TXT below.
- For ACME dns-01: writes the challenge as a normal zone record
  (`zone:<zone>:TXT:_acme-challenge.<domain>`), waits, then deletes it.
- For ACME tls-alpn-01: no Valkey write at all — instead a short-lived
  in-process TLS listener (`config:acme_tls_alpn_port`, default 443) presents
  an ephemeral self-signed challenge cert to the validator and closes; no
  zone record, no `cert:current` write, nothing persisted past the
  validation window.
- On success: writes the issued cert chain + key to `cert:current` (one PEM
  blob). That is its only output — no `config:*`, no TLSA.
- `dnsd` watches `cert:current` and hot-reloads — it never speaks ACME/EST.
  On change, `dnsd` also publishes TLSA 3 1 1 (owner from the cert's SAN/CN),
  bumps the SOA serial and NOTIFYs — zone writes stay in the zone's owner.

This is the change that removes the most attacker-adjacent parser code from the
trusted core. `certd` is the only component (besides `resolverd`) that makes
arbitrary outbound connections — and, since the tls-alpn-01 add, the only one
of the two that *also* gets a narrow, on-demand **inbound** surface (the
challenge listener, live only for the seconds a validation is in flight,
gone the moment `acme_issue` tears it down). `signal(SIGPIPE, SIG_IGN)` was
added to `main()` for this reason — the same protection every other
listening daemon already carries.

### `resolverd` — recursive/forwarding resolver (separate role)

**Done.** `resolverd.c` (renamed from `dns_client.c`) is now a first-class
daemon with its own hardened `make resolverd` / `make resolverd_debug` targets
and a `make check-resolverd` smoke test (proxies through `dnsd`). This was the
last unbuilt piece of the target topology; the whole migration is now complete.

Keep it a distinct daemon — authoritative and recursive are different DNS roles
and must not share a process. Owns upstream UDP/TCP/DoT/DoH, the cache, and
DNSSEC **validation** (validation covers the full canonical RRset per
RFC 4034 §3.1.8.1 — guarded by `make check-dnssec`).

Sandbox (done): `resolverd` gets the same `dnsd`-style hardening via the shared
**`libsandbox`** (`sandbox.{c,h}`) — after its listeners bind it drops root
irreversibly, confines the filesystem (`chroot` default or `mountns` private
mount namespace + `pivot_root`), then installs a `seccomp` syscall filter, all
before the serve loop touches untrusted query/response bytes. The hardening logic
lives once in `sandbox.c`; `resolverd` only supplies a `sandbox_config_t`.
Config is **resolverd-scoped** (it needs a different filesystem view and syscall
set — it makes outbound connections and resolves upstream hostnames, so its
chroot must carry resolver files + a CA bundle):
`config:resolverd_{chroot_dir,isolation_mode,privdrop_user,privdrop_group,
seccomp_mode}` (env `RESOLVERD_{CHROOT,ISOLATION,USER,GROUP,SECCOMP}`). All config
is read **before** the chroot, so a chroot that hides Valkey cannot silently
downgrade the seccomp mode. The seccomp layer defaults to **enforce**: the
whitelist was strace-harvested across every upstream transport (UDP/TCP/DoT-TLS/
DoH, IP + hostname/getaddrinfo upstreams, cache miss/hit, DNSSEC validation) on
glibc/Fedora and confirmed to issue no syscall outside `sandbox.c`'s base[] +
getaddrinfo group (zero gaps; no EPERM observed under enforce). On a different
libc/kernel, set `seccomp_mode=audit` first, confirm the audit log is clean, then
return to `enforce`. To survive the chroot, `resolverd` eagerly loads the
TLS trust store (the system default CA *file*, or `DOT_CA_PEM`) at startup before
confinement — `SSL_CTX_set_default_verify_paths` alone is lazy and would fail
upstream cert verification once `/etc/ssl` is gone. (Its build carries
`-Wno-misleading-indentation` because the dense — but clang-format-conformant —
style trips that gcc heuristic; not a reformat TODO.)

Client identity (done, `CLAUDE-DoH3.md` Add 1): the loopback UDP and TCP
listeners accept a PROXY v2 header and `RESOLVERD_ALLOW` judges the named
client; a header naming no address matches nothing. The receiving helpers
(`proxy_v2_resolve_dgram`/`_stream`, libdnswire) are shared with `dnsd`, which
keeps the socket source for such a header. The DoT listener never reads one.
Guarded by `make check-resolverd-proxy`.

DDR (RFC 9462, `CLAUDE-DoH3.md` Add 5): the `_dns.resolver.arpa` answer lists
the DoT listener and, from `config:doh3_*`/`doh_backend`/`doh_tls_port` read at
startup, DoH over HTTP/3 and HTTP/2 (`make check-ddr`).

Reads/writes Valkey: its persisted cache namespace only. It does not read the
authoritative zone.

### Control plane: `apid` + `dashboard`

- **Done (migration Step 4):** `apid.c`. Instead of nginx/envoy the project
  uses a small in-house front (decision recorded in `specs/CLAUDE-migration.md`).
  `apid` terminates HTTP/2 over TLS and HTTP/1.0 in cleartext (cleartext
  HTTP/2 when `config:http1_port` moves HTTP/1.0 away;
  `CLAUDE-apid-http2.md`): `apid.c` holds the endpoints and their
  authorisation once, `apid_req.c` the version-independent request rules
  (fuzzed, `make fuzz-apid-h2`), `apid_h2.c` the nghttp2 loop, `relay_pool.c`
  the DoH relays off that loop. `apid` serves DoH by forwarding the DNS message to
  `dnsd`'s loopback DNS port (UDP, TCP retry on truncation — it never parses
  DNS payloads; it prefixes a PROXY v2 header with the HTTP client's address,
  shared relay `dns_relay_loopback` in libdnswire, so dnsd's RRL/cookies/ACLs
  see the real client — CSA-AUTH-006; doqd does the same), and serves the management API by writing **Valkey only**
  (it calls nothing inside `dnsd`). This removed the hand-rolled
  HTTP/HTTPS/mTLS server, `url_decode`, `qs_get`, `handle_api`, `handle_doh`
  and the first-boot config portal from `dnsd`.
  - Auth: the HTTPS listener treats a request as management only when a client
    cert verifies against `config:mtls_ca_pem` (mTLS); plain HTTP allows DoH
    and DDNS `/update`/`/delete` gated by `config:ddns_secret` and
    `config:ddns_allow_suffix`; `/list` and `/zone` are mTLS-only
    (CSA-AUTH-003/004).
  - Because `apid` is the relocated embedded API, it inherits that API's Valkey
    writes (`config:*`, `zone:*` records, `ddns:*`) — see the ownership table.
    `dnsd` applies `config:*`/`zone_table:*` changes live via Valkey keyspace
    notifications (migration Step 6); zone records are read live per query.
- `dashboard/app.py` (Flask) is the control-plane UI. **Done (migration
  Step 5):** it now authenticates — single admin account (werkzeug scrypt
  hash), signed-cookie sessions, a global `before_request` gate, `/login`+
  `/logout`, per-IP login backoff; it refuses to start without a password
  configured. The raw Valkey Explorer is read-only unless explicitly opted in
  (`DASHBOARD_ENABLE_EXPLORER_WRITE=1`) and never reads/writes secret-bearing
  keys (`dnssec:*`, `*secret*`, `cookie_secret`, `*_key`, `key_pem`, `tsig`) —
  those are masked on display and managed only via the dedicated pages.
  Credential provisioning/rotation: see `dashboard/README.md`.
- `dnsd` exposes only a tiny read-only `/health` + `/metrics` (Prometheus)
  bound to **localhost** (`config:metrics_port`, default 8054), scraped by
  `apid`'s `/metrics` proxy. All write operations go through Valkey, not an
  embedded API.

### `doqd` — DNS-over-QUIC sidecar (RFC 9250)

**Done.** `doqd.c`. A separate sidecar terminates QUIC/UDP 853 and relays the
framed DNS message to `dnsd`'s loopback DNS port (UDP, TCP retry on
truncation) — the exact pattern `apid` already uses for DoH. `doqd` never
parses the DNS payload; it only understands RFC 9250 §4.3's stream framing (a
2-octet length prefix, identical to DoT/TCP framing) via the pure,
fuzz-tested `doq_frame_next` (`make fuzz-doq`).

Rationale for a sidecar rather than folding QUIC into `dnsd`: `dnsd` holds
DNSSEC signing keys and the TSIG secret and must stay the small trusted core;
a QUIC/TLS state machine is a large untrusted-input surface that must not be
able to touch those keys even if it has a bug. Also a build-floor concern:
server-side QUIC (`SSL_new_listener`/`SSL_accept_connection`/
`SSL_accept_stream`) exists from OpenSSL 3.5 and `SSL_get_peer_addr` from
4.0, so `doqd` needs ≥ 4.0, which the rest of the fleet
(`dnsd`/`apid`/`certd`/`resolverd`, OpenSSL 3.0+) should not be forced onto —
isolating the newer floor to one binary (`doqd-ossl-sanity` in the Makefile)
keeps the others building on older distros.

Config (Valkey, **read-only** — `doqd` writes nothing):
`config:doq_enabled` (must be `"1"`, default off — never on by accident),
`config:doq_port` (default 8853), `config:doq_dns_port` (dnsd's loopback DNS
port), `config:doq_max_conns`, `config:doq_max_streams` (streams being
answered, all connections together; default 2048). TLS material: `cert:current`
(written by `certd`), falling back to
`config:tls_cert_pem`/`config:tls_key_pem` — same contract as `dnsd`/`apid`.
Live-reloads on a `cert:current`/`config:doq_*` keyspace-notification watcher,
mirroring `apid`'s. A rotation never touches the `SSL_CTX` the listeners hold:
a certificate callback gives each new connection the current leaf, chain and
key, and an unusable update leaves the previous ones.

It listens on IPv4 and IPv6 (one socket each). Each stream is answered on its
own thread (16 per connection) with a 5 s read and write deadline; a non-zero
message ID or bad framing closes the connection (RFC 9250 §4.3). Known
deviation: an edns-tcp-keepalive option is not detected, since `doqd` never
parses the DNS payload. Guarded by `make check-doq-behaviour`.

`dnsd`'s only DoQ-related duty: it publishes TLSA `3 1 1` for
`_853._udp.<name>` on cert change (`cert_publish_tlsa`), alongside DoT's
`_853._tcp` — `dnsd` still owns TLSA-on-cert-change per the ownership table,
`doqd` publishes nothing.

### `doh3d` — DNS-over-HTTP/3 sidecar (RFC 8484 over RFC 9114)

**Done.** `doh3d.c`. Terminates QUIC and HTTP/3 (nghttp3) on one event-loop
thread and relays each query to `resolverd`'s loopback port through
`relay_pool`, with the client's address (and a policy token's hash) in a PROXY
v2 header. It never parses the DNS message, and never relays without the
client's address: `resolverd` would take it for loopback. Its request rules are
`apid`'s under smaller limits (`doh3_req.c`, fuzzed). Reads
`config:doh3_*`, `cert:current`, the policy tokens; writes nothing. Sandbox as
`doqd` (`config:doh3d_*`, `DOH3D_*`, seccomp `audit` by default). Needs OpenSSL
≥ 4.0 and nghttp3.

### `eppd` — EPP registry front-end (RFC 5730/5734/5731/5732/5733)

**Phase 1 + Phase 2 + Phase 3 done** (2026-07-06; RDAP/escrow/ENUM remain
open, see `CLAUDE-eppd.md`). `eppd.c`. Accepts registrar EPP sessions over
TCP/700 with **mandatory** mutual TLS (RFC 5734 §5.1) — unlike `apid`'s
optional mTLS split between DoH and management, there is no plain-TLS
fallback: `config:eppd_mtls_ca_pem` is a hard startup requirement, and `eppd`
refuses to open its listener at all without it.

Implemented: the RFC 5730 session shell (unprompted greeting, `<hello>`,
`<login>`/`<logout>`, clTRID/svTRID plumbing); RFC 5731/5732/5733
domain/host/contact **and** RFC 8543 org (a 4th object type, same shape as
contact — id/role(s)/parentId/email/voice, no cross-linking into the other
three objects) `check`/`create`/`info`/`update`/`delete`; per-object
sponsoring-registrar ownership (`clid`, checked on every update/delete/info-
authInfo-disclosure) with `association exists` (2305) guards so a host/
contact still referenced by a domain can't be deleted out from under it;
RFC 9154 secure authInfo (always a server-generated random token — a
client-supplied `<domain:authInfo>`/`<contact:authInfo>` on create/update is
logged and discarded, never trusted); RFC 5910 DS mapping via the
`secDNS-1.1` extension on domain create/update (`zone:<parent>:DS:<name>`,
multi-value like NS — this needed a `dnsd`-side prerequisite, the signed
DS-at-cut read path, see the `dnsd` section above); RFC 5731 §3.2.4
`domain:transfer` (request/query/approve/reject/cancel, authInfo-gated,
extends the registration by one year on approval) and §3.2.5
`domain:renew` (curExpDate optimistic-concurrency check, clears any
in-flight RGP grace); RFC 3915 RGP — add-grace immediate purge on delete,
otherwise `pendingDelete` + `redemptionPeriod` (delegation retracted
immediately, object retained), `rgp:restore` (simplified to a single
request step, no separate report — a private/internal registry has no
registrar-facing report workflow to gate on), and a background sweep thread
(`epp_rgp_tick_loop`) handling autorenew, redemption purge, and transfer
auto-approval after the pending window elapses — the state transitions
that don't happen inside a command handler because nothing but the
passage of time triggers them; RFC 5730 §2.9.2.3 `<poll>` (a per-registrar
message queue, `epp:poll:<clID>:<seq>` — a Phase 3 prerequisite RFC 8590
needs to have anything to decorate) wired into every transfer/RGP event
above; RFC 8590 changePoll decorating those poll messages with
operation/state/who/reason; and RFC 8748 fee, scoped to flat informational
quoting (configurable per-command flat amount, no balance/credit-limit
enforcement — this project has no billing subsystem anywhere else to
enforce one against) echoed on check/create/renew/transfer when requested.

`eppd` never serves DNS and `dnsd` never speaks EPP — they meet only through
Valkey, the same pattern every other sidecar uses. Its own `epp:*` object
store (domain/host/contact records, TLV-encoded per ADR-003, hex-encoded
before storing — the shared RESP client's argument encoding is
`strlen()`-based text, so a raw binary blob with an embedded NUL would
silently truncate, the same reason ZONEMD/SVCB hex-encode their TLV blobs)
is `eppd`'s alone to write. On a domain's NS/DS change it (re)publishes into
the parent zone exactly the way `certd` publishes challenge TXT records:
`zone:<parent>:NS:<domain>` and `zone:<parent>:DS:<domain>` (both
multi-value; DS is deleted rather than written when the domain has none —
a domain can legitimately go from secure to insecure) and, for each
in-bailiwick nameserver, `zone:<parent>:A/AAAA:<ns>` glue, then bumps the
parent's SOA serial — mirroring `apid`'s own `serial_bump_zone` exactly,
including its `config:zone_name` fallback for the primary zone (which has no
`zone_table:<name>` key of its own; **operators must set `config:zone_name`
explicitly in Valkey** for `eppd` — or `apid` — to resolve it, even though
`dnsd` itself tolerates it being unset via a compiled-in default). A
host:update republishes glue for every domain currently referencing that
host (a bounded `epp:domain:*` KEYS scan, same convention as
`find_parent_zone`'s `zone_table:*` scan).

No IXFR-journal entry is written by the publish step, as for `apid`'s and `certd`'s
zone writes: the secondaries' next pull is a full one (IXFR gap → AXFR). They pull at
once: `dnsd` compares every zone's serial once a second with the one it last sent a
NOTIFY for (`notify_moved`), so **a writer only has to step the serial**.

This is the first daemon anywhere in the fleet with an actual delegation
concept behind it: **RFC 9471 (glue in referrals)**, previously parked as a
dormant "forward requirement... when delegation support is added"
(`CLAUDE-rfc-additions-batch3.md`), is now implemented in `dnsd` itself — a
qname at or below a configured NS delegation point gets a non-authoritative
referral (AA=0, unsigned NS in Authority, in-bailiwick glue in Additional,
TC=1 if glue overflows UDP) rather than an ordinary in-zone answer, *except*
a DS query exactly at the cut, which `dnsd` now answers authoritatively and
**signed** from `zone:<zone>:DS:<name>` when eppd has published one (RFC
5910/4035 §3.1.4 — DS is the one RRset the parent is authoritative for at a
name it otherwise delegates away). `dnsd`'s NS storage
(`zone:<zone>:NS:<name>`) is correspondingly multi-value
(`"ttl|ns1|ns2|..."`), matching how A/AAAA already worked — both prerequisite
changes for `eppd` to have anything real to publish into.

`eppd` is also the first daemon besides `dnsd`/`resolverd` to call
`sandbox_apply()` (`libsandbox`); seccomp defaults to `enforce` — a strace
harvest (startup, an mTLS-rejected connection, a full login/create/info/
update/delete/transfer session, a malformed-frame connection) found zero
gaps. Re-harvest with `seccomp_mode=audit` first if this profile is ever
ported to a different libc/kernel.

Config (Valkey): `config:eppd_enabled` (must be `"1"`, default off — never
on by accident, same convention as `doqd`), `config:eppd_port` (RFC 5734
default 700), `config:eppd_mtls_ca_pem` (required), `config:eppd_registrar_
pw:<clID>` (per-registrar EPP login password — a PBKDF2-SHA256 hash from
`eppd --hash-password`; plaintext still accepted with a warning; constant-time
compare, per-clID lockout after 5 failures — CSA-CRYPTO-001),
`config:eppd_registrar_cert:<clID>` (optional SHA-256 fingerprint binding the
clID to its client certificate), `config:eppd_
{chroot_dir,isolation_mode,privdrop_user,privdrop_group,seccomp_mode}`
(sandbox knobs, resolverd-style, own prefix since `eppd`'s filesystem/
syscall profile differs — inbound TLS only, no outbound network),
`config:eppd_{add_grace,autorenew_grace,redemption,transfer_grace,
transfer_pending,rgp_tick}_secs` (RFC 3915 RGP window lengths, in seconds —
day-scale defaults; overridable for testing). TLS material: `cert:current`,
falling back to `config:eppd_tls_{cert,key}_pem` — same hot-reload contract
as `dnsd`/`apid`/`doqd`.

### `libdnswire` — shared wire-format library

Factor the duplicated primitives (`name_from_wire`, `name_to_wire`,
`append_rr`, `get16/put16/get32/put32`, `txt_encode`, hex/base64 helpers) out of
`dns_server.c`, `resolverd.c`, and `simple_dns.c` into one module. All three
binaries link it. This eliminates the divergence-bug class (e.g. a parser fix
applied to one copy but not the others).

`simple_dns.c`: if it is a teaching/reference artifact, label it as such and
exclude it from the production build. If it is live, it must also use
`libdnswire` rather than its own copies.

---

## The Valkey boundary (integration contract)

Each namespace has exactly one writer *category*. The control plane is that
category for `config:*`/`zone:*`/`ddns:*`: it is the dashboard **and** `apid`
(the relocated management API — Step 4), which are the two authenticated
HTTP front-ends. Define and enforce this.

| Namespace | Writer | Readers | Purpose |
|---|---|---|---|
| `config:*` | dashboard, apid (mgmt API) | dnsd, mdnsd, resolverd, certd, apid, doqd, eppd, asnfeedd | Runtime configuration |
| `zone:*` | dashboard, apid (mgmt API), certd (challenge TXT only, and the zone's serial with it), dnsd (TLSA on cert change; apex ZONEMD digest, RFC 8976), eppd (NS/A/AAAA/DS delegation only, from its own `epp:*` object store — DS per RFC 5910, Phase 2) | dnsd, mdnsd (shared records, read-only), certd (CAA only, read-only pre-flight before requesting a cert, RFC 8659) | Authoritative records |
| `ddns:*` | dnsd (RFC 2136 UPDATE), apid (HTTP `/update`, `ddns_secret`-gated) | dnsd | Dynamic records |
| `srp:*` | dnsd (RFC 9665 SRP UPDATE, SIG(0)-authenticated, `config:srp_enabled`-gated) | dnsd (mdnsd read-only in a future add) | Service-registration records + FCFS ownership + lease/key-lease expiry (RFC 9664) |
| `ixfr:*` | dnsd (records each A/AAAA change) | dnsd | RFC 1995 IXFR journal (incremental diff; gap → AXFR fallback) |
| `mdns:*` | dashboard | mdnsd | mDNS/DNS-SD records |
| `dnssec:*` | dnsd / key tooling | dnsd | ZSK/KSK material |
| `policy:*` (except `policy:bind:*`) | dashboard, apid (both through `policy_store.c` / `tools/policy-test`) | dnsd, resolverd, apid, doh3d | Response-policy versions, `policy:active`, `policy:seq` (`CLAUDE-policy.md`) |
| `policy:bind:<ip>` | DHCP, VPN or SSO hook (`tools/policy-bind`), with a TTL | dnsd, resolverd | Which user or device holds an address |
| `cert:current` | certd | dnsd, apid, doqd, eppd (hot-reload) | Active TLS cert + key |
| `acme:*` | certd | certd | ACME account key, order state |
| `cache:*` | resolverd | resolverd | Persisted resolver cache. ADR-008 pilot: with `RESOLVERD_CACHE_BACKEND=objectdb` this namespace moves out of Valkey into resolverd's embedded objectdb store (`object_graph.{c,h}`, vendored+pinned) — same single-owner contract, no bus change |
| `epp:*` | eppd | eppd | RFC 5731/5732/5733 domain/host/contact object store (TLV-encoded, ADR-003; hex-encoded before storing) |
| `metrics:*` (or live `/metrics`) | each daemon | dashboard | Observability |
| `stats:policy:<daemon>` | dnsd, resolverd (each its own, 15 s TTL, renewed every 5 s) | `tools/policy-test status`, `tools/sync-policy.sh` | What the daemon enforces: `version=;refused=;enabled=;default=;missing=;source=;instance=;known=`. Readers ignore unknown fields |
| `stats:asnfeed:<source>:*` | asnfeedd (its only writes; 7 day TTL) | dashboard | `build_epoch`, `built`, `checked`, `error`, and for `live` `session` |
| `schema:version` | dnsd (seeds on absent; raises an older minor) | dnsd, mdnsd, resolverd, certd, apid, doqd, eppd | ADR-003 schema-version contract (`major.minor`) |
| `store:id` | dnsd (once, `SETNX`) | dnsd, eppd, apid, certd | 128 random bits, hex. Tells an emptied or another Valkey from an empty zone (CSA-KEY-002). Never deleted; part of every backup and restored **last** |
| `backup:wanted` | dnsd (new private key stored) | `tools/dns-backup` (deletes it) | `take --if-wanted` runs only if it exists |
| `parent_ds:<zone>` | `dns-secret ds-check` | dnsd | `checked\|unchanged since\|TTL\|on every server\|on any server`: the DS at the parent. A KSK rollover waits for it (CSA-KEY-004). Not restored |
| `backup:last` | `tools/dns-backup` | dnsd (`/metrics`), dashboard | `<epoch>\|<bytes>` of the last good backup. Not restored |
| `store:restoring` | `tools/dns-backup` | dnsd | A restore has not finished: dnsd does not start |
| `zidx:*` | dnsd (from zone:/ddns:/srp: keyspace events; reconciled on reconnect) | dnsd | Zone name index (schema 1.1): empty non-terminals answered NODATA (RFC 8020), wildcard never applied to an existing name (RFC 4592). Other writers do **not** maintain it — dnsd derives it from their writes |

**Live reload (done — migration Step 6):** each daemon runs a subscriber on a
dedicated Valkey connection, enables keyspace notifications
(`notify-keyspace-events KEA`) and PSUBSCRIBEs to the prefixes it owns, so
dashboard edits and `cert:current` updates take effect without a restart —
no more SIGHUP / `POST /config`. `dnsd` watches `config:*`, `cert:current`,
`zone_table:*`, `dnssec:*` (reloads that zone's key state live — current set
plus any rollover/next set), and `zone:*`/`ddns:*`/`srp:*` (record-cache
invalidation + the `zidx:*` name index); `apid` watches
`cert:current` + the TLS config keys; `mdnsd` watches `mdns:*` + `config:mdns_*`
and re-announces; `eppd` watches `cert:current` + its own TLS/CA config keys,
via the same shared `keyspace_watch_loop` (`dns_wire.h`) every future adopter
of the hoisted Valkey client would use. zone/ddns records are already read
live per query.
Subscribers re-run a full catch-up after every reconnect and use capped
backoff, so a Valkey restart causes neither missed updates nor a reconnect
storm.

### Schema versioning + format registry (ADR-003, done — Phase 1)

The Valkey bus is a **versioned contract**, not an ad-hoc set of strings
(`CLAUDE-architecture.md` ADR-003, Accepted option C):

- **Version key.** `schema:version` holds `major.minor` (current **1.3** — 1.1
  added the dnsd-owned `zidx:*` name index, 1.2 the `policy:*` versions, 1.3 `store:id`). Every
  daemon compares it against its compiled `SCHEMA_VERSION` at startup via
  `schema_version_check()` (in `libdnswire`): a **major** mismatch is fatal —
  the daemon refuses to start; a **minor** mismatch warns and continues
  (minor = additive). Major 2 is major 1 with sealed secrets, and the minors are
  shared (`CLAUDE-key-custody.md` Add 3). `dnsd` is the **seeder** (writes the key when absent); the
  others only read it. Valkey-down/absent is treated as "assume current" and
  never blocks boot.
- **Compatibility rule.** Within a major: additive only — new **optional
  trailing** fields; readers must tolerate unknown trailing fields (and, for
  TLV, unknown tags). Any breaking change bumps the major **and** ships a
  migration under `tools/`.
- **Encoding policy (the registry).** Two encodings, chosen per value:

  | Value kind | Encoding | Examples |
  |---|---|---|
  | Simple, stable scalars | **pipe** `a\|b\|c` (unchanged) | `config:*`, `ddns:A`/`AAAA` (`ttl\|ip`), SOA timers, `zone_table:*` scalars |
  | Complex / extensible | **versioned TLV** (`tlv_*`, see `dns_wire.h`) | SVCB/HTTPS SvcParams, NAPTR, ZONEMD, ENUM rules, EPP objects — everything ADR-003 keeps off the fragile `\|` delimiter |

  **Raw form, any type:** `ttl|\#|<hex rdata>|<hex rdata>…` (`STORED_RAW`). `dnsd` writes
  it on a secondary when the form of the type cannot hold exactly what was transferred: a
  second MX, a TXT of several short strings, an unknown SvcParam. Who reads a `zone:*`
  value must accept it; in `dnsd`, `stored_each()` is the one reader.

  TLV layout: `version(1) { tag(1) len(2,BE) value(len) }*` — bounds-checked,
  fail-closed, readers skip unknown tags. **New complex record types (Phase 2)
  land on TLV, not pipe.** Pipe stays only where a field can never contain `|`
  and the field set is fixed. The codec is unit-tested (`make check-wire`) and
  fuzzed (`make fuzz-tlv`).

---

## Trust boundaries

- **Internet-facing, untrusted input:** `dnsd` (DNS wire), `resolverd`
  (upstream responses), `eppd` (registrar EPP/XML sessions, mTLS-gated), the
  reverse proxy (HTTP/TLS). These get the strongest sandboxing. `certd` is a
  narrower, on-demand case: when `config:acme_challenge_type` is
  `tls-alpn-01` (or forced there for an RFC 8738 IP identifier) it opens an
  inbound TLS listener, but only for the seconds an ACME validation is in
  flight — not a standing service — and the only bytes it ever parses from
  that connection are the TLS handshake itself (ALPN + SNI), never
  application data (RFC 8737 §3 — the server sends none and closes right
  after the handshake).
- **Outbound network:** only `certd` (to the CA / EST server), `resolverd`
  (to upstreams) and, when `online` is a listed source, `asnfeedd` (to the
  RouteViews and RIS archives). `dnsd` should reach nothing but Valkey.
- **Routing data** (MRT files, RPKI JSON) is untrusted input of `asnfeedd` and
  its builder, which run as their own user. The daemons only read the finished
  MMDB files.
- **Link-local:** `mdnsd` only.
- **Privileged secrets** (TSIG key, cookie secret, DNSSEC private keys) live in
  Valkey and are read by `dnsd` only. The control plane must authenticate before
  it can read or write them.

---

## Multi-zone (migration Step 7 — done, incl. automated ZSK rollover)

`dnsd` serves multiple authoritative zones (it is no longer single-zone):
- Records are keyed `zone:<zonename>:<type>:<name>` and per-zone config as
  `config:zone:<zonename>:*` (NSEC3 params, denial mode, serial). Zone SOA +
  transfer settings live in `zone_table:<zonename>`; DNSSEC keys in
  `dnssec:<zonename>:*`.
- `dnsd` selects the most specific configured zone per query (longest-suffix
  match), and that zone drives SOA, NSEC/NSEC3 denial, and DNSSEC signing keys
  for the whole response. The same selection scopes UPDATE writes and AXFR.
- A view (`CLAUDE-views.md`) is a zone entry named `<view>._view.<zone>` whose records keep
  their real names. `zone_for_qname` never returns one. Build record keys on the query path
  with `zkey`/`dkey`/`skey`, never from `t_zone->name`: they pick the view or the zone.
- A zone's KSK can be in an HSM (`CLAUDE-ksk-hsm.md`): `ksk` in `zone_keys_t` is then only a
  public key. Never sign with it; what is published must match a stored signature
  (`zone_sets`, `hsm_sigs`). Change what DNSKEY, CDS or CDNSKEY hold in both places.
- The primary zone (`config:zone_name`) seeds itself from the legacy global
  `config:*`/`dnssec:*` keys, so a single-zone deployment keeps its existing
  DS/keytags. Existing data is migrated with `tools/migrate-multizone.sh`.
- `apid` and the dashboard resolve the owning zone by longest-suffix match
  before writing `zone:<zone>:*` / `ddns:<zone>:*`.

- Automated per-zone DNSSEC **ZSK rollover** (RFC 6781 §4.1.1.1 Pre-Publish): a
  background engine publishes the incoming ZSK alongside the current one, switches
  the signer to it only after the publish hold, and retires the old key only after
  the commit hold — so a validator always holds the key its RRSIG points at. State
  lives in `dnssec:<zone>:zsk_{created,rollover,next,ed25519_next,rollover_seen}`;
  timing/trigger knobs in `config:[zone:<zone>:]{zsk_validity,rollover_publish_hold,
  rollover_commit_hold,zsk_rollover_request,rollover_tick_secs}`. `dnssec:*` now
  reloads live (no longer restart-flagged). Covered by `make check-dnssec`
  (`tests/test_rollover.c`: per-phase no-validation-gap KAT + negative).

- **Secrets at rest** (`secret.{c,h}`, `secret_vk.{c,h}`, `CLAUDE-key-custody.md`
  Adds 1 to 3): every daemon reads secrets with `sec_vk_get()`, sealed or not; never
  with `vk_get()`. A negative result is not "absent": keep what is in memory or refuse.
  `sec_class_of()` is the only list of secrets: a new Valkey key that holds one must be
  added there. Store one only with `sec_vk_set()`, or with what `sec_vk_prepare()`
  returns: they seal it on schema 2.x. Covered by `make check-secret`, `fuzz-secret`,
  `check-secret-live` and `check-secret-write`. A new daemon passes its name to
  `sec_startup()` and goes into `g_readers` in `tools/dns_secret.c`.

- **Zone keys in memory** (`CLAUDE-key-custody.md` Fixes 1 and 2): `zone_keys_t` is
  immutable once published and reference-counted. Request code selects a zone only
  with `zone_select()` and reads keys only through `t_keys`; other threads use
  `zone_keys_get()`/`zone_keys_put()`. Never read `zone_entry_t.keys` directly, and
  never write a key over one that could not be read: `vk_get3()` tells absent from
  unreadable. Covered by `make check-dnssec-key-safety`, `check-dnssec-reload-race`.

- Automated per-zone DNSSEC **KSK rollover** (RFC 6781 §4.1.2 Double-Signature)
  with CDS/CDNSKEY parent signalling (RFC 7344/8078): the DNSKEY RRset is signed
  by both the old and new KSK throughout the roll while CDS/CDNSKEY advertises
  the DS to publish — {old,new} in the `double` phase, {new} in `retire` — so the
  parent's DS always matches a KSK that signed the published DNSKEY. State in
  `dnssec:<zone>:ksk_{created,rollover,next,ed25519_next,rollover_seen}`; knobs in
  `config:[zone:<zone>:]{ksk_validity,ksk_publish_hold,ksk_commit_hold,ksk_wait_ds,ksk_rollover_request}`.
  **Each phase waits for the parent's DS** (`ksk_parent_ready`, fed by `dns-secret
  ds-check`); CDS and CDNSKEY are signed by the KSKs, never the ZSK. `make check-ksk-ds`.
  CDS/CDNSKEY carry DS-format rdata over the KSK (identical to the DS answer by
  construction), guarded by `make check-cds`; KSK no-gap KAT in
  `tests/test_rollover.c`.

- Catalog zones (RFC 9432) for bulk provisioning: `dnsd` consumes a catalog
  zone — an ordinary `zone_table:<cat>` zone carrying the schema-version record
  `version.<cat> TXT "2"` and one `<id>.zones.<cat> PTR <member>` per member —
  and provisions each member into its in-memory zone table (SOA names derived
  from the member, SOA timers / AXFR ACL / NOTIFY inherited from the catalog,
  `dnssec:<member>:*` keys generated via the normal path). Members the catalog
  stops listing are deactivated. dnsd only *reads* the catalog (`zone:<cat>:*`,
  written by the control plane) and writes only `dnssec:<member>:*` (which it
  already owns) — it never writes `zone_table:*`; provisioning is in-memory,
  re-derived on each scan (boot, `config:` / `zone_table:` change, rollover
  tick). Selectable filesystem isolation (`config:isolation_mode` =
  `chroot` (default) or `mountns`, a private mount namespace + `pivot_root`)
  rounds out the sandbox. Guarded by `make check-catalog`.

---

## Migration order

Each step is independently shippable and must pass `make debug`, `make`, and
`make check`.

1. **Extract `libdnswire`.** Move the shared wire helpers into `dns_wire.{c,h}`;
   point all three `.c` files at it. No behavior change. (Also lets parser
   fixes — `name_from_wire` hardening, `strtok_r` — be made once instead of
   three times.)
2. **Split out `certd`.** Move ACME + EST + renewal thread into a new binary
   that talks only through Valkey (`zone:<zone>:TXT:_acme-challenge.*` and
   `cert:current`). Make `dnsd` watch `cert:current` and hot-reload. Remove the
   ACME/EST code from `dns_server.c`.
3. **Split out `mdnsd`.** Move the mDNS responder into its own binary reading
   `mdns:*`. Remove multicast handling from `dnsd`.
4. **Front the HTTP surfaces with `apid`** (in-house, chosen over nginx/envoy)
   and reduce `dnsd` to a localhost-only read-only `/health` + `/metrics`.
   Removed the embedded management API, config portal, and DoH HTTP parsing
   from the C core.
5. **Add control-plane authentication** to the dashboard; restrict or remove the
   raw Valkey Explorer write path.
6. **Enable Valkey keyspace-notification live reload** across daemons.
7. **Add multi-zone support** in the now-minimal `dnsd`. *(Done: re-keyed
   `zone:<zone>:*` storage, longest-suffix zone selection, per-zone SOA / NSEC3
   / DNSSEC keys / AXFR / NOTIFY / UPDATE, `tools/migrate-multizone.sh`, apid +
   dashboard zone resolution, automated per-zone ZSK **and** KSK rollover
   (RFC 6781 Pre-Publish + Double-Signature, CDS/CDNSKEY per RFC 7344/8078), and
   catalog zones (RFC 9432). All done.)*

After step 4, `dnsd` should be a substantially smaller, single-purpose,
sandboxable daemon — the trusted core this architecture is designed to produce.

Steps 1–7, the optional follow-ups (catalog zones, mount-namespace isolation),
and the `resolverd` split (`dns_client.c` → `resolverd.c`, now a first-class
hardened daemon — see the `resolverd` section above) are **all complete**. The
monolith is fully decomposed and every box in `specs/CLAUDE-migration.md` is ticked.
Remaining work is feature/quality, not migration: the optional plans
(`CLAUDE-{hidden-master,loadbalance,forwarder,discovery,sec}.md`). DoQ
(`specs/CLAUDE-DoQ.md`) is also **done** — the `doqd` sidecar (RFC 9250),
archived untracked; only its own explicitly-deferred Gap 4 (resolverd
outbound DoQ client) remains, tracked as a roadmap item. The
performance work (baseline + SO_REUSEPORT workers, in-process record cache,
stale-shadow throttle, recvmmsg/sendmmsg batching) is done and archived at
`specs/CLAUDE-performance.md`.
The `dnsd`-style privilege-drop / seccomp / mount-isolation sandbox has been
extended to `resolverd` and **factored into the shared `libsandbox`**
(`sandbox.{c,h}`), so `dnsd` and `resolverd` now share one implementation
(no duplicated copy to diverge). Both `dnsd` and `resolverd` now default seccomp
to `enforce` (resolverd's whitelist was harvest-validated across all upstream
transports on glibc/Fedora); re-harvest with `seccomp_mode=audit` only when
porting to a different libc/kernel.

`eppd` (EPP registry front-end, RFC 5730/5734/5731/5732/5733) — the one
remaining roadmap item — is now **Phase 1 + Phase 2 + Phase 3 done**
(2026-07-06): session shell, domain/host/contact/org check/create/info/
update/delete, registrar ownership + association guards, RFC 9154 secure
authInfo, RFC 5910 DS mapping, RFC 5731 §3.2.4 transfer + §3.2.5 renew, RFC
3915 RGP (grace periods + redemption + restore + a background autorenew/
purge/auto-approve sweep), RFC 5730 poll + RFC 8590 changePoll, and RFC
8748 fee (flat informational quoting) are all implemented and covered by
`make check-eppd` / `make fuzz-eppd`. RDAP, escrow, and EPP-for-ENUM remain
open (see `CLAUDE-eppd.md`) — none are required for a private/internal
registry. Landing Phase 1 required two prerequisite `dnsd` changes: **RFC
9471** delegation/referral support (`dnsd` had no zone-cut concept at all
before this) and multi-value NS storage; landing Phase 2's DS mapping
required a third — `dnsd` growing a `zone:<zone>:DS:<name>` read path that
answers a DS query at a delegation cut authoritatively and signed (RFC 5910/
4035 §3.1.4). Phase 3 added two of its own implicit prerequisites the doc
didn't originally list (the poll queue for changePoll, `domain:renew` for
fee) rather than landing 8590/8748 as structurally-present but practically
inert extensions. `eppd` is also the third daemon on `libsandbox` (after
`dnsd`/`resolverd`) and was the first caller of a newly-hoisted shared Valkey
RESP client (`vkc_*`/`keyspace_watch_loop`, `dns_wire.{c,h}`); `certd`/`apid`/
`mdnsd`/`doqd` are now repointed at it too (2026-07-06, see the "Shared code"
paragraph above), and `resolverd.c` and `dns_server.c` followed on
2026-11-16 (`CLAUDE-perf.md`) — no daemon carries its own copy any more.

Verifying the new DS-at-cut signing surfaced an unrelated, pre-existing bug
in `dnsd`'s core signer: `make_rrsig` used the RRset's own owner name for
the RRSIG's Signer's Name field (RFC 4034 §3.1.7) instead of the zone apex —
correct only by coincidence for apex data (SOA, DNSKEY), wrong for every
non-apex RRset (an ordinary subdomain A/AAAA/MX/TXT, or a DS at a cut),
which would fail validation in any conformant resolver since it resolves
the signer field to find the DNSKEY. Fixed (`make_rrsig` now takes the
apex as a separate parameter from the RRset owner); guarded going forward
by `make check-rrsig-signer` (a live check comparing apex vs. non-apex
signer names — `check-dnssec`'s unit KATs link `resolverd.c`, not
`dns_server.c`, so they never exercised `dnsd`'s actual signer and hadn't
caught this). `simple_dns.c` carries the identical bug in its own
`make_rrsig` copy but isn't referenced by the Makefile (not built/shipped),
so it was left alone.

---

## Build system implications

- `libdnswire` builds first; `dnsd`, `mdnsd`, `resolverd` link it.
- Each daemon gets its own `make` target and its own signed production binary.
- `make check` should bring up Valkey, start `dnsd` (plus `certd`/`mdnsd` where
  relevant), and smoke-test each independently.
- Keep the existing hardening flags (`-fstack-protector-strong`,
  `_FORTIFY_SOURCE=2`, PIE, RELRO/now) for every binary. (The old
  world-writable `OSSL_INC` default is fixed: paths derive via `pkg-config`
  with an `ossl-sanity` fail-fast check.)

---

## Development process & code quality

These practices exist because of the bug classes already found in this codebase:
a parser duplicated across three files (fixes diverge), a constant silently
written wrong (`fudge=300` encoded as 5) that dense one-line-per-many-statements
style hid, and crypto verification that compiled and "passed" while covering the
wrong bytes. The daemon parses untrusted input from the internet, so the bar is
correctness under hostile input, not just working on a happy-path `dig`.

### Testing (highest-leverage gap)

`make check` is a single happy-path smoke test. That is not enough.

- **Unit tests for `libdnswire`.** Every wire helper (`name_from_wire`,
  `name_to_wire`, `append_rr`, `txt_encode`, hex/base64) gets table-driven tests
  including malformed input: truncated packets, oversized labels, names >255,
  compression pointers that loop, point forward, or point out of bounds.
- **Fuzzing is mandatory for the parser surface.** Add libFuzzer/AFL++ targets
  built against the ASan+UBSan toolchain for: `name_from_wire`, the full DNS
  message parser, TSIG RR parsing, and (until removed) the DoH/HTTP and ACME
  JSON parsers. Keep a seed corpus and a regression corpus. Every parser bug
  fixed must add the triggering input to the corpus.
- **Crypto correctness tests.** DNSSEC verify and TSIG must have known-answer
  tests *and* negative tests (one flipped byte → fail). A verifier that only
  ever sees valid input is untested. (`make check-dnssec` covers DNSSEC.)
- **Differential testing.** Compare `dnsd` responses to a reference resolver
  (`dig`, or Knot/BIND) over a query matrix; diffs are either bugs or documented
  intentional deviations.

### Continuous integration

CI must run on every change and block merge on failure:
- [ ] Build all targets with `-Werror` (promote the current warning set; do not
      silently carry `-Wno-*` suppressions into new code)
- [ ] ASan + UBSan build, then run the unit + smoke tests under it
- [ ] A short fuzz smoke run (e.g. 60s per target) plus full replay of the
      regression corpus
- [ ] Static analysis: `clang --analyze` (scan-build), `clang-tidy`, `cppcheck`
- [ ] `make verify` — confirm the production binary signatures validate
- [ ] (Periodic) Valgrind over the smoke test for leak/uninit detection

### Code style & reviewability

- Add a `.clang-format` and run it on all new and changed code. Existing files
  can be reformatted in a single isolated "no-logic-change" commit so it does
  not pollute future diffs.
- **One statement per line; one declaration per line.** The dense style is how
  the `fudge` byte error and similar slips survive review. This rule applies to
  new and modified code regardless of the surrounding style.
- Magic protocol constants get named `#define`s (fudge, ports, type numbers,
  buffer sizes), defined once and shared — never repeated as bare literals at
  multiple emit sites.

### Memory-safety & error-handling conventions

- No bare fixed-buffer copies. Use the `safe_strcpy` helper (in `libdnswire`);
  pass real `sizeof` sizes, never hardcoded lengths.
- Wire helpers return `-1` on overflow/error and callers must check it before
  advancing offsets — preserve this convention everywhere.
- **Fail closed.** On parse error, allocation failure, or crypto failure, drop
  the request / return SERVFAIL; never serve partially-parsed data.
- Check return values of `setsockopt`, `bind`, allocation, and OpenSSL calls.
  Several socket-option and verify calls currently ignore their result — new and
  touched code must not.

### Security-sensitive change gate

Changes to any of these get a second reviewer and explicit test evidence in the
PR: DNS wire parsing, TSIG/DNSSEC crypto, the privilege-drop / sandbox path, the
Valkey trust boundary (namespace ownership), and TLS/cert handling. The PR must
state what hostile inputs were considered and which tests/fuzz cases cover them.

### Definition of Done (per change)

- [ ] Tests added/updated (unit + fuzz corpus entry for any parser change)
- [ ] `make debug` (ASan/UBSan) and `make` build clean with `-Werror`
- [ ] CI green (analysis + sanitizers + corpus replay)
- [ ] `clang-format` applied to touched code; no new bare `strtok`/fixed-buffer copies
- [ ] Docs in sync: RFC-coverage list, Valkey schema, and the `CLAUDE.md`
      topology/ownership table reflect the change
- [ ] Security-sensitive gate satisfied if applicable

### Documentation hygiene

The README's RFC-coverage list and the Valkey schema are the project's
contract. Update them in the same change that alters behavior, and keep the
namespace ownership table in this file authoritative — if code writes a
namespace not listed there, one of them is wrong.
