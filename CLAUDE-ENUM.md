# dns_server.c — ENUM (E.164 to URI) capability

ENUM lets a phone number resolve to service URIs (SIP, email, web) via DNS. In
DNS terms it is **authoritative NAPTR serving over a reverse-digit zone** — not
a new protocol and not a new role. This document records the placement decision
(ADR-001) and the feature spec (Add 6), in the same format as
`CLAUDE-rfc-additions.md`.

---

# ADR-001: ENUM lives in `dnsd`, not a separate binary

**Status:** Accepted — single binary; placement in `dnsd` ratified 2026-06-20.
One instance serves it, as decided 2026-12-31 (see Deployment topology below).
**Date:** 2026-06-20
**Deciders:** repo owner

## Context

ENUM (RFC 6116) maps an E.164 number to URIs by reversing its digits into a DNS
name under an apex (`e164.arpa` or a private equivalent) and serving NAPTR
records there. The terminal NAPTR carries a regexp that rewrites the number
into a URI — but **that rewrite is performed by the client/resolver, not the
authoritative server**. The authoritative server's entire job is to serve the
right NAPTR RRset at the reversed-digit name, signed and transferable like any
other zone data.

The current server already encodes NAPTR rdata correctly in the
`zone:NAPTR:<name>` handler (`order | pref | flags | service | regexp |
replacement`). The "stub" label means *serve-only, no ENUM profile* — which is
the correct scope for an authoritative server. So most of ENUM is already on
disk; what is missing is an apex convention, provisioning ergonomics, and a few
guardrails.

The planned daemon decomposition splits by **role**: `dnsd` (authoritative),
`mdnsd` (multicast), `resolverd` (recursive), `certd` (PKI), over `libdnswire`.
The question is where ENUM fits.

## Decision

Implement ENUM as a **profile inside `dnsd`**, reusing the existing NAPTR
encoder, zone-serving, DNSSEC, TSIG, and AXFR paths. Put provisioning
(E.164 → NAPTR rule generation) in the **Valkey control plane + dashboard**,
mirroring the DNSxL synthesis model. Do **not** create an `enumd` binary.

## Options considered

### Option A — ENUM profile inside `dnsd` (chosen)

| Dimension | Assessment |
|-----------|------------|
| Complexity | Low — reuses the existing NAPTR encoder and zone path |
| New code | Apex config + provisioning helper + guardrails (~120 lines) |
| Wire stack reuse | Full (EDNS, DNSSEC, TSIG, cookies, AXFR all inherited) |
| Role fit | Exact — ENUM is authoritative DNS |

**Pros:** No duplicated DNS stack; ENUM zones sign and transfer for free; one
operational surface. **Cons:** ENUM apex adds a second authoritative zone (see
Consequences — multi-zone interaction).

### Option B — separate `enumd` binary

| Dimension | Assessment |
|-----------|------------|
| Complexity | High — clones sockets, EDNS, DNSSEC, TSIG, AXFR |
| New code | Effectively a second authoritative server |
| Role fit | None — duplicates `dnsd`'s role with a narrower record set |

**Pros:** Process isolation. **Cons:** All of `dnsd`'s wire/security/transfer
logic re-implemented or wrapped for no functional separation. **Rejected.**

### Option C — synthesis sidecar (not a full DNS daemon)

A small helper process that `dnsd` calls **only** when a NAPTR answer must be
synthesized from an external system (e.g. a real-time number-portability "dip",
RFC 4769), keeping that blocking I/O out of `dnsd`.

| Dimension | Assessment |
|-----------|------------|
| Complexity | Medium — IPC + a narrow synthesis service |
| When justified | Only if synchronous external-DB lookups are a hard requirement |
| Interaction | Collides with the known single-threaded `select()` bottleneck |

**Pros:** Keeps slow external lookups off the event loop. **Cons:** Premature
unless number-portability/external dips are actually required; the cleaner fix
is the async/decomposition work already on the roadmap. **Deferred**, not
rejected — revisit if a real-time external lookup requirement appears.

## Trade-off analysis

The decomposition's organizing principle is role separation, and ENUM is
unambiguously authoritative. The only genuinely separable concern is *slow
external synthesis* (Option C), and that is a function of a specific deployment
requirement, not of ENUM itself. Static and template-synthesized ENUM — the
common cases — have no such requirement and belong in `dnsd`.

## Consequences

- **Easier:** ENUM zones inherit DNSSEC signing, AXFR/IXFR, TSIG, and cookies
  with zero new transport code.
- **An apex of its own costs nothing any more.** When this was written, one keyset was
  shared by all zones, so a signed `e164.arpa` needed a second instance. Each zone has had
  its own keys since; see "Deployment topology".
- **Revisit Option C** (synthesis sidecar) only if real-time external number
  lookups are required — see Roadmap: number portability.

## Action items

1. [x] Choose **deployment topology**: one instance.
2. [x] Implement Add 6 (below) for the chosen layout.
3. [x] Two instances: dropped by the owner 2026-12-31.
4. [x] Provisioning helper in the management API (`POST /enum/provision`).
5. [x] Number portability on the roadmap as the Option C trigger (see Roadmap).

---

## Deployment topology: one instance (decided 2026-12-31)

One `dnsd` serves the normal zones and ENUM. Two layouts, both signed:

| Layout | Zone | Keys | When |
|--------|------|------|------|
| Subtree | `e164.<your-zone>` inside an existing zone | that zone's | Simplest |
| Zone of its own | `e164.arpa` or a private apex, with its own `zone_table:` entry | its own | A separate delegation, transfer list or serial |

`make check-enum-zone` covers the second: provisioning, its own keys, signed denials in a
sparse tree, and separate transfers. Setup is in `README.md`, "ENUM".

**Dropped: two instances** (one address each, a second Valkey). The reason was the shared
keyset, which is gone; what is left is isolation from load and failure, and the owner does
not need that. The design is in the history of this file (`5ab1194`). It would still need
one thing in code: `dnsd` and `apid` listen on all addresses.

**A signed zone of its own needs its DS in the parent.** In a private tree, that is your
own parent zone. For the public `e164.arpa` you must hold the delegation; without it, only
resolvers that you point at this server find the zone (`resolverd`: `domain_route:<suffix>`).

**Ranges of numbers.** A wildcard NAPTR such as `*.5.5.5.…` covers every number below it
that has no name of its own, at any depth (`CLAUDE-wildcard-naptr.md`). One name holds one
NAPTR rule through `apid`; several are that spec's Add 2.

---

## Tracked checklist

- [x] **ADR-001** — placement ratified (single binary, in `dnsd`) — status line above says "Accepted... 2026-06-20"
- [x] **Topology** — one instance; ENUM as a subtree or as a zone of its own
  (`make check-enum-zone`). Two instances dropped 2026-12-31
- [x] **Add 6** — ENUM profile over NAPTR — done 2026-07-01, `make check-enum` in CI
  - [x] Add `config:enum_apex` (e.g. `e164.arpa` or `e164.example.local`) — `g_enum_apex`, `dns_server.c`
  - [x] Fix NAPTR value parsing for `|` in regexp/replacement (guardrail below) — split at LAST `|` (`dns_server.c` `DNS_TYPE_NAPTR` case)
  - [x] Optional: enumservice validation against the RFC 6117 registry — advisory `E2U+` prefix warning implemented (not the full IANA registry — that part is still not done, and is genuinely optional)
  - [ ] Optional: template synthesis from number ranges (DNSxL-style) — not built
  - [x] Acceptance: reversed-digit NAPTR query returns ordered rules; DNSSEC `ad` — covered by `make check-enum`
- [x] **Provisioning** — `+E.164` → reversed-name NAPTR key writer (dashboard/API) — done 2026-07-06: `POST /enum/provision` in `apid.c` (mgmt-only, mTLS-gated), one rule per call matching `/zone`'s convention; strips to digits, reverses under `config:enum_apex`, defaults order/pref/flags/ttl/replacement, rejects a `|` in `replacement` (the field the parser's LAST-`|` split can't tolerate), advisory-warns non-`E2U+` services. `make check-enum-provision` (drives the real HTTPS mTLS listener with curl, not a direct Valkey write) in CI.
- [x] **Test/CI** — ENUM zone beside a normal one; signed denial at empty names
- [x] **Wildcards** for NAPTR and more than one label — `CLAUDE-wildcard-naptr.md`, Add 1 (`make check-wildcard`)
- [ ] **Roadmap** — number portability (Option C trigger; RFC 4769)
- [ ] **Roadmap** — EPP federation for ENUM provisioning (RFC 4114/5076 via `eppd`)
- [x] **Doc** — add RFC 6116/6117/6118 + 3402/3403 to the header comment — done (`dns_server.c` header, `3403` corrected from the old "9250" mislabel; `3402` itself — the client-side DDDS algorithm — isn't separately listed since it's not something the server implements)

---

## Add 6: ENUM profile over NAPTR (RFC 6116)

### What it is

A profile that makes the server a clean authoritative ENUM source: it serves
NAPTR RRsets at reversed-digit E.164 names under a configured apex, with the
provisioning ergonomics and validation that distinguish "ENUM" from "raw NAPTR
serving."

### Name construction (RFC 6116 §2.4)

Strip the E.164 number to digits, reverse them, dot-separate, append the apex:

```
+44 20 7946 0000  ->  0.0.0.0.6.4.9.7.0.2.4.4.e164.arpa
+1 800 555 1234   ->  4.3.2.1.5.5.5.0.0.8.1.e164.arpa
```

A terminal NAPTR uses flags `"u"` (output is a URI), an `E2U+<service>` service
field, and a regexp that rewrites the full number (the Application-Unique
String) into the URI. The server stores and serves these verbatim; the client
applies the regexp.

```
;; for +1-800-555-1234
4.3.2.1.5.5.5.0.0.8.1.e164.arpa. IN NAPTR 100 10 "u" "E2U+sip"          "!^.*$!sip:info@example.com!"        .
4.3.2.1.5.5.5.0.0.8.1.e164.arpa. IN NAPTR 102 10 "u" "E2U+email:mailto" "!^.*$!mailto:info@example.com!"     .
```

### Exact location in current file

The NAPTR rdata encoder already exists in the `zone:<TYPE>:` parse switch:

| Need | Existing code |
|------|---------------|
| NAPTR rdata encode | `case DNS_TYPE_NAPTR:` — packs order/pref/flags/service/regexp/replacement |
| Value format | `zone:NAPTR:<name>` → `ttl\|order\|pref\|flags\|service\|regexp\|replacement` |
| Emission / DNSSEC | shared `emit_rr` + RRSIG path, same as every other type |

So a static ENUM record works **today** by writing the reversed-name key:

```
zone:NAPTR:4.3.2.1.5.5.5.0.0.8.1.e164.arpa
   = 3600|100|10|u|E2U+sip|!^.*$!sip:info@example.com!|.
```

### Key schema

```
config:enum_apex     Apex this server treats as an ENUM tree, e.g.
                     "e164.arpa" or "e164.example.local". Informational +
                     used by the provisioning helper to build names.
zone:NAPTR:<revname> Standard NAPTR value (existing format) at the
                     reversed-digit name under the apex.
```

### What to build

Most of this is provisioning and one parser fix; the serving path is reused.

1. `config:enum_apex` read on startup/SIGHUP (a `g_enum_apex[256]`).
2. The **NAPTR `|` parsing fix** (guardrail below) — required because ENUM
   regexps are richer than the simple NAPTR values tested so far.
3. Optional enumservice validation: warn when `service` is not a registered
   `E2U+...` type per RFC 6117.
4. Optional template synthesis (DNSxL-style): a handler that, for a query under
   `config:enum_apex` with no explicit `zone:NAPTR:` key, synthesizes a NAPTR
   from a number-range rule (`enum:range:<prefix>` → rule template). Keep the
   whole rule in one Valkey value to avoid extra round-trips under the global
   mutex.

### Guardrail (do NOT)

- **The `|` delimiter collides with NAPTR regexp/replacement.** The current
  `strtok(p2,"|")` parse splits on `|`, but an ENUM regexp or replacement may
  legally contain a literal `|`, which would mis-split the record. Pick one:
  - **Pragmatic:** document that `|` is forbidden inside ENUM regexp/replacement
    (the `!`-delimited forms above never need it), and validate on write; **or**
  - **Robust:** change the NAPTR value parse to split only the first four fields
    on `|` and treat `service`, then take `regexp` and `replacement` as the last
    two fields without further `|`-splitting (replacement is a hostname and
    carries no `|`). Do not naively `strtok` the whole string.
- **Do NOT** apply the regexp server-side. The authoritative server returns the
  NAPTR rule unchanged; rewriting the number into a URI is the client's job
  (RFC 6116 §2.4.1). Synthesizing a URI in `dnsd` is out of scope and wrong.
- **Do NOT** silently span two zones. If `config:enum_apex` is an independent
  apex (Option A2), it needs its own SOA and DNSSEC keys; until multi-zone is
  built, prefer the A1 subtree layout under the existing signed zone.
- **Do NOT** add a second Valkey lookup for template synthesis hints — one rule
  per key.

### Acceptance criteria

- A reversed-digit NAPTR query under the apex returns the rules in `order`/
  `preference` order with flags/service/regexp/replacement intact.
- A regexp containing the `!` delimiter round-trips byte-exact (the `|` fix
  holds).
- With `+dnssec`, an RRSIG covers the NAPTR RRset and the `ad` flag is set.
- An unknown `E2U+` service logs a validation warning but still serves (warn,
  don't refuse).

### Test

```bash
valkey-cli SET config:enum_apex "e164.arpa"
valkey-cli SET zone:NAPTR:4.3.2.1.5.5.5.0.0.8.1.e164.arpa \
  '3600|100|10|u|E2U+sip|!^.*$!sip:info@example.com!|.'
# (SIGHUP / POST /config)

dig @127.0.0.1 -p 5353 4.3.2.1.5.5.5.0.0.8.1.e164.arpa NAPTR
# Expect: 100 10 "u" "E2U+sip" "!^.*$!sip:info@example.com!" .

# Two rules, ordered:
valkey-cli SET zone:NAPTR:4.3.2.1.5.5.5.0.0.8.1.e164.arpa \
  '3600|102|10|u|E2U+email:mailto|!^.*$!mailto:info@example.com!|.'
# (re-query; verify both rules present and sorted by order)

dig @127.0.0.1 -p 5353 +dnssec 4.3.2.1.5.5.5.0.0.8.1.e164.arpa NAPTR \
  | grep -E 'RRSIG|flags:.* ad'
```

---

## Provisioning (control plane, not a daemon)

The ergonomic part of ENUM — turning `+1-800-555-1234` into the reversed-name
NAPTR keys — lives in the dashboard / management API, exactly like the rest of
the Valkey control plane. A minimal helper:

```
POST /enum/provision
{ "number": "+18005551234",
  "rules": [
    {"order":100,"pref":10,"service":"E2U+sip",
     "regexp":"!^.*$!sip:info@example.com!"},
    {"order":102,"pref":10,"service":"E2U+email:mailto",
     "regexp":"!^.*$!mailto:info@example.com!"}
  ] }
```

Server-side it: validates the E.164 number, builds the reversed name under
`config:enum_apex`, validates each `service` against the RFC 6117 registry,
applies the `|` guardrail, and writes the `zone:NAPTR:<revname>` value(s). This
is also where number-range template synthesis (`enum:range:<prefix>`) is
managed.

### Two provisioning paths: REST helper vs EPP federation

The REST helper above is the **standalone** path — fine when you own the ENUM
tree end to end. If instead you federate with a carrier/registry ENUM
ecosystem (Tier-1/Tier-2), numbers are provisioned via **EPP**, not REST:

- **RFC 4114** — E.164 Number Mapping for EPP: the EPP domain-object extension
  that provisions an ENUM name (the reversed-digit domain under `e164.arpa`)
  with its NAPTR rules.
- **RFC 5076** — ENUM Validation Information for EPP: the proof-of-control /
  validation data attached to an ENUM registration (who is allowed to map the
  number).

In that model the EPP front-end is `eppd` (see `CLAUDE-eppd.md`): registrars
provision E.164 numbers over EPP/TLS:700, `eppd` writes the resulting
`zone:NAPTR:<revname>` keys, and the ENUM `dnsd` instance serves them — same
Valkey bus, same served records, different ingress. Number portability
(RFC 4769, below) typically flows through this EPP/registry path too.

---

## Roadmap: number portability (Option C trigger)

Number portability (NP) is the one ENUM capability that genuinely pulls toward
the synthesis sidecar (Option C). Where static/template ENUM answers come from
Valkey, NP often requires a **real-time lookup** against an external routing
number / portability database to decide the carrier or routing URI for a number
that may have moved. RFC 4769 registers an Enumservice for conveying NP data.

### Why it is roadmap, not now

- It needs a **synchronous external dependency** (the NP database/dip), which is
  exactly the I/O that should not sit on the authoritative hot path.
- It is only relevant to deployments that actually carry ported numbers.

### How the topology helps (and where it does not)

- **Helps:** put NP on a **`dnsd` of its own** (needs the dropped two-instance design).
  Slow NP dips then cannot stall the main DNS instance's event loop — the
  blast radius of a slow/unavailable NP backend is contained to ENUM.
- **Does not replace async work:** within the ENUM instance, a synchronous dip
  still blocks *that* process's single-threaded `select()` loop. NP therefore
  still depends on the async/event-loop work in the migration plan. Isolation
  bounds the damage; it does not remove the need for non-blocking lookups.

### Shape when implemented

1. NP backend adapter (config: `config:np_backend`, e.g. an ENUM-tree dip, an
   SS7/SIP redirect source, or an HTTP lookup) — abstracted behind one call.
2. Synthesis handler on the ENUM instance: on a query with no static
   `zone:NAPTR:` rule, consult the NP backend, synthesize the NAPTR (E2U+pstn
   / RFC 4769 NP service), cache briefly in Valkey, serve.
3. Non-blocking lookup path (depends on migration async work) so a slow NP
   backend degrades gracefully (SERVFAIL/stale) rather than stalling ENUM.

### Acceptance (when built)

- A ported number resolves to the NP-derived routing URI; a non-ported number
  falls through to its static rule.
- An unavailable NP backend yields a bounded-latency SERVFAIL (or served-stale),
  never an indefinite stall, and never affects the DNS instance.

---

## Roadmap: EPP federation (registry-grade ENUM provisioning)

Standalone ENUM uses the REST helper above. To participate in a carrier/registry
ENUM ecosystem, provisioning moves to **EPP** via the `eppd` component
(`CLAUDE-eppd.md`):

- **RFC 4114** — E.164 Number Mapping for EPP (provision the reversed-digit
  ENUM domain + NAPTR rules over EPP).
- **RFC 5076** — ENUM Validation Information for EPP (control/validation data).

`eppd` writes the same `zone:NAPTR:<revname>` keys the REST helper would; the
ENUM `dnsd` instance serves them unchanged. This pairs with number portability
(RFC 4769), which in a federated deployment also arrives through the
EPP/registry path rather than a direct backend dip. Park until a federation
requirement is real; the standalone REST path covers self-contained ENUM.

---

## RFCs to add to the header comment

| RFC | What |
|-----|------|
| 6116 | E.164 to URI DDDS Application (ENUM) — core; obsoletes 3761/2916 |
| 6117 | IANA registration of Enumservices (the `E2U+...` registry) |
| 6118 | Guidelines / update for Enumservice registrations |
| 3402 | DDDS algorithm (the rewrite the *client* applies) |
| 3403 | DDDS DNS database — NAPTR record (the served record) |
| 5067 | Infrastructure ENUM requirements (only if Option A2 / private tree) |
| 4769 | Enumservice for number portability data (roadmap — Option C) |
| 4114 | E.164 Number Mapping for EPP (roadmap — EPP federation via eppd) |
| 5076 | ENUM Validation Information for EPP (roadmap — EPP federation via eppd) |

Note: this also gives a second, correct home for the NAPTR label that the
header currently mis-attributes to "9250" — NAPTR is **3403**; record that fix
alongside these additions.
