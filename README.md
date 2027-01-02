# simple-dns

A small authoritative DNS server with a Valkey-backed control plane and a Flask
dashboard. It began as one ~5000-line `dns_server.c` and has been decomposed
into a set of single-purpose daemons that share one wire-format library and
integrate only through Valkey — so a bug in a low-trust path (mDNS, an HTTP
parser, an ACME JSON response) can't be a bug in the privileged authoritative
core. It still covers a production surface area: DNSSEC, dynamic updates, zone
transfers, DNS-over-TLS, DNS-over-HTTPS, mDNS/DNS-SD, and ACME/EST PKI.

The full target architecture and the migration that produced it are documented
in `CLAUDE.md` and `CLAUDE-migration.md`.

## Architecture

Processes don't call each other — **Valkey is the integration bus**, and each
namespace has exactly one writer category (see `CLAUDE.md` for the ownership
table). Edits made through the control plane take effect live via Valkey
keyspace notifications; no restarts.

```
                       ┌─────────────────────────────┐
                       │           Valkey            │
                       │   source of truth + bus     │
                       └─────────────────────────────┘
     ▲      ▲        ▲             ▲              ▲          ▲       ▲        ▲
     │      │        │             │              │          │       │        │
 ┌───┴──┐ ┌─┴────┐ ┌─┴────┐   ┌────┴─────┐   ┌────┴─────┐  ┌─┴────┐ ┌┴─────┐ (reads/writes)
 │ dnsd │ │mdnsd │ │certd │   │   apid   │   │dashboard │  │ doqd │ │ eppd │
 │auth. │ │ mDNS │ │ PKI  │   │HTTP/DoH/ │   │ Flask UI │  │ DoQ  │ │ EPP  │
 │      │ │      │ │      │   │   mgmt   │   │          │  │      │ │      │
 └──┬───┘ └──────┘ └──────┘   └────┬─────┘   └──────────┘  └──┬───┘ └──┬───┘
    │ DNS 53 / DoT 853                │ DoH + mgmt (8053/8443)    │ DoQ 853/udp │ EPP 700/tcp (mTLS)
  clients                          clients                    clients      registrars
```

`doqd` forwards to `dnsd`'s loopback DNS port (UDP, TCP retry on truncation) —
the same relay pattern `apid` uses for DoH — so it never parses DNS payloads,
only RFC 9250's 2-octet stream-length framing. `eppd` (Phase 1+2+3 done) never
forwards to `dnsd` at all — it writes delegation records into `zone:*` and
its own `epp:*` object store; `dnsd` picks up the resulting NS/glue via its
RFC 9471 referral logic, and the resulting DS (RFC 5910) via a signed
authoritative answer at the delegation cut.

| Daemon | Role | Listens on | Talks to |
|---|---|---|---|
| **`dnsd`** (`dns_server.c`) | Authoritative core: query resolution, DNSSEC signing, UPDATE/TSIG, AXFR/IXFR/NOTIFY, EDNS/cookies, RFC 9471 delegation referrals | `5353/udp+tcp` (DNS), `8853` (DoT), `127.0.0.1:8054` (read-only `/health`+`/metrics`) | Valkey only |
| **`certd`** (`certd.c`) | ACME (RFC 8555, dns-01/tls-alpn-01, RFC 8737/8738, RFC 9773 ARI, RFC 8739 STAR) + EST (RFC 7030) cert issuance/renewal | — (outbound to the CA; briefly inbound on `config:acme_tls_alpn_port` during a tls-alpn-01 validation) | Valkey + CA |
| **`mdnsd`** (`mdnsd.c`) | mDNS (RFC 6762) + DNS-SD (RFC 6763) responder, link-local | `5353` multicast on explicitly-configured interfaces | Valkey (read) |
| **`apid`** (`apid.c`) | DoH + management API: HTTP/2 over TLS, HTTP/1.0 cleartext | `8053` (HTTP/1.0), `8443` (HTTPS/mTLS) | Valkey + dnsd (DoH forward) |
| **`doqd`** (`doqd.c`) | DNS-over-QUIC (RFC 9250) sidecar | `8853/udp` (opt-in via `config:doq_enabled`) | Valkey (read) + dnsd (loopback forward) |
| **`doh3d`** (`doh3d.c`) | DNS over HTTP/3 (RFC 8484, RFC 9114) in front of `resolverd` | `8444/udp` (opt-in via `config:doh3_enabled`) | Valkey (read) + resolverd (loopback) |
| **`eppd`** (`eppd.c`) | EPP registry front-end (RFC 5730/5734/5731/5732/5733, all phases done) | `700/tcp` (opt-in via `config:eppd_enabled`; mTLS mandatory) | Valkey only |
| **`dashboard`** (`dashboard/app.py`) | Authenticated control-plane UI | `127.0.0.1:5000` (configurable) | Valkey |

Shared code: **`libdnswire`** (`dns_wire.c` / `dns_wire.h`) — the single
wire-format implementation (name parsing/encoding, RR append, base64/hex, …)
linked by every binary.

## Components

| Path | What it is |
|---|---|
| `dns_server.c` | `dnsd`, the authoritative core. |
| `certd.c` | `certd`, the ACME/EST certificate sidecar. |
| `mdnsd.c` | `mdnsd`, the mDNS/DNS-SD responder. |
| `apid.c` | `apid`, the HTTP/HTTPS front for DoH + management. |
| `doqd.c` | `doqd`, the DNS-over-QUIC (RFC 9250) sidecar. Needs OpenSSL ≥ 4.0 — only this one binary; the rest of the build stays on the 3.0+ floor. |
| `doh3d.c` (+ `doh3_req.{c,h}`) | `doh3d`, the DoH over HTTP/3 sidecar. Needs OpenSSL ≥ 4.0 and nghttp3 (1.20.0). |
| `quic_srv.{c,h}`, `relay_pool.{c,h}` | What the QUIC servers and event loops share. |
| `eppd.c` | `eppd`, the EPP registry front-end (RFC 5730/5734/5731/5732/5733 + RFC 8543 org). Registrar mTLS sessions; publishes domain delegations (NS/A/AAAA/DS) into `zone:*`. All phases done — see `CLAUDE-eppd.md`. |
| `dns_wire.{c,h}` | `libdnswire`, the shared wire-format library — also the shared Valkey RESP client + keyspace-watch loop (`vkc_*`/`keyspace_watch_loop`), hoisted out of per-daemon copies. Every daemon uses it (dnsd and resolverd since 2026-11-16, `CLAUDE-perf.md`). |
| `sandbox.{c,h}` | `libsandbox`, the shared privilege-drop / chroot+mountns / seccomp sandbox, linked by `dnsd`, `resolverd`, `eppd`, and (seccomp in audit mode by default) `apid`, `certd`, `mdnsd`, `doqd`. |
| `resolverd.c` | `resolverd`, the recursive/forwarding resolver + cache + DNSSEC validation (the recursive role; formerly `dns_client.c`). |
| `object_graph.{c,h}` | Vendored [objectdb](https://github.com/lucianpopovici/objectdb) engine (pinned; see the file headers) backing `resolverd`'s optional embedded cache tier (`RESOLVERD_CACHE_BACKEND=objectdb`, ADR-008 pilot). |
| `simple_dns.c` | Smaller reference implementation; links `libdnswire`. |
| `dashboard/` | Flask control-plane UI (see [Dashboard](#dashboard)). |
| `tests/`, `fuzz/` | Unit tests (`make check-dnssec`, `make check-wire`, `make check-eppd`) and libFuzzer harnesses (`make fuzz-wire`, `make fuzz-dnsd` — dnsd's whole request path —, `make fuzz-eppd`, …). |
| `Makefile` | Per-binary production + debug builds, GPG/OpenSSL signing, install. |

## Quick start

```bash
# 1. Build. `make` builds + GPG-signs dnsd (needs a signing key); for local/CI
#    use the unsigned per-binary targets:
make dns_server certd mdnsd apid resolverd eppd   # stripped, hardened production binaries (unsigned)
make debug                           # dnsd ASan/UBSan build → dns_server_debug

# 2. Valkey on 127.0.0.1:6379 (or set DNS_VALKEY_HOST / _PORT / _PASSWORD)
valkey-server &

# 3. Run the authoritative core (binds 5353 udp+tcp, 8853 DoT, 127.0.0.1:8054)
./dns_server

# 4. (optional) the sidecars — each only needs Valkey
./apid                               # DoH + management on 8053/8443 (see "apid ports")
./certd --once                       # one ACME/EST renewal check (or run as a daemon)
./mdnsd                              # needs config:mdns_enabled=1 + config:mdns_interfaces
./doqd                               # needs config:doq_enabled=1; OpenSSL >= 4.0 to build
./doh3d                              # needs config:doh3_enabled=1 + doh3_adn; see "DoH over HTTP/3"
./eppd                                # needs config:eppd_enabled=1 + config:eppd_mtls_ca_pem
```

If Valkey is unreachable at startup, `dnsd` retries (≈1 min) and then exits with
a clear error — provision the connection via the env vars or a `dns_server.boot`
file (`VALKEY_HOST=…` lines). There is no first-boot HTTP portal.

OpenSSL ≥ 3.0 is required. The `Makefile` derives `OSSL_INC`/`OSSL_LIB` via
`pkg-config`; override them only for a non-standard install.

## apid ports

`apid` speaks HTTP/2 over TLS and HTTP/1.0 in cleartext. Each port speaks one
protocol.

| Key | Default | Protocol | Serves | Client certificate | Addresses |
|-----|---------|----------|--------|--------------------|-----------|
| `config:https_port` | `8443` | HTTP/2 over TLS | everything; management with a verified certificate | required if a CA is set | `apid_mgmt_listen` |
| `config:http_port` | `8053` | HTTP/1.0 cleartext (see `http1_port`) | DoH, health, metrics, DDNS | none | `apid_mgmt_listen` |
| `config:http1_port` | same as `http_port` | HTTP/1.0 cleartext | same as `http_port` | none | `apid_mgmt_listen` |
| `config:doh_tls_port` | `0` (off) | HTTP/2 over TLS | `/dns-query`, `/health` only | never requested | `apid_doh_listen` |

For cleartext HTTP/2 (prior knowledge), for example behind a reverse proxy, set
`config:http1_port` and restart `apid`: `0` turns port 8053 into HTTP/2, and
another number serves HTTP/1.0 there while 8053 speaks HTTP/2.

**Breaking change:** the TLS port speaks only HTTP/2, so clients must offer ALPN
`h2`. Management is not possible over HTTP/1.0: it needs HTTPS.

### Management and public DoH on their own addresses

`config:apid_mgmt_listen` (env `APID_MGMT_LISTEN`) takes `https_port`,
`http_port` and `http1_port`; `config:apid_doh_listen` (`APID_DOH_LISTEN`) takes
`doh_tls_port`. With both set, public DoH and management may use the same port,
443 for example. `apid` does not start with a DoH list and no management list, or
with an address in both.

**Release note:** without `apid_mgmt_listen`, `apid` now listens on IPv6 as well
as IPv4. On a host with IPv6 the management ports become reachable over it.
Management still needs the client certificate, but the cleartext port (8053:
DoH, metrics, DDNS) does not. **Check the firewall before upgrading.**

### Public DoH

`config:doh_tls_port` (for example `443`) serves DoH to clients without a
certificate, while the management port keeps refusing them. It uses
`cert:current`, whose names must cover the host name clients use. Its
connections are counted apart (`config:doh_max_conns`, default 1024).

`config:doh_backend` picks who answers on that port: `dnsd` (default,
authoritative) or `resolverd` (recursive, on `config:doh_resolver_port`,
default 5354; queries up to 8,192 octets; 8 s timeout). The other ports always
use `dnsd`. Run a `resolverd` that accepts PROXY v2 before switching. It judges
each client by its own address against `RESOLVERD_ALLOW`: do **not** open that
list to the internet for roaming clients. A change to any of these keys needs a
restart of `apid`.

A DoH `GET` can carry any DNS message up to about 65,400 octets; `POST` up to
65,535, with the same practical ceiling, since the query reaches `dnsd` in one
UDP datagram behind a PROXY v2 header.

Building `apid` needs nghttp2 1.59.0 or newer and `pkg-config`
(`libnghttp2-dev`); nothing else does.

### DoH over HTTP/3

`doh3d` answers `https://<adn>:<port>/dns-query` from `resolverd`. Build it with
`make doh3d` (OpenSSL ≥ 4.0 and nghttp3; not part of `make all`).

| Key | Default | Meaning |
|---|---|---|
| `config:doh3_enabled` | `0` | Must be `1` |
| `config:doh3_port` | `8444` | UDP port; 443 in production |
| `config:doh3_dns_port` | `5354` | resolverd's `LISTEN_PORT` |
| `config:doh3_adn` | — | Required. Host name clients connect to |
| `config:doh3_max_conns` | `1024` | Open connections |
| `config:doh3_workers` | `64` | Relay threads; raise `RESOLVERD_UDP_WORKERS` with it |
| `config:doh3_relay_timeout_ms` | `8000` | Wait for resolverd |

The certificate is `cert:current`, or the files named by `DOH3D_CERT_PEM` and
`DOH3D_KEY_PEM` (read once, at start). It must cover `doh3_adn`. `doh3d` shares
a port number with `apid` only if that port also answers from `resolverd`
(`doh_tls_port` with `doh_backend=resolverd`). `resolverd` judges each client by
its own address: `RESOLVERD_ALLOW` applies, or a policy token.

### Telling clients about DoH (DDR)

`resolverd` answers `_dns.resolver.arpa SVCB` (RFC 9462) with one record per
way to reach it encrypted: its DoT listener; HTTP/3 when `config:doh3_enabled`
is `1`; HTTP/2 when `config:doh_backend` is `resolverd` and
`config:doh_tls_port` is set. The DoH records name `config:doh3_adn` (required),
carry `dohpath=/dns-query{?dns}`, and become one `alpn=h2,h3` record when the
two ports are the same. They never carry a token.

Limits:

- Clients upgrade automatically on a public address only if the certificate
  holds the resolver's **IP address** (RFC 9462 §4.2). On private addresses
  they may accept DoH3 without that, when it is on the same IP (§4.3).
- DDR reports configuration, not health, and is read when `resolverd` starts.
  If `doh3d` is down, clients keep trying it until the 300 s TTL ends.
- Networks that block UDP 443 need `doh_backend=resolverd` for DoH to keep
  working; without it clients fall back to DoT or plain DNS.

## Listen addresses and anycast

Without a list every daemon listens on the wildcard. A list makes it listen on
those addresses only; use one on a host with a service address (anycast or a
virtual IP): a UDP answer from a wildcard socket leaves from the address of the
network card, and the client drops it. A list is addresses separated by commas
or spaces, without names, ports, prefixes, wildcards or link-local addresses. A
listed address that cannot be bound stops the daemon; a change needs a restart.
The environment variable wins over the key, and hosts that share one Valkey
(Sentinel) **must** use the variable.

| Daemon | Key | Variable | Also |
|--------|-----|----------|------|
| `dnsd` | `config:dnsd_listen` | `DNS_LISTEN` | `config:dns_port` (`LISTEN_PORT`) is then on 127.0.0.1 only, for `apid` and `doqd`; the listed addresses use `config:dnsd_service_port` (default 53) and `config:dot_port` |
| `resolverd` | — | `RESOLVERD_LISTEN` | `LISTEN_PORT` stays on 127.0.0.1; the listed addresses use `RESOLVERD_SERVICE_PORT` (default 53) and `DOT_SERVER_PORT` |
| `doqd` | `config:doqd_listen` | `DOQD_LISTEN` | |
| `doh3d` | `config:doh3d_listen` | `DOH3D_LISTEN` | |
| `apid`, public DoH | `config:apid_doh_listen` | `APID_DOH_LISTEN` | |
| `apid`, management | `config:apid_mgmt_listen` | `APID_MGMT_LISTEN` | |
| `eppd` | `config:eppd_listen` | `EPPD_LISTEN` | |
| `mdnsd`, Discovery Proxy and Push | `config:mdnsd_listen` | `MDNSD_LISTEN` | |
| `certd`, tls-alpn-01 | `config:certd_alpn_listen` | `CERTD_ALPN_LISTEN` | |

With a list on `dnsd`, its loopback port must not be taken by another program:
the default 5353 is also mDNS's, so set `config:dns_port` to another number on a
host that runs `mdnsd` or avahi. `dnsd` and `resolverd` may both use port 53 on
their own addresses, but their loopback ports must differ.

**Release notes:** `dnsd` now answers plain TCP over IPv6, and `apid`, `eppd`
and `mdnsd` (Discovery Proxy, Push) listen on IPv6 as well as IPv4. On a host
with IPv6, check the firewall before upgrading.

**Anycast** (the same service address on several nodes, announced by BGP):
`tools/anycastd` announces an address only while its daemon gives right answers,
`tools/anycast/` has the BIRD and checker settings, `tools/systemd/` the units,
and `RUNBOOK.md`, "Anycast", says how to run it. `make check-anycast` runs two
nodes and a router.

## Standards implemented

`dnsd`'s header comment (`dns_server.c:1`) keeps the authoritative list. At a
glance:

- **Core / queries**: RFC 1034/1035, 2181, 2308, 9077 (negative-response
  NSEC/NSEC3 + SOA TTL = min(SOA.MINIMUM, SOA-TTL)), 4592 wildcards (any depth; not NS, DS, DNAME), 6303
  locally-served zones, 8482 minimal-ANY, 9619 QDCOUNT enforcement.
- **Record types**: A, AAAA, NS (multi-value, `"ttl|ns1|ns2|…"` — a delegation
  can carry more than one nameserver), CNAME, SOA, PTR, MX, TXT, SRV (2782),
  CAA (8659), SSHFP (4255), TLSA/DANE (6698/7671), LOC (1876), URI (7553),
  NAPTR (3403), DNAME (6672), CDS/CDNSKEY (7344/8078), SVCB + HTTPS (9460).
- **ENUM** (6116/6117/6118): E.164-to-URI mapping over NAPTR under a configured
  `config:enum_apex` tree root (e.g. `e164.arpa`); Enumservice (`E2U+...`)
  validated on serve (advisory warning, not a refusal). Provisioning helper:
  `POST /enum/provision` on `apid`'s mgmt listener turns an E.164 number + one
  NAPTR rule into the reversed-digit `zone:<zone>:NAPTR:<revname>` key.
  The root can lie inside an existing zone, or be a signed zone of its own with its own
  keys: add it with `POST /zone/add`, set `config:enum_apex` to it, and give its DS to the
  parent. A wildcard (`*.5.5.5.…`) serves a range of numbers.
- **Delegation / referrals** (RFC 9471): a qname at or below a configured NS
  delegation point gets a non-authoritative referral — AA=0, unsigned NS in
  Authority, in-bailiwick glue in Additional, TC=1 if the glue doesn't fit a
  UDP response — rather than an ordinary in-zone answer. The prerequisite
  that makes `eppd` (below) able to publish a real delegation. A DS query
  exactly at the cut (RFC 5910/4035 §3.1.4) is the one exception: `dnsd`
  answers it authoritatively and DNSSEC-signed from `zone:<zone>:DS:<name>`
  when there is one, and with a signed denial if not. A referral has the DS or
  that denial too (see "Child zones and their DS").
- **DNSSEC**: RFC 4033–4035, 9364. ZSK + KSK with algorithm 13 (ECDSA P-256)
  and algorithm 15 (Ed25519, RFC 8080). Authenticated denial is RFC 9824
  compact denial of existence (dnsd signs on the fly): one NSEC (4034) or
  NSEC3 (5155) record matching the query name — selected per zone with
  `config:[zone:<zone>:]dnssec_nsec_mode` (`nsec3`, the default, or `nsec`) —
  with NXNAME in the bitmap for a nonexistent name; NOERROR unless the client
  sets the Compact Answers OK EDNS flag, then NXDOMAIN. Validation (in `resolverd.c`) covers the full
  canonical RRset per RFC 4034 §3.1.8.1. Automated per-zone ZSK rollover
  follows RFC 6781 §4.1.1.1 (Pre-Publish): the incoming key is published
  alongside the current one before the signer switches, and the old key is
  retired only after old signatures expire from caches — so a validator always
  holds the key its RRSIG points at.
- **Dynamic operation**: NOTIFY (1996) — TSIG-signed and retried in the
  background until the secondary acknowledges — AXFR (5936), IXFR (1995,
  journal-based diffs), UPDATE (2136) with TSIG (8945) and the zone-authority
  check (3007). A
  lease-expiry sweeper turns a silently-expiring `ddns:*` lease into a real
  replicated deletion (serial bump + IXFR delete + NOTIFY) so secondaries don't
  keep serving a dead workload's name.
- **Reverse DNS**: `dnsd` serves `in-addr.arpa` / `ip6.arpa` zones (PTR queries
  + AXFR) like any other zone (longest-suffix selection). With
  `config:ddns_auto_ptr` set, a forward A/AAAA DDNS registration also creates and
  retracts the matching reverse PTR lease in whichever reverse zone is configured
  locally — so discovered hosts get reverse DNS automatically.
- **Load balancing**: per-response A/AAAA rotation (`config:lb_mode` =
  `rr`/`random`) plus optional health checks (`config:lb_health_*`: TCP, SCTP,
  ICMP, and DNS, SIP, NTP, GTP, PFCP, RADIUS or QUIC over UDP) that drop down
  backends from answers and fail open when all are down, and ordering by load
  (SNMP or Prometheus). Local serving
  policy — set it on the public secondaries; it never travels in AXFR/IXFR.
- **Multi-zone / provisioning**: `dnsd` serves multiple zones (longest-suffix
  selection, per-zone SOA / DNSSEC keys / AXFR / UPDATE). Catalog zones
  (RFC 9432) bulk-provision member zones: a catalog is a `zone_table:<cat>` zone
  with `version.<cat> TXT "2"` and `<id>.zones.<cat> PTR <member>` records;
  `dnsd` consumes it and auto-provisions each member (derived SOA, inherited
  timers/ACL/NOTIFY, generated DNSSEC keys), deactivating members the catalog
  drops — all in-memory, without writing `zone_table:*`.
- **EDNS / transport**: 6891 OPT, 5001 NSID, 7828 TCP-keepalive, 7830/8467
  padding, 8914 EDE, DNS Cookies (RFC 7873) — `dnsd` is the server side (real
  SipHash-2-4, 9018 server cookies, BADCOOKIE), and `resolverd` is the client
  side: a stable per-upstream Client Cookie, learns and reuses the Server Cookie,
  and retries once on BADCOOKIE (RCODE 23). 9715 / Flag Day 2020 fragmentation
  avoidance: `dnsd` advertises a 1232-byte EDNS buffer and caps the *effective*
  UDP response at 1232 even when a client advertises more, setting TC so the
  client retries over TCP rather than emitting a fragmentable datagram.
- **Client Subnet** (RFC 7871): `dnsd` can use it for `filter` rules, from
  listed resolvers only; off by default (see *Client Subnet* above).
- **mDNS / DNS-SD** (`mdnsd`): 6762 + 6763, dual-stack IPv4 + IPv6.
- **PKI bootstrap** (`certd`): ACME (8555, dns-01 and tls-alpn-01/8737, DNS
  and IP identifiers/8738, renewal-info/9773, STAR recurrent orders/8739)
  and EST (7030) over mTLS. A CAA (8659) pre-flight refuses to even contact
  the CA if the zone's CAA policy doesn't authorize it.
- **DNS-over-QUIC** (`doqd`, RFC 9250): a separate sidecar terminating
  QUIC/UDP 853 and relaying framed messages to `dnsd`'s loopback DNS port —
  the same pattern `apid` uses for DoH. Needs OpenSSL ≥ 4.0 to build (only
  this binary; the rest of the fleet stays on 3.0+). `dnsd` publishes TLSA
  `3 1 1` for `_853._udp.<name>` on cert change, alongside DoT's `_853._tcp`.
  Listens on IPv4 and IPv6. Limits: `config:doq_max_conns` (1024) and
  `config:doq_max_streams` (2048).
- **SIG(0) + SRP**: RFC 2931 transaction-signature verification for UPDATE
  (an asymmetric alternative to TSIG, per-zone `KEY` RR trust store) and RFC
  9665 SRP + RFC 9664 Update Leases — opt-in (`config:srp_enabled`) device
  self-registration via a SIG(0)-authenticated, delete-all-then-add UPDATE
  with trust-on-first-use and a lease-expiry sweeper.
- **EPP registry front-end** (`eppd`, RFC 5730/5734/5731/5732/5733 + RFC
  8543 org, all phases done): registrar provisioning over mandatory-mTLS
  TCP/700. `check`/`create`/`info`/`update`/`delete` for domain/host/
  contact/org objects (`epp:*`, TLV-encoded, sponsoring-registrar ownership
  enforced, RFC 9154 secure server-generated authInfo); a domain's NS/DS is
  published into `zone:*` (multi-value NS + DS + in-bailiwick glue, SOA
  serial bump), which `dnsd` then serves via the RFC 9471 referral logic
  above and a signed authoritative DS answer at the cut (RFC 5910/4035
  §3.1.4); RFC 5731 §3.2.4 `domain:transfer` (request/query/approve/reject/
  cancel) and §3.2.5 `domain:renew` (curExpDate concurrency check); RFC
  3915 RGP grace periods (add/autorenew/transfer), `redemptionPeriod` +
  `rgp:restore`, and a background sweep for autorenew/purge/transfer-auto-
  approval; RFC 5730 `<poll>` (per-registrar message queue, wired into
  every transfer/RGP event) decorated with RFC 8590 changePoll; RFC 8748
  fee, scoped to flat informational quoting on check/create/renew/transfer
  (no balance/credit-limit enforcement — this project has no billing
  subsystem to enforce one against). RDAP/escrow/EPP-for-ENUM remain out of
  scope for this private/internal registry — see `CLAUDE-eppd.md`.

## Configuration

All runtime configuration lives in Valkey under `config:*`. Daemons subscribe to
the keys they own and apply changes **live** via keyspace notifications — no
SIGHUP, no `POST /config`, no restart (`dnsd` keeps a SIGHUP handler only as a
manual fallback). Valkey connection details come from, in precedence order:

1. Env: `DNS_VALKEY_HOST`, `DNS_VALKEY_PORT`, `DNS_VALKEY_PASSWORD`.
2. A `dns_server.boot` file in the working directory.
3. Defaults: `127.0.0.1:6379`, no password.

**Set `DNS_STORE_ID`.** At its first start `dnsd` gives the data in Valkey an id
(`store:id`) and logs it. With `DNS_STORE_ID` set to it, `dnsd`, `eppd`, `apid` and
`certd` refuse to start on a Valkey that is empty or another one. Without it, `dnsd`
takes an empty Valkey for a new installation and makes new DNSSEC keys. (In the boot
file: `STORE_ID=`.)

If Valkey loses its data while the daemons run, `dnsd` answers SERVFAIL for its zones and
writes nothing (`dns_store_lost 1` in `/metrics`). Restore the data, `store:id` last, and
it goes on by itself. Do not restart it before: it still has the keys in memory, for as
long as it runs.

**When something is broken, go to [RUNBOOK.md](RUNBOOK.md).** Before production, do the trial
in [TRIAL.md](TRIAL.md).

**Valkey settings.** Valkey holds everything: zones, keys, the registry. With its
defaults, a crash or a reboot loses the changes since the last snapshot, so put this into
its configuration file:

```
# every change goes to a log that is replayed at the start
appendonly yes
# at most about a second is lost in a power failure
appendfsync everysec
# snapshots as well, for backups and if the log is damaged
save 3600 1 300 100
# if memory is full, refuse writes; do not delete records
maxmemory-policy noeviction
```

- **On a server that already has data, do not just edit the file and restart: it would
  start empty.** Switch it on while the server runs:

  ```bash
  valkey-cli CONFIG SET appendonly yes
  valkey-cli INFO persistence | grep aof_   # until aof_rewrite_in_progress:0
                                            # and aof_last_bgrewrite_status:ok
  valkey-cli CONFIG SET appendfsync everysec
  valkey-cli CONFIG SET save "3600 1 300 100"
  valkey-cli CONFIG SET maxmemory-policy noeviction
  valkey-cli CONFIG REWRITE                 # writes the settings into the file
  ```
- Never run a server that has replicas without persistence: if it restarts quickly it
  comes back empty, and its replicas copy that.
- Take `FLUSHALL` and `FLUSHDB` away from everybody, with
  `ACL SETUSER default -flushall -flushdb`, and the same for each other user; then
  `CONFIG REWRITE` (or `ACL SAVE` if there is an `aclfile`).
- Snapshots and log rewrites fork: set `vm.overcommit_memory=1` and leave memory free.
- Unless TLS is set up (next), the connections are not encrypted: between hosts, use a VPN.
  Sealing (below) protects the keys that pass, not the records.

`dnsd` checks this every 10 seconds. It logs a warning if the log is off, the last write
of the log or snapshot failed, or records can be evicted. `/metrics` has
`dns_store_durable` (absent if an ACL refuses `INFO`), and the dashboard shows the reason.

**TLS.** Optional. `DNS_VALKEY_TLS_CA=/path/ca.crt` makes a daemon or tool, the dashboard
too, use TLS 1.3 for every connection to Valkey and Sentinel. The certificate of the server
must be signed by a CA in that file and name the address that is connected to. There is no
way back to plaintext: with a wrong file the program does not start, with a wrong
certificate it does not connect, and the log says why.

One CA for Valkey only, and one certificate for each host, with its address:

```bash
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 \
  -keyout ca.key -out ca.crt -subj "/CN=simple-dns valkey CA" \
  -addext keyUsage=critical,keyCertSign,cRLSign

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 397 \
  -CA ca.crt -CAkey ca.key -keyout valkey.key -out valkey.crt -subj /CN=10.0.0.1 \
  -addext subjectAltName=IP:10.0.0.1,IP:127.0.0.1 \
  -addext basicConstraints=critical,CA:FALSE -addext keyUsage=critical,digitalSignature \
  -addext extendedKeyUsage=serverAuth,clientAuth
```

- `ca.key` stays off the Valkey hosts. Use this CA for nothing else, and no public one:
  Valkey servers and `valkey-cli` check who signed a certificate, not the name in it.
- **To turn it on, renew, or change the CA: `RUNBOOK.md`, section 11.** The order matters. An
  expired certificate stops every new connection.
- **Watch the dates.** `tools/vk-primary --certs` checks the CA, every Valkey and every
  Sentinel, and fails below 14 days. Run it daily with `tools/systemd/valkey-certs.*`. `dnsd`
  looks at the primary every minute: a warning in the log, `dns_valkey_cert_expires_seconds`
  in `/metrics`. The dashboard shows the days too.
- For `dns-secret copy` and `sync-policy.sh`, `DNS_VALKEY_PEER_TLS_CA` names another CA file
  for the peers, or `none` if they have no TLS (an SSH tunnel).
- `simple_dns` does not support it.

**Failover (Sentinel).** Optional. If the primary Valkey fails, a replica takes over in
seconds, and every daemon and tool follows without a restart. It keeps *changes* possible;
to keep answering queries, run a secondary. It needs three hosts, each with a Valkey and a
Sentinel, and TLS (above) or a VPN between them.

1. On all three servers, besides the settings above, the same password twice, because each
   can become the primary, and a limit that stops a primary that is cut off from the others:

   ```
   requirepass PASSWORD
   masterauth PASSWORD
   min-replicas-to-write 1
   min-replicas-max-lag 10
   repl-diskless-sync-delay 0
   ```

   **Do not leave out the last line.** After a failover the other servers copy the new
   primary. By default Valkey waits 5 seconds before each copy. If the new primary fails in
   that time, Sentinel can choose a server with old data: every change since the first
   failover was lost, in three of three trials, and in none of three with `0`.

   On two of them also `replicaof ADDRESS_OF_THE_FIRST 6379`. ACL rules are not replicated:
   set them on all three. If both replicas are down, the primary refuses every change.
2. `sentinel.conf` on each host (Sentinel writes to this file):

   ```
   sentinel monitor dns ADDRESS_OF_THE_FIRST 6379 2
   sentinel auth-pass dns PASSWORD
   sentinel down-after-milliseconds dns 5000
   sentinel failover-timeout dns 60000
   ```

   Use addresses, not names. In containers with mapped ports, also
   `sentinel announce-ip` and `sentinel announce-port`.
3. For each daemon and tool:

   | Env | |
   |---|---|
   | `DNS_VALKEY_SENTINELS` | `10.0.0.1:26379,10.0.0.2:26379,10.0.0.3:26379`. Then `DNS_VALKEY_HOST` and `_PORT` (for `resolverd` and the dashboard `VALKEY_HOST` and `_PORT`) are not used. The password variables stay as they are |
   | `DNS_VALKEY_PRIMARY` | the name in `sentinel monitor`; default `dns` |
   | `DNS_VALKEY_SENTINEL_PASSWORD` | if the Sentinels have `requirepass` |

   An ACL user needs `+role`, and for `dnsd`, `eppd` and `dns-secret` also `+wait`,
   `+publish` and the channel `store:confirm`.

- New DNSSEC keys, steps of a rollover and EPP objects count as stored only when a replica
  has them too. If none confirms within a second, the rollover waits and EPP answers 2400
  (the object may exist then). Other changes can be lost if the primary fails in the same
  moment.
- If no Sentinel answers, the last primary stays in use as long as it still is one.
- For a planned change of the primary use the commands in `RUNBOOK.md`, section 8, not
  `SENTINEL FAILOVER` alone: that loses changes.
- Replicas do not replace backups. They copy a deletion too.
- `simple_dns` does not support Sentinel. `tools/vk-primary` prints the primary for your
  own scripts.

**Serials.** If a zone's serial in Valkey goes back while `dnsd` runs (a failover that lost
the last changes, a restore), `dnsd` moves it past the last one it gave out, logs a
warning, and the secondaries transfer the whole zone. So a lower serial cannot be set
while it runs: stop `dnsd` first. After a restore with `dnsd` stopped it cannot know:
`tools/dns-backup restore` moves the serials.

**Backups.** `tools/dns-backup` (Python 3, `valkey-cli`, `valkey-server`) takes one
consistent copy, encrypts it with a program of your choice, and tests that it loads and
that its DNSSEC keys match the DS at the parent.

1. On another machine, make a key and keep it there, offline: `age-keygen -o backup.key`.
   The server only gets the public part, so it cannot read its own backups.
2. On the server, in `/etc/simple-dns/backup.env`, mode 0600:

   ```
   DNS_BACKUP_FILTER=age -r age1...
   DNS_SECRETS_FILE=/etc/simple-dns/all.keys
   ```
   (the second line only if secrets are encrypted, see below)
3. `make tools/dns-secret`, copy `tools/dns-backup` and `tools/dns-secret` to
   `/usr/local/bin` and `tools/systemd/*` to `/etc/systemd/system`,
   `mkdir -m 700 /var/backups/simple-dns`, and enable `dns-backup.timer` (every hour) and
   `dns-backup-wanted.timer` (within a minute of a new DNSSEC key).
4. **Copy `/var/backups/simple-dns` to another site**; the tool does not do that. It keeps
   the newest 48 and one a day for 30 days (`--keep`).
5. Now and then, test one where the private key is:
   `DNS_BACKUP_UNFILTER="age -d -i backup.key" dns-backup check FILE`

`dns_backup_last_timestamp_seconds` in `/metrics` is the time of the last good one: alert
if it is more than two hours old. A backup with a problem is kept, but does not count.
What is in Valkey's own configuration, such as ACLs, is not in it. The check needs as
much memory as the data itself (`--no-check` to do without).

**Restoring**, into an empty Valkey that is not older than the one of the backup:

```bash
export DNS_BACKUP_UNFILTER="age -d -i backup.key" DNS_SECRETS_FILE=...   # and DNS_VALKEY_*
dns-backup restore FILE
```

It asks the zones' NOTIFY targets for their serials and goes past the highest one. If one
does not answer, it adds 100000. A `dnsd` that is still running needs no restart. Leave
the other daemons stopped until it has finished. If it is interrupted, run it again.

The full schema is in the `dns_server.c` header comment; the most-edited keys:

| Key | Purpose |
|---|---|
| `config:zone_name` | Primary authoritative zone (default `example.local`). Additional zones are added via `zone_table:<zone>`. |
| `config:soa_*` | Default SOA `mname`, `rname`, `refresh`, `retry`, `expire`, `minimum` for the primary zone. |
| `config:soa_ttl` | TTL the SOA RR is served with (default: unset → `soa_minimum`). Negative-response NSEC/NSEC3 + authority SOA are capped at `min(soa_ttl, soa_minimum)` per RFC 9077. Per-zone override: `config:zone:<zone>:soa_ttl`. |
| `config:zone_serial` | Primary zone SOA serial; other zones use `config:zone:<zone>:serial`. |
| `config:tsig_key_name` / `config:tsig_secret_b64` | TSIG HMAC-SHA256 key for UPDATE/AXFR/NOTIFY and signed queries. Only `hmac-sha256` is accepted; the key name must match; Time Signed must be within ±300 s (RFC 8945 BADTIME otherwise). A secret that is set but is not valid base64 makes dnsd refuse every UPDATE and transfer. |
| `config:update_unsigned_allow` | Comma-separated IPv4 addresses/CIDRs allowed to send **unsigned** UPDATEs. Default empty: an UPDATE must carry a valid TSIG or SIG(0), otherwise it is REFUSED. Malformed entries (e.g. `10.0.0.0/x`) match nobody. Do not list `127.0.0.1` on a host running `apid`/`doqd` — DoH/DoQ clients reach dnsd from loopback. |
| `config:cookie_secret` | 16-byte hex; key for DNS Cookies SipHash. Random if absent — generated once per `dnsd` process (it used to be regenerated on every reload, i.e. every serial bump, invalidating client cookies). Set it explicitly when several `dnsd` instances share an anycast address. |
| `config:axfr_allow` | Comma-separated IPv4/IPv6 addresses and prefixes allowed to do AXFR/IXFR (e.g. `10.0.0.0/8, 2001:db8::/32`). All ACL lists (`axfr_allow`, `forward_allow`, `update_unsigned_allow`) take IPv6 entries; an entry only matches its own family, and a malformed entry matches nobody. DoH/DoQ clients are judged by their own address: apid/doqd pass it to dnsd in a PROXY v2 header, which dnsd honours only from loopback. |
| `config:tcp_max_conns` | Cap on concurrent TCP + DoT connections (default 256); over the cap new connections are closed and counted in `dns_tcp_rejected_total`. A connection gets 5 s for its TLS handshake and first query, then a 30 s idle timeout. Plain TCP on the DNS port never uses TLS; the DoT port is TLS-only and refuses connections while no certificate is loaded. |
| `config:notify_targets` | Comma-separated `IP:port` recipients for NOTIFY. Sent within about a second of any change of the SOA serial, whoever made it, and once after a start. |
| `config:ddns_auto_ptr` | When set, a forward A/AAAA DDNS registration also maintains the matching reverse PTR lease in the locally-configured `in-addr.arpa` / `ip6.arpa` zone. |
| `config:ddns_sweep_secs` | Interval (seconds) of the primary's DDNS lease-expiry sweeper (default 30, 0 = off): replays a silently-expired `ddns:*` lease as a serial bump + IXFR delete + NOTIFY so secondaries converge. |
| `config:nsid` | NSID string reported via EDNS option 3. |
| `config:rrl_enabled` / `_rate` / `_window` / `_slip` | Response rate limiting. |
| `config:lb_mode` | A/AAAA RRset rotation: `none` (default), `rr` (round-robin), `random`, `load` (least loaded first). Local serving policy — not zone data. |
| `config:lb_health_enabled` / `_targets` / `_interval` / `_timeout_ms` | Health checks for load-balanced addresses: probe the addresses behind `_targets` every `_interval`s (default 10) with a `_timeout_ms` timeout (default 1000); down addresses are dropped from answers, with fail-open when all are down. A target is `name[:port][/check]`, comma-separated. `tcp` (default) connects to the port (default 80). `sctp` opens an association to the port, which it needs, and a multihomed server is probed on one address only: the first in the record that answers; the others it announces share the result. `icmp` sends an echo request and takes no port; `net.ipv4.ping_group_range` must include `dnsd`'s group (it covers IPv6 too). The others send a request over UDP, to the port that is usual for the service unless one is given, and wait for a valid reply; see "Health checks over UDP" below. A name listed more than once must pass all its checks. If this host cannot run a check (no SCTP in the kernel, no ping socket), that is logged once and the addresses stay served. Example: `www.example.com:443,mme.example.com:36412/sctp,gw.example.com/icmp`. |
| `config:lb_radius_secret` | Shared secret of the `radius` health checks. Stored like the other secrets (`dns-secret set`). |
| `config:dnssec_nsec_mode` | Denial record type for signed negative answers: `nsec3` (default) or `nsec`. Both use RFC 9824 compact denial. Per-zone override: `config:zone:<zone>:dnssec_nsec_mode`. |
| `config:nsec3_iters` / `config:nsec3_salt` | NSEC3 parameters (default 0 extra iterations, empty salt — RFC 9276 / RFC 9824 §4). |
| `config:zsk_validity` (or `config:zone:<zone>:zsk_validity`) | ZSK lifetime in seconds; `dnsd` auto-starts a rollover when the active ZSK is older. `0`/unset = no automatic rollover. |
| `config:zone:<zone>:zsk_rollover_request` | Manual trigger: set to a fresh value (e.g. an epoch) to start a ZSK rollover for that zone now. Edge-triggered. |
| `config:rollover_publish_hold` / `config:rollover_commit_hold` | Hold times (seconds) for the publish and commit phases (defaults 3600 each; per-zone overridable via `config:zone:<zone>:*`). Size publish ≥ DNSKEY TTL and commit ≥ max record TTL. |
| `config:roll_wait_peers` (or `config:zone:<zone>:roll_wait_peers`) | `1` (default): a rollover goes on only when every NOTIFY target has the same DNSSEC keys. `0` = do not look. |
| `config:ksk_validity` (or `config:zone:<zone>:ksk_validity`) | KSK lifetime in seconds; `dnsd` auto-starts a Double-Signature KSK rollover (RFC 6781 §4.1.2) when the active KSK is older. `0`/unset = no automatic rollover. |
| `config:zone:<zone>:ksk_rollover_request` | Manual trigger to start a KSK rollover for that zone now (edge-triggered). Not started while a ZSK rollover is mid-flight. |
| `config:ksk_publish_hold` / `config:ksk_commit_hold` | How long the two phases of a KSK rollover last at least (seconds, defaults 3600; per-zone overridable). They also wait for the parent's DS: see "KSK rollovers and the parent" |
| `config:ksk_revoke_hold` | How long the old KSK is published as revoked after a rollover (seconds, default 2592000; per-zone overridable; `0`: not) |
| `config:ksk_wait_ds` (or `config:zone:<zone>:ksk_wait_ds`) | `1` (default): each phase of a KSK rollover waits until the parent has changed the DS. `0`: time alone decides; if the parent is late, the zone is bogus |
| `config:parent_servers` (or `config:zone:<zone>:parent_servers`) | `HOST[:PORT] ...`: where `dns-secret ds-check` asks for the DS. Unset: the name servers of the parent, found through the resolver of the host |
| `config:metrics_port` | `dnsd` localhost metrics/health port (default 8054). |
| `config:privdrop_user` / `config:privdrop_group` | Unprivileged account `dnsd` drops to after binding sockets (env `DNS_USER` / `DNS_GROUP` override; default user `nobody`). Only acts when started as root; fail-closed if the drop cannot complete. |
| `config:seccomp_mode` | `dnsd` syscall sandbox (env `DNS_SECCOMP` overrides): `enforce` (default — non-whitelisted syscalls return `EPERM`), `audit` (they are logged but permitted — use to re-validate the whitelist after a toolchain/libc/kernel change or unusual config), or `off`. Requires a build with libseccomp (`-DHAVE_SECCOMP`). Implemented by the shared `libsandbox` (`sandbox.{c,h}`); `resolverd` uses the same filter via `config:resolverd_seccomp_mode`. |
| `config:chroot_dir` | If set (env `DNS_CHROOT` overrides), `dnsd` confines its filesystem to this directory after binding sockets, before dropping privileges. Only acts when started as root; fail-closed if confinement fails. With the default `127.0.0.1` Valkey it needs nothing inside the dir; a Valkey *hostname* needs resolver files (`/etc/resolv.conf`, `/etc/hosts`, `/etc/nsswitch.conf`, `libnss_*.so`) for reconnects. |
| `config:isolation_mode` | How `config:chroot_dir` is applied (env `DNS_ISOLATION` overrides): `chroot` (default, `chroot(2)` — confines every thread) or `mountns` (a private mount namespace + `pivot_root(2)`, unmounting the old root). `mountns` confines the request-handling threads (UDP loop + TCP/DoT workers spawned after the pivot); the trusted keyspace/rollover threads, started earlier, stay in the parent mount namespace. Linux only. |
| `config:resolverd_privdrop_user` / `config:resolverd_privdrop_group` / `config:resolverd_chroot_dir` / `config:resolverd_isolation_mode` / `config:resolverd_seccomp_mode` | `resolverd`'s own sandbox, mirroring the `dnsd` keys above (env `RESOLVERD_USER` / `RESOLVERD_GROUP` / `RESOLVERD_CHROOT` / `RESOLVERD_ISOLATION` / `RESOLVERD_SECCOMP`). Applied after the listeners bind, before the proxy loop. Scoped separately from `dnsd` because `resolverd` makes outbound connections and resolves upstream hostnames, so its chroot must carry resolver files + a CA bundle. `resolverd_seccomp_mode` defaults to `enforce` (the whitelist was harvest-validated across every upstream transport on glibc/Fedora); set it to `audit` to re-harvest before trusting `enforce` on a different libc/kernel. |
| `config:<d>_privdrop_user` / `config:<d>_privdrop_group` / `config:<d>_chroot_dir` / `config:<d>_isolation_mode` / `config:<d>_seccomp_mode` for `<d>` = `apid`, `certd`, `mdnsd`, `doqd` | Each sidecar's own `libsandbox` settings (CSA-SBX-002; env `APID_*` / `CERTD_*` / `MDNSD_*` / `DOQD_*` with suffixes `USER` / `GROUP` / `CHROOT` / `ISOLATION` / `SECCOMP`). Applied after the listeners bind, before any thread starts. Started as root, each drops to the privdrop user (default `nobody`); `certd` keeps `CAP_NET_BIND_SERVICE` only, for the on-demand tls-alpn-01 listener on port 443. seccomp defaults to `audit` for these four: check the audit log, then set `enforce`. A chroot is opt-in; `certd`'s must carry `resolv.conf`, `nsswitch.conf` and the CA bundle. |
| `config:record_cache_ttl` / `config:record_cache_size` | dnsd's in-process record cache (ADR-005; env `RECORD_CACHE_TTL` / `RECORD_CACHE_SIZE` override): how long an entry may be used (seconds, default 30, `0` = off) and how many entries it holds (default 65536, 256 bytes each, about two per name; read at boot). Changes in Valkey show at once, not after the TTL: dnsd is notified of them, and does not use the cache while it is not. That needs `CONFIG SET notify-keyspace-events`; where Valkey refuses it, the cache stays off and the log says so. The TTL applies live, but a cache that was off at boot needs a restart. |
| `config:stale_cache_size` / `config:stale_refresh_sample` | dnsd's RFC 8767 serve-stale copy (PERF-007): zone/ddns/srp reads are copied into an in-process table (default 4096 entries, 0 = off; read at boot) on ~1 in `stale_refresh_sample` reads (default 16; every read that misses the record cache), and served while Valkey is unreachable. A key Valkey reports missing, or that changes, is dropped from it. dnsd no longer writes `stale:*` keys to Valkey; old ones expire on their own (7-day TTL). |
| `config:apid_max_conns` | Concurrent connections `apid` serves (default 128; CSA-DOS-003). Each connection gets its own thread; past the cap a new connection is closed at once. HTTP/2 connections stay open (until 30 s idle), so raise this for many DoH clients. |
| `config:http_port` / `config:https_port` / `config:http1_port` | `apid`'s ports, see "apid ports". `0` turns one off; anything else than `0` or a port number stops startup, as does giving two of them the same number (except `http1_port` = `http_port`, the default when unset). A change needs a restart of `apid`. |
| `config:eppd_registrar_pw:<clID>` / `config:eppd_registrar_cert:<clID>` | EPP registrar credentials (CSA-CRYPTO-001). Store the password as the PBKDF2-SHA256 string printed by `echo 'password' \| eppd --hash-password`; a plaintext value still works but logs a warning on every login. The optional `registrar_cert` value is the SHA-256 fingerprint of that registrar's client certificate (`openssl x509 -noout -fingerprint -sha256`); when set, the clID can only log in over that certificate. Five failed logins lock the clID out for 1 s, doubling up to 300 s. |
| `resolverd --allow <list>` (env `RESOLVERD_ALLOW`) | Client ACL for `resolverd` (CSA-AUTH-007): comma-separated IPv4/IPv6 prefixes; anyone else gets REFUSED over UDP, TCP and DoT. Default `127.0.0.0/8, ::1, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, fc00::/7`. `--no-dnssec` now really turns validation off and `--no-mdns` skips the mDNS attempt for `.local`. A relay on loopback may name its client in a PROXY v2 header (UDP and TCP, not DoT); the ACL then judges that client, and a header naming no address is refused. Any loopback process can send one, so do not put a proxy in front of `resolverd` that passes client bytes through from loopback: its clients could claim any address. |
| `config:mdns_enabled` / `config:mdns_interfaces` | Enable `mdnsd` and its interface allowlist (`"all"` or a comma-separated list; it refuses to start unset). |
| `config:acme_*`, `config:est_*` | ACME/EST endpoints + identity for `certd`. |
| `config:dashboard_password_hash` | Dashboard admin password hash (see [Dashboard](#dashboard)). |
| `config:lb_probe:<name>`, `config:lb_probe_secret:<name>`, `config:lb_probe_ca:<name>` | Profile, credentials and CA of the `snmp=<name>` and `prometheus=<name>` targets: "Least loaded first" below. The secret is stored like the others (`dns-secret set`). |
| `config:lb_load_answers` | With `lb_mode` `load`: answer with the N least loaded addresses only (default 0: all). |
| `config:lb_load_ttl` | With `lb_mode` `load`: the highest TTL of an answer that is ordered by load (default 0: `lb_health_interval`). |

**Least loaded first.** With `config:lb_mode` `load`, the addresses of a name are ordered by
the load of their servers. Two kinds of target find it out:

```
config:lb_mode            load
config:lb_health_enabled  1
config:lb_health_targets  www.example.com:443,www.example.com/snmp=core,app.example.com:8443/prometheus=shop
```

A profile has one `word value` a line:

| Word | `snmp` | `prometheus` |
|---|---|---|
| `version` | `3` (default) or `2c` | |
| `user` | version 3: the user | user for Basic authentication; without one the secret is a bearer token |
| `auth` | `sha256` (default), `sha`, `sha224`, `sha384`, `sha512` | `none`: no credentials |
| `load` | OID of a number, or of a table: then the mean. Default: `hrProcessorLoad`, the CPUs | metric, or `metric{label="value"}`: the sum of the series that match. Default: `node_load1` of node_exporter |
| `max` | the value that is 100 % (default 100) | a number, or a metric. Default: 100; for `node_load1`, the number of CPUs |
| `path` | | default `/metrics` |
| `tls` | | `on` (default) or `off` |
| `server_name` | | name in the certificate (default: the name in DNS) |
| `up` | | metric that is above 0 while the application is ready |

The secret is the community (`2c`); the authentication password and, on a second line, the
privacy password for AES-128 (`3`); or the password or token (`prometheus`). For example:

```
printf 'user monitor\n' | valkey-cli -x SET config:lb_probe:core
printf 'path /metrics\nload http_requests_in_flight\nmax http_requests_limit\nup app_ready\n' \
  | valkey-cli -x SET config:lb_probe:shop
```

- **Availability.** These targets do not take an address out of the answers: a server whose
  agent is silent is asked for last, not lost. Use the other checks for that. The exception is
  a `prometheus` profile with `up`: then the address is down if the metric is 0 or missing, or
  if the page does not come. Credentials or a certificate that are refused are not held
  against the server; they are logged.
- Loads are compared in steps of 10 %, and servers in the same step take turns. Otherwise
  every client would go to one server until the next round.
- **`resolverd`** hands on the order as it came from `dnsd`, also from its caches, after
  validation, behind a CNAME and in the AAAA records that it makes for DNS64. So that it does not keep an old order, `dnsd`
  lowers the TTL of these answers to `config:lb_load_ttl`. Until that is over, all clients of
  one `resolverd` get the same first address. Other resolvers may change the order, and that
  is not supported.
- `config:lb_load_answers` also works where the client, or its library, changes the order.
- `load` is a gauge, such as requests in flight or a queue length. Counters, such as
  `http_requests_total`, only grow and are of no use here.
- The name has to be a target itself. A load found for one name does not order another.
- `tls off` sends the password or token in clear text, as `2c` does with the community.
- In a chroot the system's CAs are usually out of reach: set `config:lb_probe_ca:<name>`.
- The default CPU table needs an agent with HOST-RESOURCES-MIB, and a view that shows it.

**Health checks over UDP.** UDP has no handshake, so each service gets a request that it
has to answer. The request is sent twice at most, the second time halfway through the
timeout. Silence, or an ICMP error, means down.

| Check | Default port | Request | Up if |
|---|---|---|---|
| `dns`, `dns=zone` | 53 | SOA query for the zone, or for the zone the name is in | `NOERROR` with an answer |
| `sip` | 5060 | `OPTIONS` with `Max-Forwards: 0` | any final response but 503 |
| `ntp` | 123 | client request | synchronised (stratum 1 to 15), or a rate-limit or access-denied reply |
| `gtp`, `gtp=v1` | 2123 | Echo Request: GTPv2-C, or GTPv1-C with `=v1`. On port 2152: GTP-U | Echo Response, or Version Not Supported |
| `pfcp` | 8805 | Heartbeat Request | Heartbeat Response |
| `radius` | 1812 | Status-Server (RFC 5997), signed with `config:lb_radius_secret` | a signed accept |
| `quic` | 443 | Initial packet of an unknown version | Version Negotiation |

- While a server answers, `gtp` asks it at most once in 60 s and `ntp` once in 16 s,
  whatever the interval: the GTP specifications forbid more, and NTP servers limit it.
- `radius`: add `dnsd` as a client on the server, and allow Status-Server
  (`status_server = yes` in FreeRADIUS). A wrong secret looks like a server that is down.
- Do not use `gtp` or `pfcp` from a host that is itself a GTP or PFCP peer of that server:
  the restart counter and time stamp that `dnsd` sends could be taken for that peer's.

### Multi-zone layout

`dnsd` serves multiple authoritative zones. Each zone is registered with a
`zone_table:<zone>` entry (SOA + transfer settings) and its records carry the
owning zone in the key:

* Records: `zone:<zone>:<TYPE>:<fqdn>` (pipe-delimited values)
* Dynamic-update records: `ddns:<zone>:<TYPE>:<fqdn>`
* Per-zone config: `config:zone:<zone>:serial`, `:nsec3_iters`, `:nsec3_salt`,
  `:dnssec_nsec_mode`, `:soa_ttl` (each defaults to the global `config:*` value)
* Serial: `zone_table`'s is the initial value; `dnsd` creates the counter from it, and
  the counter is the live one from then on
* On a secondary, `xfr:<zone>:serial` (written by `dnsd`): the serial of the last complete
  transfer. Delete it to have the zone transferred in full at the next refresh. Until a
  first transfer has completed, the zone is answered with SERVFAIL
* A secondary keeps every record type that `dnsd` serves. Others (HINFO, RP, ...) are
  logged and counted in `/metrics` (`dns_xfr_skipped_records`). ZONEMD is not copied: a
  secondary computes its own (`config:zonemd`). A value of
  the form `ttl|\#|<hex>|...` is rdata in hex, for what the ordinary form cannot hold
* Per-zone DNSSEC keys: `dnssec:<zone>:{zsk,zsk_ed25519,ksk,ksk_ed25519}`
* Per-zone ZSK-rollover state (written by `dnsd`): `dnssec:<zone>:zsk_created`
  (epoch the active ZSK set was created), `:zsk_rollover` (`publish|<epoch>` or
  `commit|<epoch>`; absent when idle), `:zsk_next` / `:zsk_ed25519_next` (the
  incoming key set, present only during a rollover), `:zsk_rollover_seen` (the
  last manual-trigger value `dnsd` has acted on)

**Unreadable keys.** `dnsd` creates a DNSSEC key only when Valkey says there is
none. A damaged value, or a read that fails, is logged and left alone:

- **While running**, the keys already in memory stay in use and the read is retried
  at every rollover tick. A rollover is not finished until its new key is readable.
- **At startup**, `config:dnssec_key_error` decides. `exit` (default): `dnsd` does not
  start (it first retries for 30 s if Valkey refuses the read). `servfail`: that zone
  answers SERVFAIL, refuses transfers and sends no NOTIFY; the others are served, and
  the zone comes back once its key is readable. `config:zone:<zone>:dnssec_key_error`
  overrides it for one zone, and the environment variable `DNS_DNSSEC_KEY_ERROR`
  overrides both. `/metrics`: `dnssec_key_error{zone="…"}`.

To replace a key on purpose, start a rollover (`zsk_rollover_request`,
`ksk_rollover_request`). If a key is deleted from Valkey, a running `dnsd` goes on with the
one in memory and logs an error; only the next start makes a new one. A new KSK needs a new
DS at the parent.

`dnsd` picks the most specific zone for each query by longest-suffix match; that
zone supplies the SOA, NSEC/NSEC3 denial, and signing keys. mDNS-only records
still use `mdns:<TYPE>:<fqdn>`; the active TLS cert+key blob from `certd` is
`cert:current`. Examples:

```
zone_table:example.com                                 →  ns1.example.com|hostmaster.example.com|10|3600|900|604800|300|127.0.0.1||7200
                                                          (fields: mname|rname|serial|refresh|retry|expire|minimum|axfr_allow|notify_targets[|soa_ttl])
zone:example.local:TXT:_acme-challenge.host.example.local → 60|abc...123
zone:example.local:MX:example.local                    →  300|10|mail.example.local
zone:example.com:SRV:_xmpp._tcp.example.com            →  60|10|20|5222|xmpp.example.com
zone:example.com:TLSA:_443._tcp.www.example.com        →  300|3|1|1|<sha256 hex>
zone:example.com:HTTPS:www.example.com                 →  300|<hex-TLV>   (RFC 9460, see below)
ddns:example.local:A:laptop.example.local              →  192.0.2.42   (TTL stored as key TTL)
```

`SVCB`/`HTTPS` (RFC 9460) values are stored as `ttl|<hex-TLV>`, where the TLV is
the ADR-003 structured encoding of SvcPriority + TargetName + SvcParams (kept off
the fragile pipe delimiter). The blob is produced from zone-file presentation —
e.g. `1 svc.example.net. alpn=h2,h3 port=8443 ipv4hint=192.0.2.1` — by
`svcb_present_to_tlv` in `libdnswire` (the control plane's writer; the test
helper `tests/test_svcb --encode "<presentation>"` emits the same hex). Supported
SvcParamKeys: `mandatory`, `alpn`, `no-default-alpn`, `port`, `ipv4hint`, `ech`,
`ipv6hint`, `dohpath` (RFC 9461: a relative URI template with a `dns` variable,
e.g. `dohpath=/dns-query{?dns}`). At a `_dns` or `_<port>._dns` name,
`svcb_present_to_tlv_at` refuses a record whose `alpn` has `h2` or `h3` without
`dohpath`. Zone `_dns` records are never published for you.

The primary zone (`config:zone_name`) seeds itself from the legacy global
`config:*`/`dnssec:*` keys, so a single-zone deployment keeps its existing
DS records and key tags. To convert an existing single-zone deployment to this
layout, run `tools/migrate-multizone.sh` (dry-run by default; re-run with
`--apply`).

## Operating notes

### Sending a dynamic update

UPDATEs must be TSIG-signed (or SIG(0)-signed). Unsigned UPDATEs are refused
unless the client address is listed in `config:update_unsigned_allow`.

```bash
KEY_B64=$(tools/dns-secret get config:tsig_secret_b64)
cat > /tmp/k <<EOF
key "$(valkey-cli GET config:tsig_key_name)" {
  algorithm hmac-sha256;
  secret "$KEY_B64";
};
EOF

nsupdate -k /tmp/k <<EOF
server 127.0.0.1 5353
zone example.local
update add _acme-challenge.www.example.local 60 TXT "challenge-token-here"
send
EOF
```

`update add` for TXT, MX, SRV or NAPTR adds to the records that the name has, and
`update delete` with a value removes that one. At most 32 per name and type.

**Release note:** older releases replaced them with the last one added, and ignored a delete
with a value. A client that relied on that must delete the set first (`update delete <name>
TXT`). An UPDATE with a type that `dnsd` does not store this way (SSHFP, NS, …) is now REFUSED
as a whole; it got "no error" and the record was lost. DHCID is still passed over, so leases from
DHCP servers work, and so is PTR with `config:ddns_auto_ptr`. Without that setting, a DHCP
server that sends PTR updates gets REFUSED: set it, or turn off the server's reverse updates.

### Several SRV or NAPTR records at one name

Give `value` once for each, with the fields in the order of the record. They replace all
records of that type at the name (`api` as in "Different records for some clients", below):

    api https://ns1:8443/zone -d 'name=_sip._udp.example.com&type=SRV' \
        --data-urlencode 'value=10|5|5060|a.example.com' \
        --data-urlencode 'value=20|5|5060|b.example.com'
    api https://ns1:8443/zone -d 'name=example.com&type=NAPTR' \
        --data-urlencode 'value=50|50|s|SIPS+D2T||_sips._tcp.example.com' \
        --data-urlencode 'value=90|50|s|SIP+D2T||_sip._tcp.example.com'

On the dashboard, type one record per line (also for MX, TXT, CAA and addresses). ✎ copies a
set to the form. Several records are stored as `ttl|\#|<hex>|<hex>`, which `valkey-cli` shows
as it is and the dashboard as text.

**Release note (wildcards):** a `*` record now answers for every type and for names any number of
labels below it, where no closer name exists. An `*.example.com` covers `a.b.example.com` too.
Look for wildcards before upgrading: `valkey-cli --scan --pattern 'zone:*:\**'`.

### Moving a whole subtree (DNAME)

    api https://ns1:8443/zone -d 'name=old.example.com&type=DNAME&value=new.example.com'

Every name below `old.example.com` then answers as the same name below `new.example.com`:
`dnsd` sends the DNAME, a CNAME made from it, and what it has at the new name.
`old.example.com` itself is not redirected, and keeps its other records. A name that gets too
long is answered with YXDOMAIN. Not allowed: a DNAME beside a CNAME, at a delegation (NS
below the zone's own name), or at a `*`.

**Release notes:**

- Older releases served the DNAME record but did not redirect: names below it got NXDOMAIN.
- **Records stored below a DNAME are no longer served.** `dnsd` logs them when it starts:
  `... record(s) below the DNAME at ... are not served`. Look before upgrading:
  `valkey-cli --scan --pattern 'zone:*:DNAME:*'`.
- `resolverd` no longer answers from its cache with every record under the name asked, or
  with a record twice. If a CNAME leads to a name that does not exist, it now says NXDOMAIN
  (RFC 6604). CNAME entries that an older release left in Valkey are looked up again.

### `resolverd` passes on every record type

Older releases answered only A, AAAA, CNAME, DNAME, NS, PTR, MX and simple TXT. SRV, NAPTR, HTTPS,
TLSA and the others came back empty.

**Release notes:**

- **Answers too long for UDP now have TC set**, and no records. The limit is the client's EDNS
  size, at most 1232, or 512 without EDNS. Clients need TCP to `resolverd`: check the firewall.
- Clients that set DO now get the RRSIGs, so their answers are longer.
- A malformed answer from upstream gives SERVFAIL, where it gave an empty answer.
- With `DNSSEC_TRUST_ANCHORS`: names that a wildcard makes are no longer denied from the cache.
  More queries for names that do not exist go upstream. Signed sets of records of different
  lengths are no longer SERVFAIL.
- Cached records with compressed names that an older release left in Valkey are looked up again.

### `resolverd` checks more when it validates

This matters only with `DNSSEC_TRUST_ANCHORS`.

**Release notes:**

- **Expired signatures, and ones not valid yet, are SERVFAIL** (EDE 7 and 8). 5 minutes of clock
  difference are allowed. Check before upgrading that the clocks of `resolverd` and of the signer are
  right, and that the signatures of zones not signed by `dnsd` are renewed.
- A signed denial that is not about the name and type asked is SERVFAIL (EDE 12).
- Older releases cached refreshed records without validating them. Empty the cache once after the
  upgrade: stop `resolverd`, run `resolverd --flush` with the same settings, and start it.

### Zones that have to be signed

With only a hash as the anchor, `resolverd` passes on answers that have no signature. **Give the zone
too**, and it refuses them (SERVFAIL, EDE 10):

    DNSSEC_TRUST_ANCHORS=example.com=<hash>,example.org=<hash>

The hash is the SHA-256 of the KSK's DNSKEY. Get it on the signing server, or over a connection that
you trust:

    dig +short +tcp @127.0.0.1 example.com DNSKEY | python3 -c '
    import base64, hashlib, struct, sys
    for l in sys.stdin:
        flags, proto, alg, *key = l.split()
        if flags == "257":
            rd = struct.pack("!HBB", int(flags), int(proto), int(alg)) + base64.b64decode("".join(key))
            print(hashlib.sha256(rd).hexdigest())'

Give one for each KSK. ZSKs are not needed. Keys have to be ECDSA P-256 or Ed25519.

**Release notes:**

- Upgrade `dnsd` first if it has child zones of a zone with an anchor: older releases do not prove what their
  keys are, or that they are unsigned, and their names would be SERVFAIL.
- Before a new KSK replaces the old one, add its hash, or let `resolverd` do it (next section).
- With any anchor: a wildcard's answer without the proof that the name itself does not exist is SERVFAIL.
- An anchor that cannot be read is now reported when `resolverd` starts: `trust anchor NOT used`.
- `resolverd --flush` deletes all its records in Valkey, and not only 256. It does not empty the memory of a
  running `resolverd`: stop that first.

### AD, and new KSKs

**AD.** `resolverd` sets the AD flag in an answer if it has validated all of it, for clients that set DO or AD. A program
may rely on it only if nobody can change the answers on their way from `resolverd`: on the same host, or over
DoT. With glibc, add `options trust-ad` to `/etc/resolv.conf`.

**New KSKs (RFC 5011).** With a file, `resolverd` follows the KSKs of the zones in `DNSSEC_TRUST_ANCHORS` by itself:

    DNSSEC_ANCHOR_FILE=/var/lib/resolverd/anchors

The user that `resolverd` runs as (`nobody`, or `RESOLVERD_USER`) must be able to write to that directory. With
`RESOLVERD_CHROOT` the path is inside it. Give each `resolverd` its own file.

- A new KSK is trusted **after it has been published for 30 days** beside one that is trusted. Then the log has the
  line to add to `DNSSEC_TRUST_ANCHORS`. Do that: if the file is lost, only what is configured counts.
- **For zones on `dnsd`, set `config:ksk_publish_hold` to `2764800` (32 days) before the rollover.** The default is an
  hour, and then the old KSK can be gone before the new one is trusted: the zone would be SERVFAIL.
- A KSK that its zone revokes is never trusted again, also if it is still configured. `dnsd` does that at the end of a
  rollover (see "The old KSK is revoked").

**Release note:** with anchors, records that an older release left in Valkey are looked up again, once.

### Child zones and their DS

`dnsd` can have a zone and a child of it, or delegate the child to other servers with an NS. In both cases it now
answers a query for the child's DS as the parent, and proves it if there is none. Older releases did not,
and validators refused the names in such zones.

**Release notes:**

- **A DS that is stored in the parent is now used for a child on the same server too. Before, it was ignored.**
  If it is old, validators refuse the child. Look before upgrading:
  `valkey-cli --scan --pattern 'zone:*:DS:*'`, and compare those of children on the same `dnsd` with
  `dig CDS <child>`. Delete or correct what does not fit.
- Without a stored DS, the one of a child on the same server is made from its KSK, and follows KSK rollovers.
- Store an NS for the child in the parent if the parent has other servers, and the DS as well.
- Referrals are longer: to clients that set DO they have the DS or a signed proof.

### Pulling a zone transfer

```bash
dig @127.0.0.1 -p 5353 example.local AXFR -y "hmac-sha256:tsig-key:$KEY_B64"
```

AXFR over DoT works on `:8853` for encrypted transfers.

### Signed zones on secondaries

`dnsd` signs when it answers, and a zone transfer carries no signatures. **A secondary
needs the primary's DNSSEC keys. Without them it answers unsigned, and validating
resolvers reject that if the zone has a DS.** A secondary that cannot sign with the same
keys (a hosting service, BIND or Knot as set up by default) can serve only unsigned zones.

`dns-secret copy` gives the keys to the secondaries that run `dnsd`. Run it on the primary,
every minute:

1. Encrypt the keys on the primary and on each secondary, with the same `dnssec` key (see
   "Encrypting private keys"). Otherwise it refuses to send them over a network
   (`--plain` allows it, for a VPN).
2. The primary must reach each secondary's Valkey, and its DNS port over TCP.
3. Copy `tools/dns-secret` to `/usr/local/bin` and `tools/systemd/dns-key-copy.*` to
   `/etc/systemd/system`, list the secondaries in `/etc/simple-dns/key-copy.env`, mode
   0600, and enable `dns-key-copy.timer`:

   ```
   SECONDARIES=192.0.2.2 192.0.2.3:6379,192.0.2.3:53
   DNS_SECRETS_FILE=/etc/simple-dns/dnssec.keys
   ```

It also asks each secondary over DNS whether it uses the keys, and fails if not.

A rollover waits until every NOTIFY target publishes the same keys and signs with the same
ones; each phase then lasts its full time. While it waits, `dnsd` logs which server is
behind, and `/metrics` has `dns_rollover_waiting_servers`. If a NOTIFY target is not a
server of the zone, or never signs, set `config:zone:<zone>:roll_wait_peers` to `0`.

### KSK rollovers and the parent

A KSK rollover needs the parent zone: it must publish the DS of the new key, and later
remove the old one. `dnsd` announces both in CDS and CDNSKEY, signed by the KSKs. If your
parent does not read them, change the DS there by hand (`dig CDS <zone>` shows what it has
to be). **The rollover waits for it, as long as it takes.**

`dnsd` learns what the parent has from `dns-secret ds-check`, on the primary, every ten
minutes. Without it, no KSK rollover goes on:

1. Copy `tools/dns-secret` to `/usr/local/bin` and `tools/systemd/dns-ds-check.*` to
   `/etc/systemd/system`.
2. Put `DNS_VALKEY_HOST` and `DNS_VALKEY_PASSWORD` in `/etc/simple-dns/ds-check.env`, mode
   0600, and enable `dns-ds-check.timer`. It needs no key file.

It asks every server of the parent, over TCP; one that does not answer holds the rollover
up. `dnsd` logs once an hour what it waits for, and `/metrics` has
`dns_ksk_rollover_waiting_for_ds`. A zone without any DS at the parent does not wait.

### The old KSK is revoked

At the end of a KSK rollover the old KSK stays in DNSKEY for 30 more days, with the REVOKE bit, and signs the set.
Resolvers that follow RFC 5011 (`DNSSEC_ANCHOR_FILE` of `resolverd`, `auto-trust-anchor-file` of Unbound) then stop trusting it.
Others ignore it. Its private key stays in Valkey until the end of that time.

- `config:ksk_revoke_hold` (or per zone): how long, in seconds. `0` switches it off.
- For such resolvers set `config:ksk_publish_hold` to `2764800` (32 days) too: they trust a new KSK only after 30 days.
- **Upgrade all servers of the zone, and `dns-secret`, before the next KSK rollover.** An older secondary does not publish
  the revoked key, and `dns-secret copy` then reports that the copy does not work.
- It is not done if the old or the new KSK is in an HSM. Take the old one out of the resolvers by hand.

### A KSK in an HSM

The key that the parent's DS points at can live in a PKCS#11 device: nobody can copy it,
from Valkey, a backup or a daemon. After a break-in a new ZSK is enough. It does **not**
protect the records: the ZSK stays online and signs what Valkey has. Tested with SoftHSM
only. The HSM must have P-256 **and Ed25519**.

`tools/ksk-signer` talks to the HSM, from a timer; `dnsd` never does. `dnsd` asks for
signatures over DNSKEY, CDS and CDNSKEY and serves what is stored. They last 14 days and are
renewed when 7 are left, so the HSM may be away for a week.

1. Encryption must be on ([below](#encrypting-private-keys-and-shared-secrets)), and every
   daemon and tool of this release or later. Upgrade the secondaries too.
2. `dns-secret keygen ksksign`. Add the line to `all.keys` and to the file of every `dnsd`,
   secondaries included, and restart them. A file with this line alone is for the signer.
3. `make tools/ksk-signer` (needs `libp11-kit-dev`). Copy it to `/usr/local/bin`, and
   `tools/systemd/ksk-signer.*` to `/etc/systemd/system`. Make the user `ksk-signer`, and the
   files that the service names. Enable `ksk-signer.timer`. `dns-ds-check.timer` must run as
   well.
4. As that user, with the same settings and `KSK_STATE_DIR=/var/lib/ksk-signer`:

   ```bash
   ksk-signer create example.com     # both keys, in the HSM
   # back up the HSM now
   ksk-signer start example.com      # a KSK rollover to them
   ```

From here it is an ordinary KSK rollover: it waits for the DS at the parent. At its end the
old private KSK is deleted from Valkey. It stays in old backups, so expire those.
`schema:version` is then 3.x, and an older `dnsd` does not start.

- `ksk-signer status`: keys, signatures, days left. `/metrics` has
  `dns_ksk_sig_expires_seconds`: alert below 5 days (432000).
- **The next KSK:** `create`, back up, `start`. Nothing starts by itself: `ksk_validity` and
  `ksk_rollover_request` are ignored for such a zone. Then `retire-key ZONE TAG` for each old
  one.
- A ZSK rollover first waits until the HSM has signed the set with the new keys.
- The signer refuses any set with a KSK that it does not know, and requests that `dnsd` did not
  seal or that are older than two days. Keep the `ksksign` key as safe as the PIN.
- `dns-secret copy` gives the secondaries the public keys and the signatures.
- HSM away, lost, or a new PIN: `RUNBOOK.md`, section 10.

### Certificates

Before requesting any cert, `certd` checks the zone's CAA (RFC 8659) policy —
reading `zone:<zone>:CAA:<name>` straight off Valkey and climbing to the zone
apex if the exact name has no CAA RRset — and refuses to contact the CA at
all if a found record doesn't authorize it (no CAA anywhere defaults to
allow, per the RFC). Then it performs ACME dns-01 (it writes the challenge to
`zone:<zone>:TXT:_acme-challenge.<domain>` and deletes it after validation),
tls-alpn-01 (`config:acme_challenge_type=tls-alpn-01` — no zone write at all;
a short-lived in-process TLS listener on `config:acme_tls_alpn_port`, default
443, presents an ephemeral challenge cert and closes), or EST enrollment,
then writes the issued chain+key to `cert:current`. An IP-address
`config:acme_domain` (RFC 8738) forces tls-alpn-01 automatically, since
dns-01 has no defined meaning for an IP identifier. `dnsd` and `apid` watch
`cert:current` and hot-reload TLS within seconds; `dnsd` also publishes the
matching TLSA records. Run `certd` as a daemon (daily renewal check) or
`certd --once` from cron.

That listener binds the wildcard, which collides with public DoH on 443.
`config:certd_alpn_listen` (env `CERTD_ALPN_LISTEN`) lists the addresses to use
instead. With anycast, use dns-01: a validator may reach any node.

`config:acme_star_enabled=1` opts a domain into RFC 8739 STAR instead: one
authorization/order yields a stream of short-lived certs fetched from a
fixed URL, with no per-refresh reauthorization — a different renewal model
from the daily check above, not a variant of it. `certd` establishes the
recurrent order once, then refreshes purely by fetching from the CA's
`star-certificate` URL as each cert nears its own (short) expiry; disabling
the flag while an order is active cancels it at the CA.

### Live reload

Every setting applies live. Edit a `config:*`, `zone:*`, `ddns:*` or `mdns:*`
key (via the dashboard, `apid`, or `valkey-cli`) and the owning daemon picks it
up through a keyspace-notification subscriber: config changes re-load runtime
state, `cert:current` hot-reloads TLS, `zone_table:*` rebuilds the zone list,
`mdns:*` triggers a re-announce. Zone/DDNS records are also read live on every
query. Subscribers re-subscribe with backoff across a Valkey restart.

### Logging

Three sinks run in parallel: stdout/stderr with ISO-8601 timestamps, local
syslog (level via `config:syslog_*`), and optional remote syslog. Query logs go
to `config:query_log_path` when set.

### Encrypting private keys and shared secrets

By default Valkey holds private keys and shared secrets in plaintext, and so do its
dumps, backups and replicas. `tools/dns-secret` encrypts them (AES-256-GCM) with keys
that stay outside Valkey. This does not protect against someone who can *write* to
Valkey, nor against a daemon that has been taken over: it has its own keys.

There is one key per class of secret, so that a daemon can be given only what it needs:

| Class | Secrets | Daemons that need it |
|---|---|---|
| `dnssec` | zone signing keys | dnsd |
| `tls` | `cert:current` and other TLS keys | dnsd, certd, apid, doqd, doh3d, eppd, mdnsd, dashboard |
| `acme` | ACME account and order keys | certd |
| `auth` | TSIG, DDNS and cookie secrets | dnsd, apid, dashboard |
| `token` | policy token key | dnsd, resolverd, apid, doh3d |
| `ksksign` | not a secret: what the HSM is asked to sign ([KSK in an HSM](#a-ksk-in-an-hsm)) | dnsd, ksk-signer |

**Switching it on**

1. Upgrade every daemon and tool, and the dashboard, on every host. Nothing changes yet.
2. Make the keys, in a directory that only root can read:

   ```bash
   make tools/dns-secret
   umask 077
   for c in dnssec tls acme auth token; do tools/dns-secret keygen $c; done > all.keys
   grep -E '^(dnssec|tls|auth|token) ' all.keys > dnsd.keys     # and so on, by the table
   ```

   **Keep a copy of `all.keys` offline, and never next to a Valkey backup.** Without it
   every encrypted value is lost, the KSK included, and the parent needs a new DS.
3. Start each daemon with `DNS_SECRETS_FILE` naming its own file (owner root or the
   user it starts as, mode 0400 or 0600; systemd's `LoadCredential=` works).
4. `export DNS_SECRETS_FILE=$PWD/all.keys`, then `tools/dns-secret status` and
   `tools/dns-secret enable`. It changes nothing if a connected daemon is too old or
   lacks a key, or if a secret cannot be encrypted. A daemon that is not running is not
   seen: check its key file yourself. If it is interrupted, run it again.
5. Remove the plaintext that is left: `BGREWRITEAOF` if you use an AOF, `BGSAVE`,
   `SLOWLOG RESET`, and expire old backups.
6. Replace what was exposed until now: roll the ZSK and KSK, reissue the certificate,
   change the TSIG and DDNS secrets (`tools/dns-secret set NAME`, value on standard input).
7. Optional: add `require dnssec` (or another class) to a key file. That daemon then
   refuses a plaintext value of the class.

From then on daemons of an older release refuse to start (`schema:version` is 2.x).
An older dashboard would go on storing plaintext, and `enable` sees it only while it
is connected. With several Valkey servers, do this on each; servers that copy `dnssec:*`
from each other need the same `dnssec` key.

**Changing a key.** The order matters: every daemon must be able to read the new key
before anything is encrypted with it, and `reseal` checks that for connected daemons.

1. `dns-secret keygen CLASS NEWID`; add the line **below** the old one in every file that
   has the class; restart those daemons.
2. Move it **above** the old one in every file; restart.
3. `tools/dns-secret reseal CLASS`; `status` must show no `old key`.
4. Remove the old line; restart. Keep it offline for as long as you keep backups from
   before step 3: they need it.

**Going back**, also before a downgrade: remove `require` lines, restart, then
`tools/dns-secret disable`. It writes every secret back in plaintext.

## Response policy

`dnsd` and `resolverd` can give different clients different answers, by network,
user, device, token or certificate (`CLAUDE-policy.md`). Policies are written as
text, checked before they are stored, and versioned:

    make policy-tools
    tools/policy-test check policy.txt
    tools/policy-test eval -f policy.txt --client 10.20.0.5 www.example.com A
    tools/policy-test put policy.txt        # store a version
    tools/policy-test activate 3            # use it; also how you roll back

The dashboard's Policy page and `apid`'s management port (`POST /policy/check`,
`/policy/put`, `/policy/activate?version=N`) do the same.

Set `config:policy_enabled` to `1` to enforce. `dnsd` and `resolverd` notice a
change within a second. Blocked queries are logged, and `dnsd` counts hits per
rule in `/metrics`, which the Policy page shows. `resolverd` has no metrics, and
with `--no-valkey` it has no policy.

### Location rules

`asn=`, `country=` and `continent=` identify a client by where its address is,
from MaxMind DB files you provide. Build with libmaxminddb
(`libmaxminddb-dev`; `GEO=0` leaves it out) and set:

| Key | Meaning |
|---|---|
| `config:policy_geo_country_db` | Path of a country database (`country.iso_code`, `continent.code`) |
| `config:policy_geo_asn_db` | Path of an ASN database (`autonomous_system_number`) |

- Without the library, or with neither key set, a policy that uses these
  conditions is rejected.
- Private, loopback and unlisted addresses are unknown and match no condition.
- The daemons check once a minute for a new file. **Write a new file and rename
  it over the old one.** A file overwritten in place crashes the daemon, because
  it is memory-mapped.
- The files are opened before the sandbox. Updating without a restart needs
  their directory readable after privileges are dropped, and inside the chroot
  if one is set.
- The daemons never download databases.
- `dnsd`'s `/metrics` has the databases' age, lookups, failures and unknown
  clients (`policy_geo_*`).
- `tools/policy-test eval --country-db F --asn-db F --client IP ...` shows what
  an address resolves to.
- `dnsd` sees the address of the resolver that asks, not of its users, unless
  you use Client Subnet (below).

#### Client Subnet (RFC 7871)

A resolver can send part of its user's address with a query. `dnsd` reads it
only from the resolvers in `config:ecs_allow` (addresses and prefixes, IPv4 and
IPv6; empty, the default, means off), because the data says something about the
user and anyone can put anything in it.

    redis-cli set config:ecs_allow "8.8.8.0/24, 2001:4860:4860::/48"

- The subnet is used for `asn=`, `country=`, `continent=`, `rpki=` and
  `upstream=` in answers from your zones. `net=`, bindings, tokens,
  certificates, ACLs and rate limits still judge the resolver's address.
- **It only changes which addresses a `filter` rule keeps.** `refuse`, `drop`,
  `nxdomain` and `nodata` are decided by the resolver's own address, because a
  resolver serves a negative answer to all its users. If the filter for the
  subnet would leave nothing, the subnet is ignored for that query.
- A private or reserved subnet, or a prefix length of 0, is not looked up. A
  public subnet the database does not list matches no location rule.
- The option is echoed with scope = source prefix length when the policy has
  location or ASN rules and the answer has records, else scope 0.
- From a listed resolver, a malformed option is answered FORMERR.
- Forwarded (out-of-zone) queries and `resolverd` do not use it.

### ASNs from BGP routing data

`config:policy_geo_asn_db` says who holds an address. A database built from
routing tables says who **announces** it, and adds two conditions:

    policy partners
      identify  asn=64500  rpki=valid     # announced by 64500, and authorised
      allow     zone=partner.example.com

`rpki=` is `valid`, `invalid`, `not-found` or `unknown`; `upstream=` is a direct
upstream of the origin, as route collectors see it (use it to `filter`, not to
allow or refuse). An announcement is a claim, and `rpki=valid` does not stop a
forged path: protect sensitive names with `token=` or `cert=`.

`config:policy_asn_priority` lists the sources in use, best first (default `db`):

| Source | File in `config:policy_bgp_dir` | Kept up to date by |
|---|---|---|
| `live` | `live.mmdb` | `asnfeedd`, from a BGP session with the ISP's router |
| `online` | `online.mmdb` | `asnfeedd`, from RouteViews and RIPE RIS tables |
| `offline` | `offline.mmdb` | you |
| `db` | `config:policy_geo_asn_db` | you (no `rpki=`, no `upstream=`) |

The first source with a usable, unexpired file answers everything; sources are
not mixed, except that `db` listed **last** also answers for addresses the one in
use does not list. A file expires after `config:policy_bgp_live_max_age` (`6h`),
`_online_max_age` (`48h`) or `_offline_max_age` (`0`, never). A policy can name
its own list with `asn-source online` (each source also in the global list),
with no fallback beyond it. The dashboard's Policy page shows the sources.

**Building and publishing.** The builder and `asnfeedd` need
`pip install -r tools/asnfeed/requirements.txt`; the reader is C
(`make bgp-tools`). For a table you have yourself:

    tools/bgp-asn-build --out /var/lib/dns-bgp/offline.mmdb \
        [--rpki vrps.json] rib.20261228.0000      # unpacked first
    tools/bgp-asn-build --out /var/lib/dns-bgp/offline.mmdb --text mine.txt   # "prefix asn" lines

`--rpki` takes the JSON list of Routinator or rpki-client. A file that is empty,
lost a family, changed by more than 10 % or fails an `--expect prefix=asn` is not
published; after an intended change run `bgp-asn-build --out F --accept-next`.
Without an RPKI file, the state is `unknown`.

**`asnfeedd`** (`tools/asnfeedd`) reads the `config:policy_bgp_*` keys, keeps each
listed source up to date and writes `stats:asnfeed:<source>:*`. Run it as its
own user, never root or the daemons' user: it reads untrusted binary data. It
needs write access to `config:policy_bgp_dir` (the daemons only read it) and its
`--work-dir`, and `DNS_VALKEY_*` to reach Valkey. It may run on another host if
you copy the finished files, by renaming them into place.

| Key | Default | For |
|---|---|---|
| `config:policy_bgp_online_interval` | `2h` | `online` |
| `config:policy_bgp_online_min_peers` | `3` | `online` |
| `config:policy_bgp_collectors` | `routeviews:route-views2,ris:rrc00` | `online` |
| `config:policy_bgp_live_interval` | `15m` | `live` |
| `config:policy_bgp_live_min_peers` | `1` | `live` |
| `config:policy_bgp_mrt_dir` | `/var/lib/asnfeedd/mrt` | `live` |
| `config:policy_bgp_own_asn` | — | `live`: the AS whose mark means "distrust" |
| `config:policy_bgp_rpki_file` | — | `live`, `online` |

`online` downloads from `archive.routeviews.org` and `data.ris.ripe.net` only.
Read the projects' terms first, RIS in particular for commercial use and
attribution: <https://ris.ripe.net/> and <https://www.routeviews.org/>.

**`live`** needs [BIRD 2](https://bird.network.cz/) holding the session; no code
of ours speaks BGP. Copy `tools/asnfeed/bird.conf.example` and
`import-policy.conf.example` (without the `.example`), set the addresses, AS
numbers and password, and let `asnfeedd` run `birdc` (`--bird-socket`). BIRD
announces nothing and installs no route. Ask the ISP for a **full table**: a
default route alone is reported and ignored. `asnfeedd` builds only while the
session is established and 10 minutes have passed for the table to load; when it
drops, the last file stays until it expires. To distrust a route, mark it in the
import policy instead of rejecting it, or the covering route's ASN applies.

### Identifying people and devices

- **Address bindings** (`user=`, `device=`, `role=`): a DHCP or VPN hook records
  who holds an address with `tools/policy-bind add 10.0.0.7 --ttl 3600 --user
  alice`. Examples are in `tools/hooks/`. Give the hook its own Valkey user
  (the ACL line is in `tools/policy-bind`). A binding without a TTL is ignored.
  Plain UDP does not prove an address, so use `verified=yes` and a `tcp` rule.
- **Tokens** (`token=`): `tools/policy-test token` or the Policy page makes one.
  The device uses `https://<host>/dns-query/<token>`. Set a relay key first, the
  same for every daemon: `config:policy_token_key`, 32 to 64 random octets in
  hex, for example from `openssl rand -hex 32`. Tokens are accepted over TLS
  only. To revoke one, activate a version without its hash. With `resolverd`, a
  valid token is served from any address, past `RESOLVERD_ALLOW`.
- **Certificates** (`cert=`, DoT to `dnsd`): set `config:dot_ask_client_cert=1`
  and `config:mtls_ca_pem`. The value is the SHA-256 of the public key:
  `openssl x509 -in client.pem -pubkey -noout | openssl pkey -pubin -outform der
  | sha256sum`.

Before you rely on it:

- Every name server of a zone needs the same policy, and a daemon from an older
  build ignores policy and answers everyone.
- Clients that validate DNSSEC themselves reject changed answers for signed names.
- `filter` removes A and AAAA records. It does not edit the `ipv4hint` and
  `ipv6hint` values inside HTTPS and SVCB records.
- A rule with `type=` matches the type asked for.
- Transfers, UPDATE and NOTIFY are not affected, also with a `deny` default.

### Different records for some clients (views)

A view holds the records that some clients get instead of the public ones, for example
internal addresses. The normal zone stays the public one.

    policy staff
      identify  net=10.0.0.0/8
      view      inside
      default   allow

The view `inside` of `example.com` is stored as a zone named `inside._view.example.com`.
Its records have their real names. Make it, and write into it, with `view=` on `apid`'s
management port:

    alias api='curl --http2 --cert op.pem --key op.key --cacert ca.pem'
    api https://ns1:8443/zone/add -d 'name=example.com&view=inside'
    api https://ns1:8443/zone -d 'view=inside&name=www.example.com&type=A&value=10.0.0.5'
    api -X DELETE 'https://ns1:8443/zone?view=inside&name=www.example.com'
    api https://ns1:8443/zone/del -d 'name=example.com&view=inside'

The dashboard's records page has a view selector once a view exists, and marks the public
records that a view replaces. **An `apid` or dashboard from an older release ignores `view=`
and stores the record as a public one: upgrade it first.** Once a record is gone from the
view, its clients get the public one again. UPDATE, `/update`, SRP and `certd` write only
public records. Deleting a view leaves its records in Valkey, as for a zone.

- **A name in the view replaces the whole public name.** If the view has only an A record
  for `www`, these clients get no AAAA for it. At the zone's own name, types are replaced one
  by one; SOA, NS, DS, DNSKEY, CDS, CDNSKEY, ZONEMD and CSYNC are always the public ones.
- Names that are not in the view get the public answer, dynamic records included. To hide a
  public name, use a policy rule (`nxdomain`).
- The answers are signed with the zone's keys, so the DS does not change.
- If the view cannot be read, its clients get SERVFAIL, never the public answer. With policy
  off, no matching policy, or `mode=log`, a client gets the public answers.
- **`dnsd` sees the resolver, not the person.** Do not let internal and other clients share a
  resolver; `resolverd` is one client too, and ignores the `view` line.
- `verified=yes` leaves out clients that use plain UDP without a cookie: they get the public
  answers. Without it a forged address matches, but the reply goes to that address.
- **Upgrade every daemon before the first `view` line.** An older one rejects the policy.
- `tools/policy-test eval` shows a client's view. `/metrics`: `dns_view_answers_total`, and
  `dns_view_ready`, which is 1 if the view is loaded and a policy gives it.

**Secondaries.** Each `dnsd` secondary needs the view too, or it gives internal clients the
public answers. In this order:

1. A TSIG key on all of them (`config:tsig_*`). Without one a view is never transferred. TSIG
   does not encrypt: use `config:primary_tls=1` where others can read the traffic.
2. On the primary, say who may fetch the view and who gets a NOTIFY:
   `api https://ns1:8443/zone/add -d 'name=example.com&view=inside&axfr_allow=192.0.2.2&notify=192.0.2.2:53'`.
   This also works for a view that exists. An empty list is nobody; `config:axfr_allow` does
   not count here.
3. On each secondary: `api https://ns2:8443/zone/add -d 'name=example.com&view=inside'`. Until
   it is loaded, its clients get SERVFAIL there. `dns_view_ready` must become 1.
4. Copy the policy last (`tools/sync-policy.sh`).

Servers of other makes cannot take a view. Keep internal clients away from them.

### Copying policy to other instances

Each instance reads policy from its own Valkey, and zone transfers do not carry
it. Edit on one instance, then copy its active version to the others:

    make policy-tools
    tools/sync-policy.sh ns2 ns3

Each argument is a peer's Valkey: `HOST`, `HOST:PORT`, an IPv6 address, or
`[IPv6]:PORT`. The script stores and activates the version on every peer whose
active text differs, so it is safe to run again. A rollback is copied the same
way. The source is `DNS_VALKEY_HOST`/`_PORT`; one `DNS_VALKEY_PASSWORD` serves
source and peers.

**Instances that differ.** One text can serve them all:

    instances paris,bucharest

    policy paris-peers
      only-on     paris
      identify    upstream=64496
      filter      name=www.example.com  keep=192.0.2.0/24

    policy everyone                  # no only-on: applies everywhere
      identify    any
      refuse      zone=corp.example.com

Set `config:policy_instance` on each instance (it is never copied). `instances`
lists every valid name; a policy whose `only-on` does not name this instance is
left out entirely. With no name, or one not listed, only the policies without
`only-on` apply, the daemons log it every minute and `dnsd` sets
`policy_instance_unknown`. Activation checks the text once for each instance and
prefixes each warning with its name. `tools/policy-test check --instance NAME`
and `eval --instance NAME` answer as that instance would; `eval --all-instances`
compares them. Upgrade every daemon first: an older one rejects the text.

ASN data is local, so the same client can differ between sites: use
`asn-source live` to follow each site's own peerings, or one `online.mmdb` built
once and copied everywhere for the same result. For `dnsd`, where a resolver may
ask any of your servers, differ only where every answer is acceptable.

It then checks that each peer enforces the policy, and prints a `PROBLEM` line
if:

- policy is not enabled there;
- the default for `dnsd` or `resolverd` differs from the one here;
- a daemon runs another version, or refused this one;
- a location database that the policy uses is not open;
- the text has an `instances` line and the peer's `config:policy_instance` is
  unset, not listed, or the same as another instance's;
- neither `dnsd` nor `resolverd` reports there.

It exits non-zero if any peer failed or has a problem, and carries on with the
rest. It waits up to 5 seconds (`POLICY_SYNC_WAIT`) for the daemons to load a new
version. While policy is off on the source, it copies without checking. Update
the daemons on a peer before you rely on the check: older builds do not report.

Nothing starts the script for you. To run it every minute from cron, on **one**
instance only (two that copy to each other can undo each other's changes):

    * * * * * flock -n /run/lock/sync-policy /opt/simple-dns/tools/sync-policy.sh ns2 ns3 >/dev/null

Errors and problems go to stderr, so cron mails only those. On a single
instance, `tools/policy-test status` makes the same check of the daemons.

Without TLS (`DNS_VALKEY_TLS_CA`) use a VPN or an SSH
tunnel (`ssh -N -L 6381:127.0.0.1:6379 ns2`, then sync to `127.0.0.1:6381`).

Only the policy version is copied. Set these up on each instance:

- `config:policy_enabled`, `config:policy_default`, the `dnsd_`/`resolverd_`
  overrides, `config:policy_instance` and the logging keys;
- the location databases and their `config:policy_geo_*` paths;
- `config:policy_token_key`, if token URLs are used. It may differ between
  instances; `apid`, `doh3d` and the daemons they forward to share one Valkey;
- `policy:bind:*` entries: they expire and are not part of a version, so the
  DHCP or VPN hook must write them to every instance that serves that client.

Instances switch one after another, and their version numbers may differ. Do not
use Valkey's `REPLICAOF` for this: it copies every key, including settings and
secrets, and leaves the replica read-only.

## Build & test

```bash
make                 # production dnsd: optimised, stripped, hardened, GPG-signed
make dns_server      # … unsigned (no GPG key needed; for local/CI)
make certd mdnsd apid resolverd   # the sidecars + recursive resolver (unsigned)
make debug           # dnsd under ASan/UBSan, full symbols
make check           # smoke test (needs Valkey + dig)
make check-resolverd # resolverd caching proxy → dnsd (needs Valkey + dig)
make check-resolverd-cache  # resolverd Valkey cache-load regression (needs Valkey + dig)
make check-resolverd-pog    # resolverd embedded objectdb cache tier, ADR-008 (needs python3 + dig)
make check-resolverd-cookie # resolverd RFC 7873 cookie exchange (needs dig + python3)
make check-catalog   # RFC 9432 catalog provision/deprovision (needs Valkey + dig)
make check-dnssec    # DNSSEC known-answer + negative (flipped-byte) tests
make check-wire      # name_from_wire compression/edge-case unit tests
make fuzz-wire       # 60s libFuzzer smoke on the name parser (needs clang)
make help            # full target list
```

Production builds are hardened (`-fPIE -pie -Wl,-z,relro,-z,now`,
`-fstack-protector-strong`, `_FORTIFY_SOURCE=2`). CI (`.github/workflows/ci.yml`)
builds every daemon, runs the unit tests and a fuzz smoke, and blocks on
warnings-as-errors (curated set + `-Werror`), `clang-format`, and static
analysis (scan-build + cppcheck). Format new/changed C with `clang-format -i`.

# Dashboard

A Flask control-plane UI for the Valkey backend, in `dashboard/`. It can read
and write every key (zone data, the TSIG secret, DNSSEC private keys), so it
**requires authentication and refuses to start without an admin password
configured** — there is no blank-auth default.

## Features

| Section | What it does |
|---|---|
| **Dashboard** | Live metrics (auto-polls `/metrics`), Valkey status, zone summary |
| **Live Metrics** | Full Prometheus text output from `dnsd` |
| **Zone Records** | Browse, add, delete `zone:*` records |
| **DDNS / mDNS Records** | Manage `ddns:*` and `mdns:*` records |
| **Server Config** | Tabbed editor for `config:*` keys, grouped by function |
| **DNSSEC** | Key inventory (ZSK/KSK), NSEC3 parameters, key deletion |
| **PKI / TLS** | ACME + EST config, PEM upload, cert status |
| **AXFR / NOTIFY**, **IXFR Journal** | Transfer allow-list/targets and journal view |
| **Valkey Explorer** | Glob key search; writes are opt-in and never touch secret keys (masked on display) |

## Requirements

- Python 3.10+
- Flask + Werkzeug (`pip install -r dashboard/requirements.txt`)
- No other dependencies — the Valkey RESP client is built-in (stdlib `socket`).

## Run

```bash
# Provision an admin password (one of these), then run:
DASHBOARD_PASSWORD='choose-a-strong-one' python3 dashboard/app.py

# Pre-hash to keep the plaintext out of the environment:
python3 dashboard/app.py --gen-password-hash 'pw'      # prints a scrypt hash
DASHBOARD_PASSWORD_HASH='scrypt:...' python3 dashboard/app.py

# Full options
python3 dashboard/app.py \
  --host 127.0.0.1 --port 5000 \
  --valkey-host 127.0.0.1 --valkey-port 6379 --valkey-pass "" \
  --dns-host 127.0.0.1 --dns-metrics-port 8054 \
  --secret-key "$(openssl rand -hex 32)"
```

Credential lookup order: `DASHBOARD_PASSWORD_HASH` → `DASHBOARD_PASSWORD` →
Valkey `config:dashboard_password_hash`. Set a persistent `FLASK_SECRET_KEY`
(`openssl rand -hex 32`) so sessions survive restarts. See
`dashboard/README.md` for credential rotation and the full auth model.

## Security notes

- The dashboard authenticates (login + signed-cookie session, per-IP login
  backoff) and gates every route. The raw Valkey Explorer is read-only unless
  `DASHBOARD_ENABLE_EXPLORER_WRITE=1`, and even then refuses to write/delete
  secret-bearing keys. Still, bind it to localhost or front it with a
  TLS-terminating proxy; never run it with `--debug` exposed.
- `apid`'s management API (`/list`, `/config`, `/zone*`, `/reverse/*`,
  `/enum/*`) requires a client certificate verified against
  `config:mtls_ca_pem` (mTLS). The DDNS secret (`config:ddns_secret`) opens
  only `/update` and `/delete`, only for hostnames inside
  `config:ddns_allow_suffix`, and only for `ddns:*` A/AAAA records. DoH,
  `/health` and `/metrics` are open.
- `dnsd`'s only HTTP surface is a read-only `/health`+`/metrics` bound to
  localhost. Secrets (TSIG key, cookie secret, DNSSEC private keys) live in
  Valkey and are read by `dnsd` only.
