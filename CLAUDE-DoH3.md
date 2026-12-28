# doh3d — DNS-over-HTTP/3 sidecar for resolverd

Feature spec for DoH (RFC 8484) carried over HTTP/3 (RFC 9114), in front of the
recursive resolver. Anchors are against `main` @ `0460878` (2026-11-16).
**Status: specced; D1–D4 decided 2026-12-27. Add 1 is done; the rest is not implemented.**

| Add | RFC | Feature | Component | Status |
|----:|-----|---------|-----------|--------|
| 1 | — | PROXY v2 on resolverd's loopback listeners | resolverd | **Done** |
| 2 | — | Shared QUIC server helpers and relay pool | libquicsrv, relay_pool (new) | **Done** (`quic_srv`, `relay_pool`) |
| 3 | 9114, 9204, 8484 | `doh3d`: HTTP/3 listener relaying to resolverd | doh3d (new) | **Done** (`make check-doh3`) |
| 4 | 9461 | `dohpath` SvcParamKey | libdnswire | **Done** (`make check-svcb`) |
| 5 | 9462 | Advertise DoH3 through DDR | resolverd | **Done** (`make check-ddr`) |

**Order:** 1 first, on its own. Then 2, 3, 4, 5.

**Prerequisites:** `CLAUDE-doq-fixes.md` Fixes 1 (OpenSSL 4.0 floor) and 2 (CI
job) before Add 3; Fixes 3 (IPv6) and 4 (certificate handling) before Add 2,
which extracts that code.

**Related:** `CLAUDE-apid-http2.md` adds HTTP/2, and `config:doh_backend`, which
lets `apid`'s public DoH port answer from `resolverd` too. `doqd` and `apid`'s
other ports keep relaying to `dnsd`.

---

## Decisions (2026-12-27)

### D1 — a new sidecar, `doh3d`

Keeps nghttp3 and an HTTP parser out of every other process; a bug can at worst
stop DoH3. Rejected: inside `doqd` (different thread model, shared fate), inside
`apid` (would put internet-facing QUIC next to the management API and raise its
OpenSSL floor to 4.0), inside `resolverd` (same floor problem, and it holds the
validating cache).

### D2 — nghttp3

MIT-licensed, C. OpenSSL provides QUIC but no HTTP/3 layer; its own demo uses
nghttp3. Pin **1.20.0**, the version tested. Ubuntu 24.04 packages 0.8.0, which
is untested here, so CI builds the pinned release.

### D3 — one event-loop thread plus a relay worker pool

- `nghttp3_conn` has no internal locking, so all HTTP/3 state stays on one thread.
- The relay blocks while resolverd recurses, so it must not run on that thread.
- Workers signal completion through an `eventfd`. The loop waits in `poll(2)`,
  not `SSL_poll`: in OpenSSL 4.0 `SSL_poll` accepts only QUIC objects.

### D4 — the backend is resolverd

Most DoH3 clients are stub resolvers looking for a recursive server. This has
three consequences:

1. resolverd must learn the real client address first (Add 1). Its ACL
   (`RESOLVERD_ALLOW`, CSA-AUTH-007) allows loopback by default, so a relay that
   hides the client would turn it into an **open resolver**.
2. Discovery is DDR (Add 5). `Alt-Svc` is sent only by `apid`'s `doh_tls_port`,
   and only with `doh_backend=resolverd`, because it claims the same service.
3. `doh3d` may share a host name **and** port number only with a port that also
   answers from `resolverd`: `doh_tls_port` with `doh_backend=resolverd`. Sharing
   with `https_port`, or with `doh_backend=dnsd`, would make one `https://` origin
   give authoritative answers over TCP and recursive ones over QUIC. `doh3d`
   refuses to start if `doh3_port` equals `https_port`, or equals `doh_tls_port`
   while the backend is `dnsd`.

---

## Prototype evidence (2026-12-27)

A throwaway HTTP/3 server (OpenSSL 4.0.0, nghttp3 1.20.0, unmodified
`dns_relay_loopback`, 8 workers, ASan + UBSan), driven by aioquic 1.10.0. No
sanitizer report.

| Check | Backend | Result |
|-------|---------|--------|
| GET and POST | patched resolverd → dnsd | 200, correct A record |
| Client outside `RESOLVERD_ALLOW` | patched resolverd | 200 carrying DNS REFUSED |
| 5 queries taking 2 s plus 1 fast one, same connection | test stub | fast one 0.01 s; slow ones 2.0 s each, in parallel |
| 43 KB response | test stub | complete |
| 600 requests on one connection, 20 at a time | test stub | all 200 |
| Oversized body / wrong path / bad `dns` value | — | 413 / 404 / 400 |
| SETTINGS frame on a request stream | — | connection closed, `0x105` |
| Client disconnects during its query | test stub | server unaffected |

**Not covered:** IPv6, certificate rotation, stalled clients, connection limits,
the sandbox, DDR, and browsers or `curl`.

---

## Add 1: PROXY v2 in resolverd

### What it is

`dns_relay_loopback` puts a PROXY v2 header in front of each query. dnsd parses
it (`udp_client_resolve`, `dns_server.c:12699`; the TCP peek at
`dns_server.c:12156`). resolverd does not: a query with the header gets **no
answer** over UDP or TCP. Its ACL looks only at the socket source
(`client_allowed_sa`, `resolverd.c:4401`; `client_allowed_fd`, `:4407`).

### What to build

1. `client_resolve_dgram(&pkt, &plen, src, &ca)`, the same logic as dnsd's:
   source from the socket; if it is loopback and the payload starts with the
   signature, take the client from the header and strip it. Malformed header:
   drop.
2. Call it in `proxy_handle` (`resolverd.c:4415`) and test
   `acl_allows(g_cfg.client_allow, &ca)`. The reply still goes to the socket
   source.
3. `client_resolve_stream(fd, &ca)` in `proxy_handle_tcp` (`resolverd.c:4515`),
   before the length prefix is read: `MSG_PEEK` 16 octets, consume the header
   only if the signature is present, close on a malformed one.
4. If a header is present but names no address (`LOCAL`, `AF_UNSPEC`), use
   `family = 0`, which matches no ACL entry. This is stricter than dnsd, which
   keeps loopback.
5. Better: move dnsd's two helpers to libdnswire and share them, with the
   behaviour in step 4 as a parameter.

### Guardrail (do NOT)

- **Do NOT** accept the header from a non-loopback source, or on the DoT
  listener.
- **Do NOT** ship Add 3 without this, and do not work around it by sending
  queries with no header.
- **Do NOT** change the default `RESOLVERD_ALLOW`.

### Acceptance (UDP and TCP, `RESOLVERD_ALLOW=127.0.0.1`)

| Query from loopback | Before | After (prototype) |
|---------------------|--------|-------------------|
| No header | answered | answered |
| Header naming `127.0.0.1` | no answer | answered |
| Header naming `203.0.113.9` | no answer | REFUSED |
| Malformed header | no answer (by reading) | no answer (not run) |

`make check-resolverd`, `check-ddr` and the resolverd ACL test still pass.

---

## Add 2: shared helpers

### What to build

`quic_srv.{c,h}`, linked **only** by `doqd` and `doh3d`, with code moved from
`doqd.c` after the DoQ fixes land:

- context creation, taking the ALPN list and domain flags as parameters
  (`quic_ctx_new_base`, `doqd.c:174`);
- the per-connection certificate slot and `cert_cb` (DoQ Fix 4);
- `quic_bind(family, port)` (DoQ Fix 3);
- `quic_peer_sockaddr` (`doq_peer_sockaddr`, `doqd.c:411`).

`relay_pool.{c,h}`: worker threads, a bounded job queue, and completion through
an `eventfd`. It uses only libdnswire, so `apid` can link it for HTTP/2.

libdnswire: `dns_relay_loopback_to(..., timeout_ms)`, with `dns_relay_loopback`
kept as a wrapper using today's 3 s (`dns_wire.c:1492`).

### Guardrail (do NOT)

- **Do NOT** put any QUIC code in `dns_wire.c`. `<openssl/quic.h>` there would
  break every daemon on the 3.0 floor.
- **Do NOT** change `doqd` behaviour in this step.

### Acceptance

`make check-doq` and the DoQ behaviour probe pass unchanged.

---

## Add 3: `doh3d`

### Configuration (Valkey, read-only; `doh3d` writes nothing)

| Key | Default | Meaning |
|-----|---------|---------|
| `config:doh3_enabled` | `0` | Must be `1`, as for `doq_enabled` |
| `config:doh3_port` | `8444` | UDP port; 443 in production. Differs from apid's 8443 (D4) |
| `config:doh3_dns_port` | `5354` | resolverd's loopback port (`LISTEN_PORT`) |
| `config:doh3_adn` | — | Host name clients connect to. Required |
| `config:doh3_max_conns` | `1024` | Open connections |
| `config:doh3_workers` | `64` | Relay threads |
| `config:doh3_relay_timeout_ms` | `8000` | Wait for resolverd |
| `config:doh3d_*` / `DOH3D_*` | — | libsandbox settings, as for the other sidecars |

- **Certificate:** `cert:current` by default, reloaded live. That certificate
  usually names the zone, not the resolver, so `DOH3D_CERT_PEM` and
  `DOH3D_KEY_PEM` (file paths, like resolverd's `DOT_SERVER_*`) override it.
  Files are read before the sandbox, so changing them needs a restart.
- At startup and on reload, require `X509_check_host(leaf, doh3_adn)`. On
  mismatch, refuse to start, or keep the previous certificate on reload.
- **Timeout:** 3 s is too short here. With a silent upstream, resolverd took
  3.2 s to return SERVFAIL, so the relay would give up first and send 502.
- **Load:** resolverd has 8 UDP workers and a 256-entry queue by default, and
  drops when full. Tell operators to raise `RESOLVERD_UDP_WORKERS` with
  `doh3_workers`.
- Run `schema_gate` at startup.

### Event loop

    bind v4 (fatal) and v6 (warn) sockets, create eventfd
    apply sandbox
    start workers and keyspace watcher
    context: OSSL_QUIC_server_method, ALPN "h3" only, SSL_DOMAIN_FLAG_SINGLE_THREAD
    one non-blocking listener per socket

    loop:
        timeout = min(SSL_get_event_timeout(every listener and connection),
                      next stream deadline)
        poll({udp sockets: POLLIN, + POLLOUT if SSL_net_write_desired}, eventfd)
        SSL_handle_events(each listener)
        accept new connections; over the cap: close with H3_EXCESSIVE_LOAD
        take finished relay jobs; submit their responses
        for each ready connection:
            accept streams
            SSL_read_ex until WANT_READ  -> nghttp3_conn_read_stream
            nghttp3_conn_writev_stream   -> SSL_write_ex, conclude on fin
        SSL_handle_events(each listener)

1. **Connection setup.** Open three unidirectional streams (control, QPACK
   encoder, QPACK decoder), bind them, and leave nghttp3's QPACK dynamic table
   at its default of 0.
2. **Relay jobs own copies** of the query, peer address, stream ID and a
   connection generation number, never a pointer that is dereferenced later. The
   loop looks the connection up again on completion and drops the reply if it is
   gone.
3. **Finding ready connections.** The prototype visited every connection on each
   pass. Use `SSL_poll` with a zero timeout to find ready objects instead, or
   cost grows with the number of idle connections.
4. **Writes.** On a partial write, call `nghttp3_conn_block_stream` and unblock
   the stream when it is writable again. OpenSSL copies the data, so
   acknowledge it to nghttp3 as soon as it is written.
5. **Shutdown.** On SIGTERM send GOAWAY (`nghttp3_conn_submit_shutdown_notice`,
   then `nghttp3_conn_shutdown`), wait up to 5 s, exit.

### Request handling

| Condition | Response |
|-----------|----------|
| `GET /dns-query?dns=<base64url>` | relay |
| `POST /dns-query`, `content-type: application/dns-message` | relay |
| `/dns-query/<token>`, while policy is enabled | relay if the token is known, else 404 (`CLAUDE-policy.md` Add 6) |
| Any other path | 404 |
| Any other method | 405 |
| POST with another content type | 415 |
| Missing or undecodable `dns`, or a message under 12 bytes | 400 |
| Message over 8,192 bytes / a `:path` too long to hold one | 413 / 414 |
| Relay queue full | 503 |
| Relay failed | 502 |
| Malformed HTTP/3 | reset or close with the code nghttp3 reports |

- A valid DNS response is always 200, including NXDOMAIN, SERVFAIL and REFUSED
  (RFC 8484 §4.2.1).
- The 8,192-byte limit is resolverd's `DNS_BUF` (`resolverd.c:142`); it cannot
  take a larger query.
- Response headers: `:status`, `content-type`, `content-length`,
  `cache-control: max-age=0`. RFC 8484 §5.1 forbids a lifetime above the
  smallest answer TTL. Zero always satisfies that without parsing the answer,
  and stating it stops caches guessing.
- Pass the QUIC peer address to `dns_relay_loopback`. If it is unknown, close
  the connection. Never pass `NULL`: resolverd would treat it as loopback and
  answer anyone.
- Serve `/dns-query` (and its token form) only: no `/health`, `/metrics` or management path.

### Limits

| Resource | Limit | On breach |
|----------|-------|-----------|
| Connections | `config:doh3_max_conns` | `H3_EXCESSIVE_LOAD` |
| Requests in progress per connection | 100 | QUIC flow control or `H3_REQUEST_REJECTED` |
| Queued relay jobs | 1024 | 503 |
| Time to receive a full request | 5 s, not restarted by new data | `H3_REQUEST_INCOMPLETE` |
| Header section | 16 KB, enough for a maximum-size GET | 431 or stream reset |

Allocate request buffers when data arrives, not when the stream opens: 8 KB for
every permitted stream would be 800 MB.

### Sandbox

Same shape as `doqd`: bind, then `sandbox_apply`, seccomp in audit mode first.
`eventfd2` is not in libsandbox's allow-list, so create the eventfd before the
sandbox or add the call for this daemon only. `poll`, `recvmmsg` and `sendmmsg`
are already allowed.

### Build

`doh3d` / `doh3d_debug` targets behind a `doh3d-deps-sanity` gate that checks
OpenSSL ≥ 4.0 and `pkg-config libnghttp3`. Not part of `all`.

### Guardrail (do NOT)

- **Do NOT** call `dns_relay_loopback` on the event-loop thread.
- **Do NOT** touch an `nghttp3_conn` or any `SSL` object from a worker.
- **Do NOT** parse the DNS message. The 12-byte minimum is the only check.
- **Do NOT** enable 0-RTT: early data can be replayed.
- **Do NOT** offer any ALPN besides `h3`, or implement server push.
- **Do NOT** copy OpenSSL's `demos/http3` server. It ignores data on stream 2 and
  handles a single connection at a time.

### Acceptance

- Every row of the request table returns the stated status.
- The prototype table above holds for the real daemon.
- One stalled request does not delay others and is reset after 5 s.
- With `RESOLVERD_ALLOW=127.0.0.1`, a DoH3 query from `127.1.0.1` gets REFUSED.
- With a silent upstream, the client gets a 200 carrying SERVFAIL, not a 502.
- A certificate that does not cover `doh3_adn` is rejected.
- Certificate rotation: new connections get the new certificate, open ones
  survive, and one copy of the chain is sent.
- `doh3_enabled=0`: exits without binding.

---

### Notes from the implementation

- An oversized header section is refused by nghttp3 itself, which resets the
  stream with `H3_EXCESSIVE_LOAD`.
- A connection over the cap is closed once its handshake is done; a close sent
  earlier does not reach the client.
- A response the client does not take within 10 s is reset.
- Tried by hand with libcurl (ngtcp2, nghttp3, BoringSSL; `curl_cffi` 0.17.1):
  POST, GET and 404 over HTTP/3.
- `::1` is exercised in CI only: the development container has no IPv6.

---

## Add 4: `dohpath`

### What it is

An SVCB record that advertises DoH must carry `dohpath` (key 7, RFC 9461 §5).
Add 5 needs it, and zones can then publish `_dns.<server name>` too. libdnswire
stops at key 6 (`SVCB_KEY_MAX`, `dns_wire.h:429`), so a correct record cannot be
expressed today.

### What to build

1. `SVCB_KEY_DOHPATH 7`, `SVCB_KEY_MAX 7`; name mapping in `svcb_keyname`
   (`dns_wire.c:630`) and the value case in `svcb_param_to_tlv`. The value is a
   UTF-8 URI template that must be relative (start with `/`) and contain a `dns`
   variable.
2. TLV tag `0x17`. Readers already skip unknown tags, so this is an additive,
   minor schema change under ADR-003.
3. Reject at write time a `_dns` record whose `alpn` has `h2` or `h3` but no
   `dohpath`.

### Guardrail (do NOT)

- **Do NOT** publish zone `_dns` records automatically. Ports and names are the
  operator's choice.

### Acceptance

`make check-svcb` gains cases for the round trip, key ordering, a template
without `dns`, an absolute URI, and `h3` without `dohpath`.

---

**Done.** `svcb_present_to_tlv_at(owner, …)` carries the write-time rule. No
tool in the repository writes zone SVCB records yet, so it applies to whatever
calls libdnswire. A value starting `//` is refused too (not a relative path),
and so is a presentation too long for the parser, which used to be cut off.

---

## Add 5: advertise through DDR

### What it is

resolverd answers `_dns.resolver.arpa SVCB` with one precomputed record for its
DoT listener (`dot_server_init`, `resolverd.c:5251`; answered at `:4248`). The
buffer holds exactly one record.

### What to build

1. Replace the single buffer with an array of up to three records, and set
   ANCOUNT to match:

       1 <DOT_SERVER_ADN>. alpn=dot port=<DOT_SERVER_PORT>
       2 <doh3_adn>.       alpn=h3  port=<doh3_port> dohpath=/dns-query{?dns}

2. Add the second only when `config:doh3_enabled` is `1` and `doh3_adn` is set.
   Read both at startup. It must work with DoT disabled.
3. HTTP/2 through `apid` (`doh_backend=resolverd`): if it uses the same port as
   `doh3d`, advertise one record with `alpn=h2,h3`. If the ports differ, or only
   HTTP/2 is available, use a separate `alpn=h2` record. The array then holds up to
   three. The host name is `config:doh3_adn` in every case.
4. DDR never carries a token. Clients that discover the service this way are
   identified by address.
5. With none enabled, behaviour is unchanged.

### Guardrail (do NOT)

- **Do NOT** list `h2` unless `doh_backend` is `resolverd` and `doh_tls_port` is
  set.
- **Do NOT** use `.` or `resolver.arpa` as the target (RFC 9462 §4).

### Limits to document for operators

- Automatic upgrade on a public address needs the resolver's **IP address** in
  the certificate (RFC 9462 §4.2). On private addresses, clients may accept
  DoH3 without that if it is on the same IP (§4.3).
- DDR reports configuration, not health. If `doh3d` is down, clients keep trying
  it until the record's 300 s TTL ends.
- Networks that block UDP 443 need `doh_backend=resolverd` for DoH to keep
  working. Without it, clients fall back to DoT or plain DNS.

### Acceptance

`make check-ddr` gains: every combination of DoT, HTTP/2 and HTTP/3, with shared
and separate ports, and none.

---

**Done** (`tests/ddr_probe.py`). Priorities are consecutive from 1 in the order
DoT, HTTP/3, HTTP/2. An answer larger than the client's UDP size is truncated.

---

## Test

- `tests/doh3_probe.py` (aioquic + dnspython) and `make check-doh3`, covering
  each acceptance line. Honour `CHECK_STRICT=1` (DoQ Fix 2).
- `make fuzz-doh3`: `:path` parsing and request assembly, as pure functions.
  nghttp3's own parsing is upstream's to fuzz.
- Extend the `doq` CI job: build the pinned nghttp3, verify its SHA-256, run both
  targets.
- Before calling it done, test once by hand with a client from another codebase,
  such as `curl --http3-only --doh-url` or a browser.

---

## Out of scope

- DoH3 in front of `dnsd`; a DoH3 upstream client in `resolverd`; Oblivious DoH.

## When done

- `CLAUDE-index.md`: file map row and a `doh3d` table.
- `CLAUDE.md`: architecture diagram, daemon section, config-ownership table.
- `README.md`: daemon table, configuration keys, build prerequisites, and the
  Add 5 limits.
