# doqd.c — make DoQ build, reachable, tested and RFC 9250-strict

Fix spec for `doqd` (RFC 9250). Anchors are against `main` @ `0460878`
(2026-11-16). Findings date from 2026-12-27 and are **not yet in
`SECURITY_AUDIT.md`**; assign `CSA-*` IDs there if you want them in the ledger.

| Fix | Problem | Severity | Evidence | Status |
|----:|---------|----------|----------|--------|
| 1 | `doqd` does not build on OpenSSL 3.5 / 3.6, the documented floor | High (feature unusable) | Reproduced on 3.5.7 | **Done** |
| 2 | No CI job builds or tests `doqd`; `check-doq` cannot compile out of tree | High (hid Fix 1) | Reproduced | **Done** |
| 3 | IPv4 only: IPv6 clients cannot reach DoQ | Medium | By reading | **Done** |
| 4 | CA chain grows on every certificate reload; live `SSL_CTX` mutated | Medium | Growth reproduced; race by reading | **Done** |
| 5 | One unfinished stream blocks every later stream on the connection | Medium | Reproduced | **Done** |
| 6 | Non-zero Message ID accepted; framing errors only reset the stream | Low | ID reproduced; reset by reading | **Done** |

Order: 1, 2, then 3–6 in any order. Fix 2 must land with or before 3–6 so that
each arrives with a test that runs.

**Not a gap:** the `_853._udp` TLSA record is published correctly
(`cert_publish_tlsa`, `dns_server.c:2955`), and the DoQ happy path works when
built against OpenSSL 4.0.0 (checked with kdig 3.3.4 and aioquic 1.10.0).

---

## Fix 1: restore the build (OpenSSL floor)

### What it is

`doq_peer_sockaddr` calls `SSL_get_peer_addr` (`doqd.c:417`), added by
`59d2ad2` (2026-11-15, CSA-AUTH-006). That function is first exported in
OpenSSL **4.0** (`util/libssl.num`: `SSL_get_peer_addr 475 4_0_0`). It is
absent from the 3.5.7 and 3.6.0 headers and libraries, where it appears only in
a design document. On 3.5.7:

    doqd.c:417: warning: implicit declaration of function 'SSL_get_peer_addr'
    undefined reference to `SSL_get_peer_addr'

`doqd-ossl-sanity` (`Makefile:153`) still accepts 3.5, so it passes and the
link then fails. The commit before `59d2ad2` that touched `doqd.c` (`f4c40ec`)
builds and answers on 3.5.7.

### Decision D1 — OpenSSL floor for doqd: 4.0 (decided 2026-12-27)

`doqd` requires OpenSSL >= 4.0. dnsd keeps judging the real client and the peer
lookup needs no change. The rest of the fleet keeps its 3.0+ floor.

4.0 is not an LTS release: upstream support ends 2027-05-14. The next LTS, 4.2,
is planned for April 2027 with support to April 2032. So 4.0 is the **minimum**,
not a version to stay on: move the CI pin and deployments to 4.2 when it ships.

Rejected: keeping 3.5 (LTS to April 2030) with an unknown client. It needs a
dnsd change so that an `AF_UNSPEC` PROXY v2 header stops falling back to
`127.0.0.1`, and all DoQ clients would share one RRL and cookie identity.

### What to build

1. `Makefile:153` `doqd-ossl-sanity`: raise the numeric floor from
   `810549248` (`0x30500000`) to `1073741824` (`0x40000000`) and correct both
   error messages. `Makefile:149`, `:249`, `:1135` and `:2152` carry the same
   claim in comments.
2. Correct "OpenSSL ≥ 3.5" in `doqd.c:17`, `README.md:67`, `:96`, `:183`,
   `CLAUDE.md:412` and `CLAUDE-index.md:228`.
3. **Fail closed when the peer is unknown.** `doqd.c:451` passes `NULL` if
   `doq_peer_sockaddr` fails, and `dns_relay_loopback` (`dns_wire.c:1479`) then
   sends no header, so dnsd sees `127.0.0.1` and applies loopback ACL entries.
   If `have_peer` is 0, close the connection with `DOQ_INTERNAL_ERROR` before
   accepting any stream.

### Guardrail (do NOT)

- **Do NOT** silence this by passing `NULL` as the peer on older OpenSSL. That
  reopens CSA-AUTH-006 for every DoQ client.
- **Do NOT** raise the floor in the base `ossl-sanity` target.
- **Do NOT** cap the version at 4.0.x: the check is a minimum, so 4.1 and 4.2
  must pass.
- **Do NOT** declare `SSL_get_peer_addr` by hand or reach into libssl internals.

### Acceptance

- `make doqd doqd_debug` succeeds on 4.0 with no new warnings.
- On 3.5.x, `make doqd` stops at `doqd-ossl-sanity` with a message naming 4.0,
  not at the linker.

---

## Fix 2: run DoQ in CI

### What it is

`.github/workflows/ci.yml` never mentions `doqd`, `check-doq` or `fuzz-doq`,
which is why Fix 1 went unnoticed. `check-doq` (`Makefile:3746`) also has
problems of its own:

- The `tests/test_doq` compile line (`Makefile:3748`) omits `-I$(OSSL_INC)`,
  `-L$(OSSL_LIB)` and the rpath, so it fails with `openssl/quic.h file not
  found` unless the newer OpenSSL is the system copy.
- A missing `kdig` or Valkey CLI prints `SKIP` and exits **0** (reproduced
  without `kdig`). CI would be green having tested nothing.
- `dig` is used for the TLSA assertion but never checked. Without it the target
  reports `FAIL _853._udp TLSA not published`, which is false.

### What to build

1. `Makefile:3748`: add `-I$(OSSL_INC) -L$(OSSL_LIB) -Wl,-rpath,$(OSSL_LIB)`,
   as `fuzz-doq` (`Makefile:2153`) already does.
2. Add the missing `dig` check. Add `CHECK_STRICT=1`: every `SKIP` in
   `check-doq` becomes a failure. Default behaviour is unchanged for local use.
3. New CI job `doq` (separate from `build-test`, whose OpenSSL is the distro's):
   - Valkey service as in `build-test`, plus `clang`, `libseccomp-dev`,
     `redis-tools`, `dnsutils`, `knot-dnsutils`, `python3-pip`.
   - Build OpenSSL 4.0.4 (latest 4.0 patch on 2026-12-27; this spec was tested
     on 4.0.0) from the release tarball, verify its SHA-256,
     and cache the install prefix on version + runner image. The build took
     about 3 minutes on 2 cores for 3.5.7.
   - `make check-doq CHECK_STRICT=1 OSSL_INC=<prefix>/include OSSL_LIB=<prefix>/lib`
   - `make fuzz-doq` with the same paths.
   - The new probe from the Test section.
4. `CLAUDE-client-identity.md:26` says DoQ client identity is not covered end
   to end. The probe closes that; update the line.

### Guardrail (do NOT)

- **Do NOT** make the job `continue-on-error` or conditional on the OpenSSL
  version found.
- **Do NOT** move `build-test` to the newer OpenSSL. It is what proves the
  other daemons still build on the 3.0+ floor.

### Acceptance

- Reverting Fix 1's change makes the `doq` job red.
  (Does not hold as written: the job runs on 4.0, where the pre-fix code
  also builds and relays correctly. What the job does catch is a build break
  or a lost client address.)
- With `kdig` removed from `PATH`, `make check-doq CHECK_STRICT=1` exits
  non-zero.

---

## Fix 3: listen on IPv6

### What it is

`doq_bind` (`doqd.c:462`) creates an `AF_INET` socket (`:463`) bound to
`INADDR_ANY` (`:472`). No other listener exists. The peer code (`:428`) and the
PROXY v2 header already handle IPv6, so only the socket is missing.

### What to build

1. `doq_bind(int family)`. For `AF_INET6`, set `IPV6_V6ONLY = 1` and bind
   `in6addr_any`, matching dnsd's IPv6 UDP listener (`dns_server.c:12978`).
2. `main` (`doqd.c:622`) binds both sockets **before** `apply_doqd_sandbox()`.
   IPv4 failure stays fatal. IPv6 failure logs a warning and continues, as in
   dnsd.
3. One `doq_listen_thread` per bound socket, sharing `g_doq_ctx` and the global
   connection cap. `main` joins both.
4. The "listening on" log line names the family.

### Guardrail (do NOT)

- **Do NOT** use one dual-stack socket (`V6ONLY = 0`). dnsd and resolverd use
  separate sockets, and IPv4 clients would show up as v4-mapped addresses.
- **Do NOT** bind after the sandbox: port 853 needs the privilege.

### Acceptance

- `kdig +quic @::1` and `kdig +quic @127.0.0.1` both answer.
- With IPv6 disabled in the kernel, `doqd` starts, warns once and serves IPv4.
- An ACL entry for `::1` matches a DoQ client on `::1`, and an entry for
  `127.0.0.1` does not.

**Not prototyped:** the machine used for this spec has IPv6 disabled.

---

## Fix 4: certificate reload

### What it is

`quic_ctx_load_cert` (`doqd.c:216`) calls `SSL_CTX_add_extra_chain_cert`
(`:233`) on the long-lived context. Nothing clears the previous chain, so each
reload appends another copy. Measured, with a certificate file holding one CA:

| Point | CA certificates sent |
|-------|---------------------:|
| Just after startup | 2 |
| After 3 rotations | 5 |
| Expected | 1 |

Startup already doubles it, because `main` and the keyspace watcher's catch-up
both call `tls_reload`. Every Valkey reconnect adds one more. The handshake
grows without bound, which costs round trips under QUIC's anti-amplification
limit.

Two related defects in the same function, by reading:

- It replaces the leaf before the key is parsed, so a bad key leaves the
  context half updated, although the caller logs "keeping the previous
  certificate".
- It mutates the context under `g_tls_mutex`, but new connections copy from
  that context inside libssl without taking that mutex.

### What to build

Stop mutating the context. Select the certificate per connection:

    typedef struct { X509 *leaf; EVP_PKEY *key; STACK_OF(X509) *chain; } doq_cert_t;
    static doq_cert_t g_cert;                    /* guarded by g_tls_mutex */

    doq_cert_cb(ssl):                            /* set once in quic_ctx_new_base */
        lock g_tls_mutex
        ok = g_cert.leaf &&
             SSL_use_cert_and_key(ssl, g_cert.leaf, g_cert.key, g_cert.chain, 1) == 1
        unlock
        return ok

    reload:
        parse leaf + chain + key into a local doq_cert_t        /* no lock */
        require X509_check_private_key(leaf, key) == 1
        on any failure: free the local copy, keep g_cert, return 0
        lock; swap g_cert with the local copy; unlock
        free the old one

1. Install the callback with `SSL_CTX_set_cert_cb` in `quic_ctx_new_base`, once.
2. `main`'s "no usable TLS material" check (`doqd.c:616`) must test for a loaded
   certificate, not only a non-NULL context.
3. Update the comments at `doqd.c:173` and `:205` and the matching paragraph in
   `CLAUDE.md` ("mutates the one long-lived QUIC `SSL_CTX` in place").

### Guardrail (do NOT)

- **Do NOT** just add `SSL_CTX_clear_extra_chain_certs` before the loop. It
  fixes the count, but frees certificates that a handshake on another thread
  may be copying.
- **Do NOT** swap the `g_doq_ctx` pointer. The listener holds its own reference
  and would keep the old certificate.

### Acceptance

- One CA certificate sent after startup and after 3 rotations.
- After `cert:current` is set to garbage, new connections still get the
  previous certificate.
- 25 consecutive connections during 200 rapid rotations all succeed, with no
  ASan report.

The prototype met all three on OpenSSL 4.0.0.

---

## Fix 5: streams must not block each other

### What it is

`doq_conn_thread` handles each stream to completion before accepting the next
(`doqd.c:448`–`451`), and `SSL_read_ex` (`:356`) blocks with no deadline.
Reproduced: with 5 bytes sent on stream 0 and no FIN, a complete query on the
next stream got no answer for 8 s, then an immediate one once stream 0
finished. A slow dnsd reply has the same effect. RFC 9250 §5.6 recommends
preparing responses in parallel and sending them out of order.

### What to build

1. One worker thread per stream, at most `DOQ_MAX_STREAMS_PER_CONN` (16) at a
   time. At the cap, the accept loop waits for a worker to finish.
2. A process-wide cap, `config:doq_max_streams` (default 2048), reloaded like
   `config:doq_max_conns`. Over it, reset the stream with
   `DOQ_EXCESSIVE_LOAD`. Without this, 1024 connections could hold 16,384
   threads, each with a 64 KB read buffer and a 64 KB stack response.
3. A read deadline per stream, `DOQ_STREAM_READ_MS` (5000), measured from
   accept and **not** restarted by each byte:

       SSL_set_blocking_mode(stream, 0)
       loop: SSL_read_ex
             on SSL_ERROR_WANT_READ: SSL_poll(R | ER, remaining time)
             remaining time <= 0: deadline
       SSL_set_blocking_mode(stream, 1)      /* before writing the response */

   At the deadline, reset that stream with `DOQ_REQUEST_CANCELLED` and leave
   the connection open.
4. `doq_conn_thread` waits for its in-flight workers before `SSL_free(conn)`
   and before the peer address leaves scope.
5. Check `malloc` and `pthread_create`. On failure, reset the stream with
   `DOQ_INTERNAL_ERROR` and release its slot.
6. Document the new key in `README.md` and `CLAUDE.md`.

### Guardrail (do NOT)

- **Do NOT** restart the deadline on each read. One byte every 4 s would hold a
  worker forever.
- **Do NOT** drop the per-connection cap in favour of the global one. A single
  client could then take every slot.
- **Do NOT** use `SSL_DOMAIN_FLAG_THREAD_ASSISTED`; see the note at
  `doqd.c:180`.

### Acceptance

- One stalled stream: a query on the next stream is answered in under 1 s
  (prototype: immediately).
- 20 stalled streams: the 21st is answered once the first deadline passes
  (prototype: 4.7 s), all 20 are reset, and the connection stays usable.

The global cap (step 2) and the failure paths (step 5) were not prototyped.

---

## Fix 6: protocol errors

### What it is

- RFC 9250 §4.2.1 requires Message ID 0 on DoQ, and §4.3.3 lists a non-zero ID
  as a protocol error. `doqd` forwards any ID: a query with ID 4660 was answered.
- §4.3 says a peer SHOULD close the **connection** with `DOQ_PROTOCOL_ERROR` on
  a protocol error. The branch at `doqd.c:375` only resets the stream. The
  unidirectional-stream case (`:336`) already closes the connection.

### What to build

1. After `doq_frame_next` succeeds (`doqd.c:372`), treat
   `msg[0] != 0 || msg[1] != 0` as a protocol error. Keep the check in a small
   pure function with cases in `tests/test_doq.c`.
2. Separate the failure causes at `doqd.c:357`–`373`:
   - bad framing, oversized message or non-zero ID → close the connection,
     using the same `SSL_shutdown_ex` call as `:336`;
   - client reset the stream, or the connection is already gone → drop this
     stream only;
   - read deadline (Fix 5) → reset this stream only.

### Guardrail (do NOT)

- **Do NOT** rewrite the ID to 0 and carry on.
- **Do NOT** parse beyond the ID. §4.3.3 also lists the edns-tcp-keepalive
  option, but detecting it means parsing EDNS, against doqd's "never parses the
  DNS payload" design. Record it as a known deviation.
- **Do NOT** close the connection because a client cancelled one query.

### Acceptance

- A query with a non-zero ID closes the connection with code `0x2`, including
  while other streams are in flight (prototype: 10 of 10, ASan clean).
- Resetting one stream leaves other queries on the connection unaffected.

---

## Notes from the implementation

- The response write has a 5 s deadline too, so a client that grants no flow
  control cannot hold a stream worker.
- `SSL_stream_reset` only queues the frame while the connection thread is
  blocked accepting; `doqd` calls `SSL_handle_events` after a reset.
- Fix 3: `::1` is exercised in CI; the development container has no IPv6, where
  the warn-once path was checked instead.

---

## Test

Add `tests/doq_probe.py` (aioquic + dnspython, pinned versions) and
`make check-doq-behaviour`, run by the `doq` CI job. Each case must fail on the
code before its fix.

| Case | Covers | Before | After |
|------|--------|--------|-------|
| Query over `::1` | 3 | connection fails | answered |
| CA count at startup and after 3 rotations | 4 | 2, then 5 | 1, then 1 |
| Garbage `cert:current` | 4 | — | previous certificate still served |
| Stalled stream, then a full query | 5 | no answer in 8 s | under 1 s |
| 20 stalled streams, then a full query | 5 | no answer | answered after the deadline |
| Message ID 4660 | 6 | answered | connection closed, code `0x2` |
| `update_unsigned_allow=127.0.0.1`, unsigned UPDATE over DoQ from `127.1.0.1` | 1, 2 | untested | REFUSED |

"After" values for Fixes 3 and 1/2 are expected, not yet observed. "Garbage
`cert:current`" is a regression guard.

aioquic note: `connect(..., wait_connected=False)` defers the first packet
until something is sent, so a probe that then waits for the handshake times out.

## When done

- `CLAUDE-index.md`: add this file to the file map. Until Fix 1 lands, the
  `doqd` "Done" row (`:224`) should say it does not build on the documented
  floor.
- `CLAUDE-roadmap.md`: add "move doqd's CI pin and deployments to OpenSSL 4.2
  LTS", trigger: its release (planned April 2027), deadline 2027-05-14.
- `CLAUDE-roadmap.md`: DoH3 has no spec and is not covered here. It should wait
  for Fixes 1 and 2, since it would share the OpenSSL floor and the CI job.
