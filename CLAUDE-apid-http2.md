# apid — HTTP/2 by default, HTTP/1.0 as an option

Feature spec for HTTP/2 (RFC 9113) in `apid`, for DoH and the management API.
Anchors are against `main` @ `0460878` (2026-11-16). **Status: specced; D1, D2
and D3 decided 2026-12-27. Adds 1–6 are implemented.**

| Add | Feature | Status |
|----:|---------|--------|
| 1 | Separate request handling from HTTP/1.0 I/O | **Done** |
| 2 | HTTP/2 front end (nghttp2) | **Done** |
| 3 | One protocol per port; `config:http1_port` | **Done** |
| 4 | Public DoH port; `config:doh_tls_port`, `config:doh_backend` | **Done**, token paths included |
| 5 | DoH request-handling fixes | **Done** |
| 6 | Move existing HTTP/1.x callers | **Done** |

Adds 1–3 and 6 land together: Add 3 breaks callers that Add 6 fixes.

---

## What happens today (measured)

- Every response is HTTP/1.0 with `Connection: close` (`apid.c:523`, `:556`).
- HTTPS negotiates no ALPN protocol. `tls_reload` calls
  `SSL_CTX_set_alpn_protos` (`apid.c:346`), which only affects clients. That is
  why it does no harm today: `h2` is listed first, and nothing implements it.
- An HTTP/2 client on the plain port has its connection closed with no reply.
- With `config:mtls_ca_pem` set, a client without a certificate cannot use HTTPS
  at all, DoH included (`SSL_VERIFY_FAIL_IF_NO_PEER_CERT`, `apid.c:328`).

---

## Decisions (2026-12-27)

### Ports

Each port speaks one protocol, so nothing has to guess from the first bytes.

| Key | Default | Protocol | Serves | Client certificate |
|-----|---------|----------|--------|--------------------|
| `config:https_port` | `8443` | HTTP/2 over TLS | everything, management with a verified certificate | required if a CA is set |
| `config:http_port` | `8053` | HTTP/2 cleartext, prior knowledge | DoH, health, metrics, DDNS | — |
| `config:http1_port` **(new)** | `0` (off) | HTTP/1.0 cleartext | same as `http_port` | — |
| `config:doh_tls_port` **(new)** | `0` (off) | HTTP/2 over TLS | `/dns-query`, `/health` only | never requested |

### D1 — HTTP/2 by default, HTTP/1.0 on its own port

HTTP/1.0 is served only on `config:http1_port`, and only in cleartext. HTTPS is
HTTP/2 only.

**Compatibility.** If `http1_port` equals `http_port`, that port serves HTTP/1.0
only and the cleartext HTTP/2 listener is not opened. So

    SET config:http1_port 8053

followed by a restart restores today's behaviour on 8053. Without it, these stop
working:

- DDNS updates from routers and scripts (`/update?hostname=…&key=…`);
- Prometheus scrapes of `/metrics` and HTTP health probes of `/health`;
- the project's own dashboard, which reads `/metrics` on 8053 by default
  (`DNS_METRICS_PORT`, `dashboard/app.py:47`). Add 6 fixes that one.

Management over HTTP/1.0 is no longer possible: it needs HTTPS.

### D2 — public DoH on its own TLS port

With a CA configured, the management port refuses clients without a certificate
during the handshake. Public DoH therefore gets `config:doh_tls_port`, and the
management port keeps that protection.

Rejected: making the certificate optional on the existing port, because everyone
could then reach the management HTTP parser. Asking for it later, only on
management paths, is not possible: HTTP/2 prohibits TLS 1.3 post-handshake
authentication (RFC 9113 §9.2.3).

### D3 — the public DoH port can answer from `resolverd`

`config:doh_backend` is `dnsd` (default) or `resolverd`, and applies to
`doh_tls_port` only. The other three ports always use `dnsd`.

With `resolverd`, phones and laptops get recursive DoH over HTTP/2, which most
DoH clients expect, and the token URLs of `CLAUDE-policy.md` work for ordinary
browsing. `doh3d` offers the same service over HTTP/3.

---

## Add 1: split handling from I/O

### What to build

`handle_api` (`apid.c:665`) reads the socket, parses HTTP/1.0 and writes the
reply through 66 `api_send(fd, ssl, …)` calls. Change it to:

    typedef struct {
        const char *method, *path, *qs, *ctype;
        const uint8_t *body;  int blen;
        int is_mgmt;  struct sockaddr_storage peer;
    } api_req_t;

    typedef struct { int code; const char *ctype; uint8_t *body; int blen; } api_resp_t;

    void api_handle(const api_req_t *rq, api_resp_t *rs);

1. `api_send` becomes a function that fills `api_resp_t`.
2. HTTP/1.0 parsing and writing move to `http1_serve(fd, ssl, is_mgmt)`, a
   caller of `api_handle`.
3. DoH is separated out: `doh_extract(rq, out, cap)` returns the message or an
   HTTP status, so each front end can choose how to relay it.
4. The path buffer grows to hold a full GET query (Add 5).

### Guardrail (do NOT)

- **Do NOT** change any endpoint's behaviour, status or authorisation here. Land
  it as a separate commit with the existing checks passing unmodified.
- **Do NOT** copy the authorisation tests into the front ends. They stay in
  `api_handle`, once.

### Acceptance

`check-apid-auth`, `check-apid-concurrency`, `check-client-identity`,
`check-enum-provision` and `check-classless-atomic` pass unchanged.

---

## Add 2: HTTP/2 front end

### What to build

1. **Library: nghttp2**, MIT-licensed, found through `pkg-config`, floor 1.59.0
   (Ubuntu 24.04). It becomes a required dependency of `apid` only. Add
   `apid-deps-sanity` with a clear message, and `libnghttp2-dev` to CI.
2. `http2_serve(fd, ssl, is_mgmt)` on the existing per-connection thread, as a
   non-blocking loop:

       poll({fd, relay eventfd}, next deadline)
       read -> nghttp2_session_mem_recv2
       finished relay jobs -> nghttp2_submit_response2
       nghttp2_session_mem_send2 -> write

3. **DoH requests go to the relay pool** (`relay_pool`, `CLAUDE-DoH3.md` Add 2)
   so that one slow query does not hold up the connection. If this lands first,
   build `relay_pool` here. The backend is `dnsd`, except as in Add 4.
4. **Management requests run inline.** They are short Valkey operations.
5. The peer address is read once with `getpeername`. If that fails, close the
   connection; never relay with `NULL`.

### Limits

| Resource | Limit | On breach |
|----------|-------|-----------|
| Connections | `config:apid_max_conns` (128) | closed, as today |
| Concurrent streams | 100, advertised in SETTINGS | refused by nghttp2 |
| Header list | 96 KB on DoH, enough for a maximum-size GET | 431 or stream reset |
| Body | 65,535 bytes for DoH, `HTTP_BUF` for management | 413 |
| Time to receive a request | 10 s, not restarted by new data | stream reset |
| Idle connection | 30 s | GOAWAY, close |
| Stream resets | `nghttp2_option_set_stream_reset_rate_limit` | GOAWAY |

HTTP/2 connections stay open, so each now holds a thread and one of 128 slots
for longer. Document raising `apid_max_conns` for public DoH.

### Guardrail (do NOT)

- **Do NOT** touch the nghttp2 session or `SSL` object from a relay worker.
- **Do NOT** implement `Upgrade: h2c`; RFC 9113 §3.1 deprecates it.
- **Do NOT** enable server push.
- **Do NOT** let one stream's failure close the connection, except for errors
  nghttp2 reports as connection errors.

### Acceptance

- `curl --http2` works for DoH GET and POST and for every management endpoint
  with a client certificate.
- With a 2 s backend delay on one query, another query on the same connection is
  answered immediately.
- A rapid-reset client is disconnected, and `/health` stays responsive.
- `h2spec` runs in CI with no failures, or with each exception listed.

---

## Add 3: one protocol per port

### What to build

1. **Read the ports** in `load_config` (`apid.c:1474`), next to `http_port` and
   `https_port`. Parse strictly: `0` or 1–65535, no trailing characters. `atoi`
   would turn a typo into 0 and silently disable the port.
2. **Reject conflicts at startup**, naming both keys: any two of the four ports
   equal, except `http1_port == http_port` (D1).
3. **Bind** in `main` (`apid.c:1532`) before `apply_apid_sandbox()`, since ports
   below 1024 need root. A configured `http1_port` or `doh_tls_port` that cannot
   be bound is fatal: a silently missing public port is worse than a failed
   start. Existing behaviour for the other two is unchanged.
4. **ALPN.** Replace `SSL_CTX_set_alpn_protos` (`apid.c:346`) with
   `SSL_CTX_set_alpn_select_cb` on both TLS contexts. Select `h2`. If the client
   offers ALPN without `h2`, send `no_application_protocol`; if it offers none,
   close after the handshake.
5. **TLS 1.2.** Allow only ephemeral AEAD cipher suites, and disable
   renegotiation and compression (RFC 9113 §9.2). The list must include
   `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256` with P-256. TLS 1.3 needs nothing
   extra.
6. **`http_port`:** if the first bytes are not the HTTP/2 preface, send a fixed
   `HTTP/1.0 505` whose body names `config:http1_port`, then close. Do not parse
   the request.
7. **Metrics fallback.** `handle_metrics` guesses dnsd's port as
   `http_port + 1` (`apid.c:580`), which breaks if `http_port` is moved to free
   8053. dnsd's default is a fixed 8054 (`dns_server.c:2285`); use that.
8. Log each port with its protocol at startup, including the ones that are off.

Port changes need a restart: the process has dropped the privileges to bind by
the time a live change could arrive. `POST /config` replies "dnsd applies it
live" (`apid.c:996`); for these four keys say "restart apid" instead.

### Guardrail (do NOT)

- **Do NOT** offer HTTP/1.0 on a TLS port.
- **Do NOT** set `is_mgmt` on `http1_port`, `http_port` or `doh_tls_port`.
- **Do NOT** enable `http1_port` automatically when an HTTP/1.x client appears.

### Acceptance

| Configuration | Expected |
|---------------|----------|
| Defaults | 8443 and 8053 speak HTTP/2 only; HTTP/1.0 on 8053 gets 505 |
| `http1_port=8055` | HTTP/1.0 on 8055, cleartext HTTP/2 still on 8053 |
| `http1_port=8053` | HTTP/1.0 on 8053; existing DDNS and metrics clients work unmodified |
| `doh_tls_port=443` | HTTP/2 DoH on 443, no certificate requested |
| `http1_port=8443`, or `doh_tls_port=8443` | refuses to start, names both keys |
| `http1_port=80x` or `70000` | refuses to start |

Test with `curl` (`--http2`, `--http1.0`, `--http2-prior-knowledge`) and
`openssl s_client` with and without `-alpn`.

---

## Add 4: public DoH port

### What to build

1. A second `SSL_CTX` built by `tls_ctx_from_pem` with `verify_client = 0`,
   reloaded together with the first.
2. A listener on `config:doh_tls_port`, bound as in Add 3, with `is_mgmt = 0`.
3. A per-listener flag that returns 404 for everything except `/dns-query` and
   `/health`.
4. Count its connections separately, so public DoH cannot use up the slots an
   operator needs for management: `config:doh_max_conns`, default 1024.
5. The certificate is the same `cert:current`. Its names must cover the host
   name DoH clients use.
6. **Backend.** `config:doh_backend` selects the relay target:

   | | `dnsd` | `resolverd` |
   |---|---|---|
   | Port | `config:dns_port` | `config:doh_resolver_port`, default `5354` |
   | Relay timeout | 3 s | 8 s (`dns_relay_loopback_to`, `CLAUDE-DoH3.md` Add 2) |
   | Largest message | 65,535 bytes | 8,192 bytes, resolverd's `DNS_BUF`; 413 beyond |

   Any other value stops startup. A change needs a restart, like the ports.
7. **Same service as `doh3d`.** With `resolverd`, `doh_tls_port` and `doh3_port`
   may share a host name and number, such as 443. If host name matches
   `config:doh3_adn` and `doh3_enabled` is `1`, add
   `alt-svc: h3=":<doh3_port>"; ma=3600` to DoH responses on this port. With
   `dnsd`, they must differ, and no `alt-svc` is sent (`CLAUDE-DoH3.md` D4).
8. **Tokens.** While policy is enabled, also accept `/dns-query/<token>`
   (`CLAUDE-policy.md` Add 6). Otherwise that path is a 404.

**Prerequisite for `resolverd`:** `CLAUDE-DoH3.md` Add 1. Without it resolverd
does not answer relayed queries at all, so a wrong deployment order fails safely.
**For clients on public addresses:** `CLAUDE-policy.md` Add 4, step 1.

### Guardrail (do NOT)

- **Do NOT** relay to resolverd without the client address. It would treat
  everyone as local and become an open resolver.
- **Do NOT** fall back from one backend to the other. They give different answers.
- **Do NOT** tell operators to open `RESOLVERD_ALLOW` to the internet for roaming
  clients. Use tokens.

### Acceptance

- With a CA configured, DoH works on the new port without a certificate, and the
  management port still refuses the handshake.
- `/list`, `/zone`, `/config` and `/update` return 404 on the new port, even when
  the client presents a valid certificate.
- `doh_backend=resolverd`: an external name resolves, and a client outside
  `RESOLVERD_ALLOW` with no token gets REFUSED.
- `doh_backend=dnsd`, forwarding off: an external name is REFUSED, as today.
- With a silent upstream, the client gets 200 with SERVFAIL, not 502.
- `/health` answers while resolverd is down, and DoH queries get 502.
- `alt-svc` appears only in the case described in step 7.

---

## Add 5: DoH request handling

Applies to both protocols:

| Today | Change |
|-------|--------|
| GET URL silently cut at 511 characters (`apid.c:671`) | Accept a full-size query; 414 beyond that |
| `dns` value cut at 4,095 characters (`apid.c:695`) | Same |
| Any method but POST treated as GET; `DELETE` returns an answer | 405 |
| POST content type not checked | 415 unless `application/dns-message` |
| No cache lifetime stated | `cache-control: max-age=0` (RFC 8484 §5.1) |
| Relay failure returns 400 (`apid.c:550`) | 502 |

A 603-character GET was still answered, from a truncated message, so the first
row goes unnoticed in practice.

---

## Add 6: existing callers

1. **Dashboard:** change `DNS_METRICS_PORT` (`dashboard/app.py:47`, `:2300`)
   from 8053 to 8054, dnsd's own metrics port. It no longer depends on `apid`.
   That port listens on localhost only, so a dashboard on another host must keep
   using `apid` with `http1_port` set.
2. **Makefile checks:** those that use the plain port (`check-apid-concurrency`,
   `check-apid-auth`) and `tests/client_probe.py` set `config:http1_port`
   and restore it afterwards. HTTPS checks using `curl` negotiate
   HTTP/2 without changes.
3. **Release note**, marked breaking: the new default, who is affected (D1 list)
   and the fix, `SET config:http1_port 8053` and restart `apid`.

`apid`'s own fetch of dnsd's `/metrics` (`apid.c:596`) is an HTTP/1.0 client
request and does not change.

---

## Test

- `tests/h2_probe.py` (python3-h2) and `make check-apid-http2`, covering each
  acceptance line. Honour `CHECK_STRICT=1`.
- Run the authorisation matrix from `check-apid-auth` on **all four** ports.
- `make fuzz-apid-h2`: request assembly and `doh_extract`. nghttp2 is fuzzed
  upstream.

## Notes from the implementation

- nghttp2 1.59.0 has no `*2` functions, so `apid_h2.c` uses
  `nghttp2_session_mem_recv`/`_send` and `nghttp2_submit_response`.
- `h2spec` 2.6.0: 143 pass, 1 skipped, 2 listed exceptions (nghttp2 1.62+: 136 pass, 7 more listed, all for frames on closed or priority-only streams that it ignores)
  (`tests/h2_probe.py`): an invalid preface on the cleartext port gets the `505`
  of Add 3 step 6 rather than GOAWAY, and HEADERS for an already-passed stream
  id are treated as nghttp2 treats them.
- Added limits: 30 s to answer a request and to make progress writing; 1 MiB of
  request data per connection; 100 relays in flight per connection (503).
- A query above 65,479 octets cannot be relayed (502): the relay's UDP leg
  carries the PROXY header in the same datagram.

## Out of scope

- HTTP/1.1 (keep-alive, chunked bodies).
- IPv6: `apid` listens on IPv4 only (`listen_on`, `apid.c:1322`). Worth a
  separate fix, since `dnsd` and `resolverd` both serve IPv6.

## When done

- `CLAUDE-index.md`, `CLAUDE.md` (apid section), `README.md` (the port table
  above, keys, build prerequisites), and the port list in `CLAUDE-ENUM.md:225`.
- README's `alpn=h2,h3` example becomes accurate for `h2`.
