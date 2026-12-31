# TLS to Valkey

Spec for encrypting the connections to Valkey and Sentinel, so that a VPN between the hosts
is no longer required. Anchors are against `main` @ `d682307` plus the five patches of
2026-12-31, up to "KSK in an HSM". **Status: T1–T6 accepted
2026-12-31.**

| Item | Feature | Component | Status |
|-----:|---------|-----------|--------|
| Add 1 | TLS in the shared client | libdnswire, dnsd | **Done** 2026-12-31 (`make check-valkey-tls`, `check-sentinel-tls`) |
| Add 2 | TLS in the Python client and the tools | dashboard, tools | **Done** 2026-12-31 (the same) |
| Add 3 | Warning before a certificate expires | dnsd, tools | Specced |
| Add 4 | Setup, switch-over, renewal | `README.md`, `RUNBOOK.md` | Specced |

---

## Read this first

**It protects** what passes between hosts: the Valkey password, registry contacts, zone
data, and the commands themselves. Today anyone on the path can read them, and can take the
password and write any record.

**It does not protect** against someone who has the password, or a host with Valkey on it.
Keep the firewall and the password. Private keys are already sealed (`dns-secret enable`),
and stay so.

**New risk:** an expired certificate stops every new connection at once, on every daemon.
Queries for zones go on only as far as they do when Valkey is down (`RUNBOOK.md` 1). Hence
Add 3.

A single host that talks to `127.0.0.1` gains nothing. TLS is off unless it is set.

---

## Decisions

All accepted 2026-12-31.

### T1 — clients prove themselves with the password, not with a certificate

`tls-auth-clients no` in Valkey. A daemon then needs one public file, the CA
certificate. With client certificates every host has a private key to protect and to renew,
and a daemon in a chroot could not read the new one without a restart. The password is sent
only after the server's certificate has been checked.

Rejected for now: client certificates as well (`tls-auth-clients yes`, Valkey's default). A stolen
password alone is then useless. Can be added later without changing the rest.

### T2 — a CA of its own, for Valkey only

a small private CA, or one of an existing private PKI, that signs only the
Valkey and Sentinel certificates. It must not be a public CA or one shared with other
services: **Valkey servers and `valkey-cli` check who signed a certificate, not the name in
it** (measured, below). Everyone with a certificate from that CA can pose as a Valkey to a
replica.

`certd` is not used: it needs Valkey to work, so it could not repair an expired certificate.

### T3 — one setting, and never back to plaintext

`DNS_VALKEY_TLS_CA=/path/ca.crt` turns TLS on for all connections of that
program, to Valkey and to Sentinel. Not set or empty: as today. If it is set and the file is
missing or holds no certificate, the program does not start. If TLS fails, the connection
fails; there is no attempt without it.

It is an environment variable, not a `config:` key: it is needed before Valkey can be read.

### T4 — TLS 1.3 only

both ends are ours, and OpenSSL 3.0, the oldest supported, has it. No settings
for versions or ciphers.

### T5 — names are checked, against the address that is used

the certificate must hold what the program connects to: the host in
`DNS_VALKEY_HOST`, or the IP address that Sentinel names. So each certificate lists its
host's IP address. There is no switch to turn the check off.

### T6 — other sites (`dns-secret copy`, `sync-policy.sh`)

the peer is reached the same way as the own Valkey, with the same CA file.
`DNS_VALKEY_PEER_TLS_CA` names another file, or `none` for a peer without TLS, for example
through an SSH tunnel. The CA file may hold several CA certificates.

---

## Evidence (2026-12-31, Valkey 7.2.14, OpenSSL 3.0.13 and 4.0)

One machine, loopback, P-256 certificates.

| What | Result |
|------|--------|
| A `GET` | 40 µs without TLS, 45 µs with it |
| Connect and one `PING` | 70 µs without TLS, 2 ms with it |
| Socket readable after the handshake, with nothing asked | Yes: session tickets. Gone after the first reply |
| Three replies in one TLS record, 7 bytes read | `poll()` says nothing is there; OpenSSL still holds the rest |
| Nothing to read, `SO_RCVTIMEO` of 1 s | `SSL_read` returns −1 (`SSL_ERROR_WANT_READ`) after 1 s |
| New certificate through `CONFIG SET` | New connections see it, old ones stay up |
| `tls-port`, `tls-replication` and `port 0` through `CONFIG SET` | Work without a restart |
| `tls-replication` on Sentinel through `SENTINEL CONFIG SET` | Refused: Sentinel needs a restart |
| Replication moved to TLS while Sentinels without TLS run | **They undo it** (`+fix-slave-config`), and the replicas lose the primary. In both runs that waited 30 s |
| The same with the Sentinels stopped first | Works; a failover afterwards too |
| Primary with a certificate for another address | A replica connects, and so does `valkey-cli --tls --cacert`. OpenSSL with a name check refuses |
| `valkey-cli --tls --rdb` | Works |
| Server certificate expired | `valkey-cli` is refused too. With `--insecure` it can still load a new one |
| A second password (`ACL SETUSER default >NEW`) | Both work until the old one is taken away |
| Python 3.13, certificates made with the shortest `openssl` commands | Refused: the CA lacks `keyUsage`. The commands in Add 4 are accepted |

Not tried: Valkey 8 and 9, real network distances, a proxy or container network between.

---

## Add 1: TLS in the shared client

All C daemons and tools connect in `dns_wire.c`. `simple_dns.c` has a client of its own and
gets no TLS, as with Sentinel.

**Where**

| Place | Today | Change |
|-------|-------|--------|
| `vkc_conn_t`, `dns_wire.h:684` | `int fd` | add `SSL *ssl`, NULL without TLS, and `SSL_CTX *peer_ctx`, set only by `dns-secret copy` (T6) |
| `vkc_open`, `dns_wire.c:2902` | connects | then the handshake, within the same `ms` |
| `vkc_fill`, `:2352` | `recv` | `SSL_read` if `c->ssl` |
| `vkc_send`, `:2470` | `send` | `SSL_write` if `c->ssl` |
| `vkc_drop`, `:3166` | `close` | `SSL_free` first |
| `vkc_wait_event`, `:3019` | `poll` | first ask `SSL_pending` |

`vkc_open` serves both Valkey and Sentinel, so both get it there.

```c
static int vkc_tls(vkc_conn_t *c, const char *host, int ms) {
    if (!ctx_for(c))                       /* TLS is off */
        return 0;
    /* SO_RCVTIMEO is 4 s by now: use ms for the handshake, 4 s again after it */
    c->ssl = SSL_new(ctx);
    if (host is an address) X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(c->ssl), host);
    else { SSL_set1_host(c->ssl, host); SSL_set_tlsext_host_name(c->ssl, host); }
    SSL_set_fd(c->ssl, c->fd);
    if (SSL_connect(c->ssl) != 1) { say why; vkc_drop(c); return -1; }
    return 0;
}
```

**The context** is loaded once, `pthread_once` as in `vkc_sentinel_on` (`:2892`):
`SSL_VERIFY_PEER`, TLS 1.3 as minimum, the file from `DNS_VALKEY_TLS_CA` and no system CAs.
Every daemon reads its sandbox settings from Valkey before it enters the sandbox, so the
file is read before the chroot. Make that certain: each `main` calls a new `vkc_tls_init()`
first, which also gives the clear error and the refusal to start (T3).

**Every other `close()` of such a connection must become `vkc_drop()`**, or it leaks an
`SSL`:

- `dns_wire.c:3134`, `:3256`, `:3314`
- `dns_server.c:4431`, `:4499`, `:15942`

`shutdown()` on the descriptor from another thread (`dns_server.c:4384`) stays as it is.

**`SIGPIPE`.** `SSL_write` has no `MSG_NOSIGNAL`. The daemons ignore the signal already. Add
that to `main` of `tools/dns_secret.c`, `tools/ksk_signer.c` and `tools/policy_test.c`.

**The liveness check** (`vkc_ensure_to`, `:3150`) treats a readable socket as dead. That
stays right: each connect already reads two replies, which takes the tickets in. The test
counts connections, to notice if that changes.

**Log.** Today a failed connect says nothing about the reason. For TLS, say which: signed by
another CA, another name (and the name that was wanted), expired, or no TLS at the other end.
Once per reason and server until a connection succeeds. Never log the password or the traffic.

**`dns-secret copy`** (`tools/dns_secret.c:1146`): the peer's CA per T6. It refuses to send
keys that are not sealed over plaintext; with TLS to the peer it may send them.

**Do NOT**

- fall back to plaintext, or offer a switch that skips the certificate or name check;
- send `AUTH` before the handshake has succeeded;
- call `SSL_shutdown` or `SSL_free` from another thread than the one using the connection;
- load the system's CA certificates;
- give `simple_dns.c` TLS.

**Accept when**

- all daemons and C tools work against a Valkey with `port 0`, and with three Sentinels
  over TLS, through a failover;
- a certificate of another CA, for another address, or expired is refused, and no `AUTH`
  has been sent;
- with the variable set and a Valkey without TLS, nothing connects;
- each daemon reconnects from inside its sandbox (chroot and seccomp) after Valkey restarts;
- 100 commands use one connection;
- a watcher gets every change when several arrive in one record;
- reconnecting 1000 times leaks nothing (ASan);
- without the variable, `check-sentinel` and `check-valkey-reconnect` pass as before.

**As implemented:**

- `vkc_tls_init()` is called in `sec_startup()` (`secret_vk.c`), which every daemon passes
  before its first connection.
- A connection with `direct` set uses `peer_ctx`, NULL for no TLS; all others use the common
  context.
- A Valkey port without TLS does not answer a handshake: it waits for the end of a line. The
  log then says "no answer in time; does that port use TLS?".
- Found on the way: CSA-DATA-002, a setting could go back to its default after an outage. Not
  caused by TLS; a patch of its own.

## Add 2: the Python client and the tools

Four places open a socket: `dashboard/valkey_client.py:25`, `dashboard/valkey_sentinel.py:75`,
`tools/policy-bind:46`, `tools/dns-backup:72`.

- New `dashboard/valkey_tls.py`: `connect((host, port), timeout)` returns a plain or TLS
  socket according to `DNS_VALKEY_TLS_CA`. Standard library only: `ssl.create_default_context
  (cafile=…)`, TLS 1.3 as minimum. All four use it.
- `tools/policy-bind` may run alone on a DHCP or VPN host. It imports the module only if the
  variable is set, as it does with `valkey_sentinel.py`.
- `dns-backup` runs `valkey-cli --rdb` (`:434`): add `--tls --cacert FILE`. `valkey-cli` does
  not check the name (T2). So check it first with a connection of our own to the same address.
  The temporary server of `restore` and `check` (`:177`) is local and stays without TLS.
- `migrate-multizone.sh`: the same two options for `valkey-cli`.
- `sync-policy.sh` (`:109`): `on_peer` sets `DNS_VALKEY_TLS_CA` per T6.
- `asnfeedd`, `vk-primary` and the dashboard get it through the shared modules. The dashboard
  passes the variable on to the tools it runs (`app.py:575`).

**Do NOT** use `ssl._create_unverified_context` or `check_hostname = False`, not even in tests.

**Accept when** each of them works against `port 0`, and each refuses the wrong CA and the
wrong name.

**As implemented:** `migrate-multizone.sh` uses `valkey-cli` alone, so nothing checks the name
there. `asnfeedd` and the dashboard, too, do not start with a wrong file.

## Add 3: warning before a certificate expires

A program sees a certificate only when it connects. After a renewal, old connections still
show the old one, and nobody sees a replica's certificate until the failover that needs it.

- **`dnsd`**: once an hour `store_watch_thread` (`dns_server.c:4373`) opens a new connection
  to the primary and notes the expiry. Metric `dns_valkey_cert_expires_seconds`. Below 14
  days a warning in the log, once a day. Absent without TLS.
- **`tools/vk-primary --certs`**: connects to every Sentinel, and to the primary and every
  replica that Sentinel lists (without Sentinel: to the one server). Prints address, name,
  days left, and `PROBLEM` below 14 days or if the check fails. Exit status 1 on any problem.
  For a timer: `tools/systemd/valkey-certs.service` and `.timer`, daily.
- The dashboard shows the days left of the primary's next to the durability check.

**Accept when** a certificate with 10 days left on a *replica* is reported, and the warning
goes away after a renewal without restarting anything.

## Add 4: setup, switch-over, renewal

### `README.md`: certificates

One CA, one certificate per host. Tried with Valkey 7.2, OpenSSL and Python 3.13:

```
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 \
  -keyout ca.key -out ca.crt -subj "/CN=simple-dns valkey CA" \
  -addext keyUsage=critical,keyCertSign,cRLSign

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 397 \
  -CA ca.crt -CAkey ca.key -keyout valkey.key -out valkey.crt -subj /CN=10.0.0.1 \
  -addext subjectAltName=IP:10.0.0.1,IP:127.0.0.1 \
  -addext basicConstraints=critical,CA:FALSE -addext keyUsage=critical,digitalSignature \
  -addext extendedKeyUsage=serverAuth,clientAuth
```

`ca.key` stays off the Valkey hosts. `127.0.0.1` is for programs on the same host.
The `-CA` option of `openssl req` needs OpenSSL 3.0.

### `RUNBOOK.md`, new section: switch to TLS

The order matters. While the Sentinels are stopped there is no failover: a few minutes.

1. Upgrade every daemon and tool. Put the certificates on the Valkey hosts.
2. On each Valkey, live and in `valkey.conf`: the certificate, key and CA files,
   `tls-auth-clients no`, `tls-port 6380`. Plain connections go on.
3. **Stop all Sentinels.**
4. On each server `tls-replication yes`. Then `REPLICAOF <primary> 6380` on one replica, wait
   for `master_link_status:up`, and only then on the other: with `min-replicas-to-write 1`
   the primary refuses every change while both are away.
5. Start the Sentinels with new files: `port 0`, `tls-port 26379`, `tls-replication yes`, the
   certificate files, `tls-auth-clients no`, `sentinel monitor dns <primary> 6380 2`, and the
   settings they had before. `SENTINEL CKQUORUM dns` says OK.
6. Add a new password, over TLS: `ACL SETUSER default >NEW` on each server and Sentinel that
   has one. The old one has crossed the network in clear, and works until step 8.
   Then give every daemon and tool `DNS_VALKEY_TLS_CA` and the new password (and port 6380
   without Sentinel), one after another. Until its restart, a daemon keeps its last primary.
7. `CLIENT LIST` on the plain port shows nobody. Then `port 0`, live and in the file.
8. Take the old password away: `ACL SETUSER default <OLD`. In the files, `requirepass`,
   `masterauth` and `sentinel auth-pass` get the new one; the last two also live.

Without Sentinel: steps 1, 2, 6, 7, 8.

**Back:** undo in reverse order, Sentinels stopped again before the replication changes.

### `RUNBOOK.md`: renewal

- New certificate, same CA: replace the files, then on that Valkey `CONFIG SET tls-cert-file
  … tls-key-file …` in one command. Valkey 9.1 can do it by itself
  (`tls-auto-reload-interval`). Restart the Sentinel. No daemon is touched.
- New CA: put old and new certificate into one CA file, give it to every server, Sentinel,
  daemon and tool, and restart those that read it only at start. Then change the server
  certificates. Then take the old CA out.
- Everything has expired: the same, but `valkey-cli` needs `--insecure`. Run it on the Valkey
  host itself, to `127.0.0.1`: it checks nothing and sends the password. The daemons connect
  again by themselves.

### Also

`README.md:420` and `:1163`, `CLAUDE-ha-dr.md:111` and `:588`: the VPN becomes one of two ways.

**Accept when** the drill (`check-dr`) runs the switch-over and the renewal from the text of
the runbook, with a `dnsd` answering queries and taking changes throughout, except during a
Sentinel stop.

---

## Tests

`make check-valkey-tls` (`tests/test_valkey_tls.py`), in CI. It makes its own certificates,
starts its own servers as `tests/test_sentinel.py` does, and covers the acceptance lists
above. Run `check-sentinel` a second time over TLS rather than copying its cases. If the
Valkey on the machine has no TLS, it says so and is skipped, except with `CHECK_STRICT=1`.

## Order

1 → 2 → 3 → 4. Add 1 alone is of no use on a host that also runs the dashboard or a backup,
so release 1 and 2 together, and do not switch over before 3.

Behind the security-sensitive change gate.

## Not part of this

- Client certificates (T1), and Valkey 9's login by certificate.
- ACL users for each daemon: `requirepass` stays the one password.
- A Unix socket for a Valkey on the same host.
- TLS for `simple_dns.c`.

## Sources

Valkey: [TLS](https://valkey.io/topics/tls/), [Sentinel](https://valkey.io/topics/sentinel),
[Valkey 9.1](https://valkey.io/blog/valkey-9-1-delivers-improvements-in-security-performance-and-more/).
The table under "Evidence" was measured.
