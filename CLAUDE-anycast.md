# Listen addresses and anycast

Implementation spec. Anchors are against `main` @ `5ab1194` (2026-12-30). **Status: built
2026-12-31** (the internet announcement of Add 7 waits for address space, D11). D1–D5, D7,
D8 and D11 decided by the owner 2026-12-31; D6, D9 and D10 are proposals. The sections below
describe the state before the work; the line numbers are of `5ab1194`.

| Item | Feature | Component | Status |
|-----:|---------|-----------|--------|
| Add 1 | One helper that parses and binds listen addresses | new `svc_listen.{c,h}` | Built |
| Add 2 | `dnsd`: address list, all listeners on IPv6 | dnsd | Built |
| Add 3 | `resolverd`, `doqd`, `doh3d`: address list | resolverd, doqd, doh3d, quic_srv | Built |
| Add 4 | `apid`: management and public DoH on separate addresses, IPv6 | apid, doh3d | Built |
| Add 5 | `eppd`, `mdnsd`, `certd`: address list, IPv6 | eppd, mdnsd, certd | Built |
| Add 6 | `tools/anycastd`: check, announce, withdraw, drain | tools | Built |
| Add 7 | BIRD template with BFD and the last-resort route | tools | Built |
| Add 8 | Runbook, and `make check-anycast` | `RUNBOOK.md`, Makefile, CI | Built |

Order: 1, 2, 3, 4, 5, then 6, 7, 8. Adds 1–5 are useful without anycast, and anycast does not
work without Add 2. Release them first. Everything here can be built and used on the own network
now; **only the internet announcement waits** for address space (D11).

---

## What happens today

Measured on `5ab1194`: `dnsd` in a network namespace, `192.0.2.53/32` on `lo`, a client behind
a router. BIRD 2.14, Linux 6.18. Rows marked † are by reading only.

| Case | Result |
|------|--------|
| UDP query to the service address, from another host | **Fails.** The answer comes from `10.0.1.2`, the address of the network card; `dig` times out |
| The same over TCP | Works |
| The same UDP query from the node itself | Works, so a check on the node alone does not see the fault |
| Valkey down, SOA query | NOERROR, from memory |
| Valkey down, a name not asked before | SERVFAIL |
| Valkey down, `GET /health` | `ok` |
| Two UDP sockets on one address and port, both with `SO_REUSEADDR` | **Both binds succeed**; the second socket takes the packets. `dnsd` and `resolverd` on one port would do this without an error |
| TCP: wildcard listener, then a specific address on the same port | `EADDRINUSE` |
| `apid`, `eppd`, `mdnsd` (Discovery Proxy, Push) † | IPv4 only |
| `dnsd`, plain TCP over IPv6 † | No listener |
| `dnsd` with `udp_workers` > 1 † | The workers serve IPv4 only; IPv6 UDP stays in the one main loop |

And with BIRD, two nodes and a router, using the template of Add 7:

| Case | Result |
|------|--------|
| `dnsd` stopped, no checker | BFD stays **Up** and the route stays: queries are lost |
| BIRD frozen, link still up | Route gone after 910 ms (300 ms × 3) |
| Both nodes withdrawn | The last-resort route takes over |
| A healthy node returns | The last-resort route is no longer used |
| BIRD restarted | Comes back withdrawn, until the checker enables the route |

The IPv6 half of the template passes the syntax check only: the test machine had no IPv6.

---

## Read this first: BFD and the DNS check

They answer different questions, so both are needed.

| | BFD | DNS check (Add 6) |
|---|-----|-----------|
| Asks | Can the router reach BIRD on this node? | Does the daemon give a right answer? |
| Sees | Dead host, dead link, frozen kernel or BIRD | Stopped or stuck `dnsd`, Valkey down, expired zone |
| Misses | Everything above IP | A fault between the node and the router |
| Time to withdraw | About 1 s | About 7 s, on purpose (damping) |
| Needs | A router that supports it | Nothing |

An SOA query is not enough either: `dnsd` answers it from memory when Valkey is down. The
check also asks for a random name, which has to go to the store.

---

## Decisions

**Decided by the owner, 2026-12-31**

- **D1 — Both scopes:** the owner's own network and the public internet.
- **D2 — IPv6 listeners** wherever one is missing.
- **D3 — `apid` management has its own address**, never shared with public DoH.
- **D4 — Damping, drain and per-flow ECMP** are part of this work.
- **D5 — A last-resort node** keeps announcing, with a worse route, when its check fails.
- **D7 — Only plain DNS decides about the route.** DoT, DoQ and DoH failures raise an alert.
  Otherwise an expired certificate would take plain DNS down as well.
- **D8 — On the internet, `dnsd` only.** `resolverd` gets an anycast address on the own network
  at most. A public recursive service would be a separate decision.
- **D11 — Own network first.** The owner has no /24, /48 or AS number yet. Private addresses and
  a private AS number (64512–65534) do for the own network. The internet part of Add 7 starts
  when there is a prefix; no code depends on it.

**Proposed**

- **D6 — BFD in addition to the DNS check**, not in place of it (see above).
- **D9 — One dedicated prefix per public service.** The internet carries nothing smaller than
  a /24 or a /48, so everything in the prefix is announced and withdrawn together.
- **D10 — At least one NS of every zone stays outside the anycast prefix.** A routing mistake
  must not take all name servers of a zone away.

---

## Add 1: the helper

New `svc_listen.{c,h}`, linked by every daemon that listens. No Valkey access, no globals.

```c
#define SVC_ADDR_MAX 16
typedef struct { int family; union { struct in_addr v4; struct in6_addr v6; } u; } svc_addr_t;

/* "192.0.2.53, 2001:db8::53" -> count; 0 for an empty list; -1 for any bad entry */
int svc_listen_parse(const char *list, svc_addr_t *out, int max, const char **why);

/* type: SOCK_DGRAM or SOCK_STREAM. A stream socket is listening on return. -1: see errno */
int svc_bind(const svc_addr_t *a, int port, int type, int backlog, int reuseport,
             const char **what);
```

`svc_listen_parse` refuses the whole list for: a name, a port, a prefix length, a duplicate, a
wildcard (`0.0.0.0`, `::`), a multicast, link-local or v4-mapped address, more than `max`
entries. Use `strtok_r` and `inet_pton`.

`svc_bind`, in this order:

1. `socket`, with `SOCK_CLOEXEC`
2. IPv6: `IPV6_V6ONLY` = 1, so that IPv4 clients never appear as v4-mapped
3. `IP_FREEBIND` or `IPV6_FREEBIND`: the daemon may start before the address is there
4. stream: `SO_REUSEADDR`; datagram: **no** `SO_REUSEADDR` (see the measurement above)
5. datagram and `reuseport`: `SO_REUSEPORT`
6. `bind`, and `listen` for a stream socket

A failure of any step is a failure of the call. `IP_FREEBIND` hides typing errors, so each
daemon compares its list with `getifaddrs()` at start and logs a warning for an address that
the host does not have.

**Rules for every daemon**

- List not set: exactly today's behaviour, wildcard included.
- List set: only the listed addresses, plus the loopback listener where one is named below. A
  bind that fails ends the program with status 1. Today several are "non-fatal"
  (`dns_server.c:14627, 14644, 14661`; `resolverd.c:4820–4886`).
- The environment variable wins over the `config:` key. Hosts that share one Valkey
  (Sentinel) **must** use the variable: the key would give them all the same addresses.
- Bind before the sandbox, as today. A changed list needs a restart.

| Daemon | Key | Variable |
|--------|-----|----------|
| `dnsd` | `config:dnsd_listen` | `DNS_LISTEN` |
| `resolverd` | — (configured by environment) | `RESOLVERD_LISTEN` |
| `doqd` | `config:doqd_listen` | `DOQD_LISTEN` |
| `doh3d` | `config:doh3d_listen` | `DOH3D_LISTEN` |
| `apid`, public DoH | `config:apid_doh_listen` | `APID_DOH_LISTEN` |
| `apid`, management | `config:apid_mgmt_listen` | `APID_MGMT_LISTEN` |
| `eppd` | `config:eppd_listen` | `EPPD_LISTEN` |
| `mdnsd`, Discovery Proxy and Push | `config:mdnsd_listen` | `MDNSD_LISTEN` |
| `certd`, tls-alpn-01 | `config:certd_alpn_listen` | `CERTD_ALPN_LISTEN` |

**Do NOT** use `IP_PKTINFO` with a wildcard socket instead: it would touch every receive and
send path, the batched one included, and would not let two daemons share a port.

**Acceptance** — `make check-svc-listen` (unit test): every refused form above; IPv4 and IPv6;
an address the host does not have; a second datagram bind to the same address and port fails.

---

## Add 2: `dnsd`

Replace the socket block at `dns_server.c:14615–14720` and `make_reuseport_udp_socket`
(`:14139`).

**Ports.** `apid` and `doqd` send to `127.0.0.1` (`dns_wire.c:1810`), and `dnsd` accepts a
PROXY header only from there. So with a list set there are two ports:

- `config:dns_port` / `LISTEN_PORT`: UDP and TCP on **127.0.0.1 only**, for the relays
- `config:dnsd_service_port` (new, default 53): UDP and TCP on each listed address
- `config:dot_port`: DoT on each listed address

A loopback address in the list is refused: it is bound already. `dnsd` and `resolverd` may both
use 53 on their own addresses, but their loopback ports must differ (today 5353 and 5354).

**Main loop** (`:14951–15121`). Replace the six fixed descriptors with one array:

```
struct { int fd; enum { L_UDP, L_TCP, L_DOT, L_METRICS } kind; } l[]
poll(l) -> L_UDP: one shared function; L_TCP / L_DOT: accept, stream_accept(cfd, &ca, is_dot)
```

Use `poll`, not `select`; the sandbox allows it already (`sandbox.c:350`). The IPv4 and IPv6 UDP
branches (`:15001`, `:15039`) are the same code twice: merge them with `sockaddr_storage`.
`fwd_work_t` already holds one (`:14170`). Keep the reload check (`:14980–14999`) as it is.

**Plain TCP over IPv6** is new. Without a list, bind it on `[::]` next to the IPv4 one.

**Workers** (`:14387`). With `udp_workers` > 1, each address gets its own `SO_REUSEPORT` group of
that many sockets and threads, IPv6 included. `sockaddr_in` at `:14398` and `:14428` becomes
`sockaddr_storage`, and `msg_namelen` for the reply is the one received, not
`sizeof(addrs[i])` (`:14479`; also the length given to the forwarder). More than 64 sockets in all: refuse to start. Before a group is bound,
bind once without `SO_REUSEPORT` and close it, so that another program on the port is noticed.

**Do NOT** move the metrics listener (`:14722`) off loopback, and do not accept PROXY headers
from a service address.

**Acceptance** — `make check-listen-dnsd`:

- Two IPv4 and two IPv6 addresses: UDP, TCP and DoT answer on each, and the source of every
  answer is the address that was asked. **Ask from another network namespace.**
- `udp_workers` 1 and 4, `udp_rx_batch` 1 and 16, and a forwarded query: the same.
- The address of the network card, if it is not listed, refuses connections.
- DoH through `apid` and DoQ through `doqd` still see the real client.
- `dnsd` and `resolverd` both on port 53, each on its own address.
- A second `dnsd` with the same list exits with status 1.
- No list: `make check` unchanged.

---

## Add 3: `resolverd`, `doqd`, `doh3d`

**`resolverd`** (`resolverd.c:4788–4891`): as `dnsd`. `LISTEN_PORT` stays on 127.0.0.1 for `apid`
and `doh3d`; new `RESOLVERD_SERVICE_PORT` (default 53) on the listed addresses;
`DOT_SERVER_PORT` on the same. The loop at `:4941` becomes `poll` over an array. Its four
accept branches differ only in the thread function: make them one.

Queries to upstream servers must leave from the unicast address, otherwise the answer can
arrive at another node. The kernel does this by itself as long as the service address is on
`lo` or a dummy interface. Do not bind outgoing sockets to a listed address.

**`quic_bind`** (`quic_srv.c:97`): add a `const svc_addr_t *` argument, NULL for the wildcard, and
use `svc_bind`. Callers:

- `doqd.c:521, 678–681`: one listener thread for each address. IPv6 is optional only without
  a list.
- `doh3d.c:988–1001`: `fds[2]` becomes `fds[SVC_ADDR_MAX]`, `listeners[2]` (`:1048`) likewise,
  and **`pfd[4]` (`:832`) becomes `pfd[SVC_ADDR_MAX + 2]`**: it holds every listener and two
  more, so a longer list would write past its end.

`config:doq_dns_port` and `config:doh3_dns_port` go on naming the loopback port.

**Acceptance** — `make check-listen-front`: DoQ and DoH3 on two addresses of each family;
`resolverd` on two of each over UDP, TCP and DoT; correct source each time, from another
namespace.

---

## Add 4: `apid`

`listen_on` (`apid.c:1725`) goes; the start loop at `:2031–2050` binds a kind on each address:

| Listener | Addresses |
|----------|-----------|
| `LISTEN_H2C`, `LISTEN_HTTP1`, `LISTEN_HTTPS` | `apid_mgmt_listen` |
| `LISTEN_DOH` | `apid_doh_listen` |

`g_listen_fd[LISTEN_COUNT]` (`:1858`) becomes a list of descriptor and kind, with one accept
thread each. The clients are read with `getpeername` into `sockaddr_storage` already
(`:1637`, `apid_h2.c:406`), so IPv6 needs no other change there. Test the per-client policy and
the logs with an IPv6 client all the same.

**The separation is enforced.** `apid` refuses to start when:

- `apid_doh_listen` is set and `apid_mgmt_listen` is not. The management wildcard would
  otherwise answer on the anycast address too.
- one address is in both lists, whatever the ports.

Loopback is allowed in `apid_mgmt_listen`.

`check_ports` (`:1907`): two kinds may have the same port if their address lists are both set,
since they are then separate. This allows 443 for both. `doh3d.c:934–940` makes the same
comparison with `https_port`: skip that part when `apid_mgmt_listen` is set. The test against
`doh_tls_port` stays.

Without lists, `apid` also listens on `[::]`. **Release note:** on a host with IPv6, the
management ports become reachable over it. Management still needs the client certificate, but
the cleartext port (8053: DoH, metrics, DDNS) does not. Check the firewall first.

**Acceptance** — `make check-listen-apid`: `/list`, `/metrics` and `/update` do not answer on
the DoH address, at any port; both refusals; port 443 for both kinds; an IPv6 client is
judged by its own address.

---

## Add 5: `eppd`, `mdnsd`, `certd`

- **`eppd`** (`eppd.c:4341, 4574`): a list, one accept thread per address, `[::]` as well without
  a list. Unicast only: sessions are long, and all writes go to one place.
- **`mdnsd`** (`mdnsd.c:1235, 1784`): one list for the Discovery Proxy and Push. The receive
  buffers at `:1260` and `:1812` become `sockaddr_storage`. The mDNS sockets themselves
  (`:771–815`) stay as they are. Never on an anycast address: each node sees another link.
- **`certd`** (`certd.c:1049`): the wildcard on 443 collides with public DoH on 443
  (`EADDRINUSE`, measured above). With a list, listen there only.
  With anycast use dns-01: the CA may reach a node that does not have the challenge.

**Acceptance** — `make check-eppd` and the existing `mdnsd` and `certd` checks, once over IPv4
and once over IPv6, with and without a list.

---

## Add 6: `tools/anycastd`

One Python program, standard library only, as a service on each node. It speaks to BIRD through
`birdc` and changes nothing else. Settings in `/etc/simple-dns/anycast.toml`:

```toml
bird_socket = "/run/bird/bird.ctl"

[service.dnsd]
addresses     = ["192.0.2.53", "2001:db8::53"]
kind          = "authoritative"   # or "recursive"
zone          = "example.com"
interval      = 2      # seconds between checks
timeout       = 1
fail_after    = 3      # consecutive failures before withdrawing
healthy_after = 30     # seconds without a failure before announcing
drain_wait    = 10     # own network; internet: 180
last_resort   = false
```

**The check**, for each address, sent to that address:

| Query | Pass |
|-------|------|
| SOA of `zone`, UDP | NOERROR, AA, an SOA in the answer |
| `<16 random hex digits>.<zone>` A, UDP | NXDOMAIN or NOERROR |
| SOA of `zone`, TCP, every fifth round | as the first |

The ID and the question must match. For `recursive`: `names = [...]`, at least two in different
domains, RD set; one that resolves is enough, so that a fault in somebody else's domain does
not withdraw the node.

IPv4 and IPv6 are judged separately, each with its own route. The queries come from the
service address itself: with `config:policy_default` at deny, a policy has to allow it.

**State.** Each address is `down`, `up` or `drained`, and starts `down`.

```
down    -> up       no failure for healthy_after seconds
up      -> down     fail_after failures in a row
any     -> drained  drain file exists
drained -> down     drain file removed
```

Every round, set BIRD to the wanted state, even if nothing changed: BIRD may have restarted.

| State | `svc_<name>4` / `6` | `last_<name>4` / `6` (last-resort node only) |
|-------|------|------|
| up | enabled | enabled |
| down | disabled | **enabled** |
| drained | disabled | disabled |

**When the checker itself fails.** The unit has `Type=notify`, `WatchdogSec=15`,
`Restart=always` and `ExecStopPost=anycastd withdraw`, which disables the `svc_` routes and
leaves the `last_` ones. So a checker that crashes, hangs or is stopped withdraws the node.

**Drain.** `anycastd drain dnsd`:

1. Write `/run/simple-dns-anycast/dnsd.drain`; disable the routes; confirm with `birdc`
2. Wait `drain_wait`. The daemon goes on answering, so packets still under way are not lost
3. Return 0. BIRD not running: warn, and return 0 at once, since nothing is announced

`undrain` removes the file; the route returns after `healthy_after`. A drop-in for the unit of
the daemon, `tools/systemd/dnsd.service.d/anycast.conf`:

```ini
[Service]
ExecStop=/usr/local/bin/anycastd drain dnsd
ExecStartPost=/usr/local/bin/anycastd undrain dnsd
TimeoutStopSec=240
```

After `ExecStop`, systemd sends SIGTERM as before. `TimeoutStopSec` must exceed `drain_wait`.

180 s for the internet is a starting value: a withdrawal needs far longer there than in one's
own network. Measure it (Add 8) and adjust.

`anycastd status` prints, for each address: state, since when, last failure and its reason.
Changes of state go to the log, once each.

**Do NOT**

- remove the service address from the interface to withdraw: the node would drop the packets
  that are still arriving, and draining would be impossible
- use `GET /health` as the check: it says `ok` with Valkey down (`dns_server.c:13950`)
- write to Valkey

**Acceptance** — `make check-anycastd`, with a stub in place of `birdc`: each transition above;
one or two failures do not withdraw; a daemon that fails every third check for a minute
causes no announcement; Valkey stopped → withdrawn although the SOA still answers; BIRD
restarted → right state within one round; `kill -9` of the checker → `svc_` withdrawn, `last_`
kept.

---

## Add 7: BIRD template

`tools/anycast/bird.conf.example`. The IPv4 part was run as described above; the
ordinary node had the two `last_` blocks removed.

```
# BIRD 2: announces the service addresses of this node. tools/anycastd enables and
# disables the svc_ protocols; they start disabled, so a restart announces nothing.
router id 10.0.1.2;
timeformat protocol iso long ms;

define LAST_RESORT = (65010, 53);

protocol device { }

protocol bfd {
  interface "*" { min rx interval 300 ms; min tx interval 300 ms; multiplier 3; };
}

# own network: /32 and /128. Internet: the whole /24 and /48.
protocol static svc_dnsd4 {
  disabled;
  ipv4 { preference 200; };
  route 192.0.2.53/32 blackhole;
}
protocol static svc_dnsd6 {
  disabled;
  ipv6 { preference 200; };
  route 2001:db8::53/128 blackhole;
}

# Only on the last-resort node.
protocol static last_dnsd4 {
  ipv4 { preference 100; };
  route 192.0.2.53/32 blackhole;
}
protocol static last_dnsd6 {
  ipv6 { preference 100; };
  route 2001:db8::53/128 blackhole;
}

filter anycast_out {
  if proto ~ "svc_*" then accept;
  if proto ~ "last_*" then {
    bgp_community.add(LAST_RESORT);
    bgp_path.prepend(65010); bgp_path.prepend(65010); bgp_path.prepend(65010);
    accept;
  }
  reject;
}

protocol bgp uplink4 {
  local 10.0.1.2 as 65010;
  neighbor 10.0.1.1 as 65000;
  graceful restart off;            # otherwise the router keeps routes of a dead node
  long lived graceful restart off;
  bfd on;                          # remove if the router does not support it
  ipv4 { import none; export filter anycast_out; };
}
protocol bgp uplink6 {
  local fd00:1::2 as 65010;
  neighbor fd00:1::1 as 65000;
  graceful restart off;
  long lived graceful restart off;
  bfd on;
  ipv6 { import none; export filter anycast_out; };
}
```

There is no `protocol kernel`, on purpose: `blackhole` is only something to announce, and must
not reach the kernel. The address itself is on a dummy interface, set by the network
configuration of the host, permanently.

**BFD**

- 300 ms × 3 suits a wired link. On a virtual machine that can pause, start with 1 s × 3.
- One hop only. If the ISP does not offer BFD, agree on a shorter BGP hold time.
- After BFD drops a session, BIRD waits before it connects again; in the test the route was
  not back 12 s later. This is damping, and is wanted.

**Last resort**

- Exactly one node per service.
- **Own network:** the router gives routes with the community `LAST_RESORT` a lower local
  preference. The longer path alone was enough in the test.
- **Internet:** the longer path is only a hint. An upstream usually prefers the route of its own
  customer, whatever the length, so its clients may go to this node while others are healthy.
  Ask the upstream for its community that lowers the preference, and set that one too.

**On a host that already runs `tools/asnfeed/bird.conf.example`:** there is one session to the
ISP, so add the static protocols and the filter there and replace `export none` (`:28, :33`).
Leave its import side alone.

**Internet, before the first announcement** (blocked until then, D11)

- An own /24 and /48, and an AS number; or an upstream that announces the prefix for you
- A ROA for each prefix, with the origin AS and a maximum length equal to the prefix length;
  route objects in the IRR
- The export filter lets only these prefixes out. Test it: a mistake here is seen worldwide
- The unicast address of each node is **outside** the anycast prefix

---

## Add 8: runbook and test

New section in `RUNBOOK.md`, "Anycast":

| Case | In short |
|------|----------|
| Add a node | Zone data, keys (`dns-secret copy`) and the same `config:cookie_secret` first; ask it over unicast; then `undrain` |
| Maintenance | One node at a time. See on the router that another one is announced, then `systemctl stop dnsd` |
| Which node answers? | `dig CH TXT id.server @192.0.2.53` |
| A node stays withdrawn | `anycastd status`, then the reason it gives |
| All nodes withdrawn | The last-resort node answers. The cause is shared: last zone change, keys, expiry |

What must be the same, and what must differ:

| Same on all nodes | Different on each node |
|-------------------|------------------------|
| `config:cookie_secret`, DNSSEC keys, policy, certificates | `config:nsid` (not set: the host name, which is right) |
| Zone data, within the time a transfer needs | Unicast address, `DNS_LISTEN` if Valkey is shared |

**Unicast only:** transfers, NOTIFY, UPDATE, Valkey, `eppd`, `apid` management, `mdnsd`. So put
the unicast address in `DNS_LISTEN` too. A secondary accepts NOTIFY only from the address in
`config:primary_host`, which must be the unicast one.

**Packet size.** An ICMP "too big" may reach another node than the one that sent the packet, so
path MTU discovery cannot be relied on. UDP is safe: answers stop at 1232 bytes
(`dns_wire.h:105`). For TCP set `advmss 1220` on the default route and
`net.ipv4.tcp_mtu_probing=1`.

**ECMP** is router configuration. Hash on addresses, protocol and ports; never per packet.
Turn on resilient hashing if the router has it: otherwise a change of one node also moves
flows between the others.

**Test on the real network**, before use and after each change of router configuration:

1. From another host, open 200 TCP connections to the service address, with a query on each
   every second. Note `id.server` for each
2. Drain one node. Count the connections that break
3. Expected: with resilient hashing, about the share of that node. Clearly more: the
   hashing is not resilient. Breaks **before** the drain: per-packet balancing
4. Internet: ask from several outside networks, and measure the time from the withdrawal to
   the last answer of the drained node. Set `drain_wait` above it

**`make check-anycast`** (root, BIRD 2, network namespaces; skips without them, except with
`CHECK_STRICT=1`): a router and two nodes, each with its own Valkey, `dnsd`, `anycastd` and
BIRD; IPv4 and IPv6. A client asks all along over UDP, one retry allowed.

| Step | Expected |
|------|----------|
| Start | No route until 30 s after the first good check, except the last resort |
| `systemctl stop` sequence on one node (drain) | No query lost |
| `kill -9` of `dnsd` | Withdrawn within 10 s |
| Valkey of one node stopped | Withdrawn within 10 s |
| BIRD frozen (`SIGSTOP`) | Route gone within 2 s |
| `anycastd` killed | Withdrawn within 5 s |
| Checks fail on both nodes | Only the last-resort route is left |
| Last-resort node drained | It announces nothing |

---

## As built

- `views = ["inside"]` (CLAUDE-views.md Add 4): the node is announced only while `dnsd`'s
  `/metrics` says `dns_view_ready` 1 for each. A node without a view, or without the policy that
  gives it, would answer internal clients with the public records.
- `anycastd` holds a lock file around "look for the drain file, then set BIRD", so that a
  check in progress cannot enable a route that `drain` has just disabled. The queries of one
  round run together, so that a daemon that hangs is still withdrawn within 10 s.
- `certd` listens only while a validation runs; its list is tested in
  `check-acme-challenges`, `eppd` and `mdnsd` in `check-listen-rest`.
- `check-anycast` has no systemd: it runs `anycastd withdraw` after killing the checker, as
  `ExecStopPost=` would.

## Documents to update

- `CLAUDE-index.md`: file map and Add table; `CLAUDE-roadmap.md:396–402`: the RFC 3258 note
  points here
- `README.md`: the keys and variables of Add 1, `config:dnsd_service_port`,
  `RESOLVERD_SERVICE_PORT`; the port table (`:115–135`) gets a column for the address
- Header comments with the settings, in each daemon; the Valkey schema at `dns_server.c:1`
- `CLAUDE.md`: repository map (`svc_listen`, `tools/anycastd`)
- Release notes: the IPv6 listeners of Add 4 and Add 5, and TCP over IPv6 in `dnsd`

## Not part of this

- A public recursive service (D8)
- Moving open TCP, DoT, DoH or QUIC connections to another node: they break, and clients
  reconnect
- Withdrawing a node because its zone is older than that of the others: the checker sees only
  its own node. `soa_expire` is the limit, as today
- The dashboard's own address: it has `--host` already
