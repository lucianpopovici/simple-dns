# When something is broken

One section for each case: what you see, what to do, how to know that it worked. Print
this, or keep a copy that does not depend on your own DNS. `make check-dr` runs the marked
command blocks as they stand here, so they work.

**Three rules**

1. **Do not restart `dnsd` when Valkey has lost its data.** It still has the DNSSEC keys in
   memory, and goes on by itself when the data is back.
2. **You have time.** The secondaries answer queries without the primary for `soa_expire`
   (`config:soa_expire`, usually 604800 = 7 days). Only changes have to wait.
3. **Copy first, then repair.** Never let a repair overwrite the last copy of something.

**Have ready, offline:** the backups, the `age` key that opens them, `all.keys` (if
secrets are encrypted), the value of `DNS_STORE_ID`, and the login at the parent
(registrar).

**What is wrong?**

| You see | Go to |
|---|---|
| Changes fail, `dnsd` logs that Valkey is unreachable | [1](#1-valkey-is-down) |
| `dns_store_lost 1`, or "Valkey has lost its data" | [2](#2-valkey-came-back-empty) |
| The primary's host is gone | [3](#3-the-host-is-gone) |
| No usable backup, or the primary stays away for longer | [4](#4-make-a-secondary-the-primary) |
| Wrong or missing records on every server | [5](#5-a-bad-change-is-everywhere) |
| "was deleted from Valkey", or validation fails everywhere | [6](#6-a-dnssec-key-is-lost) |
| Secrets cannot be opened, "no key for it" | [7](#7-the-key-file-is-lost) |
| You use Sentinel: read this before 1 to 3 | [8](#8-with-sentinel) |
| "TLS to ... failed", "the certificate ... expires", or you want to turn TLS on | [11](#11-tls-to-valkey) |
| "nobody renews them", or the HSM with the KSK is away or lost | [10](#10-the-hsm-with-the-ksk) |

**First, in the shell you use:** the address of the Valkey that you repair.

<!-- drill: setup -->
```bash
export DNS_VALKEY_HOST=${DNS_VALKEY_HOST:-127.0.0.1} DNS_VALKEY_PORT=${DNS_VALKEY_PORT:-6379}
# with a password: export DNS_VALKEY_PASSWORD=... REDISCLI_AUTH=...
vk() { valkey-cli -h "$DNS_VALKEY_HOST" -p "$DNS_VALKEY_PORT" "$@"; }
```

---

## 1. Valkey is down

**You see:** `dnsd` answers names that were asked before from memory, and SERVFAIL for the
others; resolvers then ask a secondary. Changes are refused (SERVFAIL, EPP 2400, HTTP 503).

**Do:** start Valkey again. Do not restart `dnsd`: without Valkey it does not start, and
the answers from memory are gone.

**It worked if**

<!-- drill: is-it-back -->
```bash
vk GET store:id        # your DNS_STORE_ID. Empty: go to section 2, now
vk INFO persistence | grep -E '^(loading|aof_enabled|aof_last_write_status)'
```

For a second or so after Valkey is back, a change can still be refused (SERVFAIL, EPP 2400,
HTTP 503), even right after another one has worked: a connection that failed to reach it
waits a second before it tries again. Try the change again. If it is still refused after a
few seconds, read the daemon's log.

If Valkey stops again at once, read its log. "Bad file format reading the append only
file" after a power failure: copy the directory, then `valkey-check-aof --fix` on the last
`.incr.aof` file in `appendonlydir`.

---

## 2. Valkey came back empty

**You see:** `dns_store_lost 1` in `/metrics`. `dnsd` answers SERVFAIL for its zones and
writes nothing; `eppd` answers 2400, `apid` 503.

**Do not:** restart `dnsd`; stop Valkey with `systemctl stop` (that can save the empty
data over the good file).

**a) Look for the data on the disk**, and copy it before anything else:

<!-- drill: save-files -->
```bash
dir=$(vk CONFIG GET dir | tail -1)
cp -a "$dir" "${KEEP:-/root}/valkey-$(date +%Y%m%dT%H%M%S)"
ls -la "$dir" "$dir"/appendonlydir
```

The usual reason: `appendonly yes` was put into the configuration file without switching
it on in the running server. Then Valkey reads only the (empty) append-only log, and the
data is still in `dump.rdb`. If that file is large and has a good date:

<!-- drill: stop-nosave -->
```bash
vk SHUTDOWN NOSAVE
```

Set `appendonly no` in the configuration file, start Valkey, and run the commands of
section 1. When the data is there, switch the log on as in README, "Valkey settings".

**b) Otherwise, restore the newest backup** into the empty Valkey:

<!-- drill: restore -->
```bash
export DNS_BACKUP_UNFILTER="${DNS_BACKUP_UNFILTER:-age -d -i backup.key}"
# if secrets are encrypted: export DNS_SECRETS_FILE=/path/to/all.keys
dns-backup restore "$FILE"
```

It refuses if Valkey is not empty, checks the backup first, and moves the serials past
those of the secondaries. If it is interrupted, run it again.

**It worked if** `dns_store_lost` is 0, `dnsd` logs "the data is back", and

<!-- drill: check-signed -->
```bash
dig @"$SERVER" -p "${DNS_PORT:-53}" "$ZONE" DNSKEY +short | grep '^257'   # the same keys as before
dig @"$SERVER" -p "${DNS_PORT:-53}" "$ZONE" SOA +short                    # the serial went up
```

gives the same serial on every server a few seconds later. Tell the people who made
changes after the backup: those are lost.

---

## 3. The host is gone

**You see:** nothing from the primary. The secondaries answer; changes are not possible.

**Do:**

1. Set up a new host with the same version of `simple-dns`, and Valkey with the settings
   from the README. Its version must not be older than the one in the backup's `.txt`.
2. Put the key files (`DNS_SECRETS_FILE` of each daemon) back from the offline copy.
3. Set Valkey's password and ACLs again; they are not in the backup.
4. Restore, as in section 2 b.
5. Start `dnsd` with `DNS_STORE_ID` set, then the other daemons.
6. If the address has changed: the secondaries' `config:primary_host`, their
   `config:axfr_allow` if they list it, the NS and glue records, and the parent.

**It worked if** the commands at the end of section 2 give the same answers for the
primary and a secondary.

---

## 4. Make a secondary the primary

When there is no usable backup, or the primary stays away longer than you can wait. A
secondary has the zones, and the DNSSEC keys if `dns-secret copy` runs. **It does not have**
the registry (`epp:*`), leases, certificates and accounts, or the primary's settings.

**Make sure that the old primary stays off.** Two primaries give out the same serials for
different content.

On the secondary, with `DNS_VALKEY_*` set to its Valkey:

<!-- drill: promote -->
```bash
vk --scan --pattern "dnssec:$ZONE:*sk"      # ksk and zsk must be there if the zone is signed
vk SET config:zone_role primary
vk DEL config:primary_host
```

Set what a primary needs: `config:notify_targets` (the other secondaries),
`config:axfr_allow`, `config:tsig_*`, `config:update_*`, and for each view its own `axfr_allow`
and `notify` (README, "Different records for some clients"). Restart its `dnsd`. On each other
secondary set `config:primary_host` to it, and restart. If the DNSSEC keys are not there,
go to section 6 before you start it.

**It worked if** a change on it reaches the other secondaries. Then set up backups there
today, and `dns-secret ds-check`: KSK rollovers wait for it. The old host comes back only as a secondary, with an empty Valkey.

---

## 5. A bad change is everywhere

A wrong script, a deleted zone, a bad bulk change. The secondaries have it too.

Restore a backup from before into a scratch server, and take only the zone from there:

<!-- drill: rollback -->
```bash
export ZONE="${ZONE:?}" SCRATCH=16399
valkey-server --port $SCRATCH --bind 127.0.0.1 --save '' --daemonize yes --dir "$(mktemp -d)"
sleep 1
DNS_VALKEY_HOST=127.0.0.1 DNS_VALKEY_PORT=$SCRATCH dns-backup restore "$FILE"
old() { valkey-cli -p $SCRATCH "$@"; }
old --scan --pattern "zone:$ZONE:*" | sort > /tmp/then
vk --scan --pattern "zone:$ZONE:*" | sort > /tmp/now
diff /tmp/then /tmp/now                  # < is missing now, > is new since then
```

If that looks right, on the primary:

<!-- drill: rollback-apply -->
```bash
comm -13 /tmp/then /tmp/now | tr '\n' '\0' | xargs -0 -r -n 100 valkey-cli -h "$DNS_VALKEY_HOST" -p "$DNS_VALKEY_PORT" DEL
tr '\n' '\0' < /tmp/then | xargs -0 -r -n 100 valkey-cli -p $SCRATCH MIGRATE "$DNS_VALKEY_HOST" "$DNS_VALKEY_PORT" "" 0 5000 COPY REPLACE KEYS
if [ "$(vk GET config:zone_name)" = "$ZONE" ]; then vk INCR config:zone_serial; else vk INCR "config:zone:$ZONE:serial"; fi
old SHUTDOWN NOSAVE
```

`MIGRATE` sends from the scratch server; with a password on the live one, put
`AUTH <password>` before `KEYS`. This also takes back the good changes to the zone since
then. To take back single records, use only their lines in `/tmp/then`.

**It worked if** the records are right on the primary, and a few seconds later on a
secondary.

---

## 6. A DNSSEC key is lost

**You see:** "was deleted from Valkey" in the log: `dnsd` still signs with it from memory,
until it is restarted. Or `dnsd` does not start, or resolvers say that validation fails.

**a) Get it back.** In this order: a secondary (if `dns-secret copy` runs), then a backup
(section 5, with `dnssec:$ZONE:` in place of `zone:$ZONE:`, without the serial).

From a secondary, with `SECONDARY` and `SECONDARY_PORT` set to its Valkey. That one sends
the keys itself, so `DNS_VALKEY_HOST` must be an address that it can reach, not 127.0.0.1:

<!-- drill: keys-back -->
```bash
from() { valkey-cli -h "$SECONDARY" -p "${SECONDARY_PORT:-6379}" "$@"; }
from --scan --pattern "dnssec:$ZONE:*" | tr '\n' '\0' |
  xargs -0 -r valkey-cli -h "$SECONDARY" -p "${SECONDARY_PORT:-6379}" \
    MIGRATE "$DNS_VALKEY_HOST" "$DNS_VALKEY_PORT" "" 0 5000 COPY REPLACE KEYS
dns-secret check | grep "^dnssec:$ZONE:"     # key tags in the 6th column: compare with the DS
```

**b) If there is no copy anywhere,** the zone needs new keys. The order matters: with a DS
at the parent that matches no key, the zone fails for everybody who validates.

1. Remove the DS at the parent.
2. Wait until it is gone everywhere: ask the parent's own servers, then wait for the TTL
   that the DS had (often 1 day).
3. Stop `dnsd`, delete what is left of `dnssec:<zone>:*` on the primary and on every
   secondary, start `dnsd`. It makes new keys. (On a new, empty Valkey: `DNS_STORE_ID`
   must not be set for this first start.)
4. Run `dns-secret copy`, and check that every server has the same DNSKEYs.
5. Publish the new DS at the parent: `dig @SERVER ZONE CDS +short`.

**It worked if** `dig ZONE SOA +dnssec` at a public validating resolver has the `ad` flag.

---

## 7. The key file is lost

`DNS_SECRETS_FILE` (`all.keys`) is gone, and Valkey's secrets are encrypted. **Do not
restart anything:** the running daemons still have their keys.

1. Look at every host: each daemon has its own file with some of the classes, and every
   secondary's `dnsd` has the `dnssec` key. Put `all.keys` together again from them.
2. If a class is really lost, make a new key for it (`dns-secret keygen CLASS NEWID`), put
   it in every file, and replace what it protected:

| Class | Replace |
|---|---|
| `dnssec` | New keys, as in section 6 b |
| `tls`, `acme` | Delete `cert:current` and `acme:*`; `certd` gets a new account and certificate. Set the other TLS keys again |
| `auth` | New TSIG, DDNS and cookie secrets with `dns-secret set`, and at the other ends too |
| `token` | A new token key; all policy tokens have to be issued again |

Old backups need the old file. Take a new backup now, and put the new file offline.

---

## 8. With Sentinel

Three Valkeys, and `DNS_VALKEY_SENTINELS` is set (README, "Failover"). For the commands of
the other sections, take the address of the primary:

```bash
set -- $(tools/vk-primary) && export DNS_VALKEY_HOST=$1 DNS_VALKEY_PORT=$2
```

**A Valkey or its host is gone:** nothing to do at once. Another server takes over within
seconds. Bring the old one back soon; it becomes a replica by itself. A new host starts as
`replicaof` the primary, with a new Sentinel; then `SENTINEL RESET dns` on each Sentinel,
one after the other, 30 seconds apart, so that they forget the old one.

**Every change is refused, queries are answered:** either both replicas are down (the
primary logs nothing, but answers `NOREPLICAS`), or two Sentinels are. Start them. To take
changes with one server alone, until then:
`valkey-cli -h ... CONFIG SET min-replicas-to-write 0`. New keys, rollovers and EPP still
wait for a replica. Set it back to 1 afterwards.

**Wait between two moves,** and after a failure before you touch the next host, until the
primary has both replicas again: `INFO replication` shows `connected_slaves:2`, and both with
`state=online` and a `lag` of 0 or 1. Before that, another failure can lose changes that were
accepted. On servers set up before 2027, once on each: `CONFIG SET repl-diskless-sync-delay
0`, then `CONFIG REWRITE` (README, "Failover", says why).

**Move the primary to another server** (maintenance). The pause matters: without it, the
old primary takes changes for some seconds more, and they are lost, even EPP objects that
were reported as stored. `SENTINEL_HOST` is any of the three.

<!-- drill: planned-failover -->
```bash
set -- $(tools/vk-primary)
valkey-cli -h "$1" -p "$2" CLIENT PAUSE 15000 WRITE
valkey-cli -h "$SENTINEL_HOST" -p "${SENTINEL_PORT:-26379}" SENTINEL FAILOVER "${DNS_VALKEY_PRIMARY:-dns}"
```

If Sentinel answers `NOGOODSLAVE`, nothing happens; `CLIENT UNPAUSE` ends the pause. Changes
are refused for about 5 seconds. **It worked if** `tools/vk-primary` prints another address,
and a change is accepted. Stop the old one only then.

**The data is lost on all three** (replicas copy an empty primary, and a deletion):
restore a backup as in section 2 b, once. `dns-backup restore` finds the primary, and the
replicas copy what it writes. To use the files of one server instead (section 2 a), stop
all Sentinels first, then the two other Valkeys; get that one right; start the others, and
the Sentinels last. Otherwise a failover happens in the middle of it.

---

## 9. Anycast

The same service address on several nodes, announced by BGP (`CLAUDE-anycast.md`).

**Set up a node**

- The service address on a dummy interface, permanently. A route to the router.
- `DNS_LISTEN` with the service address **and** the unicast address of the node.
- BIRD from `tools/anycast/bird.conf.example`; the two `last_` blocks on exactly one
  node per service.
- `tools/anycastd` to `/usr/local/bin/anycastd`, its settings from
  `tools/anycast/anycast.toml.example` to `/etc/simple-dns/anycast.toml`,
  `tools/systemd/anycastd.service`, and the drop-in
  `tools/systemd/dnsd.service.d/anycast.conf`. Python 3.11 or later.
- With `config:policy_default` at deny, a policy must allow the checks: they come
  from the service address itself.

| Case | What to do |
|------|------------|
| Add a node | Zone data, views, policy, keys (`dns-secret copy`) and the same `config:cookie_secret` first; every view in `views` of its `anycast.toml`; ask it over unicast; then `anycastd undrain dnsd` |
| Maintenance | One node at a time. See on the router that another one is announced, then `systemctl stop dnsd` (the drop-in drains first) |
| Which node answers? | `dig CH TXT id.server @192.0.2.53` |
| A node stays withdrawn | `anycastd status`, then the reason it gives |
| All nodes withdrawn | The last-resort node answers. The cause is shared: the last zone change, keys, expiry |

| Same on all nodes | Different on each node |
|-------------------|------------------------|
| `config:cookie_secret`, DNSSEC keys, policy, views, certificates | `config:nsid` (not set: the host name, which is right) |
| Zone data, within the time a transfer needs | Unicast address; `DNS_LISTEN` if Valkey is shared |

**Unicast only:** transfers, NOTIFY, UPDATE, Valkey, `eppd`, `apid` management,
`mdnsd`. A secondary accepts NOTIFY only from the address in `config:primary_host`,
which must be the unicast one. Keep at least one NS of every zone outside the
anycast prefix. For certificates use dns-01: with tls-alpn-01 the CA may reach a
node that does not have the challenge.

**Packet size.** An ICMP "too big" may reach another node than the one that sent
the packet, so path MTU discovery cannot be relied on. UDP is safe: answers stop
at 1232 bytes. For TCP set `advmss 1220` on the default route and
`net.ipv4.tcp_mtu_probing=1`.

**ECMP** is router configuration. Hash on addresses, protocol and ports, never per
packet. Turn on resilient hashing if the router has it: otherwise a change of one
node also moves flows between the others.

**BFD** tells the router within about a second that a node or its BIRD is gone;
the DNS check takes about 7 s, on purpose. After BFD drops a session BIRD waits
before it connects again: that is damping.

**Test on the real network**, before use and after each change of the router:

1. From another host, open 200 TCP connections to the service address, with a
   query on each every second. Note `id.server` for each.
2. Drain one node. Count the connections that break.
3. Expected with resilient hashing: about the share of that node. Clearly more:
   the hashing is not resilient. Breaks **before** the drain: per-packet balancing.
4. Internet: ask from several outside networks, and measure the time from the
   withdrawal to the last answer of the drained node. Set `drain_wait` above it.

**Before the first announcement on the internet:** an own /24 and /48 and an AS
number (or an upstream that announces the prefix for you); a ROA for each prefix
with maximum length equal to its length, and route objects in the IRR; an export
filter that lets only these prefixes out, tested; unicast addresses outside the
anycast prefix.

---

## 10. The HSM with the KSK

**How long is there?** `ksk-signer status`, or `dns_ksk_sig_expires_seconds` in `/metrics`: 7
to 14 days from the last time that it signed. Until then nothing fails. After that the zone
fails for everybody who validates. New records and restarts of `dnsd` are no problem; ZSK and
KSK rollovers wait.

**a) It is only away** (service, network, PIN). `journalctl -u ksk-signer` says why.

- *The PIN is wrong:* stop `ksk-signer.timer` at once, as a few wrong ones lock the token. Put
  the right one in `/etc/simple-dns/ksk-signer.pin`, run `ksk-signer status`, start the timer.
- *A request is refused:* its text names the reason. "Not sealed by dnsd": the two have
  different `ksksign` keys, or somebody else writes to Valkey. "Not one of the zone's" KSKs:
  the wrong token, or the state directory was lost during a rollover from a software KSK. For
  the second: `DEL dnssec:<zone>:ksk_rollover` **only while it still says `prepare`**, then
  `start` again.

**b) It is broken, and there is a backup of it.** Restore that to another HSM, and point
`ksk-signer.env` to it. The keys are the same; nothing changes at the parent.

**c) It is lost, with its backup.** The old KSK cannot sign for a new one, so the parent has
to know the new one first. Begin at once: it must be done before the days are over, and the
TTL of the DS (often 1 day) is part of it.

1. On the primary, stop `ksk-signer.timer`. Then one of these; both print DS records:
   `ksk-signer create ZONE` and `ksk-signer start --replace ZONE`, with a new HSM, or
   `dns-secret ksk-replace ZONE` (with `all.keys`), for a KSK in Valkey as before. With a new
   HSM start the timer again.
2. **Add** these DS at the parent. **Leave the old ones there**, or the zone fails now.
3. `dns-ds-check.timer` must run. When every server of the parent has had the new DS for longer
   than its TTL, `dnsd` changes over by itself. Run `dns-secret copy` if no timer does.
4. An hour later, remove the old DS.

**It worked if** `dig ZONE DNSKEY` has the new KSKs only, and `dig ZONE SOA +dnssec` at a public
validating resolver has the `ad` flag.

**If the days are over before that:** remove the DS at the parent. The zone is then unsigned
for resolvers as soon as its TTL is over, and works.

---

## 11. TLS to Valkey

What the setting does, and how to make the certificates: README, "TLS". For all of this
section, in the shell you use:

<!-- drill: tls-setup -->
```bash
: "${HOSTS:?every Valkey host, the primary first: 10.0.0.1 10.0.0.2 10.0.0.3}"
: "${REDISCLI_AUTH:?the password of Valkey}" "${CA:?the CA file, on this machine}"
export REDISCLI_AUTH
P=${P:-6379} T=${T:-6380}         # the plain port, the port with TLS
D=${D:-/etc/valkey/tls}           # on the Valkey hosts: ca.crt, valkey.crt, valkey.key
plain() { local h=$1; shift; valkey-cli -h "$h" -p "$P" "$@"; }
tls() { local h=$1; shift; valkey-cli --tls --cacert "$CA" -h "$h" -p "$T" "$@"; }
```

**How long is there?** `tools/vk-primary --certs` lists every server. `dnsd` has the one of
the primary in `/metrics`: `dns_valkey_cert_expires_seconds`.

### a) Renew a certificate

Put the new `valkey.crt` and `valkey.key` in place on each host, readable for Valkey. Then:

<!-- drill: tls-renew -->
```bash
for h in $HOSTS; do
  tls "$h" CONFIG SET tls-cert-file "$D/valkey.crt" tls-key-file "$D/valkey.key" \
    tls-ca-cert-file "$D/ca.crt"
done
```

Restart the Sentinels, one after the other. No daemon needs a restart. **It worked if**
`tools/vk-primary --certs` has no `PROBLEM`.

### b) It has expired already

Nothing new can connect, `valkey-cli` neither. Connections that are open go on; do not
restart anything. Put a new certificate of the same CA in place, and on each Valkey host
itself:

<!-- drill: tls-expired -->
```bash
valkey-cli --tls --insecure -h "${LOCAL:-127.0.0.1}" -p "$T" CONFIG SET \
  tls-cert-file "$D/valkey.crt" tls-key-file "$D/valkey.key"
```

`--insecure` checks nothing and sends the password: never use it to another host. Then
restart the Sentinels. The daemons connect again by themselves. If the CA itself has expired,
make a new one, put it in place everywhere, and restart Valkey, Sentinels and daemons.

### c) Another CA

1. Append the new CA certificate to the CA file, everywhere: on the Valkey hosts, and for each
   daemon and tool. Do a). Restart the daemons: they read the file at the start only.
2. Put the new server certificates in place and do a) again.
3. Take the old CA out of the files. Do a), and restart the daemons when it suits you.

### d) Turn TLS on, with everything running

It takes some minutes, and from step 3 to 5 **there is no failover**. One Valkey without
Sentinel: leave out steps 3 to 5.

1. Every daemon and tool must know the setting (upgrade first). Copy `ca.crt`, `valkey.crt`
   and `valkey.key` to `$D` on each Valkey host, readable for Valkey. Note the output of
   `tools/vk-primary`: the primary is the first of `HOSTS`.
2. Open the port with TLS. The plain one stays.

<!-- drill: tls-port -->
```bash
for h in $HOSTS; do
  plain "$h" CONFIG SET tls-cert-file "$D/valkey.crt" tls-key-file "$D/valkey.key" \
    tls-ca-cert-file "$D/ca.crt" tls-auth-clients no tls-port "$T"
  plain "$h" CONFIG REWRITE
  DNS_VALKEY_SENTINELS='' DNS_VALKEY_HOST=$h DNS_VALKEY_PORT=$T DNS_VALKEY_TLS_CA=$CA \
    tools/vk-primary --certs
done
```

   Go on only without a `PROBLEM`. (If Valkey cannot write its configuration file, `CONFIG
   REWRITE` says so: then make each change in the file too, here and below.)
3. **Stop the Sentinel on every host.** Running ones would undo step 4 after some seconds, and
   the replicas would lose the primary.
4. Move the replication, one replica at a time: the primary refuses changes while it has none.

<!-- drill: tls-replication -->
```bash
set -- $HOSTS
first=$1; shift
for h in $HOSTS; do plain "$h" CONFIG SET tls-replication yes; done
for h; do
  plain "$h" REPLICAOF "$first" "$T"
  until plain "$h" INFO replication | grep -q master_link_status:up; do sleep 1; done
  sleep 2
done
for h in $HOSTS; do plain "$h" CONFIG REWRITE; done
```

5. Give each Sentinel a **new** file. The old one lists the servers with their plain ports.
   This writes it; `SPW` is a **new** password for the Sentinels.

<!-- drill: tls-sentinel -->
```bash
cat > sentinel.conf << EOF
port 0
tls-port 26379
tls-replication yes
tls-auth-clients no
tls-cert-file $D/valkey.crt
tls-key-file $D/valkey.key
tls-ca-cert-file $D/ca.crt
requirepass $SPW
sentinel sentinel-pass $SPW
sentinel monitor dns ${HOSTS%% *} $T 2
sentinel auth-pass dns $REDISCLI_AUTH
sentinel down-after-milliseconds dns 5000
sentinel failover-timeout dns 60000
EOF
```

   Add what your old file has besides: `bind`, `dir`, `sentinel announce-ip`. It belongs to
   the user of Valkey, mode 0600: Sentinel writes to it. Start all three. After 15 seconds,
   on each host, `SENTINEL CKQUORUM dns` must say `OK 3 usable Sentinels`:

<!-- drill: tls-quorum -->
```bash
for h in $HOSTS; do
  REDISCLI_AUTH=$SPW valkey-cli --tls --cacert "$CA" -h "$h" -p "${S:-26379}" SENTINEL CKQUORUM dns
done
```

   The daemons cannot reach the Sentinels now. They stay with the primary that they know.
6. Give Valkey a second password, over TLS. The old one has crossed the network in clear.
   Without spaces in it:

<!-- drill: tls-password -->
```bash
for h in $HOSTS; do printf 'ACL SETUSER default ">%s"\n' "${NEW:?the new password}" | tls "$h"; done
```

   Then change the settings of **every** daemon, tool, timer and dashboard, and restart the
   daemons one after the other: `DNS_VALKEY_TLS_CA`, the new password, the new
   `DNS_VALKEY_SENTINEL_PASSWORD`, and without Sentinel also the port 6380. If a Valkey
   restarts before step 8, run the block again.
7. Nobody may be left on the plain port. This must print nothing:

<!-- drill: tls-who -->
```bash
for h in $HOSTS; do
  tls "$h" CLIENT LIST | grep "laddr=[^ ]*:$P " # laddr: the port that it came in on
done
```

   Then close it:

<!-- drill: tls-only -->
```bash
for h in $HOSTS; do tls "$h" CONFIG SET port 0; done
```

8. Take the old password away. With Sentinel, first tell the Sentinels the new one:

<!-- drill: tls-sentinel-password -->
```bash
for h in $HOSTS; do
  printf 'SENTINEL SET dns auth-pass "%s"\n' "$NEW" |
    REDISCLI_AUTH=$SPW valkey-cli --tls --cacert "$CA" -h "$h" -p "${S:-26379}"
done
```

<!-- drill: tls-old-password -->
```bash
export REDISCLI_AUTH=$NEW
for h in $HOSTS; do
  printf 'CONFIG SET masterauth "%s"\nCONFIG SET requirepass "%s"\nCONFIG REWRITE\n' "$NEW" "$NEW" |
    tls "$h"
done
```

**It worked if** `tools/vk-primary --certs`, with the settings of a daemon, has no `PROBLEM`,
and a change is accepted. Enable `valkey-certs.timer`.

### e) Back to plain connections

Possible as long as the plain port is open (before step 7; later, open it again first:
`tls HOST CONFIG SET port 6379`). Stop all Sentinels. Then:

<!-- drill: tls-back -->
```bash
set -- $HOSTS
first=$1; shift
for h in $HOSTS; do plain "$h" CONFIG SET tls-replication no; done
for h; do
  plain "$h" REPLICAOF "$first" "$P"
  until plain "$h" INFO replication | grep -q master_link_status:up; do sleep 1; done
  sleep 2
done
for h in $HOSTS; do plain "$h" CONFIG REWRITE; done
```

Start the Sentinels with their old files, and the daemons without `DNS_VALKEY_TLS_CA`. The
primary must still be the one in the old files; if not, change `sentinel monitor` in them.

---

## Practice

- **Every quarter,** with the newest real backup, on another machine:
  `dns-backup check FILE`. Better: do section 3 once, up to starting `dnsd`, on a machine
  that no secondary knows.
- **After each change** of hosts, passwords or keys: is the offline copy still right?
- `make check-sentinel` runs the planned failover of section 8, and kills servers.
- `make check-dr` runs sections 1 to 6 a with two servers and a client that validates.
  Nothing it gets may be wrong, and it must always get an answer.
- `make check-tls-switch` runs section 11 with three servers that are in use.
- `make check-anycast` runs two anycast nodes behind a router, and fails them in
  turn (section 9).
