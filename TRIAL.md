# Trial on three hosts

Before production: does it also work on your hosts, with your Valkey, your systemd and your
network? Everything here has passed on one machine, most of it in `make check-sentinel`,
`check-tls-switch` and `check-ksk-hsm`. On 2027-01-01 the main path of
parts 1 to 4 was also rehearsed with three network namespaces as hosts (Valkey 7.2, the
production build of `dnsd`, BIND as the parent). Not in that rehearsal: rows 6 and 7 of part 2,
steps 3 to 6 of part 3, steps 6 and 8 of part 4. **Not tried by anyone yet:** real hosts,
Valkey 8 or 9, the systemd units, a run of days.

Half a day for parts 1 to 4, then 8 days of waiting (part 5). Use a zone that nobody needs,
new passwords and a new CA. Nothing from here goes to production.

## The hosts

| Host | Runs |
|---|---|
| `h1` | Valkey (the first primary), Sentinel |
| `h2` | Valkey, Sentinel, `dnsd` |
| `h3` | Valkey, Sentinel, SoftHSM with `ksk-signer` |
| `desk` | your own machine: the parent zone (BIND), `tools/trial-watch`, `valkey-cli` |

- Use the Valkey version that production will have.
- The clocks must agree (`chronyc tracking`): TSIG and certificates depend on it.
- Open between the three: 6379, 6380, 26379. From `desk`: the same, and 53 on `h2`. From `h2`:
  53 on `desk`.
- `dnsd` is not on the host of the first primary, so that you can switch that one off and
  still get answers.

**Write down for each step:** passed or not, and the sums that `trial-watch` prints.

---

## Part 1: set up

1. On `desk`, in the repository: `make dns_server tools/dns-secret tools/ksk-signer` (or build on
   a host with the same system as the others). Copy to `/usr/local/bin`: `dns_server` to `h2`,
   `dns-secret` to `h2`, `ksk-signer` to `h3`.
2. Valkey and Sentinel on the three: README, "Valkey settings" and "Failover", with
   `repl-diskless-sync-delay 0`. The Sentinels get a `requirepass` and `sentinel sentinel-pass`.
3. In the shell on `desk`, with your addresses:

   ```bash
   H1=10.0.0.1 H2=10.0.0.2 H3=10.0.0.3 DESK=10.0.0.9 ZONE=trial.lab.test
   export DNS_VALKEY_SENTINELS=$H1:26379,$H2:26379,$H3:26379
   export DNS_VALKEY_PASSWORD=... REDISCLI_AUTH=$DNS_VALKEY_PASSWORD DNS_VALKEY_SENTINEL_PASSWORD=...
   vk() { set -- $(tools/vk-primary) "$@"; local h=$1 p=$2; shift 2
          valkey-cli ${DNS_VALKEY_TLS_CA:+--tls --cacert "$DNS_VALKEY_TLS_CA"} -h "$h" -p "$p" "$@"; }
   ```

4. The zone. `dnsd` makes the DNSSEC keys itself:

   ```bash
   KEY=$(openssl rand -base64 32)
   vk SET config:zone_name $ZONE
   vk SET config:soa_mname ns.$ZONE
   vk SET config:soa_rname hostmaster.$ZONE
   vk SET zone:$ZONE:NS:$ZONE "300|ns.$ZONE"
   vk SET zone:$ZONE:A:ns.$ZONE "300|$H2"
   vk SET config:tsig_key_name trial
   vk SET config:tsig_secret_b64 "$KEY"
   vk SET config:ddns_allow_suffix dyn.$ZONE
   (umask 077; printf 'key "trial" { algorithm hmac-sha256; secret "%s"; };\n' "$KEY" > trial.key)
   ```

5. `dnsd` on `h2`, `/etc/systemd/system/dnsd.service`. There is no unit of ours yet, so this one
   is part of the trial:

   ```ini
   [Unit]
   Description=simple-dns, authoritative server
   After=network-online.target
   Wants=network-online.target

   [Service]
   EnvironmentFile=/etc/simple-dns/dnsd.env
   ExecStart=/usr/local/bin/dns_server
   Restart=on-failure
   RestartSec=5

   [Install]
   WantedBy=multi-user.target
   ```

   `/etc/simple-dns/dnsd.env`, mode 0600: `LISTEN_PORT=53` and the three `DNS_VALKEY_` lines of
   step 3, without `export`. It starts as root, and gives that up once it has the port. If port
   53 is taken, it is mostly `systemd-resolved`: `DNSStubListener=no`.
6. The parent on `desk`: BIND with a zone `lab.test`, TTL 60, that has `trial NS ns.trial`,
   `ns.trial A` with the address of `h2`, and for each line of `dig @$H2 $ZONE CDS +short`
   a line `trial DS ...`. Raise its serial and `rndc reload` after every change.

**Passed if** `tools/trial-watch $H2 $ZONE trial.key $DESK` runs for a minute, and after
Ctrl-C every sum is 0.

---

## Part 2: failures

For each row: start `trial-watch`, wait 10 seconds, do it, wait as long as it says, Ctrl-C. Then
**wait until both replicas are back**, before the next row:

```bash
vk INFO replication | grep -E 'connected_slaves|^slave'     # 2, state=online, lag 0 or 1
```

Rows 1 to 4 begin with `h1` as the primary (`tools/vk-primary`). Row 1 is also the way to get
it back there.

| # | Do | Expect | In the rehearsal |
|--:|---|---|---|
| 1 | The planned move: RUNBOOK 8, `SENTINEL_HOST=$H3` | changes refused for up to 5 s | 1 s |
| 2 | `h1`: `systemctl kill -s KILL valkey`. If systemd restarts it at once, there may be no failover: also right | up to 15 s | 7 s |
| 3 | Pull the plug of `h1`, not a shutdown. Back after 2 minutes | up to 20 s | one change, refused after 8 s |
| 4 | Cut `h1` off from `h2` and `h3` (below). Mend after 2 minutes | the same. On `h1`, `SET x 1` says `NOREPLICAS` | nothing refused, one waited |
| 5 | Cut `h2` off, with `dnsd` on it | changes refused until it is mended, queries answered | the same |
| 6 | Reboot `h2` | no answer until it is up. `dnsd` starts by itself | not rehearsed |
| 7 | Reboot all three at once | comes back by itself, nothing lost | not rehearsed |

**Passed if** there is no failed query (except in 6 and 7), no lost change and no failed
validation. In row 3, and only there, a change of the very last second may be lost.

Cut off, on the host itself (here `h1`), and mend:

```bash
nft add table inet trial
nft add chain inet trial in '{ type filter hook input priority 0; }'
nft add chain inet trial out '{ type filter hook output priority 0; }'
nft add rule inet trial in ip saddr { 10.0.0.2, 10.0.0.3 } drop
nft add rule inet trial out ip daddr { 10.0.0.2, 10.0.0.3 } drop

nft delete table inet trial
```

During row 4 `desk` still reaches `h1`, which believes that it is the primary, and so does
`tools/vk-primary` there. That is so for every program that reaches only or first the side
that is cut off: its changes are refused, not lost.

---

## Part 3: TLS

1. Certificates: README, "TLS", one for each host with its own address.
2. `trial-watch` runs. RUNBOOK 11 d, all 8 steps, with the `systemctl` commands of your system.
   The settings of `dnsd` change in `/etc/simple-dns/dnsd.env`, those of `desk` in the shell.
3. Repeat rows 1, 3 and 4 of part 2. The commands need the new password.
4. RUNBOOK 11 a, with a certificate for 10 days (`-days 10`): `tools/vk-primary --certs` must say
   `PROBLEM`, and `dnsd` must warn within a minute. Then again with a good one.
5. `valkey-certs.timer` on one host: with the 10 days, `systemctl status valkey-certs` must say
   failed.
6. On `h1`, `tcpdump -A -i any port 6380` while changes run: nothing readable.

**Passed if** queries and changes fail only while `dnsd` restarts (2 seconds in the rehearsal), and
nothing is lost.

---

## Part 4: the KSK in SoftHSM

Short times for the trial only. In production they are an hour or more:

```bash
for k in ksk_publish_hold ksk_commit_hold rollover_publish_hold rollover_commit_hold; do
  vk SET config:zone:$ZONE:$k 300
done
vk SET config:zone:$ZONE:parent_servers $DESK
```

1. Encryption: README, "Encrypting private keys", with the class `ksksign` too. `dnsd.env` gets
   `DNS_SECRETS_FILE`. `dns-secret enable` must work **without** `--force`.
2. `h2`: `dns-ds-check.timer`. `h3`: SoftHSM, `softhsm2-util --init-token --free --label dnssec`, and
   the service `ksk-signer`, as its file and the README say. **Look here closely:** the user
   `ksk-signer` must be able to read and write the token directory. With `ProtectSystem=strict`
   that needs a drop-in, mostly `ReadWritePaths=/var/lib/softhsm/tokens`.
3. `trial-watch` runs until the end of this part. `ksk-signer create`, copy the token directory
   away as the backup, `ksk-signer start`.
4. When `dig @$H2 $ZONE CDS` has four lines, put these four DS into the parent. When it has two
   again, put those two. `dnsd` logs each step.
5. `vk SET config:zone:$ZONE:zsk_rollover_request $(date +%s)`. As soon as the log says
   "publish", pull the plug of the host of the primary. Back after 2 minutes.
6. The HSM is away: stop `ksk-signer.timer` for an hour. Nothing may fail.
7. The HSM is lost: move the token directory away, and do RUNBOOK 10 c with a new token.
8. Restore test: take a backup with `dns-backup`, and `dns-backup check` it on `desk`.

**Passed if** there was not one failed validation in the whole part, and `ksk-signer status`
shows only keys that are the zone's, with 13 days left.

---

## Part 5: eight days

The signatures of the HSM last 14 days and are renewed when 7 are left: that happens on day 7.

```bash
EVERY=60 nohup tools/trial-watch $H2 $ZONE trial.key $DESK > watch.log 2>&1 &
```

Put back the normal hold times. Leave it alone, and look once a day:

- `ksk-signer status`: the days go down to 7, then up to 13.
- On `h2`, `curl -s 127.0.0.1:8054/metrics`, `dns_ksk_sig_expires_seconds` and
  `dns_valkey_cert_expires_seconds`.
- Memory of `dnsd` and Valkey (`systemctl status`): it may grow in the first day, not after.
- `journalctl -p warning -u dnsd -u ksk-signer`.

At the end: `kill -TERM` the watcher, and read its sums in `watch.log`. It looks up only the
changes of the last hour.

**Passed if** the renewal came by itself, and every failure in `watch.log` has a reason that you
know.

---

## Then

Go to production only if every part has passed. For a step that has not, keep: the output of
`trial-watch`, `journalctl` of `dnsd`, Valkey and Sentinel on all hosts for those minutes, and
`valkey-server --version`.
