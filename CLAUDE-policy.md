# Response policy — filter DNS answers by who is asking

Feature spec for client-based response filtering in `dnsd` and `resolverd`: by
IP/CIDR, ASN, geographic location, and user or device identity. Anchors are
against `main` @ `0460878` (2026-11-16). **Status: D1–D6 decided
2026-12-27; status per Add below.**

| Add | Feature | Component | Status |
|----:|---------|-----------|--------|
| 1 | Policy engine: policies, identification, rules | libpolicy (new) | **Done** |
| 2 | Policy storage, activation, rollback, test tool | Valkey, apid, dashboard | **Done** |
| 3 | Enforcement in dnsd | dnsd | **Done** (`make check-policy-dnsd`) |
| 4 | Enforcement in resolverd | resolverd | **Done** (`make check-policy-resolverd`), including the token exception |
| 5 | ASN and location | libpolicy | **Done** (`make check-policy-geo`) |
| 6 | Identifying people and devices | apid, doh3d, dnsd, libdnswire | **Done** (`make check-policy-identity`, `check-doh3`) |
| 7 | EDNS Client Subnet | dnsd | **Done** (`make check-policy-geo`) |
| 8 | ASN from BGP routing data, with RPKI | tools (new), libpolicy | **Done** (`make check-bgp-asn`, `check-policy-geo`, `check-asnfeedd`); not yet run on a real table or ISP session |
| 9 | Several instances: `only-on`, sync checks | libpolicy, tools, dashboard | **Done** (`make check-policy`, `check-policy-dnsd`, `check-sync-policy`) |

Adds 1–3 are useful alone, for networks and address bindings. Add 4
needs `CLAUDE-DoH3.md` Add 1 before policy can apply to relayed clients. Roaming
devices need Adds 4 and 6, and `doh_backend=resolverd` or `doh3d`.

---

## What exists today

The client address decides whether a client is served, never which records it
gets: ACLs (`acl_allows`), RRL (`dns_server.c:5767`), cookies, and
`RESOLVERD_ALLOW`. There are no views, GeoIP or ECS. `build_query_resp` already
receives the real client address (`dns_server.c:7018`), including for DoH and
DoQ through PROXY v2.

## Read this first: what it can and cannot do

1. **At `dnsd`, the client is usually a resolver, not a person.** A rule on
   country or ASN sees the resolver's location. That resolver then caches the
   answer and gives it to all its users. At `resolverd`, clients connect
   directly, so rules apply to them.
2. **It is not a confidentiality boundary over plain UDP.** Source addresses can
   be forged, though the reply goes to the forged address. Use `verified=yes`
   (D2) where it matters.
3. **It does not cover copies of the zone.** AXFR/IXFR carries every record, so a
   secondary running other software applies no policy. All name servers for a
   zone need the same policy.
4. **Location data is approximate**, and VPN and mobile users often appear
   elsewhere. Do not rely on it alone for legal or safety restrictions.

---

## Decisions (2026-12-27)

### D1 — one engine, two enforcement points

A shared `policy.{c,h}` linked by `dnsd` and `resolverd`. It takes a client and a
question and returns a verdict. It does no I/O and never builds packets.

Rejected: a separate policy daemon (a network hop on every query), and filtering
in `apid`/`doqd`/`doh3d` (duplicates logic, misses plain DNS).

### D2 — a policy says who it applies to, then what they get

The configuration is an ordered list of self-contained policies. Each has:

- **`identify`** lines: who it applies to. Conditions on one line must all match;
  if there are several lines, any one is enough.
- **rules**: what those clients get. The first matching rule wins.
- **`default`**: `allow` or `deny` when no rule matches. If omitted,
  `config:policy_default` applies.
- **`asn-source`** (Add 8, not implemented yet): which ASN data this policy uses.
- **`only-on`** (Add 9, not implemented yet): the instances it applies to.

A client gets **the first policy that identifies it**, and only that one. A client
that no policy identifies gets `config:policy_default`.

    policy staff                                  # people and their devices
      identify  user=alice,bob  verified=yes      # bound by VPN or SSO
      identify  token=sha256:9f2c…  as=alice/phone
      identify  cert=sha256:41ab…   as=bob/laptop
      allow     zone=corp.example.com
      default   allow

    policy guests                                 # a network
      identify  net=10.20.0.0/16
      refuse    zone=corp.example.com
      nodata    zone=example.com  type=TXT
      default   allow

    policy romania                                # a location
      identify  country=RO
      identify  asn=64500,64501
      refuse    zone=corp.example.com
      filter    name=www.example.com  keep=192.0.2.0/24

    policy everyone
      identify  any
      refuse    zone=corp.example.com

**Order matters.** Put specific policies first. Above, Alice on the guest Wi-Fi
is still `staff`, because her token is checked before the guest network.

**Restrictions do not carry over.** Only one policy applies, so `romania` must
repeat the refusal of `corp.example.com`; without it, those clients would see the
internal zone, although `everyone` refuses it. The compiler warns when a name
refused by the final `identify any` policy is not mentioned in an earlier one.

`identify` conditions:

| Condition | Identifies | Source |
|-----------|-----------|--------|
| `net=` | a network: CIDRs, or `list:<name>` for a large list | client address |
| `asn=`, `country=`, `continent=` | an operator or location; `unknown` if no data | Add 5 |
| `user=` | a person | address binding |
| `device=` | a device | address binding |
| `role=` | people or devices with a role, such as `staff` | address binding |
| `token=` | a person or device, anywhere | DoH URL |
| `cert=` | a device, anywhere | client certificate |
| `verified=yes\|no` | whether the address is proven: TCP, TLS, relayed DoH/DoQ/DoH3, or a valid server cookie | connection |
| `any` | everyone | — |

`as=<user>/<device>` names whoever holds a token or certificate, for logs and
statistics. It does not make `user=` match.

Rule conditions describe the question only: `zone=` (the name and everything
below it), `name=` (exact), `type=`. Comma-separated values are alternatives.

| Action | Effect |
|--------|--------|
| `allow` | normal answer |
| `refuse` | REFUSED |
| `nxdomain` | name does not exist |
| `nodata` | name exists, no such type |
| `drop` | no reply |
| `tcp` | truncated reply, so the client retries over TCP |
| `filter keep=` / `remove=` | keep or remove A/AAAA addresses by CIDR; if none are left, `nodata` |

Options: `ttl=<max>` caps the TTL, `reason=` sets the EDE code. `mode=log` on a
rule records the match and carries on to the next rule; on a policy it applies to
every rule in it.

**There is no "not".** Use the order of policies and rules. A negated location
would silently match every client whose location is unknown.

**The cost of self-contained policies** is repetition: a token used in two
policies must be listed in both, and only the first can match. The compiler warns
about that.

### D3 — how each kind of client is identified

| To identify | Use | Works with | Limits |
|-------------|-----|-----------|--------|
| Networks | `net=`, `asn=`, `country=` | any DNS client | identifies a place, not a person |
| People on site or on VPN | `user=`, `role=` from bindings | any DNS client | needs a hook in DHCP, VPN or SSO; people behind one NAT address look the same |
| People and devices that move | `token=` | DoH with a custom URL | whoever has the URL has the identity, until it is revoked |
| Managed devices, servers, routers | `cert=` | DoT to `dnsd` only | certificates must be issued and renewed; few DNS clients support them |

Give each device its own token, not each person: a lost phone can then be revoked
alone.

Not accepted: a name in the TLS SNI (sent in clear and freely chosen), or a value
in an EDNS option. TSIG is deferred: `dnsd` has a single global key and does not
verify it on ordinary queries.

### D4 — default policy and failure behaviour

`config:policy_default` is `allow` (default) or `deny`. It applies in two cases:

| Case | `allow` | `deny` |
|------|---------|--------|
| No policy identifies the client, or its policy has no matching rule and no `default` | normal answer | REFUSED, EDE 18 (Prohibited) |
| Policy enabled, but no valid policy loaded yet | normal answer, **unfiltered** | SERVFAIL, EDE 14 (Not Ready) |

SERVFAIL in the second case tells clients the problem is temporary.

`dnsd` usually faces the public and `resolverd` known clients, so each can
override the shared value: `config:dnsd_policy_default` and
`config:resolverd_policy_default`.

- Changes apply live. An unrecognised value is rejected and the current one kept;
  at startup it counts as `deny`.
- With `allow` and no policy loaded, log an error every minute and set the
  metric `policy_loaded 0`: the server looks healthy but filters nothing.
- With `deny`, activation warns if nothing in the configuration allows anything,
  because every client would be refused. On `dnsd` it also warns if a zone's SOA, NS or DNSKEY
  is refused to everyone, which breaks resolution and validation of that zone.
- `deny` does not affect transfers, UPDATE or NOTIFY (Add 3).

Other failures:

| Situation | Behaviour |
|-----------|-----------|
| New policy does not parse | rejected; the current one stays active |
| Valkey unavailable while running | keep using the policy in memory |
| Location database missing | values are `unknown`; warn, and expose a metric |

### D5 — location database

libmaxminddb (Apache-2.0) and the MMDB format. The operator supplies the files;
the project ships none. DB-IP Lite is CC BY 4.0 (attribution). MaxMind GeoLite
needs an account, and old copies must be deleted within 30 days of a new release.

### D6 — recursive DoH over HTTP/2 (decided 2026-12-27)

Tokens are the way to identify devices that move, they need DoH, and most clients
that accept a DoH URL expect HTTP/2. So `apid`'s public DoH port can answer from
`resolverd`: `config:doh_backend=resolverd` (`CLAUDE-apid-http2.md` D3). One token
URL then works over HTTP/2 and HTTP/3, for all names.

---

## Prototype evidence (2026-12-27)

`dnsd` patched to hide `10.0.0.0/8` addresses from one client, on a signed zone,
answers validated with dnspython against the zone's DNSKEY:

| Records | Other clients | Filtered client |
|---------|---------------|-----------------|
| `10.1.1.1`, `192.0.2.1` | both, valid | `192.0.2.1` only, **valid** |
| `10.1.1.2` only | valid | NODATA, valid, proof without the A type |

Without the bitmap fix in Add 3, the second case returned a signed proof that
**lists A as existing** beside an answer saying it does not.

libmaxminddb 1.9.1, two 60,000-network test files: 535 ns for a country plus an
ASN lookup. A linear scan of 1,000 CIDRs: about 400 ns.

**Not prototyped:** the rule parser, resolverd, identity, ECS, and reload.

---

## Add 1: policy engine

### What to build

    typedef struct {
        client_addr_t addr;  int verified;
        const uint8_t *token, *cert;     /* SHA-256, proven, or NULL */
    } pol_client_t;                      /* bindings are looked up by address */

    typedef struct {
        int action;  int ede;  uint32_t ttl_max;
        const pol_filter_t *filter;
        const char *policy, *as;  uint32_t line;      /* logs and counters */
    } pol_verdict_t;

    int  policy_compile(const char *text, policy_t **out, char *err, size_t errlen);
    void policy_eval(const policy_t *, const pol_client_t *, const char *qname,
                     uint16_t qtype, pol_verdict_t *out);

1. Evaluation has two steps: find the client's policy, then its rule. The first
   does not depend on the question, so TCP, TLS and QUIC connections may keep the
   result until the policy version or the binding changes.
2. Compile to an immutable structure. Readers take a reference and swap
   atomically; a query uses **one** policy version from start to finish.
3. CIDR sets become a prefix trie for each address family. Reuse
   `acl_entry_parse` for syntax.
4. Look up ASN and location only when a policy needs them, at most once per query.
   Tokens and certificates go in a hash table.
5. Limits: 256 policies, 4,096 rules, 10,000 tokens and certificates, 200,000
   prefixes. Exceeding one is an error.
6. Reject at compile time, with a line number: a policy with no `identify` line
   (write `identify any` if that is intended); duplicate policy names; client
   conditions in a rule, or question conditions in `identify`; unknown keywords; a
   token that is not a SHA-256 hash; a CIDR with host bits set; `filter` without
   `keep` or `remove`; `nxdomain` with `type=` (a name cannot be missing for one
   type only); `nxdomain` on a zone apex.
7. Warn about policies and rules that can never match, such as anything after
   `identify any`, and a token or certificate listed twice. Also warn about
   restrictions that do not carry over (D2).

### Guardrail (do NOT)

- **Do NOT** ignore lines that fail to parse. One bad line rejects the policy.
- **Do NOT** let an unknown client (`family 0`) match any `net=` condition.
- **Do NOT** combine rules from several policies for one client.
- **Do NOT** allocate memory in `policy_eval`.

### Acceptance

Unit table for every condition, action and rejection above; `make fuzz-policy`
on the parser; under 2 µs per evaluation with 1,000 rules and 100,000 prefixes.

---

## Add 2: storage, activation, tooling

### What to build

| Key | Writer | Meaning |
|-----|--------|---------|
| `policy:<ver>:rules[:<n>]` | dashboard, apid | policy text, split into 60 KB chunks, 2 MB in total |
| `policy:<ver>:manifest` | dashboard, apid | number of chunks and SHA-256 of the whole, for rules and each list |
| `policy:<ver>:list:<name>[:<n>]` | dashboard, apid | CIDR list, split into 60 KB chunks |
| `policy:active` | dashboard, apid | version in use |
| `policy:bind:<ip>` | DHCP, VPN or SSO hook | `user=…;device=…;role=…;source=…`; **must** have a TTL |
| `config:policy_enabled` | dashboard, apid | default `0` |
| `config:policy_default` | dashboard, apid | `allow` (default) or `deny` (D4) |
| `config:dnsd_policy_default`, `config:resolverd_policy_default` | dashboard, apid | optional override for one daemon |

1. Versions are written completely, then `policy:active` is switched. Rollback is
   switching it back. Keep the last 10.
2. The size limit comes from `VKC_BUF`, 64 KB (`dns_wire.h:595`). Check every
   chunk against the manifest: a missing or cut chunk is an error, never a shorter
   policy.
3. Daemons watch `policy:active` and `policy:bind:*` through keyspace
   notifications. Bindings are held in memory with their own expiry, so there is
   no extra Valkey round trip per query.
4. `apid`, management port only: `POST /policy/check`, `/policy/put`,
   `/policy/activate`. Activation compiles first and fails with the error text.
5. `tools/policy-test`: given a policy, client, name and type, print the verdict
   the policy that identified the client and why, and the rule that
   matched. It links the real engine.
6. Dashboard: editor with check, version list with rollback, hits per policy and
   rule, and a button that creates a token, shows its URL once, and stores only the
   hash.
7. Schema 1.2 (additive), ownership-table rows, format registry.

**Mixed versions:** an older daemon ignores `policy:*` and answers everyone. Add
a startup check to the upgrade notes; the schema gate does not stop it.

### Acceptance

- A bad version cannot be activated; the running policy is unaffected.
- Switching under load: every answer matches the old or the new policy, never a
  mixture.
- Both daemons pick up a change within 1 s and after a Valkey reconnect.
- Every cell of the D4 default table, for the shared value and each override.
- An invalid `policy_default` never turns `deny` into `allow`.

### Notes from the implementation

- A policy is handed over as one text, the **bundle**: the rules, then a
  `%list <name>` section for each list. apid, `tools/policy-test` and the
  dashboard share it; the keys stay as in the table above.
- `policy:seq` numbers the versions.
- Versions are checked against the zones in `zone_table:*` and
  `config:zone_name` at the time of compiling.
- The token in `token=sha256:` is hashed as written in the URL (the SHA-256 of
  the base64url string). `tools/policy-test token` makes one.
- The dashboard runs `tools/policy-test` (`make policy-tools`), so it has no
  second implementation of the format.
- `policy_live.{c,h}` is the runtime both daemons share. It polls the settings
  and `policy:active` every 500 ms, so a change needs no keyspace event and
  survives a Valkey restart.
- A SOA query for a zone's apex from an address in its transfer list is not
  judged, so that `deny` does not stop a secondary's serial check.
- In dnsd, `nxdomain` on the apex, and `nodata` on the apex SOA, NS, DNSKEY,
  CDS, CDNSKEY and DS, are ignored.
- resolverd applies the filter to DNS64's source addresses too, so a removed
  address does not return inside a synthesized AAAA.
- resolverd resolves a CNAME chain before it can judge the targets: a name
  blocked by its own name sends no upstream query, a blocked target does.
- Hit counts come from dnsd's `/metrics`. resolverd only logs.
- Not covered by a test: `srp:` records (same path as `zone:`), the DoT, DoH and
  DoQ listeners one by one (TCP and PROXY v2 are tested), a Valkey reconnect,
  and the 1 % throughput bound with policy disabled (not measured).

---

## Add 3: dnsd

### What to build

1. **Evaluate once**, in `build_query_resp` after the zone is chosen
   (`dns_server.c:7111`), and in `forward_dispatch_udp` (`:12658`), which handles
   UDP forwarding before `dns_process` is reached.
2. **`refuse`, `drop`, `tcp`**: return early. REFUSED copies the question and
   carries EDE 18 (Prohibited).
3. **`nxdomain` / `nodata`**: skip record lookup and use the existing negative
   path (`:7886`), so signed zones get a valid compact-denial proof.
4. **`filter`**: remove addresses in `emit_addr_rrset` (`:6430`) **before** the
   health filter (`:6450`). When no healthy address is left, that filter falls
   back to all addresses, which would bring back the removed ones.
5. **Other sources of addresses** do not pass through `emit_addr_rrset`: `ddns:`
   records, static records and static wildcards. Check A/AAAA in `emit_rr`
   (`:6123`) as well, so a new path cannot skip the filter.
6. **Glue** in referrals (`:7276`) is filtered too. If a name server's addresses
   are all removed, the delegation breaks for that client; warn at activation.
7. **Denial proof.** When policy hides the type being asked for, remove it from
   the type list from `name_types_present` (`:7892`) before
   `add_compact_denial`.
8. **Never filter** SOA, NS, DNSKEY, CDS, CDNSKEY and DS at the apex with
   `nodata`. Hiding them breaks validation. `refuse` still applies to them.
9. `verified` is true for TCP and TLS, for a query with a PROXY v2 header, and
   for a client that passed `cookie_verify` with a server cookie. That function
   also returns 1 for clients that sent **no** cookie (`:5960`), so test for the
   cookie as well.
10. RRL still applies to REFUSED and truncated replies made by policy.

### Guardrail (do NOT)

- **Do NOT** filter after signing. The signature covers the whole record set.
- **Do NOT** put filtered values in `rcache`. It holds stored values and must
  stay independent of the client.
- **Do NOT** apply policy to UPDATE or NOTIFY; they have their own access rules.
- **Do NOT** filter AXFR/IXFR. Refuse a transfer outright or send it complete.

### Acceptance

- The prototype table above, for NSEC and NSEC3 zones.
- Filtering with every allowed address marked down never returns a removed
  address.
- `filter` applies to `zone:`, `ddns:`, `srp:`, static and wildcard records, to
  ANY, and to glue.
- The same client gets the same verdict over UDP, TCP, DoT, DoH and DoQ, unless
  its policy uses `verified=`, `token=` or `cert=`.
- `delv` or dnspython validates every negative answer.
- With policy disabled, throughput is within 1 % of today.

---

## Add 4: resolverd

### What to build

1. Pass the client to `build_dns_response` (`resolverd.c:4221`; three callers).
   Evaluate after `RESOLVERD_ALLOW` and after the DDR answer, **before**
   `dns_resolve` (`:4274`), so that a blocked name causes no upstream query.

   **Exception for tokens.** `RESOLVERD_ALLOW` admits private addresses only by
   default, so a phone on mobile data would be refused. A client whose token was
   passed with a valid HMAC (Add 6) **and** is listed in the active policy skips
   `RESOLVERD_ALLOW`. Everyone else is still checked by address. Opening the list
   to the internet instead would create an open resolver.
2. `filter` acts on the resolved result, after the cache. The cache stays shared
   and unfiltered.
3. Prefetch and aggressive NSEC work on cached data and need no change.
4. Default EDE for `nxdomain` and `nodata`: 15 (Blocked). Use `reason=censored`
   (16) for an external legal requirement and `reason=filtered` (17) when the
   client asked for filtering. `dnsd` sends none by default, since it would
   reveal that the name exists.
5. `zone=` and `name=` also match CNAME targets in the answer, otherwise an alias
   avoids the rule.
6. `verified` is never true for plain UDP: resolverd issues no server cookies.

Clients that validate DNSSEC themselves will reject changed answers for signed
names. That is correct; document it.

### Guardrail (do NOT)

- **Do NOT** store policy results in the cache or in `cache:*`.
- **Do NOT** present policy as access control for the resolver itself.
  `RESOLVERD_ALLOW` stays and runs first. A known token is the only exception.

### Acceptance

- Two clients with different rules get different answers for the same cached name,
  in either order.
- A blocked name sends no upstream query.
- A CNAME to a blocked name is blocked.
- From a public address, with the default `RESOLVERD_ALLOW`: a valid token is
  answered; no token is REFUSED; a revoked token is a 404; a token without a valid
  HMAC is REFUSED. With policy disabled, all are refused or 404.

---

## Add 5: ASN and location

### What to build

1. `config:policy_geo_country_db` and `config:policy_geo_asn_db`: file paths.
   libmaxminddb is optional at build time. Without it, a policy that uses these
   conditions is rejected.
2. Open the files before the sandbox. To allow updates without a restart, the
   directory must be inside the chroot and readable after privileges are dropped;
   otherwise log that a restart is needed.
3. Check once a minute for a new file, open it, test it with one lookup, swap,
   and close the old one when no query is using it.
4. Private, loopback and unlisted addresses are `unknown`.
5. Use `country.iso_code` (where the address is used), not `registered_country`,
   and `continent.code`.
   City-level rules are out of scope: accuracy does not support them.
6. Metrics: database age, lookup failures, share of `unknown` clients.

### Guardrail (do NOT)

- **Do NOT** read a number without checking its type. The ASN may be stored as 16
  or 32 bits. Reading the wrong field returned 261108 for AS64500 in testing.
- **Do NOT** overwrite a database file in place. It is memory-mapped, so a
  shortened file crashes the daemon. Write a new file and rename it.
- **Do NOT** download databases from the daemon.

### Notes from the implementation

- `policy_geo.{c,h}` holds the databases. Only `dnsd`, `resolverd` and
  `tools/policy-test` are linked with libmaxminddb.
- `apid` and `doh3d` load policies only to check tokens, so a location rule does
  not stop them. `put` and `activate` accept location rules once a database
  path is configured; each daemon still checks for itself when it loads.
- A configured database that does not open leaves its conditions matching
  nothing, and is logged. Rejecting the policy instead would leave `dnsd`
  answering unfiltered under the default `allow`.
- `POLICY_GEO_CHECK_SECS` shortens the one-minute check, for tests.
- `resolverd` has no `/metrics`, so the database metrics are `dnsd`'s only.

### Acceptance

- Known addresses give the expected ASN and country, for 16-bit and 32-bit ASNs
  and both address families.
- A corrupt or missing file never replaces a good one.
- Replacing the file under load: no errors, no restart.

---

## Add 6: identifying people and devices

### Address bindings: `user=`, `device=`, `role=`

1. Format: `user=alice;device=laptop7;role=staff;source=vpn`, at
   `policy:bind:<ip>`, with a TTL no longer than the lease or session.
2. Ship `tools/policy-bind` (`add`, `remove`, `list`) and example hooks for a
   DHCP server and a VPN. The hook must also remove the binding at disconnect.
3. Give the hook its own Valkey user, limited to `policy:bind:*`.
4. The compiler warns if `user=` or `role=` is used without `verified=yes`: over
   plain UDP, another host can forge the bound address. With it, clients need TCP,
   TLS or DNS cookies, so add a policy with a `tcp` rule for bound clients that
   are not verified yet. `resolverd` issues no cookies, so there plain UDP is
   never verified.

### Tokens: `token=`

1. URL: `https://<host>/dns-query/<token>`. Tokens are 128 random bits or more,
   base64url. The policy holds only `sha256:<hash>`.
2. `apid` and `doh3d` hash the token, check it against the active policy through
   libpolicy, and pass the hash on. An unknown token is a 404, so a revoked device
   fails visibly instead of falling through to a network policy.
3. `/dns-query` with no token still works, and is identified by address.
4. Both HTTP specs answer 404 for any path but `/dns-query` today; update them.
5. Revoking means activating a version without the hash. It applies to open
   connections at their next query.

### Certificates: `cert=`

1. Match the SHA-256 of the public key of a certificate that verified against the
   configured CA.
2. dnsd's DoT listener demands a certificate from everyone or no one
   (`dot_require_client_cert`). Add an optional mode: ask, and accept its absence.

### Passing it to the DNS daemons

A custom PROXY v2 TLV (type `0xE0`) carries the token hash beside the client
address. `proxy_v2_parse` skips TLVs today (`dns_wire.c:1466`). Any local process
can send such a header from loopback, so the TLV includes an HMAC over the
address, hash, time and query, with a key shared by the relays. Without a valid
HMAC, ignore the token and keep the address.

### Guardrail (do NOT)

- **Do NOT** log tokens, their hashes, or URLs that contain them. Log `as=`.
- **Do NOT** store tokens in clear, or compare hashes with `strcmp`.
- **Do NOT** accept a binding with no TTL: the address will be reassigned.
- **Do NOT** let answers that depend on a client be cached by HTTP proxies: send
  `cache-control: no-store` while policy is enabled.

### Acceptance

- **Network:** a client on the guest network gets `guests`.
- **Person:** after the hook binds her address, Alice gets `staff`; within 1 s of
  the binding ending, she does not.
- **Moving device:** the same token gives `staff` from two unrelated networks, one
  of them the guest network.
- A revoked token gets 404; other devices of the same person keep working.
- A certificate from another CA, or an unlisted one, does not match.
- A forged TLV from another local process gives no identity.

---

### Notes from the implementation

- The TLV value is version, time, token hash and HMAC-SHA256. The MAC covers a
  label, the client address, the hash, the time and the query, and is accepted
  10 s either way. The key is `config:policy_token_key`.
- Tokens are accepted on apid's TLS listeners only; on a cleartext port the path
  is a 404.
- With a token but no key configured, apid answers 503 rather than relaying the
  query without the identity.
- A binding is cached 500 ms. If Valkey is away it is kept, never past its TTL.
- With `dot_ask_client_cert`, a certificate that does not verify fails the
  handshake; presenting none is accepted.
- A certificate identifies only on dnsd's DoT listener.

---

## Add 7: EDNS Client Subnet (optional)

**Done.** Built 2026-12-28 on request; as built, below the list.

Lets `dnsd` see part of the end user's address when a resolver sends it (RFC
7871). It is on the skipped list as "privacy-fraught" (`CLAUDE-rfc-skipped.md:152`),
and the RFC itself recommends leaving it off by default. Do it only if location
rules at `dnsd` prove too coarse without it.

1. `config:ecs_allow`: resolvers whose ECS data is used. Empty by default.
2. Use the subnet for `asn`, `country` and `continent` only, never for `net=` or
   any identity.
3. Echo the option exactly. Set the scope to the source prefix length when an
   ECS-dependent rule was considered, otherwise 0.
4. **Only `filter` may depend on ECS.** Resolvers treat negative answers as valid
   for everyone (§7.4), so a location-based `nxdomain` or `nodata` would spread to
   all their users. If a filter would leave nothing, ignore ECS for that query.
5. Malformed option: FORMERR. Private address in it: ignore it and use the
   resolver's address (§10).

As built:

- Only queries from a listed resolver are checked, so a malformed option from
  anyone else is ignored, like any unknown option.
- The policy is evaluated for the resolver and for the subnet; the subnet's
  result is used only if both are `allow` or `filter`. So a subnet can neither
  cause nor lift a `refuse`, `drop`, `tcp`, `nxdomain` or `nodata`.
- Only answers from a zone use it. `rpki=` and `upstream=` follow `asn=`.
- "Considered" means: the active version has location or ASN conditions and the
  answer holds records. Negative answers carry scope 0.
- "A filter would leave nothing": every address collected was removed; the query
  is then built again without the subnet. Policy hit counts and log lines for
  such a query show the rule the subnet matched.
- `resolverd` does not send or read the option.

---

## Add 8: ASN from BGP routing data

### What it is

`asn=` reads a supplied database that says who an address block is registered to
or usually used by, refreshed weekly or monthly. BGP says who **announces** it
now. This adds a database built from routing tables, and two conditions that only
routing data can answer.

    policy partners
      identify  asn=64500  rpki=valid        # announced by 64500, and authorised
      allow     zone=partner.example.com

    policy hijack-suspects
      identify  rpki=invalid
      refuse    zone=example.com

The database comes from up to three sources: a file supplied by hand (`offline`),
public route collectors (`online`), or a BGP session with the ISP's router
(`live`). `config:policy_asn_priority` lists those in use, best first. In every
case the daemons only read a file, which the existing reload in `policy_geo.c`
picks up. `dnsd` and
`resolverd` never speak BGP or download anything.

### What it can and cannot prove

- An announcement is a claim. Anyone who can announce a prefix can appear under
  the ASN they choose to put at the end of the path.
- `rpki=valid` means the prefix holder authorised that origin. An attacker can
  still prepend the authorised ASN to a forged path (RFC 6811 §6). So `asn=` with
  `rpki=valid` is good for routing-related decisions, **not** for protecting
  sensitive names. Use `token=` or `cert=` for those.
- `upstream=` is what collectors see, not the path between this client and you.
- At `dnsd` it describes the client's resolver, as in "Read this first".

### Evidence (2026-12-28, `main` @ `1edf7eb`)

`policy_geo.c`, unmodified, with generated BGP-style files:

| Check | Result |
|-------|--------|
| `/24` with its own origin inside a `/16` | the `/24`'s ASN, elsewhere the `/16`'s |
| The same for IPv6, `/48` in `/32` | correct |
| 32-bit ASN (4200000001) | correct |
| Prefix with two origins | first one only; the second is ignored |
| 1,000,000 IPv4 prefixes | 9.3 MB file, built in 30 s (Python `mmdb_writer`), about 400 ns per lookup |

So a BGP file with an `autonomous_system_number` field works in
`config:policy_geo_asn_db` **today**, with no code change.

`live` was tried end to end: two BIRD 2.14 instances with a password-protected BGP
session, IPv4 and IPv6; BIRD exporting its table as MRT; a small parser and
`mmdb_writer`; then the unmodified lookup. All addresses returned the right ASN.
Two things to design for:

- **When the session dropped, the next exports were empty**, within seconds.
  Publishing them would have erased the database.
- The table included the default route, which would give every unlisted address the
  ISP's ASN.

Not tried: a real full table, RouteViews or RIS files, RPKI, memory use.

### Decisions (2026-12-28)

**D7 — sources and their priority: `config:policy_asn_priority`**

An ordered, comma-separated list of `live`, `online`, `offline` and `db`. The first
has the highest priority. A source that is not listed is off. Default: `db`, the
supplied database of Add 5, which is today's behaviour.

    config:policy_asn_priority = live,online,offline,db

| Source | Data | Who does what | Typical age |
|--------|------|---------------|-------------|
| `offline` | a file supplied by the DNS administrator | the administrator replaces it by hand | whatever they choose |
| `online` | RouteViews and RIPE RIS table dumps | `asnfeedd` downloads and builds on a schedule | 2 to 8 h, plus the build |
| `live` | an active BGP session with the ISP's router | BIRD holds the session, `asnfeedd` builds from its table | 15 min |
| `db` | the supplied ASN database (`config:policy_geo_asn_db`), no RPKI or upstreams | the operator, as in Add 5 | weeks |

Rules:

1. **One source answers everything at a time:** the first in the list whose file is
   present, readable and not expired. If none is, the ASN is `unknown`.
   One exception: when `db` is **last** in the list, it also answers for addresses
   that the source in use does not list at all.
2. **Sources are never mixed address by address.** A narrow route missing from one
   source would be answered by a wider route in it, and hide the correct narrow
   route in the next. The import-policy trap in step 6 is the same problem.
3. **Every listed source is kept up to date**, not only the one in use, so that a
   switch is immediate.
4. A source is left when its file **expires**, not when its session or download
   first fails (D10). For a faster switch, lower that source's maximum age.
5. A better source is used again as soon as it publishes a new file.

Examples:

| List | Effect |
|------|--------|
| `live,online,offline` | ISP table; public data after 6 h without a session; the manual file as last resort |
| `online,offline` | no BGP session needed |
| `offline` | manual only; `asnfeedd` is not needed |
| `offline,live` | the manual file wins for as long as it exists. `live` is used only if it is removed, or given a maximum age |

**D8 — separate files.** One directory, `config:policy_bgp_dir`, holds
`live.mmdb`, `online.mmdb` and `offline.mmdb`. `db` keeps its own path.

**D12 — a policy can name its own source.** One optional line per policy:

    policy partners
      asn-source  online
      identify    asn=64500  rpki=valid
      allow       zone=partner.example.com

    policy isp-customers
      asn-source  live,online
      identify    upstream=64496

    policy others
      identify    asn=64510                 # no asn-source: the priority list

- It applies to `asn=`, `rpki=` and `upstream=` in that policy, and to nothing
  else. `country=` and `continent=` are not affected.
- It **replaces** the priority list for that policy. The rules of D7 apply to it.
- **There is no hidden fallback.** If the named sources are missing or expired, the
  ASN is `unknown` and the `identify` line does not match, so the client goes on to
  the next policy. To fall back, write a list.
- Each source must also be in `config:policy_asn_priority`, which is what keeps it
  up to date. To use one for a single policy only, put it at the end. Otherwise
  activation is refused.
- Two policies can see different ASNs for the same address. That is intended.
- Upgrade every daemon before activating a policy that uses `asn-source`, `rpki=` or
  `upstream=`. An older one rejects the whole configuration as unknown syntax.

**D9 — BIRD speaks BGP, not our code.** A BGP implementation is a large,
exposed parser. BIRD is maintained, exports MRT, and was tested here. FRR can
replace it: `asnfeedd` only needs a directory of MRT files.

**D10 — when the session drops, the last database is kept until it expires.**
`asnfeedd` keeps the file; `config:policy_bgp_live_max_age` (6 h by default, `0` for
never) decides how long. Then the next source in the list takes over. The clock
starts at the last build made **while the session was up**. This covers every kind
of failure, including a restart of BIRD or of the host.

BIRD can also keep routes itself (graceful restart, RFC 4724, and long-lived
graceful restart, RFC 9494). Tested with BIRD 2.14 at both ends:

| Event | Routes in BIRD |
|-------|----------------|
| ISP router crashes, both options on | kept (52 s observed) |
| ISP shuts the session down on purpose | **removed at once** |
| Options off, or not supported by the ISP | removed at once |

So it is not enough alone, and it hides the age: BIRD goes on exporting the kept
routes with a new timestamp. Leave both options off in the template, and in any
case build only while the session is `Established`.

**D11 — received routes go through an import policy.** It is an ordinary BIRD
filter in its own file, `import-policy.conf`, included by the template. The
administrator edits it and runs `birdc configure`; routes are re-evaluated without
dropping the session (tested).

### Process layout

    ISP router ─BGP─ BIRD ─MRT─┐          ┌─ live.mmdb ────┐
                               ├ asnfeedd ┤                ├─ dnsd, resolverd
    RouteViews, RIS ─HTTPS─────┘          └─ online.mmdb ──┤  (pick the first
    administrator ───────────────────────── offline.mmdb ──┘   usable one)

`asnfeedd` runs as its own user. It has no DNS role, may run on another host, and
is not needed if only `offline` is listed. It can write only the database
directory, which the DNS daemons can only read. **The daemons choose the source**,
so the switch still happens if `asnfeedd` itself has stopped.

### Settings

| Key | Default |
|-----|---------|
| `config:policy_asn_priority` | `db` |
| `config:policy_bgp_dir` | — |
| `config:policy_bgp_live_max_age` | 6 h |
| `config:policy_bgp_online_max_age` | 48 h |
| `config:policy_bgp_offline_max_age` | 0 (never) |
| `config:policy_bgp_live_interval` | 15 min |
| `config:policy_bgp_online_interval` | 2 h |
| `config:policy_bgp_live_min_peers` | 1 |
| `config:policy_bgp_online_min_peers` | 3 |
| `config:policy_bgp_collectors` (`online`) | `routeviews:route-views2,ris:rrc00` |
| `config:policy_bgp_mrt_dir` (`live`) | `/var/lib/asnfeedd/mrt` |
| `config:policy_bgp_own_asn` (`live`) | — |
| `config:policy_bgp_rpki_file` (`live`, `online`) | — |

- `policy_asn_priority` is applied live. An empty list, an unknown name or a
  duplicate is rejected and logged, and the current list stays.
- Changing the list deletes no file. A source removed from it stops updating and is
  ignored, also by policies that name it. Log which ones.
- Warn if a source can never be reached because one before it never expires, such as
  `offline,live` with the default age.
- Warn if the file in use lists fewer than half the prefixes of the next one. A
  short hand-made `offline` file placed first would hide all other routing data; it
  is a full database, not a list of corrections.
- The peer address, ASNs and session password are in BIRD's configuration, not in
  Valkey.

### What to build

1. **`tools/bgp-rib-extract`** (C): reads MRT `TABLE_DUMP_V2` (RFC 6396) and
   writes, per prefix, each origin, the number of peers that see it, and the
   direct upstreams. It streams: collector files can exceed 1 GB. It also accepts
   plain `prefix asn` lines.
2. **`tools/bgp-asn-build`** (Python, `mmdb_writer`): turns that into an MMDB. Used
   by `asnfeedd`, and by hand for `offline`.
   - `autonomous_system_number`: the origin most peers see, so existing readers
     work.
   - `origins`: up to 8 of `{asn, rpki, peers}`; `upstreams`: up to 8.
   - Optional RPKI input: the validated list exported by Routinator or
     rpki-client (JSON). States follow RFC 6811 §2. With no such file, the state
     is absent, which reads as `unknown`, not as `not-found`.
   - `build_epoch` is the time of the **oldest routing table used**, not the time
     of the build.
3. **Filtering.** Ignore an origin seen by fewer than `min_peers`. Ignore default
   routes, reserved addresses, private and reserved ASNs, and prefixes longer than
   `/24` or `/48` (`--allow-long`). A path ending in an AS_SET has no origin.
4. **Refuse to publish** a file if: it is empty, or lacks a family the last one from
   **the same source** had; a family's prefix count changed by more than 10 % since
   the last one; or a prefix listed in `--expect prefix=asn` is wrong. Keep the old
   file and report it. After an intended change, such as a new import policy, the
   administrator accepts the next build once with `bgp-asn-build --accept-next`.
   Publish by writing a new file and renaming it.
5. **`asnfeedd`** (Python): keeps every listed source up to date, independently of
   each other, and writes the status of each to `stats:asnfeed:<source>:*`.
   - **`offline`:** does nothing but report the file's age. The administrator
     copies a finished MMDB to the path, or runs `bgp-asn-build --publish`, which
     applies step 4.
   - **`online`:** downloads the newest table of each collector over verified
     HTTPS, from the two projects' fixed host names only, with size and time
     limits on both the compressed and the unpacked data. If one collector fails,
     use the others; if all fail, keep the file. Add a random delay so that
     installations do not all download together, and never fetch the same table
     twice. RIS has terms for commercial use, including attribution: link to them
     in the README.
   - **`live`:** takes the newest complete MRT files from BIRD and deletes older
     ones. After the session comes up, wait 10 minutes for the full table before
     building. While the session is not
     `Established`, build nothing, even if BIRD still exports routes.
6. **Import policy** (`tools/asnfeed/import-policy.conf.example`), for IPv4 and
   IPv6. The shipped default rejects the default route, reserved addresses, private
   and reserved origin ASNs, and paths longer than 50. Commented examples: select
   by the ISP's communities, by prefix length, by ASN in the path.

   **Rejecting a specific route changes the answer; it does not remove it.** The
   address then matches the wider route that covers it. In the test,
   `185.0.7.0/24` announced by AS666 was rejected inside `185.0.0.0/16` of AS3257,
   so its clients would have counted as **AS3257**: a rejected hijack gets the
   victim's identity. Therefore:

   - To distrust a route, **mark it** instead: add the large community
     `(<own ASN>, 1, 0)`. `bgp-asn-build` writes the prefix as `unknown`, so the
     covering route does not apply. BIRD exports the mark in MRT (tested).
   - Do not reject RPKI-invalid routes. The builder labels them, and `rpki=invalid`
     can only match if they are present.
   - `reject` is right for routes with no covering route, or where falling back to
     it is intended.

   The filtering in step 3 still applies afterwards, whatever the policy says.
   `config:policy_bgp_own_asn` tells the builder which community to look for.
7. **BIRD template** (`tools/asnfeed/bird.conf.example`): import everything,
   **export nothing**, an import limit, a session password or TCP-AO if the ISP
   supports it, TTL security, routes never installed in the kernel, and the `mrt`
   protocol writing to the shared directory.
8. **Lookup.** `asn-source` is parsed beside `default` and stored per policy. Look up
   each source at most once per client, and only when a policy that needs it is
   reached. Add the three files to the enum (`policy_geo.c:54`), choose one by
   list, presence and age once a second and when a file changes, and fill `origins`,
   `upstreams` and the source in `pol_geo_t` (`policy.h:56`). Read the path, source
   and maximum age in `reload_geo` (`policy_live.c:154`).
9. **Conditions**, beside `asn=` (`policy.c:378`, matched at `:968`):

   | Condition | Matches |
   |-----------|---------|
   | `asn=` | any listed origin of the longest matching prefix |
   | `rpki=valid\|invalid\|not-found\|unknown` | the state of an origin. With `asn=` on the same line, **the same origin** must satisfy both |
   | `upstream=` | a direct upstream of the origin |

   `rpki=` and `upstream=` need a BGP database: reject the policy otherwise, as
   `asn=` is rejected without a location database.
10. **Freshness**, checked in the daemons: compare each source's maximum age with its
    `build_epoch`. Beyond it, the source is skipped. With none left, the ASN is
    `unknown`. An `offline` file never expires
    by default, but warn once it is 30 days old.
    **Switching** changes answers without a policy change: discard identification
    results kept for open connections (Add 1, step 1), log the old and new source
    with the reason, and set `policy_bgp_source{source="…"}`.
11. **Warnings** at activation: `asn=` in a policy that allows something the default
    denies, without `rpki=valid`; and a policy that refuses or hides something and
    names a single source, because clients get past it when that source is
    unavailable.
12. **`tools/policy-test`** prints the matched prefix, origins, RPKI states,
    upstreams, source and age. The dashboard shows the list, the source
    in use and why, any policy with its own `asn-source`, and for each source its age, last error and, for `live`, the
    session state.

### Notes on `live`

- **Ask the ISP for a full table.** Many send only a default route, which is useless
  here; the empty-file check reports it.
- It shows one network's view. A prefix with several origins appears with the one
  the ISP chose, so `online` detects such conflicts better.
- `upstream=` is meaningful, but always along the ISP's path.
- The DNS host does not need to run BIRD. A separate host that copies the finished
  file is safer.

### Guardrail (do NOT)

- **Do NOT** speak BGP, download, parse MRT or validate RPKI inside a DNS daemon.
- **Do NOT** announce any route to the ISP, or install learned routes.
- **Do NOT** publish while the BGP session is down or still loading.
- **Do NOT** ship an import policy that rejects RPKI-invalid routes.
- **Do NOT** switch to a source that is not in the policy's `asn-source` or, without
  one, in `policy_asn_priority`; nor in another order.
- **Do NOT** combine sources in one lookup or in one file.
- **Do NOT** treat a missing RPKI file as `not-found` or `valid`.
- **Do NOT** pick one origin silently when there are several.
- **Do NOT** let `rpki=invalid` default to `drop` or `refuse`. Misconfigured
  networks are common; that is the operator's choice.
- **Do NOT** use `upstream=` for access decisions. Document it as informational or
  for `filter` rules.
- **Do NOT** run `asnfeedd` or the builder as root or as the daemons' user. MRT is untrusted
  binary input.

### Acceptance

- The evidence table above, as tests in `check-policy-geo`.
- Two origins, one valid and one invalid: `asn=<invalid one> rpki=valid` does not
  match; `asn=<valid one> rpki=valid` does.
- Every RFC 6811 state, including a prefix longer than the permitted maximum.
- `db` last in the list answers for addresses missing from the source in use; `db`
  elsewhere does not.
- `asn-source`: one source, a list and none, with the address having a different ASN
  in each file. A named source that expires stops matching and does not use the
  global list. A source missing from the global list is refused at activation, as
  are `asn-source` twice in a policy and `rpki=` with only `db`.
- An expired file falls back as in step 10, without a restart. An `offline` file
  never expires by default.
- `live,online,offline`: each source is used in turn as the ones before it expire or
  are removed, and `live` is used again after its next build. With `asnfeedd`
  stopped, the switch still happens.
- Every order of one, two and three sources picks the first usable file. Invalid
  lists leave the current one active.
- A `/24` present only in `online` is **not** used while `live` is in use.
- An open DoH connection gets the new result after a switch.
- `live`, with two BIRD instances in CI: a new route appears within one interval;
  dropping the session leaves the file untouched; so does an ISP that sends only a
  default route; nothing is announced back.
- Session dropped by a crash, by an ISP shutdown, and by restarting BIRD: the file
  stays in use until its maximum age, counted from the last build with the session up,
  then falls back. With graceful restart on, the result is the same.
- Import policy: each default rejection; a marked `/24` inside a trusted `/16` gives
  `unknown`, not the `/16`'s ASN; editing the policy does not drop the session.
- `online`, against a local HTTPS stub: one collector down, all down, an oversized
  file, a bad certificate, and an unchanged table that is not fetched again.
- A truncated MRT file, a 20 % drop in prefixes and a wrong `--expect` each leave
  the published file untouched.
- `make fuzz-mrt` on the extractor, in CI.
- One run by hand on a real RouteViews or RIS table and, if available, a real ISP
  session, recording prefix counts,
  memory, build time and lookup time.

---

## Add 9: several instances

### What it is

Each instance reads policy from its own Valkey. `tools/sync-policy.sh` copies the
whole active policy from one to the others, so rules that belong to one site would
be overwritten or spread everywhere. An "instance" here is one Valkey and the
daemons that read it.

**D13 — one policy text for all instances, with an optional `only-on` line.**

    instances paris,bucharest

    policy paris-peers
      only-on     paris
      asn-source  live
      identify    upstream=64496
      filter      name=www.example.com  keep=192.0.2.0/24

    policy everyone                           # no only-on: applies everywhere
      identify    any
      refuse      zone=corp.example.com

- `config:policy_instance` is this instance's name. It is set on each instance and
  never copied.
- A policy whose `only-on` does not name this instance is skipped, as if it were not
  in the text.
- `instances` lists every valid name. It is required if any policy uses `only-on`. A
  name that is not in it is an error, so a typing mistake cannot switch a policy off
  unnoticed.

Rejected: separate local policy files beside the shared one. They are not visible in
one place, and they drift.

### Which data to use when instances differ

The policy text is shared; ASN data is local. The same client can therefore have a
different `upstream=`, and sometimes a different `asn=`, at each site. The origin
differs when a prefix has several, during a hijack, or when an ISP sends only part
of the table.

| Goal | Use |
|------|-----|
| Follow this site's own peerings | `asn-source live`, normally with `only-on` |
| The same result everywhere | `asn-source online`, with **one** `online.mmdb` built once and copied to every instance |
| Block or protect something | the same result everywhere, or better `token=` or `cert=` |

Separate downloads do not give the same result: tables can be hours apart.

This matters most for `dnsd`. A resolver may ask any name server of a zone and
caches what it gets, so when two servers disagree, a client's result depends on
which one was asked. Use different results in `dnsd` only if each is acceptable to
every client, such as a choice between nearby addresses. With anycast, one client
can also move between sites.

### What to build

1. **Parser:** `instances` before the first policy; `only-on` once per policy, a
   comma-separated list. Names are 1 to 32 characters of `a-z`, `0-9` and `-`.
2. **Compile for one instance.** Drop skipped policies before the other checks, so
   that these look only at what applies here: `asn-source` against
   `config:policy_asn_priority`, location databases, and unreachable policies.
   Tokens listed only in skipped policies are unknown here and give a 404.
3. **Check every instance at activation.** `put` and `activate` compile the text once
   for each name in `instances`, and report warnings per name. "Restrictions that do
   not carry over" (D2) must be checked this way: a policy that is last at one site
   may not be at another.
4. **No name set:** if the text uses `only-on` and `config:policy_instance` is unset
   or not in `instances`, apply only the policies without `only-on`, log an error
   every minute, and set the metric `policy_instance_unknown 1`.
5. **`tools/policy-test --instance <name>`** answers as that instance would. With
   `--all-instances` it prints the result for each and marks differences. ASN data is
   that of the host it runs on; `--asn` and `--upstream` override it.
6. **Dashboard:** show the instance name, and which policies are skipped here.
7. **`tools/sync-policy.sh`.** Found on 2026-12-28:
   - It reports "updated" for a peer where policy is disabled, or where a rule needs
     a location database that is missing. After copying, check on the peer:
     `config:policy_enabled` is `1`; the policy default equals the source's; the
     databases that its policies need exist and open; and `config:policy_instance` is
     a different name from every other peer and is in `instances`. Report each
     problem and exit non-zero. The daemons publish what they loaded in
     `stats:policy:<daemon>` (version, instance, time, missing databases), so that
     this tests the running state, not only the settings.
   - It reads `2001:db8::5` as host `2001:db8:` and port `5`. Accept `[address]:port`
     and a plain IPv6 address.
   - Nothing runs it automatically. Document a cron entry with a lock, from **one**
     instance only: two that push to each other can restore an older policy.

### Guardrail (do NOT)

- **Do NOT** copy `config:policy_instance` between instances.
- **Do NOT** guess the instance from the host name or from `config:nsid`.
- **Do NOT** ignore an unknown name, or treat it as "applies everywhere".
- **Do NOT** let a skipped policy affect matching, warnings or token checks here.

### Acceptance

- One text, two Valkeys: each instance applies its own policies and the shared ones.
- The same client with a different `live.mmdb` at each site gets a different result
  with `asn-source live`, and the same one with a shared `online.mmdb`.
- `only-on` with an undeclared name, `only-on` without `instances`, and a duplicate
  `only-on` are rejected with a line number.
- With no instance name, shared policies apply, others do not, and the metric is set.
- Changing `config:policy_instance` takes effect without a restart.
- Sync fails, naming the reason, for each problem in step 7, and for two peers with
  the same name.
- Every daemon must be upgraded first: an older one rejects the text (Add 8, D12).

---

## Logging and privacy

- `config:policy_log`: `off`, `blocked` (default) or `all`. Fields: policy,
  rule line, action, name, type.
- Client address, identity and location are personal data under the GDPR. Log the
  **policy name**, not the user or device, unless `config:policy_log_identity=1`.
  Bindings record who used which address and when: keep them only as long as the
  session.
- Counters per policy, rule and action, with no client labels.
- Always use `json_escape` for names, as in `qlog_write`.

## Rollout

1. Run each new policy with `mode=log`.
2. Check hits in the dashboard and with `tools/policy-test`.
3. Remove `mode=log`. Roll back with `policy:active` if needed.

Lower TTLs before introducing rules on public names. Resolvers keep serving old
answers until they expire.

## Test

- `make check-policy` (engine), `check-policy-dnsd`, `check-policy-resolverd`,
  `check-policy-geo` (small generated MMDB files), `check-policy-identity`.
- Run the DNSSEC validator (`tests/dnssec_validate.py`) as an allowed and as a
  filtered client.
- ThreadSanitizer run with policy and database swaps under load.

## Out of scope

- Different record **values** per client (views). `filter` only selects among
  stored addresses. Views could later reuse this engine with a `view=` action.
- Domain blocklist feeds (RPZ), schedules, and rate limits per policy.
- Issuing certificates, and logging users in. Bindings rely on systems that
  already do.
- Routing by latency or distance.

## When done

`CLAUDE-index.md`, `CLAUDE-roadmap.md`, `CLAUDE.md` (ownership table, format
registry, both daemons), `README.md`, and `SECURITY_AUDIT.md` for the new inputs.
Change `CLAUDE-rfc-skipped.md` only if Add 7 is built.
