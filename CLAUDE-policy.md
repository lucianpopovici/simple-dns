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
| 7 | EDNS Client Subnet | dnsd | Optional, last |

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
