/*
 * dns_server.c — Production authoritative DNS server
 *
 * Implemented RFCs:
 *   1034/1035  Core DNS – query/response, wire format, record types
 *   1876       LOC records (geographic location)
 *   1995       IXFR – Incremental Zone Transfer (real diff + AXFR fallback)
 *   1996       DNS NOTIFY – prompt zone-change notification
 *   2136       DNS UPDATE – dynamic record management (zone verification)
 *   2181       Clarifications (QDCOUNT=1 enforced, TTL clamped to 2^31-1)
 *   2308       Negative caching – SOA in authority on NXDOMAIN/NODATA
 *   2782       SRV records
 *   2931       SIG(0) transaction signatures – verification only (asymmetric
 *              alternative to TSIG for UPDATE: a per-zone KEY RR store,
 *              zone:<zone>:KEY:<signer>; dnsd does not sign its own SIG(0)
 *              responses). Algs 13 (ECDSA P-256) and 15 (Ed25519) only.
 *   9665/9664  SRP (Service Registration Protocol) + Update Leases – device
 *              self-registration via a SIG(0)-authenticated, delete-all-
 *              then-add profiled UPDATE (trust-on-first-use: verified
 *              against a KEY RR embedded in the message, not a pre-
 *              provisioned trust anchor), gated by an EDNS Update Lease
 *              option (RFC 9664). Opt-in via config:srp_enabled; records +
 *              FCFS ownership stored under srp:<zone>:*, reaped by a
 *              lease-expiry sweeper (config:srp_sweep_secs).
 *   3007       Secure DNS Dynamic Update (TSIG prerequisite)
 *   3596       AAAA records
 *   3597       Unknown RR type pass-through (zone:TYPE:name keys are served as-is;
 *              the \# presentation-format parser is not implemented)
 *   4033-4035  DNSSEC – ZSK, DNSKEY, RRSIG, NSEC, Algorithm 13
 *   6781       DNSSEC operational practices – automated ZSK rollover (§4.1.1.1 Pre-Publish)
 *   4255/6594  SSHFP records
 *   4592       Wildcard records (closest encloser; every type but NS, DS, DNAME, SOA)
 *   6303       Locally served DNS zones (RFC 6303)
 *   7344/8078  CDS/CDNSKEY – child signals for DNSSEC delegation
 *   5782       DNSxL – DNS blocklist/allowlist synthesis (A 127.0.0.x + TXT);
 *              opt-in via config:dnsxl_zones (comma-separated suffixes);
 *              listings stored as dnsxl:<zone>:<ip> → <low_octet>|<reason>
 *   7477       CSYNC – child-to-parent synchronisation record (type 62);
 *              stored as serial|flags|NS,A,AAAA; query + AXFR serve, DNSSEC-signed
 *   7553       URI records
 *   9460       SVCB / HTTPS service-binding records (SvcParams stored as TLV;
 *              query + AXFR serve, DNSSEC-signed)
 *   8976       ZONEMD – whole-zone message digest (SIMPLE scheme, SHA-384);
 *              server-computed over the AXFR RRset, recomputed on every serial
 *              bump, opt-in via config:[zone:<z>:]zonemd (default off)
 *   1035 PTR   Reverse DNS — serve in-addr.arpa / ip6.arpa zones (query/AXFR);
 *              optional auto-PTR for DDNS A/AAAA (config:ddns_auto_ptr)
 *   3403       NAPTR records — DDDS DNS database (query/serve; was mislabelled 9250)
 *   6116/6117/6118 ENUM — E.164-to-URI mapping over NAPTR, Enumservice registry,
 *              and registration guidelines. config:enum_apex sets the tree root
 *              (e.g. "e164.arpa"). Records provisioned as zone:NAPTR:<revdigit>
 *              (existing path). NAPTR parser fixed to allow '|' in regexp field.
 *   5001       NSID – Name Server Identifier EDNS option
 *   5155       NSEC3 – hashed authenticated denial of existence
 *   9824       Compact Denial of Existence – one NSEC or NSEC3 (per
 *              config:[zone:<z>:]dnssec_nsec_mode, nsec3 default) matching
 *              the qname; NXNAME for nonexistent names; NOERROR unless the
 *              Compact Answers OK EDNS flag is set (then NXDOMAIN, CO echoed);
 *              QTYPE NXNAME -> FORMERR + EDE 30.
 *   5936       AXFR – Full Zone Transfer over TCP
 *   6672       DNAME – whole-subtree redirection
 *   6698/7671  DANE/TLSA records
 *   6891       EDNS(0) – full OPT RR in responses, payload size negotiation
 *   7828       edns-tcp-keepalive EDNS option (DoT)
 *   7830/8467  EDNS Padding
 *   7858       DNS-over-TLS (DoT)
 *   9250       DNS-over-QUIC (DoQ) – terminated by the separate `doqd` sidecar
 *              (not in this binary; see CLAUDE.md), which forwards to dnsd's
 *              loopback DNS port exactly like apid's DoH. dnsd's only DoQ-
 *              related duty is publishing TLSA 3 1 1 for _853._udp.<name> on
 *              cert change (cert_publish_tlsa), alongside DoT's _853._tcp.
 *   8080       EdDSA/Ed25519 DNSSEC algorithm 15 (alongside Alg 13)
 *   8482       Minimal responses to QTYPE=ANY
 *   8484       DNS-over-HTTPS (DoH) – /dns-query endpoint on HTTPS port
 *   8659       CAA records
 *   8914       Extended DNS Errors (EDE) EDNS option
 *   8945       TSIG – per-message HMAC authentication for UPDATE/AXFR/NOTIFY
 *   9018       DNS Cookies – SipHash-2-4 anti-spoofing/amplification
 *   9364       DNSSEC (consolidation RFC)
 *   9432       Catalog Zones – bulk provisioning of member zones (consumer side)
 *   9471       Glue in referrals – a qname at/below a configured NS
 *              delegation point (zone_delegation_cut) gets a non-
 *              authoritative referral (AA=0, unsigned NS in Authority,
 *              in-bailiwick glue in Additional, TC=1 if it overflows UDP)
 *              instead of an ordinary in-zone answer. The prerequisite that
 *              lets the `eppd` sidecar (RFC 5730/5734/5731/5732/5733
 *              registry front-end; not in this binary, see CLAUDE.md)
 *              publish a delegation dnsd actually treats as one.
 *   5910       DNSSEC delegation signer (DS) mapping, parent side – a DS
 *              query exactly at a delegation cut is answered authoritatively
 *              and DNSSEC-signed from zone:<zone>:DS:<name> (RFC 4035
 *              §3.1.4), the one RRset the parent is authoritative for at a
 *              name it otherwise delegates away. The same for a child zone
 *              of this server: without a stored DS it is made from the
 *              child's KSKs. Otherwise a signed denial, which a referral has
 *              too (CLAUDE-ds-parent.md). Written by `eppd` (its own DS
 *              mapping via the secDNS-1.1 EPP extension, not in this binary).
 *   9619       QDCOUNT=1 enforcement for QUERY
 *   5452       Forwarder upstream-reply validation (source addr/port + ID +
 *              question match; random ephemeral source port) — anti-spoofing
 *   6762       mDNS RFC 6762 (Multicast DNS, dual-stack IPv4+IPv6)
 *   6763       DNS-SD RFC 6763 (Service Discovery / Bonjour browsing)
 *   7871       EDNS Client Subnet – response policy `filter` rules only, from
 *              the resolvers in config:ecs_allow (off by default)
 *   7030       EST  RFC 7030 (Enrollment over Secure Transport, mTLS)
 *   8555       ACME RFC 8555 (DNS-01 challenge, cert auto-renewal, mTLS)
 *
 * New Valkey key schema additions:
 *   config:soa_mname           SOA primary nameserver  (default: ns1.<domain>)
 *   config:soa_rname           SOA responsible mailbox (default: hostmaster.<domain>)
 *   config:soa_refresh         SOA refresh interval    (default: 3600)
 *   config:soa_retry           SOA retry interval      (default: 900)
 *   config:soa_expire          SOA expire interval     (default: 604800)
 *   config:soa_minimum         SOA minimum/negative TTL(default: 300)
 *   config:soa_ttl             TTL the SOA RR is served with; negative-response
 *                              NSEC/NSEC3 + authority SOA are capped at
 *                              min(soa_ttl, soa_minimum) per RFC 9077.
 *                              (default: unset → soa_minimum)
 *   config:zone:<z>:soa_ttl    Per-zone override of the above.
 *   config:zone_serial         SOA serial (auto-incremented on changes)
 *   config:tsig_key_name       TSIG key name           (default: tsig-key)
 *   config:tsig_secret_b64     TSIG HMAC-SHA256 secret (base64). hmac-sha256
 *                              only; key name must equal tsig_key_name; Time
 *                              Signed must be within min(fudge, 300 s). Set
 *                              but undecodable = every UPDATE and transfer is
 *                              refused until fixed (fail closed).
 *   config:update_unsigned_allow  Comma-separated IPv4 addresses/CIDRs whose
 *                              UNSIGNED RFC 2136 UPDATEs are accepted. Default
 *                              empty: no unsigned UPDATE is accepted; anything
 *                              else needs a verified TSIG or SIG(0). A
 *                              malformed entry matches nobody. Never list
 *                              127.0.0.1 on a host running apid/doqd (their
 *                              DoH/DoQ clients arrive from loopback).
 *   config:nsid                NSID string             (default: hostname)
 *   config:cookie_secret       16-byte hex cookie secret
 *   config:axfr_allow          Comma-separated IPs/CIDRs allowed to do AXFR
 *   config:tcp_max_conns       Cap on concurrent TCP + DoT connections (default
 *                              256; over the cap new connections are closed).
 *                              Each connection must finish its TLS handshake and
 *                              first query within 5 s, then idles out after 30 s.
 *                              Plain TCP on the DNS port is never TLS; the DoT
 *                              port is TLS-only (closed when no cert is loaded).
 *   config:notify_targets      Comma-separated IP:port targets for NOTIFY
 *   config:forward_enabled     "1" to forward out-of-zone queries (default: 0).
 *                              OFF + ACL-gated: an open resolver is an abuse
 *                              target. Empty config:forward_allow disables it
 *                              regardless (fail closed). Internal use only.
 *   config:forwarders          Upstream resolvers "ip[:port],..." (default :53),
 *                              tried in order until one answers.
 *   config:forward_allow       IPs/CIDRs allowed recursion (empty = disabled).
 *   config:forward_timeout_ms  Per-upstream wait in ms (default 1500).
 *   config:lb_mode             A/AAAA RRset rotation: none (default) | rr
 *                              (round-robin) | random | load (least loaded
 *                              first, needs lb_health_enabled and snmp= or
 *                              prometheus= targets). Local serving policy
 *                              only — not zone data, never travels in AXFR/IXFR.
 *   config:lb_health_enabled   "1" to probe load-balanced A/AAAA addresses
 *                              and drop down ones from answers (fail-open when
 *                              all are down). Local serving policy only.
 *   config:lb_health_targets   "name[:port][/check],..." — names whose A/AAAA
 *                              addresses are probed. Checks: tcp (the default),
 *                              sctp, icmp, and over UDP dns[=zone], sip, ntp,
 *                              gtp[=v1], pfcp, radius, quic. lb_probes[] has the
 *                              default ports; sctp needs one, icmp takes none.
 *   config:lb_radius_secret    Shared secret of the /radius checks.
 *                              snmp=ID and prometheus=ID get the load of the
 *                              server, for lb_mode=load (lb_load.h).
 *   config:lb_probe:<ID>        Profile of these: what to ask, and how.
 *   config:lb_probe_secret:<ID> Its credentials.
 *   config:lb_probe_ca:<ID>     PEM of the CA to check a Prometheus server with
 *                              (default: the system's).
 *   config:lb_load_answers     lb_mode=load: give only the N least loaded
 *                              addresses (default 0: all, least loaded first).
 *   config:lb_load_ttl         lb_mode=load: highest TTL of an answer ordered by
 *                              load (default 0: lb_health_interval).
 *   config:lb_health_interval  Seconds between probe rounds (default 10).
 *   config:lb_health_timeout_ms  Per-probe timeout (default 1000).
 *   config:dnsxl_zones           Comma-separated DNSxL zone suffixes to host
 *                              (RFC 5782, empty = disabled). Listed IPs are looked
 *                              up as dnsxl:<zone>:<ip> → "<low_octet>|<reason>".
 *                              The zone must be a configured authoritative zone.
 *   dnsxl:<zone>:<ip>            DNSxL listing: low_octet|reason
 *                              (e.g. "2|spam source"). A query for the reversed
 *                              name synthesizes A 127.0.0.<low_octet> + TXT reason.
 *   config:enum_apex           ENUM tree root served by this instance (RFC 6116),
 *                              e.g. "e164.arpa" or "e164.example.local". Informational:
 *                              the serving path is the existing zone:NAPTR: store.
 *                              Used by: NAPTR Enumservice warning + provisioning helper.
 *   zone:<zone>:KEY:<signer>   RFC 2931 SIG(0) trusted public key, KEY-rdata
 *                              fields as "flags|protocol|algorithm|base64(pubkey)"
 *                              (protocol MUST be 3; algorithm 13 or 15 — same
 *                              raw pubkey encoding as DNSKEY). Not served over
 *                              the wire; read only by sig0_verify to authenticate
 *                              an RFC 2136 UPDATE signed with the matching
 *                              private key, as an alternative to TSIG.
 *   config:srp_enabled         "1" to accept RFC 9665 SRP registrations (opt-in;
 *                              an SRP-shaped UPDATE — one carrying the RFC 9664
 *                              Update Lease option — is REFUSED when unset,
 *                              never silently processed as an ordinary UPDATE).
 *   config:srp_max_lease_secs / config:srp_max_key_lease_secs
 *                              Server-side ceiling on the negotiated LEASE /
 *                              KEY-LEASE (default 24h / 30d). LEASE is always
 *                              clamped <= KEY-LEASE (RFC 9664 §1).
 *   config:srp_sweep_secs      Interval of the SRP lease-expiry sweeper
 *                              (primary only, default 60; same silent-Valkey-
 *                              TTL-expiry problem config:ddns_sweep_secs solves).
 *   srp:<zone>:OWNER:<name>    FCFS ownership record ("flags|protocol|algorithm|
 *                              hex(pubkey)") for a registered host or service
 *                              instance name — ttl = granted KEY-LEASE.
 *   srp:<zone>:{A,AAAA,SRV,TXT}:<name>   Registered records, ttl = granted LEASE.
 *   srp:<zone>:PTR:<browse>:<instance>   One key per Service Discovery PTR
 *                              instance under a shared browse name.
 *   config:rr_rotate           "1" to enable per-name round-robin rotation of
 *                              multi-address A/AAAA RRsets (RFC 1794). Distinct
 *                              from config:lb_mode — uses per-name counters keyed
 *                              by djb2(name) so different names rotate independently.
 *                              lb_mode takes precedence when set. Local serving
 *                              policy only — not zone data, never travels in AXFR.
 *   config:dot_require_client_cert  "1" to require a verified client cert (mTLS)
 *   config:dot_ask_client_cert      "1" to ask for one and accept its absence
 *                              on the DoT/transfer listener (needs
 *                              config:mtls_ca_pem). Default 0 — keep OFF on
 *                              public instances; ON on a hidden master to gate
 *                              AXFR/IXFR to the secondaries only.
 *   config:ddns_allow_suffix   When set (e.g. ".dyn.corp.local"), RFC 2136
 *                              UPDATE may only touch names at/under this suffix;
 *                              everything else is REFUSED. Empty = unrestricted.
 *   config:ddns_auto_ptr       When set, a forward A/AAAA DDNS registration also
 *                              maintains the matching reverse PTR lease in the
 *                              in-addr.arpa / ip6.arpa zone configured locally
 *                              (ddns:<revzone>:PTR:*). Off = no auto-PTR.
 *   config:ddns_sweep_secs     Interval (s) of the primary's DDNS lease-expiry
 *                              sweeper (default 30, 0 = off): replays a silently
 *                              expired ddns:* lease as a serial bump + IXFR 'D' +
 *                              NOTIFY so secondaries converge.
 *   config:zone_role           "primary" (default) or "secondary". A secondary
 *                              is a read-only replica: UPDATE → NOTAUTH and it
 *                              never generates DNSSEC keys (load-only).
 *   config:dnssec_key_error    If a zone's DNSSEC keys cannot be read at startup:
 *                              "exit" (default) or "servfail" (serve the other
 *                              zones). config:zone:<z>:dnssec_key_error overrides
 *                              it, env DNS_DNSSEC_KEY_ERROR overrides both.
 *   config:primary_host        Master a secondary pulls each zone from at start.
 *   config:primary_port        Master port (default 53).
 *   config:primary_tls         "1" to pull over TLS (DoT); verify the master
 *                              against config:xfr_ca_pem and present
 *                              config:xfr_client_cert_pem/xfr_client_key_pem
 *                              (mTLS) if set. Use TLS until transfer TSIG lands.
 *   config:privdrop_user       Unprivileged user dnsd setuids to after binding
 *                              sockets (env DNS_USER overrides; default "nobody")
 *   config:privdrop_group      Unprivileged group (env DNS_GROUP; default = the
 *                              user's primary group). Only acts when run as root.
 *   config:dnsd_listen         Addresses to listen on, e.g. "192.0.2.53, 2001:db8::53"
 *                              (env DNS_LISTEN wins; CLAUDE-anycast.md). Not set:
 *                              the wildcard. Set: config:dns_port is on 127.0.0.1
 *                              only, for apid and doqd, and each listed address
 *                              has UDP+TCP on config:dnsd_service_port and DoT on
 *                              config:dot_port. No name, port, prefix, wildcard,
 *                              multicast, link-local or loopback address. A bind
 *                              that fails ends dnsd. Read at startup only.
 *   config:dnsd_service_port   DNS port on the listed addresses (default 53)
 *   config:doqd_listen, doh3d_listen, apid_mgmt_listen, apid_doh_listen,
 *   eppd_listen, mdnsd_listen, certd_alpn_listen
 *                              The address list of each other daemon, the same
 *                              form; see the header of each (CLAUDE-anycast.md)
 *   config:seccomp_mode        Syscall sandbox: "enforce" (default, EPERM),
 *                              "audit" (log-only), or "off". Needs -DHAVE_SECCOMP.
 *   config:chroot_dir          If set (env DNS_CHROOT overrides), confine the
 *                              filesystem here after binding sockets, before the
 *                              privilege drop. Only acts when run as root.
 *   config:isolation_mode      How chroot_dir is applied (env DNS_ISOLATION
 *                              overrides): "chroot" (default, chroot(2)) or
 *                              "mountns" (private mount namespace + pivot_root(2)).
 *
 * Multi-zone key schema (migration Step 7) — records carry the owning zone:
 *   zone_table:<zone>          Zone SOA + transfer settings
 *                              (mname|rname|serial|refresh|retry|expire|minimum
 *                               |axfr_allow|notify_targets[|soa_ttl])
 *                              soa_ttl is an optional additive trailing field
 *                              (ADR-003); absent → soa_minimum (RFC 9077).
 *   schema:version             ADR-003 inter-daemon schema contract "major.minor"
 *                              (current 1.2; dnsd seeds it — and raises an older
 *                              minor to its own — every daemon checks it at
 *                              startup: major mismatch is fatal, minor warns).
 *   policy:<ver>:rules[:<n>]   Response policy text in 60 KB chunks (schema 1.2,
 *                              CLAUDE-policy.md; written by apid's management
 *                              API and tools/policy-test, see policy_store.h).
 *   policy:<ver>:list:<name>[:<n>]  A CIDR list of that version, likewise.
 *   policy:<ver>:manifest      Chunks, octets and SHA-256 of each part.
 *   policy:active              The version in use. policy:seq: the last number.
 *   config:ecs_allow           IPs/CIDRs of resolvers whose EDNS Client Subnet
 *                              (RFC 7871) data policy uses for asn=, country=
 *                              and continent= in zone answers (empty =
 *                              disabled, the default). See CLAUDE-policy.md
 *                              Add 7.
 *   config:policy_enabled      "1" turns policy on (default 0).
 *   config:policy_default      allow (default) | deny; per-daemon override in
 *                              config:{dnsd,resolverd}_policy_default.
 *   config:policy_geo_country_db, config:policy_geo_asn_db
 *                              MaxMind DB paths for country=/continent= and
 *                              asn= (CLAUDE-policy.md Add 5).
 *   config:policy_token_key    Hex, 32-64 octets, provisioned out of band: apid
 *                              signs the token it passes on; dnsd and resolverd
 *                              verify it (PROXY v2 TLV 0xE0).
 *   policy:bind:<ip>           "user=..;device=..;role=..;source=.." with a TTL
 *                              (tools/policy-bind); ignored without one.
 *   zidx:<zone>                Zone name index (schema 1.1, written ONLY by dnsd):
 *                              sorted set, one member per zone:/ddns:/srp: record
 *                              key, "rev(owner)\x01<key>" (rev = labels reversed,
 *                              joined by \x02). Answers "does anything exist at or
 *                              below this name?" for empty non-terminals (NODATA,
 *                              RFC 8020) and the RFC 4592 wildcard rule. Maintained
 *                              from keyspace events + reconciled on (re)connect.
 *                              Simple values stay pipe-delimited; complex/extensible
 *                              values (SVCB, NAPTR, ZONEMD, ENUM, EPP) use the
 *                              versioned TLV codec (tlv_* in libdnswire). See the
 *                              format registry in CLAUDE.md.
 *   zone:<zone>:<TYPE>:<name>  Authoritative record, e.g. zone:example.com:A:www.example.com
 *                              (SRV ttl|prio|weight|port|target; CAA ttl|flags|tag|value;
 *                               SSHFP ttl|alg|fptype|fp_hex; TLSA ttl|usage|sel|mtype|hex;
 *                               DNAME ttl|target; LOC ttl|loc_wire_hex; …)
 *                              A view is a zone named <view>._view.<zone>, with a
 *                              zone_table: entry; its records keep their real names
 *                              (CLAUDE-views.md).
 *   ddns:<zone>:<TYPE>:<name>  Dynamic record (RFC 2136 / HTTP /update)
 *   ixfr:<zone>:journal        RFC 1995 IXFR journal (RPUSH list, capped at
 *                              IXFR_JOURNAL_MAX): "<from>|<to>|<A|D>|<name>|<value>"
 *                              per A/AAAA change; a gap forces AXFR fallback.
 *   config:zone:<zone>:serial  Per-zone SOA serial counter (primary keeps config:zone_serial)
 *   config:zone:<zone>:nsec3_iters / :nsec3_salt / :dnssec_nsec_mode
 *                              Per-zone denial config (defaults from the global config:* values)
 *                              dnssec_nsec_mode: nsec3 (default) | nsec; nsec3_iters default 0.
 *   config:[zone:<zone>:]zonemd  RFC 8976 opt-in (1 = publish apex ZONEMD; default off).
 *                              dnsd writes the digest to zone:<zone>:ZONEMD:<apex> as
 *                              ttl|hex(TLV) — server-generated, recomputed on each serial bump.
 *   dnssec:<zone>:{zsk,zsk_ed25519,ksk,ksk_ed25519}
 *                              Per-zone DNSSEC keys (primary adopts the legacy dnssec:* keys)
 *   The legacy single-zone keys (zone:<TYPE>:<name>, dnssec:zsk, …) are migrated
 *   with tools/migrate-multizone.sh.
 *
 * Per-zone ZSK rollover schema (RFC 6781 Pre-Publish; written by dnsd):
 *   dnssec:<zone>:zsk_created  Epoch the active ZSK set was created
 *   dnssec:<zone>:zsk_rollover "publish|<epoch>" or "commit|<epoch>" (absent = idle)
 *   dnssec:<zone>:zsk_next / :zsk_ed25519_next
 *                              Incoming ZSK set, present only during a rollover
 *   dnssec:<zone>:zsk_rollover_seen
 *                              Last manual-trigger value dnsd has acted on (edge-trigger)
 *   config:[zone:<zone>:]zsk_validity            ZSK lifetime (s); 0/unset = no auto-roll
 *   config:[zone:<zone>:]rollover_publish_hold   Publish-phase hold (s, default 3600)
 *   config:[zone:<zone>:]rollover_commit_hold    Commit-phase hold (s, default 3600)
 *   config:zone:<zone>:zsk_rollover_request      Manual trigger (set a fresh value to roll now)
 *   config:rollover_tick_secs                    Rollover engine poll interval (s, default 30)
 *
 * Per-zone KSK rollover schema (RFC 6781 §4.1.2 Double-Signature; written by dnsd):
 *   dnssec:<zone>:ksk_created  Epoch the active KSK set was created
 *   dnssec:<zone>:ksk_rollover "double|<epoch>" or "retire|<epoch>" (absent = idle)
 *   dnssec:<zone>:ksk_source   "hsm": the KSK is in an HSM (CLAUDE-ksk-hsm.md). Then
 *                              ksk_pub / ksk_ed25519_pub in place of ksk / ksk_ed25519, and
 *                              ksk_next_source / _next_pub, all sealed (class ksksign);
 *                              sigreq:<hash> what dnsd asks tools/ksk-signer to sign, and
 *                              sig:<hash> the RRSIGs. The rollovers have a phase "prepare"
 *                              before the first, and the KSK's "replace".
 *   dnssec:<zone>:ksk_next / :ksk_ed25519_next
 *                              Incoming KSK set, present only during a rollover
 *   dnssec:<zone>:ksk_revoked / :ksk_ed25519_revoked
 *                              The KSK set before, published with the REVOKE bit (RFC 5011)
 *   dnssec:<zone>:ksk_revoke   Epoch since when
 *   config:[zone:<zone>:]ksk_revoke_hold         For how long (s, default 2592000); 0 = not
 *   dnssec:<zone>:ksk_rollover_seen              Last manual-trigger value acted on (edge-trigger)
 *   config:[zone:<zone>:]ksk_validity            KSK lifetime (s); 0/unset = no auto-roll
 *   config:[zone:<zone>:]ksk_publish_hold        Double-phase hold, at least (s, default 3600)
 *   config:[zone:<zone>:]ksk_commit_hold         Retire-phase hold, at least (s, default 3600)
 *   config:[zone:<zone>:]ksk_wait_ds             1 (default): each phase also waits until the
 *                              parent has changed its DS; 0: time alone
 *   parent_ds:<zone>           The parent's DS, as dns-secret ds-check saw it
 *   config:zone:<zone>:ksk_rollover_request      Manual trigger (set a fresh value to roll now)
 *
 * Catalog zones schema (RFC 9432; dnsd CONSUMES, the control plane WRITES):
 *   A catalog is an ordinary zone (it has zone_table:<cat>) carrying:
 *     zone:<cat>:TXT:version.<cat>          "2"  — RFC 9432 §4.1 schema version
 *     zone:<cat>:PTR:<id>.zones.<cat>       <member-zone>  — one per member
 *   dnsd provisions each member into its in-memory zone table (deriving SOA
 *   names from the member, inheriting the catalog's SOA timers / AXFR ACL /
 *   NOTIFY targets, generating dnssec:<member>:* keys), and deactivates members
 *   the catalog stops listing. It never writes zone_table:* — provisioning is
 *   in-memory, re-derived on each scan (boot, a config: or zone_table: change,
 *   and the rollover tick). config:zone:<member>:serial persists a member serial.
 *
 * Build:
 *   gcc -O2 -Wall -I<openssl-inc> -o dns_server dns_server.c \
 *       -L<openssl-lib> -lssl -lcrypto -lpthread -Wl,-rpath,<openssl-lib>
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <stdio.h>
#include <ctype.h>
#include <stdlib.h>
#include <stdatomic.h>
#include <string.h>
#include <stdint.h>
#include <stdarg.h>
#include <errno.h>
#include <limits.h>
#include <time.h>
#include <pthread.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <poll.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <netinet/ip_icmp.h>
#include <netinet/icmp6.h>
#include <linux/sctp.h> /* SCTP_GET_PEER_ADDRS (kernel header, no libsctp) */
#include <netdb.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <fcntl.h>
#include <syslog.h>
#include <net/if.h>
#include <ifaddrs.h>
#include "sandbox.h" /* shared privilege-drop / chroot / seccomp sandbox */
#include "svc_listen.h"
#include <openssl/crypto.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/core_names.h>
#include <openssl/sha.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/hmac.h>
#include <openssl/bn.h>
#include <openssl/bio.h>
#include "dns_wire.h"
#include "lb_load.h"
#include "secret_vk.h"
#include "ksksig.h"
#include "policy_geo.h"
#include "policy_live.h"

/* ==========================================================================
 * Compile-time defaults
 * ======================================================================= */
#define BOOT_FILE "dns_server.boot"
#define METRICS_PORT_DEFAULT 8054 /* localhost /metrics+/health */
#define DNS_PORT_DEFAULT 5353
#define DOT_PORT_DEFAULT 8853
#define HTTP_PORT_DEFAULT 8053
#define HTTPS_PORT_DEFAULT 8443
#define DEFAULT_TTL STORED_DEFAULT_TTL
/* TTL a ddns: lease carries in zone CONTENT views — AXFR and the ZONEMD
 * digest — matching what IXFR already emits for journalled lease changes.
 * The query path serves the remaining lease lifetime instead, but that
 * value decays every second: a digest over it never matched a transfer
 * taken a moment later (RFC 8976 covers TTLs), so check-zonemd failed
 * whenever a lease was live. */
#define DDNS_ZONE_TTL DEFAULT_TTL
#define DEFAULT_NEG_TTL 300
#define DNSSEC_SIG_VALIDITY (7 * 86400)
#define MAX_PEM 65536
#define BUF_SIZE 4096 /* enlarged for EDNS/AXFR */
#define HTTP_BUF 16384
#define RESP_BUF 65536
#define MAX_AXFR_THREADS 8
#define TSIG_ALG_HMAC_SHA256 "hmac-sha256."

/* DNSSEC signing keys are now per-zone (see zone_entry_t): ZSK signs RRsets,
 * KSK signs the DNSKEY RRset.  Loaded from dnssec:<zone>:* at startup. */

/* Forward declarations for helpers used before their definitions */
static void ixfr_journal_append(const char *, uint32_t, char, const char *, const char *);
static void notify_send(void);
/* Wire + Valkey helpers used by early code (multi-zone, NSEC) */
static int vk_set(const char *, const char *, uint32_t);
static int vk_get(const char *, char *, int);
static int vk_get3(const char *, char *, int);
static int vk_setnx(const char *, const char *);
static uint32_t xfr_get_serial(const char *);
static void xfr_note_serial(const char *, uint32_t, uint32_t);
static uint32_t xfr_get_serial(const char *zone);
static int vk_read_secret(const char *, char *, size_t, int *);
static void dns_log(int level, const char *fmt, ...);
static int vk_list_keys_strict(const char *, char ***);
static int vk_list_keys(const char *, char ***);
static int emit_rr(uint8_t *, int, int, const char *, uint16_t, uint32_t, const uint8_t *, uint16_t,
                   int, int *);

typedef struct {
    char name[256];
    uint16_t type;
    uint32_t ttl;
    char rdata_str[512];
    uint8_t rdata_a[4];
    uint16_t rdata_pref;
} dns_rec_t;

/* ==========================================================================
 * Multi-zone table (up to MAX_ZONES authoritative zones)
 *
 * Zone records remain keyed zone:TYPE:qname — the zone is selected by
 * longest-suffix match on qname against the zone table.
 *
 * Valkey key: zone_table:<zone_name>
 * Value:      mname|rname|serial|refresh|retry|expire|minimum|axfr_allow|notify_targets[|soa_ttl]
 * ======================================================================= */
#define MAX_ZONES 64     /* a view takes one too */
#define XFR_SKIP_TYPES 8 /* record types counted that a transfer leaves out */

/* One zone's DNSSEC keys (dnssec:<name>:*) and rollover state, as loaded in one
 * go. Never modified once published in zone_entry_t.keys: a reload builds a new
 * set and swaps the pointer, and each request holds a reference to the set it
 * started with, so no key is freed while something signs with it
 * (CSA-CONC-003). See zone_keys_get / zone_keys_put. */
typedef struct {
    int n;
    uint16_t len[KSIG_BY_MAX];
    uint8_t rd[KSIG_BY_MAX][KSIG_RRSIG_MAX]; /* RRSIG rdata */
} hsig_t;
enum { KSET_DNSKEY, KSET_CDS, KSET_CDNSKEY, KSET_N };
enum { KPREP_NONE, KPREP_SIGN, KPREP_REPLACE };

typedef struct {
    int refs;      /* under g_zsk_mutex */
    int bad;       /* the keys could not be read: answer SERVFAIL, never unsigned */
    EVP_PKEY *zsk; /* ZSK P-256 */
    uint16_t zsk_tag;
    EVP_PKEY *zsk_ed; /* ZSK Ed25519 */
    uint16_t zsk_ed_tag;
    EVP_PKEY *ksk; /* KSK P-256 */
    uint16_t ksk_tag;
    EVP_PKEY *ksk_ed; /* KSK Ed25519 */
    uint16_t ksk_ed_tag;
    /* Per-zone ZSK rollover (RFC 6781 Pre-Publish). During a rollover the
     * incoming ZSK set is pre-published in the DNSKEY RRset; the signer switches
     * from the current to the incoming set only after the old DNSKEY has had
     * time to propagate, and the old key is removed only after old RRSIGs have
     * expired from caches — so a validator always has the key it needs. */
    EVP_PKEY *zsk_next; /* incoming ZSK P-256 (rollover only) */
    uint16_t zsk_next_tag;
    EVP_PKEY *zsk_ed_next; /* incoming ZSK Ed25519 (rollover only) */
    uint16_t zsk_ed_next_tag;
    int roll_phase;     /* ROLL_NONE / ROLL_PUBLISH / ROLL_COMMIT */
    time_t roll_since;  /* epoch the current phase was entered */
    time_t zsk_created; /* epoch the current ZSK set was created */
    /* Per-zone KSK rollover (RFC 6781 §4.1.2 Double-Signature). The incoming KSK
     * set is published alongside the current one and the DNSKEY RRset is signed
     * by BOTH KSKs for the whole rollover; CDS/CDNSKEY advertises both DS so the
     * parent can swap, then only the new one, before the old KSK is retired — so
     * the parent's DS always matches a KSK that signs the published DNSKEY. */
    EVP_PKEY *ksk_next; /* incoming KSK P-256 (rollover only) */
    uint16_t ksk_next_tag;
    EVP_PKEY *ksk_ed_next; /* incoming KSK Ed25519 (rollover only) */
    uint16_t ksk_ed_next_tag;
    int ksk_roll_phase;    /* KROLL_NONE / KROLL_DOUBLE / KROLL_RETIRE */
    time_t ksk_roll_since; /* epoch the current KSK phase was entered */
    time_t ksk_created;    /* epoch the current KSK set was created */
    /* The KSK set of before the last rollover, revoked (RFC 5011): see revoked_on(). */
    EVP_PKEY *ksk_rev, *ksk_ed_rev;
    uint16_t ksk_rev_tag, ksk_ed_rev_tag; /* without the REVOKE bit */
    time_t ksk_rev_since;
    /* A KSK in an HSM (CLAUDE-ksk-hsm.md): ksk / ksk_ed, or the next ones, are only public
     * keys. Their signatures over the sets published in this state are the ones stored. */
    int ksk_hsm, ksk_next_hsm;
    /* The next keys exist and are not published yet (roll_phase is still ROLL_NONE): the set
     * with them has no signature yet, or (KPREP_REPLACE) the parent has no DS for them. */
    int zsk_prep, ksk_prep;
    hsig_t hsig[KSET_N];
    uint32_t hsig_expiry; /* the earliest of them */
} zone_keys_t;

typedef struct {
    char name[256];
    char soa_mname[256];
    char soa_rname[256];
    uint32_t soa_serial;
    uint32_t soa_refresh, soa_retry, soa_expire, soa_minimum;
    /* TTL the SOA RR is served with (RFC 9077 "the SOA's TTL"). 0 = unset →
     * falls back to soa_minimum (the legacy behavior). The negative-response
     * NSEC/NSEC3 + authority SOA are capped at min(this, soa_minimum). */
    uint32_t soa_ttl;
    /* Secondary zone-maintenance state (hidden-master plan Gap 6). xfr_last_ok =
     * epoch of the last successful contact with the master (resets the expire
     * timer); xfr_next_check = epoch the refresh thread should next pull. */
    time_t xfr_last_ok;
    time_t xfr_next_check;
    /* A rollover goes on only when every server of the zone has the same keys */
    struct {
        int phase;                 /* the one that this is about */
        time_t ok_since;           /* all of them, without a break; 0 = not now */
        time_t told;               /* when it was logged last */
    } peers[2];                    /* ZSK, KSK */
    atomic_int peers_waiting;      /* how many do not, for /metrics */
    atomic_int ds_waiting;         /* the KROLL_ phase that waits for the parent, or 0 */
    time_t ds_told;                /* when that was logged last */
    time_t hsm_told, hsm_sig_told; /* the same: a step waits for signatures; they end soon */
    atomic_int serial_behind;      /* the counter in Valkey went back: serial_repair() */
    /* 1<<32 | the serial that the secondaries were last notified of; 0 = none yet */
    _Atomic uint64_t notify_serial;
    uint16_t xfr_skip_type[XFR_SKIP_TYPES]; /* transferred, but not stored */
    int xfr_skip_n[XFR_SKIP_TYPES];
    /* 1 = the store holds a whole copy of the zone, possibly an old one. Until
     * then a secondary has no answers for it, and must not say so with NXDOMAIN. */
    atomic_int xfr_loaded;
    char axfr_allow[1024];
    char notify_targets[1024];
    /* Per-zone DNSSEC denial parameters (config:zone:<name>:*) */
    int nsec3_iters;
    char nsec3_salt[64];
    int dnssec_use_nsec3; /* 1 = NSEC3 (default), 0 = NSEC (plain) */
    /* DNSSEC keys; the pointer is guarded by g_zsk_mutex. NULL = not loaded yet.
     * Read it only through zone_keys_get(). */
    zone_keys_t *keys;
    int keys_stale; /* the last reload failed: *keys may be behind Valkey */
    /* Catalog zones (RFC 9432). A zone provisioned from a catalog records the
     * catalog's name here (empty = operator-defined via zone_table). When the
     * catalog stops listing the member, dnsd deactivates the slot rather than
     * compacting the array, so a request thread that already holds a zone
     * pointer never dereferences freed memory. zone_for_qname skips inactive
     * slots; a member that reappears reuses its slot by name and reactivates. */
    int active; /* 1 = served; 0 = deprovisioned (slot retained) */
    /* A view (CLAUDE-views.md): the records of the zone <view>._view.<zone> that some
     * clients get instead of the zone's own. Never the zone of a query. */
    int is_view;
    atomic_ullong view_answers; /* to clients in it, from its records */
    char catalog_origin[256];   /* owning catalog zone, or "" if operator-defined */
} zone_entry_t;

/* ZSK rollover phases (RFC 6781 §4.1.1.1 Pre-Publish). */
#define ROLL_NONE 0
#define ROLL_PUBLISH 1 /* publish current+next; keep signing with current */
#define ROLL_COMMIT 2  /* publish current+next; sign with next */

/* KSK rollover phases (RFC 6781 §4.1.2 Double-Signature). Both KSKs are in the
 * DNSKEY RRset and both sign it throughout; only the advertised CDS/CDNSKEY (and
 * thus the DS the parent should hold) changes between phases. */
#define KROLL_NONE 0
#define KROLL_DOUBLE 1 /* publish old+new KSK; CDS/CDNSKEY = {old, new} */
#define KROLL_RETIRE 2 /* publish old+new KSK; CDS/CDNSKEY = {new} only */

static zone_entry_t g_zones[MAX_ZONES];
static int g_zone_count = 0;
static pthread_mutex_t g_zones_mutex = PTHREAD_MUTEX_INITIALIZER;
/* Guards every zone's soa_serial and timers, and g_soa_*. Taken alone or inside
 * g_zones_mutex, never the other way round. */
static pthread_mutex_t g_soa_mutex = PTHREAD_MUTEX_INITIALIZER;
/* config:zone_name and config:notify_targets as last loaded, for the threads that send
 * NOTIFY: a reload rewrites the globals. Guarded by g_zones_mutex. */
static char g_legacy_zone[256], g_legacy_notify[1024];
static uint32_t zone_serial_now(const zone_entry_t *z);
static void ixfr_journal_key(char *out, size_t cap, const char *zone);
static int g_zone_secondary;
static atomic_int g_serials_live = 0; /* serials have been given out: they must not go back */
static void xfr_zone_added(void);

/* Forward declaration: defined near the rest of the NOTIFY subsystem, but
 * needed by the KSK rollover phase transitions above it in the file. */
static void notify_parent(const zone_entry_t *z, uint16_t qtype);

/* The authoritative zone selected for the request currently being handled by
 * this worker thread.  Set by the query / UPDATE / AXFR entry points before any
 * record emission, and read by the SOA / NSEC / signing helpers so they operate
 * on the matched zone's data and keys instead of a single global zone. */
static __thread zone_entry_t *t_zone = NULL;
/* The keys of t_zone, one consistent set for the whole request; never NULL. Set
 * together with t_zone by zone_select() and released by zone_select(NULL). */
static zone_keys_t g_no_keys;
static __thread zone_keys_t *t_keys = &g_no_keys;
static zone_keys_t *zone_keys_get(zone_entry_t *z);
static void zone_keys_put(zone_keys_t *k);
/* The view of t_zone that this client is in, or NULL; what is known of it so far in this
 * request; and whether something could not be read: then SERVFAIL, for the public answer
 * would be the wrong one (CLAUDE-views.md). */
static __thread zone_entry_t *t_view = NULL;
static __thread int t_view_failed;
#define VIEW_MEMO 6
static __thread struct {
    int n;
    char name[VIEW_MEMO][256];
    unsigned mask[VIEW_MEMO];
} t_vmemo;
static unsigned view_types(const char *name);
static int view_owns(const char *name, uint16_t type);
static void view_select(zone_entry_t *v) {
    t_view = v;
    t_view_failed = 0;
    t_vmemo.n = 0;
}

static void zone_select(zone_entry_t *z) {
    view_select(NULL);
    zone_keys_t *old = t_keys;
    t_keys = zone_keys_get(z);
    t_zone = z;
    zone_keys_put(old);
}
/* Response policy for the query being answered (CLAUDE-policy.md Add 3):
 * the decision, which address types its filter removed, and whether the
 * query came with a PROXY v2 header (a relayed, hence proven, address). */
static __thread pol_decision_t t_pol;
static __thread int t_pol_hid_a, t_pol_hid_aaaa;
static __thread int t_pol_kept; /* addresses a filter let through */
/* EDNS Client Subnet (Add 7): the decision was taken for the client's subnet;
 * and, on the second pass for a query, it must not be. */
static __thread int t_ecs_used, t_ecs_ignore;
#define DNSD_ECS_RETRY (-2) /* the filter would leave nothing: answer again without */
static __thread int t_relayed;
/* Proven credentials of the query (Add 6): the token a relay vouched for, and
 * the public key of this DoT connection's verified certificate. */
static __thread uint8_t t_token[PROXY_ID_HASH_LEN];
static __thread uint8_t t_cert[PROXY_ID_HASH_LEN];
static __thread int t_token_ok;
static __thread int t_cert_ok;

/* Note how query q arrived: behind the PROXY header hdr[0..hl), or not. */
static void relay_note(const uint8_t *hdr, int hl, const uint8_t *q, int qlen) {
    t_relayed = hl > 0;
    t_token_ok = 0;
    if (hl > 0 && pol_live_enabled()) {
        uint8_t key[PROXY_ID_KEY_MAX];
        int kl = pol_live_token_key(key);
        t_token_ok =
            kl && proxy_v2_identity(hdr, hl, q, qlen, key, kl, (uint64_t) time(NULL), t_token);
    }
}
static int pol_addr_hidden(uint16_t type, const uint8_t *addr) {
    if (t_pol.action != POL_FILTER)
        return 0;
    if (policy_filter_keeps(t_pol.filter, type == DNS_TYPE_A ? AF_INET : AF_INET6, addr)) {
        t_pol_kept++;
        return 0;
    }
    if (type == DNS_TYPE_A)
        t_pol_hid_a = 1;
    else
        t_pol_hid_aaaa = 1;
    return 1;
}

/* Longest-suffix match of qname against the configured zones.
 * Returns the most specific zone that is equal to, or a parent of, qname. */
static zone_entry_t *zone_for_qname(const char *qname) {
    zone_entry_t *best = NULL;
    size_t best_len = 0;
    size_t ql = strlen(qname);
    pthread_mutex_lock(&g_zones_mutex);
    for (int i = 0; i < g_zone_count; i++) {
        zone_entry_t *z = &g_zones[i];
        if (!z->active || z->is_view)
            continue; /* deprovisioned catalog member, or not a zone to ask for */
        size_t zl = strlen(z->name);
        if (zl == 0 || zl > ql)
            continue;
        int match = 0;
        if (zl == ql && strcasecmp(qname, z->name) == 0)
            match = 1;
        else if (ql > zl + 1 && qname[ql - zl - 1] == '.' &&
                 strcasecmp(qname + ql - zl, z->name) == 0)
            match = 1;
        if (match && zl > best_len) {
            best = z;
            best_len = zl;
        }
    }
    pthread_mutex_unlock(&g_zones_mutex);
    return best;
}

/* Is another zone here at or below `name`, which is in `in`? Then the name exists there, also
 * if `in` has no NS for that zone. */
static int zone_hosted_below(const char *name, const zone_entry_t *in) {
    int hit = 0;
    size_t nl = strlen(name);
    pthread_mutex_lock(&g_zones_mutex);
    for (int i = 0; i < g_zone_count && !hit; i++) {
        const zone_entry_t *z = &g_zones[i];
        size_t zl = strlen(z->name);
        hit = z != in && z->active && !z->is_view && zl >= nl &&
              (zl == nl || z->name[zl - nl - 1] == '.') && strcasecmp(z->name + zl - nl, name) == 0;
    }
    pthread_mutex_unlock(&g_zones_mutex);
    return hit;
}

/* The view with this zone name, or NULL. */
static zone_entry_t *view_entry(const char *name) {
    zone_entry_t *v = NULL;
    pthread_mutex_lock(&g_zones_mutex);
    for (int i = 0; i < g_zone_count && !v; i++)
        if (g_zones[i].active && g_zones[i].is_view && strcasecmp(g_zones[i].name, name) == 0)
            v = &g_zones[i];
    pthread_mutex_unlock(&g_zones_mutex);
    return v;
}

/* The zone entry that holds view `view` of `z`, or NULL. */
static zone_entry_t *view_zone(const zone_entry_t *z, const char *view) {
    char name[DNS_VIEW_LEN + sizeof(DNS_VIEW_LABEL) + 256];
    snprintf(name, sizeof(name), "%s" DNS_VIEW_LABEL "%s", view, z->name);
    return view_entry(name);
}

/* The zone whose records of this name and type the client gets: a name with any record in
 * its view comes from there alone. */
static const char *rec_zone(const char *type, const char *name) {
    if (t_view && view_owns(name, str2type(type)))
        return t_view->name;
    return t_zone ? t_zone->name : "";
}

/* Build "zone:<zone>:<type>:<name>" for the current request's zone. */
static int zkey(char *buf, size_t sz, const char *type, const char *name) {
    return snprintf(buf, sz, "zone:%s:%s:%s", rec_zone(type, name), type, name);
}
/* Build "ddns:<zone>:<type>:<name>" for the current request's zone. */
static int dkey(char *buf, size_t sz, const char *type, const char *name) {
    /* a view has none of these, so its names get none */
    return snprintf(buf, sz, "ddns:%s:%s:%s", rec_zone(type, name), type, name);
}
/* Build "srp:<zone>:<type>:<name>" for the current request's zone (RFC 9665). */
static int skey(char *buf, size_t sz, const char *type, const char *name) {
    return snprintf(buf, sz, "srp:%s:%s:%s", rec_zone(type, name), type, name);
}

/* Is `name` equal to, or a subdomain of, `zone`? Same longest-suffix match
 * shape as zone_for_qname, but against one fixed zone rather than searching
 * all configured zones — used to decide whether an in-domain nameserver name
 * is one dnsd can itself supply glue for (RFC 9471). */
static int name_in_zone(const char *name, const char *zone) {
    size_t nl = strlen(name), zl = strlen(zone);
    if (zl == 0 || zl > nl)
        return 0;
    if (zl == nl)
        return strcasecmp(name, zone) == 0;
    return nl > zl + 1 && name[nl - zl - 1] == '.' && strcasecmp(name + nl - zl, zone) == 0;
}

/* RFC 9471 / delegation support: is `qname` at or below an NS delegation
 * point configured within zone `z` (a zone:<z>:NS:<name> record whose owner
 * is not z's own apex)? Walks qname upward toward (but excluding) the apex,
 * stopping at the first (most specific / closest enclosing) match. Builds
 * the Valkey key directly from `z->name` (not via zkey(), which reads the
 * thread-local t_zone) so this doesn't depend on the caller's call order. A
 * name in the client's view is a cut if the view has an NS there, and if not,
 * the view has taken it, and what is below it, over from the zone. On
 * a hit, fills `cut_out` with the delegation's owner name and `val_out` with
 * its stored "ttl|ns1|ns2|..." value and returns 1; returns 0 for an
 * ordinary in-zone name or the apex's own NS RRset (signed, authoritative
 * zone content — not a delegation). */
static int zone_delegation_cut(zone_entry_t *z, const char *qname, char *cut_out, size_t cutsz,
                               char *val_out, size_t valsz) {
    if (!z)
        return 0;
    size_t zl = strlen(z->name);
    char cand[256];
    safe_strcpy(cand, qname, sizeof(cand));
    for (;;) {
        size_t cl = strlen(cand);
        if (cl <= zl)
            return 0; /* reached the apex (or shorter) without finding a cut */
        char k[900];
        int own = t_view && view_types(cand) != 0;
        snprintf(k, sizeof(k), "zone:%s:NS:%s", own ? t_view->name : z->name, cand);
        if (vk_get(k, val_out, (int) valsz)) {
            safe_strcpy(cut_out, cand, cutsz);
            return 1;
        }
        if (own)
            return 0;
        char *dot = strchr(cand, '.');
        if (!dot)
            return 0;
        memmove(cand, dot + 1, strlen(dot + 1) + 1);
    }
}

/* Add or update a zone. Returns its index or -1 on error. */
static int zone_upsert(const char *name, const char *mname, const char *rname, uint32_t serial,
                       uint32_t refresh, uint32_t retry, uint32_t expire, uint32_t minimum,
                       uint32_t soa_ttl, const char *axfr_allow, const char *notify_targets) {
    pthread_mutex_lock(&g_zones_mutex);
    int idx = -1, added = 0;
    for (int i = 0; i < g_zone_count; i++)
        if (strcasecmp(g_zones[i].name, name) == 0) {
            idx = i;
            break;
        }
    if (idx < 0) {
        added = 1;
        if (g_zone_count >= MAX_ZONES) {
            pthread_mutex_unlock(&g_zones_mutex);
            dns_log(LOG_ERR, "[Zone] %s is not served: no room for more than %d zones and views\n",
                    name, MAX_ZONES);
            return -1;
        }
        idx = g_zone_count++;
    }
    zone_entry_t *z = &g_zones[idx];
    /* CSA-CONC-002: write a field only when it changes. Query threads read
     * these without g_zones_mutex, and a reload re-upserts every zone with
     * mostly identical values — rewriting them in place raced every reader
     * for nothing. */
#define ZU_STR(f, v)                                                                               \
    do {                                                                                           \
        const char *v_ = (v);                                                                      \
        if (strcmp(z->f, v_) != 0)                                                                 \
            safe_strcpy(z->f, v_, sizeof(z->f));                                                   \
    } while (0)
#define ZU_NUM(f, v)                                                                               \
    do {                                                                                           \
        if (z->f != (v))                                                                           \
            z->f = (v);                                                                            \
    } while (0)
    ZU_STR(name, name);
    ZU_STR(soa_mname, mname && mname[0] ? mname : "");
    ZU_STR(soa_rname, rname && rname[0] ? rname : "");
    pthread_mutex_lock(&g_soa_mutex);
    if (added || g_zone_secondary || !atomic_load(&g_serials_live) ||
        !serial_lt(serial, z->soa_serial))
        ZU_NUM(soa_serial, serial);
    ZU_NUM(soa_refresh, refresh);
    ZU_NUM(soa_retry, retry);
    ZU_NUM(soa_expire, expire);
    ZU_NUM(soa_minimum, minimum);
    ZU_NUM(soa_ttl, soa_ttl);
    pthread_mutex_unlock(&g_soa_mutex);
    ZU_STR(axfr_allow, axfr_allow ? axfr_allow : "127.0.0.1");
    ZU_STR(notify_targets, notify_targets ? notify_targets : "");
    ZU_NUM(is_view, dns_view_base(name) != NULL);
    if (z->is_view && !z->active) {
        z->xfr_next_check = 0; /* removed, and there again: its copy may be old */
        added = 1;
    }
    ZU_NUM(active, 1); /* (re)affirm the slot; catalog_origin is preserved across upserts */
#undef ZU_STR
#undef ZU_NUM
    pthread_mutex_unlock(&g_zones_mutex);
    if (added)
        xfr_zone_added();
    return idx;
}

/* Load all zone_table:* keys from Valkey into the zone table */
/* zones_load_from_valkey — defined below after Valkey types */
static void zones_load_from_valkey(void);
/* Apply per-zone config (config:zone:<z>:*) and load DNSSEC keys for every zone
 * that does not yet have them.  Idempotent; safe to re-run on live reload. */
static void zones_post_load(void);
/* Seed/refresh the primary zone from the legacy global config:* values. */
static void seed_primary_zone(void);
/* Reload a zone's full DNSSEC key state live (current + rollover/next set). */
static int zone_dnssec_reload(zone_entry_t *z);
/* Reconcile catalog-zone (RFC 9432) membership: provision/deprovision members. */
static void catalog_scan_all(void);
/* RFC 8976: recompute the apex ZONEMD only if the stored digest is absent or
 * stale (its serial != the zone's current serial). Idempotent — safe to call on
 * boot and on every config/zone_table reload without churning a static zone. */
static void zonemd_seed_if_stale(zone_entry_t *z);
/* Serializes catalog scans so the boot / keyspace / rollover callers cannot
 * interleave a provision against a deprovision for the same slot. */
static pthread_mutex_t g_catalog_mutex = PTHREAD_MUTEX_INITIALIZER;

/* ==========================================================================
 * Runtime configuration
 * ======================================================================= */
static char g_valkey_host[256] = "127.0.0.1";
static int g_valkey_port = 6379;
static char g_valkey_pass[256] = "";
static char g_store_id[VKC_STORE_IDLEN] = ""; /* set at startup */
static int g_metrics_port = METRICS_PORT_DEFAULT;
static int g_dns_port = DNS_PORT_DEFAULT;
static int g_dot_port = DOT_PORT_DEFAULT;
/* SO_REUSEPORT UDP worker threads (config:udp_workers / env UDP_WORKERS): IPv4
 * only without a listen address list, a group per address with one.
 * 1 = the single-threaded main loop (default). >1 =
 * N kernel-load-balanced worker threads, each with its own UDP socket and its
 * own (lock-free) Valkey connection. */
static int g_udp_workers = 1;
/* recvmmsg/sendmmsg batch size for the worker path (config:udp_rx_batch / env
 * UDP_RX_BATCH). 1 = per-packet recvfrom/sendto (default). >1 amortizes the
 * per-packet syscall cost by draining up to N datagrams per recvmmsg and
 * replying with one sendmmsg. Uses MSG_WAITFORONE so latency is unaffected at
 * low load (returns as soon as ≥1 datagram is ready). Worker path only. */
static int g_udp_rx_batch = 1;
#define UDP_BATCH_MAX 64
static int g_http_port = HTTP_PORT_DEFAULT;
static int g_https_port = HTTPS_PORT_DEFAULT;
/* config:ddns_allow_suffix — when non-empty, RFC 2136 UPDATE may only touch
 * names at or under this suffix (e.g. ".dyn.corp.local"). One shared TSIG key
 * otherwise lets any registrant overwrite any name (apex, www, …); the suffix
 * confines dynamic registrants to a sub-domain so static/infra names are immune
 * (CLAUDE-discovery.md Gap 3). Empty = no restriction (legacy behaviour). */
static char g_ddns_allow_suffix[256] = "";
/* CSA-AUTH-001: IPv4 addresses/CIDRs whose UNSIGNED RFC 2136 UPDATEs are
 * accepted (config:update_unsigned_allow). Empty (the default) = no unsigned
 * UPDATE is ever accepted; every other UPDATE needs a verified TSIG/SIG(0). */
static char g_update_unsigned_allow[1024] = "";
/* config:ddns_auto_ptr — when set, a forward A/AAAA DDNS registration also
 * maintains the matching reverse PTR lease in whichever in-addr.arpa / ip6.arpa
 * zone is configured locally (CLAUDE-discovery.md Gap 4). Off = no auto-PTR. */
static int g_ddns_auto_ptr = 0;
/* config:ddns_sweep_secs — interval of the DDNS lease-expiry sweeper (primary
 * only). A ddns:* lease expiring in Valkey is otherwise a SILENT delete (no
 * serial bump, no IXFR journal, no NOTIFY), so secondaries would keep serving a
 * dead workload's name until some unrelated change advanced the serial. The
 * sweeper detects vanished leases and emits the missing replication events
 * (CLAUDE-discovery.md Gap 2). 0 disables it. */
static atomic_int g_ddns_sweep_secs = 30;
/* RFC 9665 SRP (Service Registration Protocol) — device self-registration via
 * a SIG(0)-authenticated, delete-all-then-add profiled UPDATE. Opt-in
 * (config:srp_enabled), matching the project's "never on by accident"
 * posture for every other opt-in surface (Discovery Proxy, DSO, etc.) — an
 * unconfigured server ignores SRP-shaped UPDATEs (REFUSED) rather than
 * accepting registrations nobody asked for. */
static int g_srp_enabled = 0;
/* config:srp_max_lease_secs / config:srp_max_key_lease_secs — server-side
 * ceiling on what a requester's EDNS Update Lease option can negotiate
 * (RFC 9664 §1: "Servers MAY return lease durations different from those
 * specified by the Requester"). Defaults: 24h record lease, 30d key lease —
 * RFC 9665's own worked example uses 2h/14d as its own *requested* values,
 * these are the *ceiling* on whatever a requester asks for, deliberately
 * looser. */
static uint32_t g_srp_max_lease = 86400;
static uint32_t g_srp_max_key_lease = 2592000;
/* config:srp_sweep_secs — interval of the SRP lease-expiry sweeper (primary
 * only, same silent-Valkey-TTL-expiry problem ddns_sweep_secs solves). */
static atomic_int g_srp_sweep_secs = 60;
/* config:zone_role — "primary" (default) or "secondary". A secondary is a
 * read-only replica: it pulls the zone from a master and must refuse all local
 * writes (UPDATE → NOTAUTH) and never mint its own DNSSEC keys (it would publish
 * a trust anchor that diverges from the master's). Hidden-master plan Gap 2/7/8. */
static int g_zone_secondary = 0;
/* RRL configuration (rate limiting) */
static int g_rrl_enabled = 0;
static int g_rrl_rate = 5;   /* max responses/window */
static int g_rrl_window = 1; /* window in seconds */
static int g_rrl_slip = 2;   /* send TC every slip-th excess response */

/* Out-of-zone forwarding (CLAUDE-forwarder.md). OFF by default and gated by a
 * client ACL: an empty g_forward_allow disables forwarding regardless of
 * g_forward_enabled (fail closed — a public instance must never become an open
 * resolver). dnsd normally reaches nothing but Valkey; this is the one opt-in
 * outbound path, for internal-only deployments. */
static int g_forward_enabled = 0;       /* config:forward_enabled */
static char g_forwarders[1024] = "";    /* config:forwarders — ip[:port],... (port 53 default) */
static char g_forward_allow[1024] = ""; /* config:forward_allow — IPs/CIDRs allowed recursion */
static char g_ecs_allow[1024] = "";     /* config:ecs_allow — whose Client Subnet is used */
static int g_forward_timeout_ms = 1500; /* config:forward_timeout_ms — per-upstream wait */
/* Cap concurrent forward worker threads so a dead/slow upstream cannot
 * accumulate threads under load; over the cap we answer SERVFAIL immediately. */
#define FWD_MAX_INFLIGHT 256
static int g_fwd_inflight = 0;
static pthread_mutex_t g_fwd_mutex = PTHREAD_MUTEX_INITIALIZER;

/* Server-side load balancing for A/AAAA RRsets (CLAUDE-loadbalance.md Gap 1).
 * Local serving policy only — not zone data, so it does not travel in AXFR/IXFR
 * and may differ per instance. Rotation never invalidates DNSSEC: emit_rr signs
 * each address RR independently, so reordering the RRset is signature-neutral. */
typedef enum { LB_NONE = 0, LB_RR, LB_RANDOM, LB_LOAD } lb_mode_t;
static lb_mode_t g_lb_mode = LB_NONE; /* config:lb_mode: none|rr|random|load */
static int g_lb_load_answers = 0;     /* config:lb_load_answers */
static int g_lb_load_ttl = 0;         /* config:lb_load_ttl; 0 = the probe interval */
/* One shared round-robin cursor across all names still yields a uniform
 * per-name distribution; atomic so concurrent workers stay race-free. */
static _Atomic uint32_t g_lb_counter = 0;
#define LB_MAX_ADDRS 32 /* cap addresses rotated per RRset */
/* Read buffer for a stored "ttl|ip|ip|..." A/AAAA value: LB_MAX_ADDRS full-
 * length IPv6 literals (39 chars + '|') plus the TTL. The old 128/256-byte
 * buffers silently dropped every address past ~7 (A) / ~17 (AAAA) and could
 * cut the last one in half. */
#define LB_VAL_MAX (LB_MAX_ADDRS * 40 + 32)

/* Load-balancing health checks (CLAUDE-loadbalance.md Gap 2). When enabled, a
 * background thread probes the addresses behind configured names and the
 * query path drops addresses marked down — unless ALL are down, in which case it
 * emits everything (a degraded answer beats an empty NOERROR resolvers would
 * negative-cache). Health state is local serving policy, never written back to
 * the zone, so it must never feed a secondary's store (CLAUDE.md Gap 7). */
static int g_lb_health_enabled = 0;         /* config:lb_health_enabled */
static char g_lb_health_targets[1024] = ""; /* config:lb_health_targets */
static int g_lb_health_interval = 10;       /* config:lb_health_interval (s) */
static int g_lb_health_timeout_ms = 1000;   /* config:lb_health_timeout_ms */
#define LB_HEALTH_DEFAULT_PORT 80
#define LB_HEALTH_MAX 256 /* cap probed (name, address, check) entries */
typedef enum {
    LB_PROBE_TCP = 0,
    LB_PROBE_SCTP,
    LB_PROBE_ICMP,
    LB_PROBE_DNS,
    LB_PROBE_SIP,
    LB_PROBE_NTP,
    LB_PROBE_GTP,
    LB_PROBE_PFCP,
    LB_PROBE_RADIUS,
    LB_PROBE_QUIC,
    LB_PROBE_SNMP,
    LB_PROBE_PROMETHEUS,
    LB_PROBE_COUNT
} lb_probe_t;
/* LB_UNKNOWN: this host could not run the check (no SCTP in the kernel, no right
 * to open a ping socket). It says nothing about the address, which stays served. */
enum { LB_UNKNOWN = -1, LB_DOWN = 0, LB_UP = 1 };
typedef struct {
    char name[256]; /* the target's name */
    char ip[INET6_ADDRSTRLEN];
    int port;
    lb_probe_t proto;
    char arg[256]; /* dns: the zone to ask for; gtp: "v1"; snmp,
                    * prometheus: the profile */
    long when;     /* lb_now_ms() of the probe */
    int up;        /* LB_UP / LB_DOWN / LB_UNKNOWN */
    int load;      /* percent; -1 = not known */
    char why[128]; /* snmp, prometheus: what is wrong */
} lb_health_entry_t;
/* Current health table, rebuilt each probe round and swapped under the mutex.
 * The query path reads it only when health checking is enabled. */
static lb_health_entry_t *g_lb_health = NULL;
static int g_lb_health_count = 0;
static pthread_mutex_t g_lb_health_mutex = PTHREAD_MUTEX_INITIALIZER;

/* RFC 5782 DNS Blocklist / Allowlist synthesis.
 * g_dnsxl_zones: comma-separated DNSxL zone suffixes this server hosts
 * (config:dnsxl_zones, empty = disabled). Per-IP listings live in Valkey as
 * dnsxl:<zone>:<ip> → "<low_octet>|<reason>". */
static char g_dnsxl_zones[1024] = ""; /* config:dnsxl_zones */
static char g_enum_apex[256] = "";    /* config:enum_apex — ENUM tree root (RFC 6116) */

/* RFC 1794 per-name round-robin rotation for multi-address A/AAAA RRsets.
 * Distinct from config:lb_mode (which is a single global cursor): each name
 * gets its own counter in g_rr_rot[], keyed by djb2(name)&mask. lb_mode takes
 * precedence when set. Local serving policy only; never travels in AXFR. */
static int g_rr_rotate = 0; /* config:rr_rotate */
#define RR_ROT_BUCKETS 1024
static uint32_t g_rr_rot[RR_ROT_BUCKETS];
static pthread_mutex_t g_rr_rot_mutex = PTHREAD_MUTEX_INITIALIZER;

static int rr_rotate_offset(const char *name, int n) {
    if (!g_rr_rotate || n <= 1)
        return 0;
    uint32_t h = 5381u;
    for (const char *p = name; *p; p++)
        h = ((h << 5) + h) + (uint8_t) *p;
    uint32_t idx = (h ^ (h >> 16)) & (RR_ROT_BUCKETS - 1);
    pthread_mutex_lock(&g_rr_rot_mutex);
    int off = (int) (g_rr_rot[idx]++ % (uint32_t) n);
    pthread_mutex_unlock(&g_rr_rot_mutex);
    return off;
}

/* Structured query log */
static char g_query_log_path[512] = ""; /* "" = disabled */
static FILE *g_query_log_fp = NULL;
static pthread_mutex_t g_qlog_mutex = PTHREAD_MUTEX_INITIALIZER;

/* Write one JSON-line query log entry.
 * Format: {"ts":<unix>,"client":"<ip>","qname":"<n>","qtype":"<t>",
 *           "rcode":<r>,"answers":<n>,"rtt_us":<t>,"transport":"<udp|tcp|dot|doh>"}
 */

static void qlog_write(const char *client_ip, const char *qname, uint16_t qtype, uint8_t rcode,
                       int answers, long rtt_us, const char *transport) {
    if (!g_query_log_fp && !g_query_log_path[0])
        return;
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    char eqn[256 * 6 + 1];
    char ecl[INET6_ADDRSTRLEN * 2];
    json_escape(qname, eqn, sizeof(eqn));
    json_escape(client_ip, ecl, sizeof(ecl));
    char line[2048];
    snprintf(line, sizeof(line),
             "{\"ts\":%ld,\"client\":\"%s\",\"qname\":\"%s\",\"qtype\":\"%s\""
             ",\"rcode\":%u,\"answers\":%d,\"rtt_us\":%ld,\"transport\":\"%s\"}\n",
             (long) ts.tv_sec, ecl, eqn, type2str(qtype), (unsigned) rcode, answers, rtt_us,
             transport);
    pthread_mutex_lock(&g_qlog_mutex);
    FILE *fp = g_query_log_fp ? g_query_log_fp : stderr;
    fputs(line, fp);
    fflush(fp);
    pthread_mutex_unlock(&g_qlog_mutex);
}

/* Open the new file before closing the old one: if the open fails (e.g. the
 * path is not writable by the unprivileged service user after the privilege
 * drop) the current log stays in use instead of silently falling back to
 * stderr. */
static void qlog_open(void) {
    FILE *nfp = NULL;
    if (g_query_log_path[0] && strcmp(g_query_log_path, "stderr") != 0) {
        nfp = fopen(g_query_log_path, "a");
        if (!nfp) {
            dns_log(LOG_ERR, "[QLog] cannot open query log %s: %s — keeping the current one\n",
                    g_query_log_path, strerror(errno));
            return;
        }
    }
    pthread_mutex_lock(&g_qlog_mutex);
    if (g_query_log_fp)
        fclose(g_query_log_fp);
    g_query_log_fp = nfp;
    pthread_mutex_unlock(&g_qlog_mutex);
}

/* mDNS state */

static char g_tls_cert_pem[MAX_PEM] = "";
static char g_tls_key_pem[MAX_PEM] = "";
static char g_mtls_ca_pem[MAX_PEM] = "";
/* config:dot_require_client_cert — when 1 (and config:mtls_ca_pem is set), the
 * DoT/transfer listener requires a verified client cert (mTLS). OFF by default:
 * a public-facing instance shares the DoT port with ordinary RFC 7858 clients
 * that present no cert. On a hidden master (only secondaries connect) it can be
 * switched on globally to lock down AXFR/IXFR (hidden-master plan Gap 1). */
static int g_dot_require_client_cert = 0;
/* config:dot_ask_client_cert — ask for a certificate and accept its absence,
 * so that a policy can identify those who have one. */
static int g_dot_ask_client_cert = 0;

/* Secondary transfer-client config (hidden-master plan Gap 3). A secondary
 * (config:zone_role=secondary) pulls each zone from this master at startup. */
static char g_primary_host[256] = "";            /* config:primary_host */
static int g_primary_port = 53;                  /* config:primary_port */
static int g_primary_tls = 0;                    /* config:primary_tls (DoT) */
static char g_xfr_ca_pem[MAX_PEM] = "";          /* config:xfr_ca_pem — verify master */
static char g_xfr_client_cert_pem[MAX_PEM] = ""; /* config:xfr_client_cert_pem — our mTLS id */
static char g_xfr_client_key_pem[MAX_PEM] = "";  /* config:xfr_client_key_pem */
/* Refresh engine (Gap 6): a NOTIFY (Gap 5) sets g_xfr_wake + signals the cond so
 * the refresh thread re-checks immediately instead of waiting for the timer. */
static pthread_mutex_t g_xfr_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_xfr_cond = PTHREAD_COND_INITIALIZER;
static int g_xfr_wake = 0;

/* SOA parameters */
static char g_soa_mname[256] = "ns1.example.local";
static char g_soa_rname[256] = "hostmaster.example.local";
static uint32_t g_soa_refresh = 3600;
static uint32_t g_soa_retry = 900;
static uint32_t g_soa_expire = 604800;
static uint32_t g_soa_minimum = 300;
static uint32_t g_soa_ttl = 0; /* 0 = unset → use g_soa_minimum (RFC 9077) */
static uint32_t g_soa_serial = 1;
static char g_zone_name[256] = "example.local";

/* TSIG */
static char g_tsig_key_name[256] = "tsig-key";
static uint8_t g_tsig_secret[64] = {0};
static int g_tsig_secret_len = 0;
/* Set while config:tsig_secret_b64 is present but does not decode: TSIG and
 * unsigned UPDATEs and all transfers are refused (fail closed) until a later
 * reload loads a valid secret (CSA-AUTH-001). */
static int g_tsig_secret_invalid = 0;

/* NSID */
static char g_nsid[256] = "";
/* RFC 9567 §3: EDNS0 Report-Channel — the domain resolvers should query to
 * report DNS errors they encounter for names under this server's zones.
 * Global only (no per-zone override): a single reporting agent per instance. */
static char g_error_report_agent[256] = "";

/* ==========================================================================
 * Syslog configuration
 * Syslog configuration — all keys under config:syslog_*
 *
 * Console (stdout/stderr) output:
 *   config:console_level     "debug","info","notice","warning","err","crit"
 *                             Messages at this level AND MORE SEVERE are printed
 *                             to stdout/stderr. Per-query "[DNS ]" logging is at
 *                             DEBUG, so the default (info) keeps it off the hot
 *                             path. Env override: CONSOLE_LEVEL.   (default: info)
 *
 * Local syslog (system logger):
 *   config:syslog_enabled    "1" / "0"                       (default: 0)
 *   config:syslog_facility   "daemon","local0".."local7",...  (default: daemon)
 *   config:syslog_level      "debug","info","notice","warning","err","crit"
 *                             Messages at this level AND MORE SEVERE are sent.
 *                             (default: info)
 *   config:syslog_ident      Program identity string          (default: dns_server)
 *
 * Remote syslog (direct TCP/UDP/TLS to a remote server):
 *   config:syslog_remote_host     IP or hostname of remote syslog server
 *   config:syslog_remote_port     Port (default: 514 UDP/TCP, 6514 TLS)
 *   config:syslog_remote_proto    "udp" | "tcp" | "tls"      (default: udp)
 *   config:syslog_remote_level    Same scale as syslog_level  (default: info)
 *   config:syslog_remote_tls_verify  "1" to verify server cert (default: 1)
 *   config:syslog_remote_format   "rfc5424" | "rfc3164"       (default: rfc5424)
 *
 * Wire formats:
 *   RFC 5424 (default): <PRI>1 TIMESTAMP HOSTNAME APP-NAME PROCID - - MSG
 *   RFC 3164 (legacy) : <PRI>TIMESTAMP HOSTNAME APP-NAME[PID]: MSG
 *
 * TCP framing (RFC 6587): octet-count framing — "<len> <message>"
 * TLS framing: same as TCP, over OpenSSL connection.
 * UDP framing: one datagram per message, no framing prefix.
 *
 * Auto-reconnect: TCP/TLS connections are re-established transparently on
 * failure. UDP is connectionless and re-creates the socket as needed.
 * All remote sends are non-blocking (SO_SNDTIMEO = 2s) so a dead syslog
 * server never stalls DNS query processing.
 * ======================================================================= */

/* ── Console (stdout/stderr) state ──────────────────────────────────────── */
/* Gates the stdout/stderr log block in dns_log(). Default LOG_INFO so the
 * per-query "[DNS ]" DEBUG log does not force a serialized fprintf+fflush on the
 * hot path. Configurable via config:console_level / env CONSOLE_LEVEL. */
static int g_console_level = LOG_INFO;

/* ── Local syslog state ─────────────────────────────────────────────────── */
static int g_syslog_enabled = 0;
static int g_syslog_facility = LOG_DAEMON;
static int g_syslog_level = LOG_INFO;
static char g_syslog_ident[64] = "dns_server";

/* ── Remote syslog state ────────────────────────────────────────────────── */
typedef enum { RSYSLOG_UDP = 0, RSYSLOG_TCP, RSYSLOG_TLS } rsyslog_proto_t;
typedef enum { RFMT_RFC5424 = 0, RFMT_RFC3164 } rsyslog_fmt_t;

static char g_rsyslog_host[256] = "";
static int g_rsyslog_port = 0; /* 0 = disabled */
static rsyslog_proto_t g_rsyslog_proto = RSYSLOG_UDP;
static rsyslog_fmt_t g_rsyslog_fmt = RFMT_RFC5424;
static int g_rsyslog_level = LOG_INFO;
static int g_rsyslog_tls_verify = 1;
static int g_rsyslog_fd = -1; /* socket or -1 */
static SSL *g_rsyslog_ssl = NULL;
static SSL_CTX *g_rsyslog_ssl_ctx = NULL;
static char g_rsyslog_hostname[256] = ""; /* local hostname */
static pthread_mutex_t g_log_mutex = PTHREAD_MUTEX_INITIALIZER;
static pid_t g_log_pid = 0;

/* ── Level / facility helpers ───────────────────────────────────────────── */
static int syslog_facility_from_str(const char *s) {
    if (!strcasecmp(s, "kern"))
        return LOG_KERN;
    if (!strcasecmp(s, "user"))
        return LOG_USER;
    if (!strcasecmp(s, "mail"))
        return LOG_MAIL;
    if (!strcasecmp(s, "daemon"))
        return LOG_DAEMON;
    if (!strcasecmp(s, "auth"))
        return LOG_AUTH;
    if (!strcasecmp(s, "lpr"))
        return LOG_LPR;
    if (!strcasecmp(s, "news"))
        return LOG_NEWS;
    if (!strcasecmp(s, "uucp"))
        return LOG_UUCP;
    if (!strcasecmp(s, "cron"))
        return LOG_CRON;
    if (!strcasecmp(s, "local0"))
        return LOG_LOCAL0;
    if (!strcasecmp(s, "local1"))
        return LOG_LOCAL1;
    if (!strcasecmp(s, "local2"))
        return LOG_LOCAL2;
    if (!strcasecmp(s, "local3"))
        return LOG_LOCAL3;
    if (!strcasecmp(s, "local4"))
        return LOG_LOCAL4;
    if (!strcasecmp(s, "local5"))
        return LOG_LOCAL5;
    if (!strcasecmp(s, "local6"))
        return LOG_LOCAL6;
    if (!strcasecmp(s, "local7"))
        return LOG_LOCAL7;
    return LOG_DAEMON;
}
static int syslog_level_from_str(const char *s) {
    if (!strcasecmp(s, "debug"))
        return LOG_DEBUG;
    if (!strcasecmp(s, "info"))
        return LOG_INFO;
    if (!strcasecmp(s, "notice"))
        return LOG_NOTICE;
    if (!strcasecmp(s, "warning") || !strcasecmp(s, "warn"))
        return LOG_WARNING;
    if (!strcasecmp(s, "err") || !strcasecmp(s, "error"))
        return LOG_ERR;
    if (!strcasecmp(s, "crit"))
        return LOG_CRIT;
    return LOG_INFO;
}
static const char *syslog_level_str(int level) {
    switch (level) {
        case LOG_DEBUG:
            return "DEBUG";
        case LOG_INFO:
            return "INFO";
        case LOG_NOTICE:
            return "NOTICE";
        case LOG_WARNING:
            return "WARN";
        case LOG_ERR:
            return "ERROR";
        case LOG_CRIT:
            return "CRIT";
        default:
            return "INFO";
    }
}
/* RFC 5424 severity integer (0–7) */
static int pri_severity(int level) {
    switch (level) {
        case LOG_EMERG:
            return 0;
        case LOG_ALERT:
            return 1;
        case LOG_CRIT:
            return 2;
        case LOG_ERR:
            return 3;
        case LOG_WARNING:
            return 4;
        case LOG_NOTICE:
            return 5;
        case LOG_INFO:
            return 6;
        case LOG_DEBUG:
            return 7;
        default:
            return 6;
    }
}

/* ── Remote syslog: connect / disconnect ────────────────────────────────── */

/* Close any existing remote connection */
static void rsyslog_disconnect(void) {
    if (g_rsyslog_ssl) {
        SSL_shutdown(g_rsyslog_ssl);
        SSL_free(g_rsyslog_ssl);
        g_rsyslog_ssl = NULL;
    }
    if (g_rsyslog_ssl_ctx) {
        SSL_CTX_free(g_rsyslog_ssl_ctx);
        g_rsyslog_ssl_ctx = NULL;
    }
    if (g_rsyslog_fd >= 0) {
        close(g_rsyslog_fd);
        g_rsyslog_fd = -1;
    }
}

/*
 * Establish connection to remote syslog server.
 * Called with g_log_mutex HELD.
 * Returns 0 on success, -1 on failure.
 */
/* CSPRNG 16-bit value for outbound transaction IDs (CSA-RAND-002). rand() is
 * predictable; the recipient authenticates NOTIFY via TSIG/SOA so this is mostly
 * for consistency, but a CSPRNG is the right default. */
/* A random 16-bit value for DNS message IDs / source ports. Fails closed:
 * returns -1 when the CSPRNG fails, never a predictable fallback (a guessable
 * ID or port is the cache-poisoning surface). Test hook: g_csprng_fail. */
#ifdef UNIT_TEST
static int g_csprng_fail = 0;
#endif
static int csprng_u16(uint16_t *out) {
#ifdef UNIT_TEST
    if (g_csprng_fail)
        return -1;
#endif
    if (RAND_bytes((unsigned char *) out, sizeof(*out)) != 1)
        return -1;
    return 0;
}

/* Bind the expected peer identity so the TLS handshake fails on a cert that does
 * not match `host` (CSA-TLS-002/003). SSL_set_tlsext_host_name() only sets SNI;
 * identity is checked via set1_host (DNS) or set1_ip (IP literal). Only meaningful
 * when peer verification is enabled on the SSL/CTX. */
static void tls_verify_peer_name(SSL *ssl, const char *host) {
    X509_VERIFY_PARAM *vp = SSL_get0_param(ssl);
    X509_VERIFY_PARAM_set_hostflags(vp, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
    unsigned char addr[16];
    if (inet_pton(AF_INET, host, addr) == 1 || inet_pton(AF_INET6, host, addr) == 1)
        X509_VERIFY_PARAM_set1_ip_asc(vp, host);
    else
        X509_VERIFY_PARAM_set1_host(vp, host, 0);
}

static int rsyslog_connect(void) {
    rsyslog_disconnect();
    if (!g_rsyslog_host[0] || g_rsyslog_port <= 0)
        return -1;

    /* Resolve host */
    struct addrinfo hints = {0}, *res = NULL;
    char portstr[16];
    snprintf(portstr, sizeof(portstr), "%d", g_rsyslog_port);
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = (g_rsyslog_proto == RSYSLOG_UDP) ? SOCK_DGRAM : SOCK_STREAM;
    if (getaddrinfo(g_rsyslog_host, portstr, &hints, &res) != 0 || !res)
        return -1;

    int fd = socket(res->ai_family, res->ai_socktype, 0);
    if (fd < 0) {
        freeaddrinfo(res);
        return -1;
    }

    /* Non-blocking send timeout: 2 seconds */
    struct timeval tv = {.tv_sec = 2};
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    if (g_rsyslog_proto == RSYSLOG_UDP) {
        /* UDP: connect() so we can use send() instead of sendto() */
        if (connect(fd, res->ai_addr, res->ai_addrlen) != 0) {
            close(fd);
            freeaddrinfo(res);
            return -1;
        }
        g_rsyslog_fd = fd;
        freeaddrinfo(res);
        return 0;
    }

    /* TCP / TLS: connect */
    if (connect(fd, res->ai_addr, res->ai_addrlen) != 0) {
        close(fd);
        freeaddrinfo(res);
        return -1;
    }
    freeaddrinfo(res);

    if (g_rsyslog_proto == RSYSLOG_TCP) {
        g_rsyslog_fd = fd;
        return 0;
    }

    /* TLS */
    g_rsyslog_ssl_ctx = SSL_CTX_new(TLS_client_method());
    if (!g_rsyslog_ssl_ctx) {
        close(fd);
        return -1;
    }
    SSL_CTX_set_min_proto_version(g_rsyslog_ssl_ctx, TLS1_2_VERSION);
    if (g_rsyslog_tls_verify) {
        SSL_CTX_set_verify(g_rsyslog_ssl_ctx, SSL_VERIFY_PEER, NULL);
        SSL_CTX_set_default_verify_paths(g_rsyslog_ssl_ctx);
    } else {
        SSL_CTX_set_verify(g_rsyslog_ssl_ctx, SSL_VERIFY_NONE, NULL);
    }

    g_rsyslog_ssl = SSL_new(g_rsyslog_ssl_ctx);
    if (!g_rsyslog_ssl) {
        SSL_CTX_free(g_rsyslog_ssl_ctx);
        g_rsyslog_ssl_ctx = NULL;
        close(fd);
        return -1;
    }
    SSL_set_fd(g_rsyslog_ssl, fd);
    SSL_set_tlsext_host_name(g_rsyslog_ssl, g_rsyslog_host);
    if (g_rsyslog_tls_verify)
        tls_verify_peer_name(g_rsyslog_ssl, g_rsyslog_host);

    if (SSL_connect(g_rsyslog_ssl) <= 0) {
        SSL_free(g_rsyslog_ssl);
        g_rsyslog_ssl = NULL;
        SSL_CTX_free(g_rsyslog_ssl_ctx);
        g_rsyslog_ssl_ctx = NULL;
        close(fd);
        return -1;
    }
    g_rsyslog_fd = fd;
    return 0;
}

/*
 * Build an RFC 5424 or RFC 3164 syslog message into buf.
 * Returns the message length (not NUL-terminated beyond that).
 */
static int rsyslog_format(char *buf, int bufsz, int priority, const char *msg) {
    int pri = (g_syslog_facility & ~7) | pri_severity(priority);
    time_t now = time(NULL);
    struct tm tm_buf;
    gmtime_r(&now, &tm_buf);

    if (g_rsyslog_fmt == RFMT_RFC5424) {
        /* <PRI>1 TIMESTAMP HOSTNAME APP-NAME PROCID MSGID SD MSG */
        char ts[32];
        strftime(ts, sizeof(ts), "%Y-%m-%dT%H:%M:%SZ", &tm_buf);
        return snprintf(buf, bufsz, "<%d>1 %s %s %s %d - - %s", pri, ts,
                        g_rsyslog_hostname[0] ? g_rsyslog_hostname : "-", g_syslog_ident,
                        (int) g_log_pid, msg);
    } else {
        /* RFC 3164: <PRI>Mmm DD HH:MM:SS HOSTNAME APP-NAME[PID]: MSG */
        char ts[20];
        strftime(ts, sizeof(ts), "%b %e %H:%M:%S", &tm_buf);
        return snprintf(buf, bufsz, "<%d>%s %s %s[%d]: %s", pri, ts,
                        g_rsyslog_hostname[0] ? g_rsyslog_hostname : "localhost", g_syslog_ident,
                        (int) g_log_pid, msg);
    }
}

/*
 * Send one pre-formatted message to the remote syslog server.
 * Called with g_log_mutex HELD.
 * Attempts one reconnect on failure.
 */
static void rsyslog_send_raw(const char *msg, int msglen) {
    if (msglen <= 0)
        return;
    if (g_rsyslog_fd < 0) {
        if (rsyslog_connect() < 0)
            return;
    }

    int ok = 0;
    if (g_rsyslog_proto == RSYSLOG_UDP) {
        ok = (send(g_rsyslog_fd, msg, msglen, MSG_NOSIGNAL) == msglen);
    } else {
        /* RFC 6587 octet-counting: "<len> <message>" */
        char frame[8192 + 16];
        int flen = snprintf(frame, sizeof(frame), "%d ", msglen);
        if (flen + msglen < (int) sizeof(frame)) {
            memcpy(frame + flen, msg, msglen);
            flen += msglen;
            if (g_rsyslog_ssl)
                ok = (SSL_write(g_rsyslog_ssl, frame, flen) == flen);
            else
                ok = (send(g_rsyslog_fd, frame, flen, MSG_NOSIGNAL) == flen);
        }
    }

    if (!ok) {
        /* Connection broken — close and try once to reconnect */
        rsyslog_disconnect();
        if (rsyslog_connect() < 0)
            return;
        /* Retry send after reconnect */
        if (g_rsyslog_proto == RSYSLOG_UDP) {
            send(g_rsyslog_fd, msg, msglen, MSG_NOSIGNAL);
        } else {
            char frame[8192 + 16];
            int flen = snprintf(frame, sizeof(frame), "%d ", msglen);
            if (flen + msglen < (int) sizeof(frame)) {
                memcpy(frame + flen, msg, msglen);
                flen += msglen;
                if (g_rsyslog_ssl)
                    SSL_write(g_rsyslog_ssl, frame, flen);
                else
                    send(g_rsyslog_fd, frame, flen, MSG_NOSIGNAL);
            }
        }
    }
}

/* ── Central log function ───────────────────────────────────────────────── */

/*
 * dns_log() — unified logging.
 *
 * Destinations (each independently filtered by their configured level):
 *   1. stdout/stderr — always, with ISO-8601 timestamp + level tag
 *   2. Local syslog  — when config:syslog_enabled = 1
 *   3. Remote syslog — when config:syslog_remote_host is set
 *
 * Priority values are standard LOG_* constants (syslog.h).
 * Lower numeric value = more severe (LOG_ERR=3 < LOG_INFO=6).
 * A message is sent to a destination when:  priority <= configured_level
 *
 * Usage:
 *   dns_log(LOG_INFO,    "[DNS ] %s  %s %s\n", cip, type2str(qt), qn);
 *   dns_log(LOG_WARNING, "[TSIG] verify failed from %s\n", cip);
 *   dns_log(LOG_ERR,     "[TLS] SSL_accept error %d\n", err);
 */
static void dns_log(int priority, const char *fmt, ...) {
    va_list ap;
    char msg[4096];

    /* Hot-path short-circuit: if this message is below every enabled sink's
     * level, do no formatting, take no lock, do no I/O. Per-query "[DNS ]" logs
     * are DEBUG, so at the default console level (info) this returns immediately
     * instead of forcing a serialized fprintf+fflush under g_log_mutex. */
    int to_console = (priority <= g_console_level);
    int to_syslog = (g_syslog_enabled && priority <= g_syslog_level);
    int to_remote = (g_rsyslog_port > 0 && priority <= g_rsyslog_level);
    if (!to_console && !to_syslog && !to_remote)
        return;

    /* Format the message body once */
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);

    /* Strip trailing newline for syslog (we add it back for stdout) */
    int mlen = (int) strlen(msg);
    if (mlen > 0 && msg[mlen - 1] == '\n')
        msg[mlen - 1] = '\0';

    pthread_mutex_lock(&g_log_mutex);

    /* ── 1. stdout / stderr with ISO-8601 timestamp ── */
    if (to_console) {
        time_t now = time(NULL);
        struct tm tm_buf;
        char ts[32];
        localtime_r(&now, &tm_buf);
        strftime(ts, sizeof(ts), "%Y-%m-%dT%H:%M:%S", &tm_buf);
        FILE *out = (priority <= LOG_WARNING) ? stderr : stdout;
        fprintf(out, "%s [%-6s] %s\n", ts, syslog_level_str(priority), msg);
        fflush(out);
    }

    /* ── 2. Local syslog ── */
    if (to_syslog)
        syslog(priority, "%s", msg);

    /* ── 3. Remote syslog ── */
    if (to_remote) {
        char pkt[4096];
        int plen = rsyslog_format(pkt, sizeof(pkt), priority, msg);
        if (plen > 0 && plen < (int) sizeof(pkt))
            rsyslog_send_raw(pkt, plen);
    }

    pthread_mutex_unlock(&g_log_mutex);
}

/* ── (Re-)initialise local and remote syslog ────────────────────────────── */
static void syslog_init(void) {
    /* Local syslog */
    closelog();
    if (g_syslog_enabled) {
        openlog(g_syslog_ident, LOG_PID | LOG_NDELAY, g_syslog_facility);
    }

    /* Remote syslog: reconnect whenever settings change */
    /* Hold the mutex to safely touch g_rsyslog_fd / g_rsyslog_ssl */
    pthread_mutex_lock(&g_log_mutex);
    rsyslog_disconnect();
    if (g_rsyslog_port > 0 && g_rsyslog_host[0]) {
        const char *proto_str = g_rsyslog_proto == RSYSLOG_TLS   ? "tls"
                                : g_rsyslog_proto == RSYSLOG_TCP ? "tcp"
                                                                 : "udp";
        /* Connect outside the lock would deadlock via dns_log; use direct fprintf */
        fprintf(stdout, "[Log ] Remote syslog: %s://%s:%d  level=%s  fmt=%s\n", proto_str,
                g_rsyslog_host, g_rsyslog_port, syslog_level_str(g_rsyslog_level),
                g_rsyslog_fmt == RFMT_RFC5424 ? "RFC5424" : "RFC3164");
        rsyslog_connect(); /* best-effort; retried on first log message */
    }
    pthread_mutex_unlock(&g_log_mutex);

    dns_log(LOG_NOTICE, "[Log ] Logging initialised: local_syslog=%s remote=%s:%d\n",
            g_syslog_enabled ? "on" : "off", g_rsyslog_host[0] ? g_rsyslog_host : "(disabled)",
            g_rsyslog_port);
}

/* DNS Cookies */
static uint8_t g_cookie_secret[16] = {0};

/* AXFR / NOTIFY */
static char g_axfr_allow[1024] = "127.0.0.1";
static char g_notify_targets[1024] = "";

/* NSEC3 params */
static int g_nsec3_iters = 0; /* RFC 9276 §3.1 / RFC 9824 §4: 0 extra iterations */
static char g_nsec3_salt[64] = "";
static int g_dnssec_use_nsec3 = 1; /* 1=NSEC3 (default), 0=NSEC (plain) */

/* TLS contexts */
static SSL_CTX *g_dot_ctx = NULL;

/* DNSSEC signing keys live per-zone in zone_entry_t (loaded from dnssec:<zone>:*). */

/* ACME state */

/* Mutexes */
static pthread_mutex_t g_vk_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_zsk_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_tls_mutex = PTHREAD_MUTEX_INITIALIZER;
/* Query statistics (Prometheus) */
static uint64_t g_stat_queries = 0;  /* total queries received */
static uint64_t g_stat_noerror = 0;  /* NOERROR responses */
static uint64_t g_stat_nxdomain = 0; /* NXDOMAIN responses */
static uint64_t g_stat_refused = 0;  /* REFUSED (out-of-zone) */
static uint64_t g_stat_servfail = 0; /* SERVFAIL responses */
/* CSA-DOS-002: stream (TCP/DoT) connections are one detached thread each;
 * bound them. config:tcp_max_conns (default 256). */
static atomic_int g_tcp_conns = 0;
static int g_tcp_max_conns = 256;
static uint64_t g_stat_tcp_rejected = 0;
static uint64_t g_stat_rrl_drop = 0;      /* RRL: dropped */
static uint64_t g_stat_rrl_tc = 0;        /* RRL: truncated */
static uint64_t g_stat_axfr = 0;          /* AXFR transfers completed */
static uint64_t g_stat_ddns = 0;          /* DDNS updates accepted */
static uint64_t g_stat_signed = 0;        /* RRSIGs generated */
static uint64_t g_stat_forwarded = 0;     /* queries answered via an upstream forwarder */
static uint64_t g_stat_forward_fail = 0;  /* forward attempts that failed (all upstreams) */
static uint64_t g_stat_lb_down_skips = 0; /* A/AAAA addresses suppressed as unhealthy (LB) */
static pthread_mutex_t g_stat_mutex = PTHREAD_MUTEX_INITIALIZER;
#define STAT_INC(c)                                                                                \
    do {                                                                                           \
        pthread_mutex_lock(&g_stat_mutex);                                                         \
        (c)++;                                                                                     \
        pthread_mutex_unlock(&g_stat_mutex);                                                       \
    } while (0)

/* ==========================================================================
 * Static zone (compiled-in)
 * ======================================================================= */
static dns_rec_t static_zone[] = {
    {"example.local", DNS_TYPE_A, 300, "", {192, 168, 1, 10}},
    {"www.example.local", DNS_TYPE_A, 300, "", {192, 168, 1, 10}},
    {"mail.example.local", DNS_TYPE_A, 300, "", {192, 168, 1, 20}},
    {"example.local", DNS_TYPE_AAAA, 300, "2001:db8::1"},
    {"example.local", DNS_TYPE_MX, 300, "mail.example.local", {0}, 10},
    {"example.local", DNS_TYPE_NS, 300, "ns1.example.local"},
    {"example.local", DNS_TYPE_TXT, 300, "v=spf1 mx ~all"},
};
static const int static_zone_sz = (int) (sizeof(static_zone) / sizeof(static_zone[0]));

/* ==========================================================================
 * RFC 6303 — Locally Served DNS Zones
 * For these zones the server answers authoritatively with SOA+NS rather
 * than forwarding.  PTR queries that fall inside these prefixes get a
 * synthesised NXDOMAIN with SOA so resolvers cache the negative answer.
 * ======================================================================= */
static const char *g_local_zones[] = {
    "localhost",
    "127.in-addr.arpa",
    "0.in-addr.arpa",
    "255.in-addr.arpa",
    "0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa", /* ::1 */
    "d.f.ip6.arpa",                                                             /* fc00::/7  ULA  */
    "8.e.f.ip6.arpa",
    "9.e.f.ip6.arpa", /* fe80::/10 LL   */
    "a.e.f.ip6.arpa",
    "b.e.f.ip6.arpa",
    "home.arpa",
    NULL};

/* Returns 1 if qname is exactly one of the locally served zones or
 * is a subdomain of one (e.g. "1.0.0.127.in-addr.arpa"). */
static int is_local_zone(const char *qname) {
    char lq[256];
    safe_strcpy(lq, qname, sizeof(lq));
    strlower(lq);
    for (int i = 0; g_local_zones[i]; i++) {
        const char *z = g_local_zones[i];
        size_t zl = strlen(z), ql = strlen(lq);
        if (ql == zl && strcmp(lq, z) == 0)
            return 1;
        if (ql > zl + 1 && lq[ql - zl - 1] == '.' && strcmp(lq + ql - zl, z) == 0)
            return 1;
    }
    return 0;
}

/* Parse one ACL entry ("a.b.c.d" or "a.b.c.d/N", surrounding spaces allowed)
 * into a network + mask. Returns 1 on success, 0 if the entry is malformed —
 * a malformed entry matches nothing (fail closed). The prefix must be 1-2
 * decimal digits in 0..32: atoi() used to turn "10.0.0.0/x" into /0, i.e.
 * "match every address" (CSA-AUTH-005). Modifies tok. */
/* The ACL matcher lives once in libdnswire (acl_allows), shared with
 * resolverd's client ACL. */
static int ip_list_allowed(const char *list, const client_addr_t *c) {
    return acl_allows(list, c);
}

/* Log (once per config load) every malformed entry of an ACL list, so an
 * operator sees why an entry never matches. */
static void ip_list_check(const char *key, const char *list) {
    if (!list || !list[0])
        return;
    char allow[1024];
    safe_strcpy(allow, list, sizeof(allow));
    char *sp = NULL;
    for (char *tok = strtok_r(allow, ",", &sp); tok; tok = strtok_r(NULL, ",", &sp)) {
        char ent[128];
        safe_strcpy(ent, tok, sizeof(ent));
        int fam = 0;
        uint8_t net[16];
        int bits = 0;
        if (!acl_entry_parse(tok, &fam, net, &bits))
            dns_log(LOG_ERR, "[CONFIG] %s: malformed entry '%s' ignored (matches nothing)\n", key,
                    ent);
    }
}

/* ==========================================================================
 * Utility helpers
 * ======================================================================= */
static int streq_ci(const char *a, const char *b) {
    return strcasecmp(a, b) == 0;
}
static const char *cfgenv(const char *k, const char *def) {
    const char *v = getenv(k);
    return v ? v : def;
}
/* RFC 2181 §8: TTL values MUST be clamped to [0, 2^31-1]. */
static uint32_t ttl_clamp(uint32_t ttl) {
    return ttl > DNS_TTL_MAX ? DNS_TTL_MAX : ttl;
}

/* hex encode/decode */

static void sha256(const uint8_t *in, int n, uint8_t out[32]) {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx)
        return;
    unsigned int dl = 32;
    EVP_DigestInit_ex(ctx, EVP_sha256(), NULL);
    EVP_DigestUpdate(ctx, in, n);
    EVP_DigestFinal_ex(ctx, out, &dl);
    EVP_MD_CTX_free(ctx);
}

/* ==========================================================================
 * SipHash-2-4 for DNS Cookies (RFC 9018)
 * ======================================================================= */
#define SIPHASH_ROTL(x, b) (((x) << (b)) | ((x) >> (64 - (b))))
#define SIPHASH_SIPROUND(v0, v1, v2, v3)                                                           \
    v0 += v1;                                                                                      \
    v1 = SIPHASH_ROTL(v1, 13);                                                                     \
    v1 ^= v0;                                                                                      \
    v0 = SIPHASH_ROTL(v0, 32);                                                                     \
    v2 += v3;                                                                                      \
    v3 = SIPHASH_ROTL(v3, 16);                                                                     \
    v3 ^= v2;                                                                                      \
    v0 += v3;                                                                                      \
    v3 = SIPHASH_ROTL(v3, 21);                                                                     \
    v3 ^= v0;                                                                                      \
    v2 += v1;                                                                                      \
    v1 = SIPHASH_ROTL(v1, 17);                                                                     \
    v1 ^= v2;                                                                                      \
    v2 = SIPHASH_ROTL(v2, 32);

static uint64_t siphash24(const uint8_t *in, int inlen, const uint8_t key[16]) {
    uint64_t k0 = ((uint64_t) key[0]) | ((uint64_t) key[1] << 8) | ((uint64_t) key[2] << 16) |
                  ((uint64_t) key[3] << 24) | ((uint64_t) key[4] << 32) |
                  ((uint64_t) key[5] << 40) | ((uint64_t) key[6] << 48) | ((uint64_t) key[7] << 56);
    uint64_t k1 = ((uint64_t) key[8]) | ((uint64_t) key[9] << 8) | ((uint64_t) key[10] << 16) |
                  ((uint64_t) key[11] << 24) | ((uint64_t) key[12] << 32) |
                  ((uint64_t) key[13] << 40) | ((uint64_t) key[14] << 48) |
                  ((uint64_t) key[15] << 56);
    uint64_t v0 = k0 ^ 0x736f6d6570736575ULL, v1 = k1 ^ 0x646f72616e646f6dULL,
             v2 = k0 ^ 0x6c7967656e657261ULL, v3 = k1 ^ 0x7465646279746573ULL;
    int i;
    for (i = 0; i + 7 < inlen; i += 8) {
        uint64_t m = ((uint64_t) in[i]) | ((uint64_t) in[i + 1] << 8) |
                     ((uint64_t) in[i + 2] << 16) | ((uint64_t) in[i + 3] << 24) |
                     ((uint64_t) in[i + 4] << 32) | ((uint64_t) in[i + 5] << 40) |
                     ((uint64_t) in[i + 6] << 48) | ((uint64_t) in[i + 7] << 56);
        v3 ^= m;
        SIPHASH_SIPROUND(v0, v1, v2, v3);
        SIPHASH_SIPROUND(v0, v1, v2, v3);
        v0 ^= m;
    }
    uint64_t last = (uint64_t) (inlen & 0xFF) << 56;
    int rem = inlen - i;
    switch (rem) {
        case 7:
            last |= ((uint64_t) in[i + 6] << 48); /* fall */
        case 6:
            last |= ((uint64_t) in[i + 5] << 40); /* fall */
        case 5:
            last |= ((uint64_t) in[i + 4] << 32); /* fall */
        case 4:
            last |= ((uint64_t) in[i + 3] << 24); /* fall */
        case 3:
            last |= ((uint64_t) in[i + 2] << 16); /* fall */
        case 2:
            last |= ((uint64_t) in[i + 1] << 8); /* fall */
        case 1:
            last |= ((uint64_t) in[i]);
            break;
        default:
            break;
    }
    v3 ^= last;
    SIPHASH_SIPROUND(v0, v1, v2, v3);
    SIPHASH_SIPROUND(v0, v1, v2, v3);
    v0 ^= last;
    v2 ^= 0xFF;
    SIPHASH_SIPROUND(v0, v1, v2, v3);
    SIPHASH_SIPROUND(v0, v1, v2, v3);
    SIPHASH_SIPROUND(v0, v1, v2, v3);
    SIPHASH_SIPROUND(v0, v1, v2, v3);
    return v0 ^ v1 ^ v2 ^ v3;
}

/* RFC 9018 §4.2: 16-byte server cookie = version(1) | reserved(3) |
 * timestamp(4) | hash(8). The hash is SipHash-2-4 over
 *   client_cookie(8) || version+reserved+timestamp(8) || client_ip(4)
 * keyed with the server's secret. Timestamp = Unix seconds; cookies are
 * accepted up to DNS_COOKIE_VALIDITY seconds old. */
static void compute_server_cookie(const uint8_t *ccookie, const client_addr_t *cip,
                                  uint32_t timestamp, uint8_t out[DNS_COOKIE_SERVER_LEN]) {
    out[0] = 1;                   /* version */
    out[1] = out[2] = out[3] = 0; /* reserved */
    out[4] = (timestamp >> 24) & 0xFF;
    out[5] = (timestamp >> 16) & 0xFF;
    out[6] = (timestamp >> 8) & 0xFF;
    out[7] = timestamp & 0xFF;
    /* client_cookie(8) | header(8) | family(1) | address(4 or 16): the full
     * address, v4 or v6 (CSA-NET-003 — every v6 client used to hash 0.0.0.0). */
    uint8_t hin[8 + 8 + 1 + 16];
    int hl = 17;
    memcpy(hin, ccookie, 8);
    memcpy(hin + 8, out, 8);
    hin[16] = (uint8_t) (cip ? cip->family : 0);
    if (cip && cip->family == AF_INET) {
        memcpy(hin + 17, &cip->u.v4, 4);
        hl += 4;
    } else if (cip && cip->family == AF_INET6) {
        memcpy(hin + 17, &cip->u.v6, 16);
        hl += 16;
    }
    uint64_t h = siphash24(hin, (size_t) hl, g_cookie_secret);
    memcpy(out + 8, &h, 8);
}

/* ==========================================================================
 * RESP / Valkey client (RFC 1459 RESP)
 * ======================================================================= */
/* The RESP client is libdnswire's shared vkc_* (CLAUDE-perf.md P2); this file
 * used to carry its own copy. */
static vkc_conn_t vk = {.fd = -1};
/* When non-NULL, vk_get() uses this thread-private connection instead of the
 * shared `vk` + g_vk_mutex, so a UDP worker's per-query GET runs lock-free and
 * overlaps with other workers. Set by udp_worker_thread(). */
static __thread vkc_conn_t *t_vk_conn = NULL;

/* PERF-005: threads without a private connection (TCP/DoT connection
 * threads, the keyspace/rollover/NOTIFY threads, ...) used to serialise every
 * read on the one shared `vk` under g_vk_mutex. Reads now take one of
 * VK_POOL pooled connections; writes and transactions stay on `vk` +
 * g_vk_mutex, whose ordering they rely on. */
#define VK_POOL 8
static struct {
    vkc_conn_t c;
    pthread_mutex_t m;
} g_vk_pool[VK_POOL];
static atomic_uint g_vk_pool_rr = 0;
static pthread_once_t g_vk_pool_once = PTHREAD_ONCE_INIT;

static void vk_pool_init(void) {
    for (int i = 0; i < VK_POOL; i++) {
        g_vk_pool[i].c.fd = -1;
        pthread_mutex_init(&g_vk_pool[i].m, NULL);
    }
}

/* A connection for one read: the thread's private one (*slot = -1, no
 * lock), else a free pooled one, else wait on one. Pair with vk_read_give. */
static vkc_conn_t *vk_read_take(int *slot) {
    pthread_once(&g_vk_pool_once, vk_pool_init); /* also covers harnesses without main() */
    if (t_vk_conn) {
        *slot = -1;
        return t_vk_conn;
    }
    unsigned start = atomic_fetch_add(&g_vk_pool_rr, 1);
    for (int k = 0; k < VK_POOL; k++) {
        int i = (int) ((start + (unsigned) k) % VK_POOL);
        if (pthread_mutex_trylock(&g_vk_pool[i].m) == 0) {
            *slot = i;
            return &g_vk_pool[i].c;
        }
    }
    int i = (int) (start % VK_POOL);
    pthread_mutex_lock(&g_vk_pool[i].m);
    *slot = i;
    return &g_vk_pool[i].c;
}

static void vk_read_give(int slot) {
    if (slot >= 0)
        pthread_mutex_unlock(&g_vk_pool[slot].m);
}

static int valkey_connect(vkc_conn_t *c) {
    return vkc_connect_to(c, g_valkey_host, g_valkey_port, g_valkey_pass);
}
/* Connect if needed; no PING per command any more (PERF-001). */
static int valkey_ensure(vkc_conn_t *c) {
    return vkc_ensure_to(c, g_valkey_host, g_valkey_port, g_valkey_pass);
}

/* ==========================================================================
 * In-process record cache (ADR-005; config:record_cache_ttl, 0 = off)
 *
 * Results of the per-query zone:/ddns:/srp: GETs, hits AND misses, and which
 * types exist at a name (for negative answers), in a sharded set-associative
 * table shared by all threads. vk_prefetch(), vk_get() and name_types_present()
 * look here first, so a warm query needs no Valkey round trip.
 *
 * What keeps it correct:
 *  - rcache_watch_thread has a subscription of its own that does nothing but
 *    drop changed keys, so a bulk import or a config reload does not delay it.
 *    dnsd's own writes drop their key before the client gets its answer.
 *  - The cache is used only while that subscription is up (g_rcache_live), and
 *    starts empty each time: a change made in between was not notified.
 *  - A value read before a change but stored after it would survive the change.
 *    Readers note g_rcache_epoch before they read; every drop moves it, and
 *    rcache_store() refuses a value from an older epoch.
 *  - Only queries use it (t_rcache_query); updates and transfers read Valkey.
 *  - Only what Valkey said is stored, never the result of a failed read.
 * record_cache_ttl bounds what is left (a connection that died silently).
 * A key and value longer than an entry's buffer are not cached.
 * ======================================================================= */
#define RCACHE_KEYLEN 640
#define RCACHE_VALLEN 512
#define RCACHE_LOCKS 64
#define RCACHE_WAYS 4 /* entries per bucket: keys that collide can coexist */
#define RCACHE_TTL_DEFAULT 30
/* One A query looks at about six keys, most of them absent, so what counts is
 * how many entries fit: key and value share one small buffer. A pair that does
 * not fit is not cached. */
typedef struct {
    uint64_t expiry_ms;
    uint32_t tag;      /* high half of the key's hash */
    uint8_t used, hit; /* hit: 0 = Valkey has no such key */
    uint16_t val;      /* where in data the value starts */
    char data[240];    /* key NUL value NUL */
} rcache_entry_t;
_Static_assert(sizeof(rcache_entry_t) == 256, "rcache_entry_t: keep it 4 cache lines");
static rcache_entry_t *g_rcache = NULL;
static int g_rcache_buckets = 0;              /* number of sets */
static int g_rcache_ttl = RCACHE_TTL_DEFAULT; /* seconds; 0 = disabled */
static int g_rcache_size = 65536;             /* requested entries when enabled */
static pthread_mutex_t g_rcache_locks[RCACHE_LOCKS];
static uint64_t g_rcache_hits[RCACHE_LOCKS], g_rcache_misses[RCACHE_LOCKS]; /* under the lock */
static atomic_int g_rcache_live = 0; /* the invalidation subscription is up */
static atomic_uint g_rcache_epoch = 0;

/* Set while a query is answered. Everything else (UPDATE and its prerequisites,
 * SRP, transfers) reads Valkey: a value it is about to change must be current. */
static __thread int t_rcache_query = 0;

static int rcache_on(void) {
    return g_rcache && g_rcache_ttl > 0 && atomic_load(&g_rcache_live);
}

/* RFC 8767 serve-stale copy refresh throttle: copy a successful read into the
 * stale table on ~1/N reads (1 = every read, 0 = never). Per-thread counter. */
static int g_stale_sample = 16;
static __thread unsigned t_stale_ctr = 0;

static uint64_t rcache_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t) ts.tv_sec * 1000 + (uint64_t) ts.tv_nsec / 1000000;
}
static uint64_t rcache_hash(const char *s) {
    uint64_t h = 1469598103934665603ULL; /* FNV-1a 64-bit */
    for (; *s; s++) {
        h ^= (uint8_t) *s;
        h *= 1099511628211ULL;
    }
    return h;
}
static void rcache_init(int cap) {
    if (cap < RCACHE_WAYS)
        return;
    int buckets = cap / RCACHE_WAYS;
    int total = buckets * RCACHE_WAYS;
    g_rcache = calloc((size_t) total, sizeof(rcache_entry_t));
    if (!g_rcache) {
        dns_log(LOG_WARNING, "[rcache] alloc of %d entries failed — cache disabled\n", total);
        return;
    }
    g_rcache_buckets = buckets;
    for (int i = 0; i < RCACHE_LOCKS; i++)
        pthread_mutex_init(&g_rcache_locks[i], NULL);
    dns_log(LOG_NOTICE, "[rcache] enabled: %d entries (%d sets x %d ways), ttl %ds (~%zu MB)\n",
            total, buckets, RCACHE_WAYS, g_rcache_ttl,
            ((size_t) total * sizeof(rcache_entry_t)) >> 20);
}
/* The entry of `key` in its bucket, or NULL. *set and *lk are the bucket and its
 * lock, which is taken: the caller releases it. */
static rcache_entry_t *rcache_find(const char *key, uint32_t *tag, rcache_entry_t **set,
                                   pthread_mutex_t **lk, int *stripe) {
    uint64_t h = rcache_hash(key);
    int bucket = (int) (h % (uint64_t) g_rcache_buckets);
    *tag = (uint32_t) (h >> 32);
    *set = &g_rcache[(size_t) bucket * RCACHE_WAYS];
    *stripe = bucket % RCACHE_LOCKS;
    *lk = &g_rcache_locks[*stripe];
    pthread_mutex_lock(*lk);
    for (int w = 0; w < RCACHE_WAYS; w++) {
        rcache_entry_t *e = &(*set)[w];
        if (e->used && e->tag == *tag && strcmp(e->data, key) == 0)
            return e;
    }
    return NULL;
}
/* 1 if a fresh entry was found (sets *hit; copies val for a positive); else 0. */
static int rcache_lookup(const char *key, char *out, int olen, int *hit) {
    if (!t_rcache_query || !rcache_on())
        return 0;
    rcache_entry_t *set;
    pthread_mutex_t *lk;
    uint32_t tag;
    int stripe;
    uint64_t now = rcache_now_ms();
    const rcache_entry_t *e = rcache_find(key, &tag, &set, &lk, &stripe);
    int found = e && e->expiry_ms > now;
    if (found) {
        *hit = e->hit;
        if (e->hit)
            safe_strcpy(out, e->data + e->val, (size_t) olen);
        g_rcache_hits[stripe]++;
    } else {
        g_rcache_misses[stripe]++;
    }
    pthread_mutex_unlock(lk);
    return found;
}
/* `epoch`: g_rcache_epoch from before the value was read. */
static void rcache_store(const char *key, const char *val, int hit, unsigned epoch) {
    if (!t_rcache_query || !rcache_on())
        return;
    size_t kl = strlen(key) + 1, vl = hit && val ? strlen(val) + 1 : 1;
    rcache_entry_t *set;
    if (kl + vl > sizeof(set->data))
        return;
    pthread_mutex_t *lk;
    uint32_t tag;
    int stripe;
    uint64_t now = rcache_now_ms();
    rcache_entry_t *e = rcache_find(key, &tag, &set, &lk, &stripe);
    /* Under the lock: a drop moves the epoch before it takes the lock, so it
     * either is seen here or removes what is stored here. */
    if (atomic_load(&g_rcache_epoch) == epoch) {
        if (!e) { /* a free or expired entry, else the oldest */
            uint64_t best = UINT64_MAX;
            for (int w = 0; w < RCACHE_WAYS; w++) {
                uint64_t age = set[w].used && set[w].expiry_ms > now ? set[w].expiry_ms : 0;
                if (age < best) {
                    best = age;
                    e = &set[w];
                }
            }
        }
        memcpy(e->data, key, kl);
        e->val = (uint16_t) kl;
        memcpy(e->data + kl, vl > 1 ? val : "", vl);
        e->tag = tag;
        e->hit = hit ? 1 : 0;
        e->used = 1;
        e->expiry_ms = now + (uint64_t) g_rcache_ttl * 1000;
    }
    pthread_mutex_unlock(lk);
}
/* RFC 8767 serve-stale store (PERF-007). The old shadow copies (stale:<key>,
 * 7-day TTL) lived in the very Valkey whose outage they were meant to cover,
 * and reading them meant two more connect attempts per query. Successful
 * zone:/ddns:/srp: reads are now copied (sampled, g_stale_sample) into this
 * in-process table; vk_get answers from it while Valkey is unreachable. A
 * key Valkey reports missing, or the keyspace subscriber sees change, is
 * dropped, so an outage never resurrects a deleted record. Same
 * set-associative layout as rcache; config:stale_cache_size entries
 * (default 4096, 0 = off), entries older than STALE_MAX_AGE are not served. */
typedef struct {
    char key[RCACHE_KEYLEN];
    char val[RCACHE_VALLEN];
    int used;
    uint64_t stored_ms;
} stale_entry_t;
#define STALE_MAX_AGE_MS (7ull * 86400 * 1000)
static stale_entry_t *g_stale = NULL;
static int g_stale_buckets = 0;
static int g_stale_size = 4096;
static pthread_mutex_t g_stale_locks[RCACHE_LOCKS];

static int stale_eligible(const char *key) {
    return strncmp(key, "zone:", 5) == 0 || strncmp(key, "ddns:", 5) == 0 ||
           strncmp(key, "srp:", 4) == 0;
}

static void stale_init(int cap) {
    if (cap < RCACHE_WAYS)
        return;
    int buckets = cap / RCACHE_WAYS;
    g_stale = calloc((size_t) buckets * RCACHE_WAYS, sizeof(stale_entry_t));
    if (!g_stale) {
        dns_log(LOG_WARNING, "[stale] alloc failed — serve-stale disabled\n");
        return;
    }
    g_stale_buckets = buckets;
    for (int i = 0; i < RCACHE_LOCKS; i++)
        pthread_mutex_init(&g_stale_locks[i], NULL);
}

/* Copy this read? With the record cache on, reads get here only on a miss, so
 * each is copied: sampling them would leave the busiest names without a copy. */
static int stale_due(void) {
    return g_stale_sample > 0 && (rcache_on() || (++t_stale_ctr % (unsigned) g_stale_sample) == 0);
}

static void stale_store(const char *key, const char *val) {
    if (!g_stale || strlen(key) >= RCACHE_KEYLEN || strlen(val) >= RCACHE_VALLEN)
        return;
    int bucket = (int) (rcache_hash(key) % (uint64_t) g_stale_buckets);
    stale_entry_t *set = &g_stale[(size_t) bucket * RCACHE_WAYS];
    pthread_mutex_t *lk = &g_stale_locks[bucket % RCACHE_LOCKS];
    uint64_t now = rcache_now_ms();
    pthread_mutex_lock(lk);
    stale_entry_t *victim = &set[0];
    for (int w = 0; w < RCACHE_WAYS; w++) {
        stale_entry_t *e = &set[w];
        if (!e->used || strcmp(e->key, key) == 0) {
            victim = e;
            break;
        }
        if (e->stored_ms < victim->stored_ms)
            victim = e; /* oldest copy goes */
    }
    safe_strcpy(victim->key, key, sizeof(victim->key));
    safe_strcpy(victim->val, val, sizeof(victim->val));
    victim->used = 1;
    victim->stored_ms = now;
    pthread_mutex_unlock(lk);
}

static int stale_lookup(const char *key, char *out, int olen) {
    if (!g_stale)
        return 0;
    int bucket = (int) (rcache_hash(key) % (uint64_t) g_stale_buckets);
    stale_entry_t *set = &g_stale[(size_t) bucket * RCACHE_WAYS];
    pthread_mutex_t *lk = &g_stale_locks[bucket % RCACHE_LOCKS];
    uint64_t now = rcache_now_ms();
    int found = 0;
    pthread_mutex_lock(lk);
    for (int w = 0; w < RCACHE_WAYS; w++) {
        stale_entry_t *e = &set[w];
        if (e->used && now - e->stored_ms < STALE_MAX_AGE_MS && strcmp(e->key, key) == 0) {
            safe_strcpy(out, e->val, olen);
            found = 1;
            break;
        }
    }
    pthread_mutex_unlock(lk);
    return found;
}

static void stale_forget(const char *key) {
    if (!g_stale)
        return;
    int bucket = (int) (rcache_hash(key) % (uint64_t) g_stale_buckets);
    stale_entry_t *set = &g_stale[(size_t) bucket * RCACHE_WAYS];
    pthread_mutex_t *lk = &g_stale_locks[bucket % RCACHE_LOCKS];
    pthread_mutex_lock(lk);
    for (int w = 0; w < RCACHE_WAYS; w++) {
        if (set[w].used && strcmp(set[w].key, key) == 0) {
            set[w].used = 0;
            break;
        }
    }
    pthread_mutex_unlock(lk);
}

static void rcache_drop(const char *key) {
    rcache_entry_t *set;
    pthread_mutex_t *lk;
    uint32_t tag;
    int stripe;
    rcache_entry_t *e = rcache_find(key, &tag, &set, &lk, &stripe);
    if (e)
        e->used = 0;
    pthread_mutex_unlock(lk);
}

static int zidx_parse_key(const char *key, char *zone, size_t zc, char *owner, size_t oc);

/* The entry that holds which types exist at a name, and whether anything exists
 * below it (name_types_present). */
static void rcache_types_key(char *out, size_t cap, const char *zone, const char *name) {
    snprintf(out, cap, "types:%.255s:%.255s", zone, name);
    strlower(out);
}

/* The entry that holds which keys of an address query's prefetch, of those at the
 * name itself, are absent (vk_prefetch). */
static void rcache_absent_key(char *out, size_t cap, const char *zone, const char *type,
                              const char *name) {
    snprintf(out, cap, "absent:%.255s:%s:%.255s", zone, type, name);
    strlower(out);
}

/* A record key changed: drop it, and what is known about its owner name and the
 * names above that (they may have become, or stopped being, non-terminals). */
/* 1 = there is no DNAME in any zone, so no query has to look for one above its name. Like
 * the record cache, true only while changes are announced: see dname_above. */
static atomic_int g_dname_none = 0;
static atomic_uint g_dname_epoch = 0; /* moves when a DNAME may have been added */

static void dname_seen(void) {
    atomic_fetch_add(&g_dname_epoch, 1);
    atomic_store(&g_dname_none, 0);
}

static void *dname_scan_thread(void *arg) {
    (void) arg;
    unsigned epoch = atomic_load(&g_dname_epoch);
    char **keys = NULL;
    int n = vk_list_keys_strict("zone:*:DNAME:*", &keys);
    for (int i = 0; i < n; i++)
        free(keys[i]);
    free(keys);
    if (n == 0) {
        atomic_store(&g_dname_none, 1);
        if (atomic_load(&g_dname_epoch) != epoch)
            atomic_store(&g_dname_none, 0);
    }
    return NULL;
}

static void rcache_invalidate(const char *key) {
    char zone[256], owner[256], tk[RCACHE_KEYLEN];
    if (strstr(key, ":DNAME:"))
        dname_seen();
    if (!stale_eligible(key))
        return;
    int parsed = zidx_parse_key(key, zone, sizeof(zone), owner, sizeof(owner));
    /* the names in a view's zone are below the zone that it is a view of */
    const char *base = parsed ? dns_view_base(zone) : NULL;
    size_t zl = parsed ? strlen(base ? base : zone) : 0;
    for (const char *n = base ? owner : NULL; n && strlen(n) >= zl;
         n = strchr(n, '.'), n = n ? n + 1 : NULL) {
        rcache_types_key(tk, sizeof(tk), zone, n);
        stale_forget(tk);
    }
    if (!g_rcache)
        return;
    atomic_fetch_add(&g_rcache_epoch, 1);
    rcache_drop(key);
    if (!parsed)
        return;
    rcache_absent_key(tk, sizeof(tk), zone, "A", owner);
    rcache_drop(tk);
    rcache_absent_key(tk, sizeof(tk), zone, "AAAA", owner);
    rcache_drop(tk);
    for (const char *n = owner; n && strlen(n) >= zl; n = strchr(n, '.'), n = n ? n + 1 : NULL) {
        rcache_types_key(tk, sizeof(tk), zone, n);
        rcache_drop(tk);
    }
}

static void rcache_flush(void) {
    if (!g_rcache)
        return;
    atomic_fetch_add(&g_rcache_epoch, 1);
    for (int l = 0; l < RCACHE_LOCKS; l++) {
        pthread_mutex_lock(&g_rcache_locks[l]);
        for (int b = l; b < g_rcache_buckets; b += RCACHE_LOCKS)
            for (int w = 0; w < RCACHE_WAYS; w++) {
                rcache_entry_t *e = &g_rcache[(size_t) b * RCACHE_WAYS + (size_t) w];
                if (e->used) /* untouched pages stay untouched */
                    e->used = 0;
            }
        pthread_mutex_unlock(&g_rcache_locks[l]);
    }
}

static int vk_set(const char *key, const char *val, uint32_t ttl) {
    pthread_mutex_lock(&g_vk_mutex);
    vkc_reply_t r;
    int ok;
    if (ttl > 0) {
        char ts[32];
        snprintf(ts, sizeof(ts), "%u", ttl);
        ok = vkc_call_to(&vk, g_valkey_host, g_valkey_port, g_valkey_pass, 1, &r, 5, "SET", key,
                         val, "EX", ts);
    } else
        ok = vkc_call_to(&vk, g_valkey_host, g_valkey_port, g_valkey_pass, 1, &r, 3, "SET", key,
                         val);
    pthread_mutex_unlock(&g_vk_mutex);
    rcache_invalidate(key);
    return ok == 0 && r.type == 0;
}
/* Core GET on a specific connection — does NO locking. The caller supplies
 * either the shared `vk` (while holding g_vk_mutex) or a thread-private
 * connection (no lock needed). Behavior is identical to the historical vk_get:
 * GET, RFC 8767 stale-shadow read on Valkey-unreachable, stale-shadow write on
 * hit. *known (may be NULL) = 1 if the result is what Valkey said, 0 if it could
 * not be asked or refused; an error reply (LOADING, NOPERM) is not an absence. */
static __thread int t_vk_failed; /* a record read of this request failed */
static int vk_get_conn(vkc_conn_t *c, const char *key, char *out, int olen, int *known) {
    vkc_reply_t r;
    int rc = vkc_call_to(c, g_valkey_host, g_valkey_port, g_valkey_pass, 1, &r, 2, "GET", key);
    if (known)
        *known = rc == 0 && (r.type == 2 || r.type == 4);
    if (rc < 0 || r.type == 1) {
        /* Valkey unreachable: RFC 8767 serve-stale from the in-process copy.
         * vkc_connect_to's back-off makes this immediate during an outage. */
        if (stale_eligible(key) && stale_lookup(key, out, olen)) {
            dns_log(LOG_DEBUG, "[RFC8767] Serving stale data for %s\n", key);
            return 1;
        }
        if (stale_eligible(key))
            t_vk_failed = 1;
        return 0;
    }
    if (r.type != 2) {
        if (stale_eligible(key))
            stale_forget(key); /* gone from Valkey: never serve it stale later */
        return 0;
    }
    safe_strcpy(out, r.str, olen);
    if (stale_eligible(key) && stale_due())
        stale_store(key, out);
    return 1;
}
/* GET that tells "no such key" from "cannot tell": 1 = value in out, 0 = Valkey
 * says the key does not exist, -1 = unreachable or refused (CSA-KEY-001). For
 * reads where taking a failure for absence would destroy something. */
static int vk_get3(const char *key, char *out, int olen) {
    vkc_reply_t *r = malloc(sizeof(*r));
    if (!r)
        return -1;
    pthread_mutex_lock(&g_vk_mutex);
    int rc = vkc_call_to(&vk, g_valkey_host, g_valkey_port, g_valkey_pass, 1, r, 2, "GET", key);
    pthread_mutex_unlock(&g_vk_mutex);
    if (rc < 0)
        rc = -1;
    else if (r->type == 4)
        rc = 0;
    else if (r->type != 2 || strlen(r->str) >= (size_t) olen)
        rc = -1;
    else {
        safe_strcpy(out, r->str, (size_t) olen);
        rc = 1;
    }
    OPENSSL_cleanse(r, sizeof(*r));
    free(r);
    return rc;
}
/* Read a secret, sealed or not (secret_vk.h): 1 found, 0 absent, negative = cannot
 * be read (-1) or opened (-2), which must never be taken for absent. The values are
 * those of KEY_*. *sealed (may be NULL): the stored value was sealed. */
static int vk_read_secret(const char *key, char *out, size_t olen, int *sealed) {
    sec_vk_t v = {&vk, &g_vk_mutex, g_valkey_host, g_valkey_port, g_valkey_pass, dns_log};
    return sec_vk_get(&v, key, out, olen, sealed);
}
/* SET ... NX: 1 = stored, 0 = the key already exists, -1 = failed. */
static int vk_setnx(const char *key, const char *val) {
    vkc_reply_t *r = malloc(sizeof(*r));
    if (!r)
        return -1;
    pthread_mutex_lock(&g_vk_mutex);
    int rc = vkc_call_to(&vk, g_valkey_host, g_valkey_port, g_valkey_pass, 1, r, 4, "SET", key, val,
                         "NX");
    pthread_mutex_unlock(&g_vk_mutex);
    rc = rc < 0 ? -1 : r->type == 0 ? 1 : r->type == 4 ? 0 : -1;
    free(r);
    return rc;
}

/* With Sentinel: does a replica have everything that is stored? A key or a step of a
 * rollover that a failover could undo must not be built on. */
static int vk_confirm_all(void) {
    pthread_mutex_lock(&g_vk_mutex);
    int ok = valkey_ensure(&vk) >= 0 && vkc_confirm(&vk);
    pthread_mutex_unlock(&g_vk_mutex);
    return ok;
}

/* PERF-003: a query's record reads, issued as ONE pipelined round trip.
 * build_query_resp prefetches the keys its resolution may read (delegation
 * NS candidates; for A/AAAA the ddns/zone/srp address, CNAME and wildcard
 * keys) into this per-thread table; vk_get answers from it first. The table
 * belongs to one request: dns_process clears it on the way out, so nothing
 * is ever served staler than the request that fetched it. */
#define VK_PF_MAX 12
typedef struct {
    int n;
    char key[VK_PF_MAX][RCACHE_KEYLEN];
    char val[VK_PF_MAX][RCACHE_VALLEN];
    signed char state[VK_PF_MAX]; /* 1 present, 0 absent, -1 not usable (too big) */
    signed char fresh[VK_PF_MAX]; /* 1 = just read from Valkey, 0 = from the record cache */
} vk_prefetch_t;
static __thread vk_prefetch_t t_pf;

static void vk_prefetch_clear(void) {
    t_pf.n = 0;
    t_vk_failed = 0;
}

/* Slot of `key` + 1 if it was prefetched (sets *hit and, when present, out). */
static int vk_prefetch_lookup(const char *key, char *out, int olen, int *hit) {
    for (int i = 0; i < t_pf.n; i++) {
        if (t_pf.state[i] >= 0 && strcmp(t_pf.key[i], key) == 0) {
            *hit = t_pf.state[i];
            if (*hit)
                safe_strcpy(out, t_pf.val[i], olen);
            return i + 1;
        }
    }
    return 0;
}

/* Take what the record cache has, then GET the other keys in one pipeline. If
 * that fails, the ordinary per-key path (with its retry and serve-stale) takes
 * over for them.
 * Most keys are absent, and one that is not cached costs the round trip that all
 * the others saved. So the absent ones among `own` (a bit per key: those at the
 * query name itself) are cached as one entry, `absent_key`, not one each. */
static void vk_prefetch(char keys[][RCACHE_KEYLEN], int n, const char *absent_key, unsigned own) {
    t_pf.n = 0;
    if (n <= 0 || n > VK_PF_MAX)
        return;
    int miss[VK_PF_MAX];
    int nm = 0;
    unsigned epoch = atomic_load(&g_rcache_epoch);
    char av[16];
    int ahit = 0;
    unsigned absent = 0;
    if (own && rcache_lookup(absent_key, av, sizeof(av), &ahit) && ahit)
        absent = (unsigned) strtoul(av, NULL, 16) & own;
    for (int i = 0; i < n; i++) {
        int hit = 0;
        safe_strcpy(t_pf.key[i], keys[i], sizeof(t_pf.key[i]));
        if (absent & (1u << i)) {
            t_pf.state[i] = 0;
            t_pf.fresh[i] = 0;
        } else if (rcache_lookup(keys[i], t_pf.val[i], sizeof(t_pf.val[i]), &hit)) {
            t_pf.state[i] = hit ? 1 : 0;
            t_pf.fresh[i] = 0;
        } else {
            t_pf.state[i] = -1;
            miss[nm++] = i;
        }
    }
    t_pf.n = n;
    if (nm == 0)
        return;
    char cmds[VK_PF_MAX * (RCACHE_KEYLEN + 32)];
    int pos = 0;
    for (int m = 0; m < nm; m++) {
        const char *key = keys[miss[m]];
        int w = snprintf(cmds + pos, sizeof(cmds) - (size_t) pos,
                         "*2\r\n$3\r\nGET\r\n$%d\r\n%s\r\n", (int) strlen(key), key);
        if (w < 0 || w >= (int) sizeof(cmds) - pos)
            return;
        pos += w;
    }
    int slot;
    vkc_conn_t *c = vk_read_take(&slot);
    int ok = valkey_ensure(c) == 0 && vkc_send(c, cmds, pos) == 0;
    for (int m = 0; ok && m < nm; m++) {
        int i = miss[m];
        vkc_reply_t r;
        if (vkc_parse(c, &r) < 0) {
            ok = 0;
            break;
        }
        t_pf.fresh[i] = 1;
        if (r.type == 2 && strlen(r.str) < RCACHE_VALLEN) {
            safe_strcpy(t_pf.val[i], r.str, sizeof(t_pf.val[i]));
            t_pf.state[i] = 1;
        } else if (r.type == 4) {
            t_pf.state[i] = 0;
        } /* else oversized or unexpected: stays -1, read the normal way */
        /* stored also if the query then does not need it */
        if (t_pf.state[i] == 0 && (own & (1u << i)))
            absent |= 1u << i;
        else if (t_pf.state[i] >= 0)
            rcache_store(keys[i], t_pf.val[i], t_pf.state[i], epoch);
    }
    if (!ok)
        vkc_drop(c); /* the replies that did arrive are good */
    if (absent) {
        snprintf(av, sizeof(av), "%x", absent);
        rcache_store(absent_key, av, 1, epoch);
    }
    vk_read_give(slot);
}

static int vk_get(const char *key, char *out, int olen) {
    /* Records (zone:/ddns:/srp:) go through the record cache. Everything else
     * (config:/cert:/dnssec:/acme:) is not on the hot path and is read live. */
    int cacheable = stale_eligible(key) && rcache_on();
    int hit = 0, pf;
    if (t_pf.n > 0 && (pf = vk_prefetch_lookup(key, out, olen, &hit)) > 0) {
        if (t_pf.fresh[pf - 1] && stale_eligible(key)) {
            if (!hit)
                stale_forget(key);
            else if (stale_due())
                stale_store(key, t_pf.val[pf - 1]);
            t_pf.fresh[pf - 1] = 0; /* asked for again: nothing new to store */
        }
        return hit;
    }
    if (cacheable && rcache_lookup(key, out, olen, &hit))
        return hit;
    unsigned epoch = atomic_load(&g_rcache_epoch);
    /* UDP workers use their private connection; other threads a pooled one. */
    int slot, known = 0;
    vkc_conn_t *c = vk_read_take(&slot);
    int rc = vk_get_conn(c, key, out, olen, &known);
    vk_read_give(slot);
    /* a value that filled the caller's buffer may be cut short */
    if (cacheable && known && (!rc || strlen(out) + 1 < (size_t) olen))
        rcache_store(key, rc ? out : NULL, rc, epoch);
    return rc;
}
static int vk_del(const char *key) {
    pthread_mutex_lock(&g_vk_mutex);
    vkc_reply_t r;
    int rc = vkc_call_to(&vk, g_valkey_host, g_valkey_port, g_valkey_pass, 1, &r, 2, "DEL", key);
    pthread_mutex_unlock(&g_vk_mutex);
    rcache_invalidate(key);
    if (rc < 0)
        return 0;
    return r.type == 3 ? (int) r.integer : 0;
}
static long vk_ttl(const char *key) {
    pthread_mutex_lock(&g_vk_mutex);
    vkc_reply_t r;
    int rc = vkc_call_to(&vk, g_valkey_host, g_valkey_port, g_valkey_pass, 1, &r, 2, "TTL", key);
    pthread_mutex_unlock(&g_vk_mutex);
    if (rc < 0)
        return -1;
    return r.type == 3 ? r.integer : -1;
}

/* Load all zone_table:* keys from Valkey into the zone table.
 * Uses vk_list_keys (SCAN cursor loop, ADR-004 — never blocks on a large
 * keyspace the way a single KEYS call would). */
/* The key of a zone's serial counter. */
static void zone_serial_key(const char *zone, char *out, size_t outsz) {
    if (strcasecmp(zone, g_zone_name) == 0)
        safe_strcpy(out, "config:zone_serial", outsz);
    else
        snprintf(out, outsz, "config:zone:%.255s:serial", zone);
}

/* A zone's serial: its counter, which is created from `initial` when there is
 * none. Every writer (dnsd, apid, eppd) bumps the counter with INCR, and INCR
 * on a missing key starts again at 1: the first change to a zone then left its
 * serial unchanged or moved it backwards, and secondaries ignored the change. A
 * secondary creates nothing: its serial comes from the master. */
static uint32_t zone_serial_load(const char *zone, uint32_t initial) {
    char key[600], v[64] = "", init[16];
    zone_serial_key(zone, key, sizeof(key));
    int rc = vk_get3(key, v, sizeof(v));
    if (rc == 0 && !g_zone_secondary) {
        snprintf(init, sizeof(init), "%u", initial);
        if (vk_setnx(key, init) == 0) /* a writer was faster */
            rc = vk_get3(key, v, sizeof(v));
    }
    if (rc < 0) { /* unknown: keep what is being served */
        uint32_t cur = xfr_get_serial(zone);
        return cur ? cur : initial;
    }
    if (rc == 0 || !v[0])
        return initial;
    uint32_t serial = (uint32_t) strtoul(v, NULL, 10);
    if (!g_zone_secondary && (int32_t) (serial - initial) < 0)
        dns_log(LOG_WARNING,
                "[Zones] %s: serial %u is behind the %u of its zone_table entry — secondaries that "
                "hold a higher one ignore changes; set %s above it\n",
                zone, serial, initial, key);
    return serial;
}

static int store_check(void);

/* Stop serving the views whose zone_table: entry is gone. Only when Valkey says so, and is
 * the one that dnsd started with: their clients get the public answers from then on. */
static void views_drop_removed(void) {
    for (int i = 0; i < MAX_ZONES; i++) {
        char k[300], name[256] = "", val[8];
        pthread_mutex_lock(&g_zones_mutex);
        if (i < g_zone_count && g_zones[i].active && g_zones[i].is_view)
            safe_strcpy(name, g_zones[i].name, sizeof(name));
        pthread_mutex_unlock(&g_zones_mutex);
        snprintf(k, sizeof(k), "zone_table:%s", name);
        if (!name[0] || vk_get3(k, val, sizeof(val)) != 0 || store_check() != 1)
            continue;
        pthread_mutex_lock(&g_zones_mutex);
        g_zones[i].active = 0;
        pthread_mutex_unlock(&g_zones_mutex);
        dns_log(LOG_INFO, "[Zone] view %s removed\n", name);
    }
}

static void zones_load_from_valkey(void) {
    int primary_listed = 0;
    char **zkeys;
    int total = vk_list_keys("zone_table:*", &zkeys);
    int nk = total > MAX_ZONES ? MAX_ZONES : total;
    if (total > MAX_ZONES)
        dns_log(LOG_ERR, "[Zone] zone_table has %d entries: only %d are served\n", total,
                MAX_ZONES);
    /* Now fetch each zone entry */
    for (int i = 0; i < total; i++) {
        if (i >= nk) {
            free(zkeys[i]);
            continue;
        }
        const char *zname = zkeys[i] + 11; /* skip "zone_table:" */
        char val[2048] = "";
        int got = vk_get3(zkeys[i], val, sizeof(val));
        /* A view that cannot be read is there all the same: without it, its clients
         * would get the public answers. */
        if (got <= 0 && !dns_view_base(zname))
            got = vk_get(zkeys[i], val, sizeof(val));
        if (got == 0) {
            free(zkeys[i]);
            continue;
        }
        char buf[2048];
        safe_strcpy(buf, val, sizeof(buf));
        /* mname|rname|serial|refresh|retry|expire|minimum|axfr_allow|notify_targets
         * |soa_ttl(optional, RFC 9077). soa_ttl is an additive trailing field
         * (ADR-003): absent → 0 → falls back to minimum. */
        char *f[10] = {0};
        char *p = buf;
        int fi = 0;
        while (fi < 10) {
            f[fi++] = p;
            char *n = strchr(p, '|');
            if (!n)
                break;
            *n = 0;
            p = n + 1;
        }
        /* zone_table's serial is only the initial value; the live one is the
         * counter. Reading zone_table alone reset the in-memory serial on every
         * zone_table:* change and every subscriber catch-up (check-ixfr-client). */
        uint32_t was = xfr_get_serial(zname);
        uint32_t zserial = zone_serial_load(zname, f[2] ? (uint32_t) strtoul(f[2], NULL, 10) : 1);
        if (strcasecmp(zname, g_zone_name) == 0) {
            primary_listed = 1;
        }
        zone_upsert(zname, f[0] ? f[0] : "", f[1] ? f[1] : "", zserial,
                    f[3] ? (uint32_t) atoi(f[3]) : 3600, f[4] ? (uint32_t) atoi(f[4]) : 900,
                    f[5] ? (uint32_t) atoi(f[5]) : 604800, f[6] ? (uint32_t) atoi(f[6]) : 300,
                    f[9] ? (uint32_t) atoi(f[9]) : 0, f[7] ? f[7] : NULL, f[8] ? f[8] : NULL);
        xfr_note_serial(zname, zserial, was ? was : zserial);
        free(zkeys[i]);
    }
    free(zkeys);
    views_drop_removed();
    if (g_zone_name[0] && !primary_listed) {
        uint32_t was = zone_serial_now(NULL);
        xfr_note_serial(g_zone_name, zone_serial_load(g_zone_name, was), was);
    }
}
/* Atomically increment and return new integer value */
static long vk_incr(const char *key) {
    pthread_mutex_lock(&g_vk_mutex);
    vkc_reply_t r;
    int rc = vkc_call_to(&vk, g_valkey_host, g_valkey_port, g_valkey_pass, 0, &r, 2, "INCR",
                         key); /* not retried: a lost reply may mean it ran */
    pthread_mutex_unlock(&g_vk_mutex);
    if (rc < 0)
        return -1;
    return r.type == 3 ? r.integer : -1;
}

/* ==========================================================================
 * Boot file
 * ======================================================================= */
static void boot_load(void) {
    vkc_log = dns_log;
    safe_strcpy(g_valkey_host, cfgenv("DNS_VALKEY_HOST", "127.0.0.1"), sizeof(g_valkey_host));
    g_valkey_port = atoi(cfgenv("DNS_VALKEY_PORT", "6379"));
    safe_strcpy(g_valkey_pass, cfgenv("DNS_VALKEY_PASSWORD", ""), sizeof(g_valkey_pass));
    g_metrics_port = atoi(cfgenv("METRICS_PORT", "8054"));
    FILE *f = fopen(BOOT_FILE, "r");
    if (!f)
        return;
    char line[512];
    while (fgets(line, sizeof(line), f)) {
        line[strcspn(line, "\r\n")] = 0;
        char *eq = strchr(line, '=');
        if (!eq)
            continue;
        *eq = 0;
        char *k = line, *v = eq + 1;
        if (!strcmp(k, "VALKEY_HOST"))
            safe_strcpy(g_valkey_host, v, sizeof(g_valkey_host));
        else if (!strcmp(k, "VALKEY_PORT"))
            g_valkey_port = atoi(v);
        else if (!strcmp(k, "VALKEY_PASSWORD"))
            safe_strcpy(g_valkey_pass, v, sizeof(g_valkey_pass));
        else if (!strcmp(k, "STORE_ID"))
            safe_strcpy(g_store_id, v, sizeof(g_store_id));
    }
    fclose(f);
}

/* ==========================================================================
 * Is this still our store? (CSA-KEY-002)
 *
 * An empty Valkey says "no such record" and "no such key" to everything. Believed, that
 * becomes a signed denial of every name and a new KSK. store:id tells an emptied (or a
 * different) Valkey from an empty zone. While it is not there, dnsd answers SERVFAIL for
 * its zones, writes nothing and makes no keys.
 * ======================================================================= */
static atomic_int g_store_lost = 0;

static void store_mark_lost(void) {
    if (!atomic_exchange(&g_store_lost, 1))
        dns_log(LOG_ERR,
                "[Store] Valkey has lost its data (store:id is not %s). Answering SERVFAIL, "
                "writing nothing. Restore the data; do NOT restart dnsd, it holds the keys\n",
                g_store_id);
}
/* Asks Valkey: 1 = our data is there, 0 = it is not, -1 = Valkey does not say. */
static int store_check(void) {
    if (!g_store_id[0]) /* it never had an id: nothing to compare with */
        return 1;
    pthread_mutex_lock(&g_vk_mutex);
    int rc = vkc_store_check(g_store_id, &vk, g_valkey_host, g_valkey_port, g_valkey_pass);
    pthread_mutex_unlock(&g_vk_mutex);
    if (rc == 0)
        store_mark_lost();
    return rc;
}
/* May this write go ahead? An unreachable Valkey is not a lost one. */
static int store_ok(void) {
    int rc = store_check();
    return rc != 0 && !atomic_load(&g_store_lost);
}

/* A new private key exists only here: tools/dns-backup take --if-wanted looks at this. */
static void backup_wanted(void) {
    vk_set("backup:wanted", "1", 0);
}

/* Would Valkey still have the data after a restart (ADR-007 Add 1)? 1 = yes, 0 = it can
 * lose some or all of it, -1 = it does not say (an ACL without INFO). */
static atomic_int g_store_durable = -1;
static atomic_long g_backup_last = 0; /* backup:last: when the last good one was taken */

/* One field of an INFO reply; 0 = not there. */
static int info_field(const char *info, const char *name, char *out, size_t cap) {
    size_t nl = strlen(name);
    for (const char *p = info; p; p = (p = strchr(p, '\n')) ? p + 1 : NULL)
        if (strncmp(p, name, nl) == 0 && p[nl] == ':') {
            snprintf(out, cap, "%.*s", (int) strcspn(p + nl + 1, "\r\n"), p + nl + 1);
            return 1;
        }
    return 0;
}

/* Runs in store_watch_thread only. Logs what has changed since the last time. */
static void store_durable_check(void) {
    static vkc_reply_t r;
    char last[64] = "";
    if (vk_get3("backup:last", last, sizeof(last)) >= 0)
        atomic_store(&g_backup_last, strtol(last, NULL, 10));
    static char said[512] = "";
    static const char *const sections[] = {"persistence", "memory"};
    char aof[8] = "", wr[8] = "ok", rdb[8] = "ok", max[24] = "0", pol[32] = "", why[512] = "";
    int known = 1;
    for (int i = 0; i < 2 && known; i++) {
        pthread_mutex_lock(&g_vk_mutex);
        int rc = vkc_call_to(&vk, g_valkey_host, g_valkey_port, g_valkey_pass, 1, &r, 2, "INFO",
                             sections[i]);
        pthread_mutex_unlock(&g_vk_mutex);
        if (rc < 0)
            return; /* unreachable: nothing new */
        if (r.type != 2) {
            known = 0;
        } else if (i == 0) {
            known = info_field(r.str, "aof_enabled", aof, sizeof(aof));
            info_field(r.str, "aof_last_write_status", wr, sizeof(wr));
            info_field(r.str, "rdb_last_bgsave_status", rdb, sizeof(rdb));
        } else {
            known = info_field(r.str, "maxmemory_policy", pol, sizeof(pol));
            info_field(r.str, "maxmemory", max, sizeof(max));
        }
    }
    /* A primary that is cut off must stop taking writes (ADR-007 Add 5). */
    static const char *const need[] = {"min-replicas-to-write", "min-replicas-max-lag"};
    int guarded = 1;
    for (int i = 0; i < 2 && known && vkc_sentinel_on(); i++) {
        pthread_mutex_lock(&g_vk_mutex);
        int rc = vkc_call_to(&vk, g_valkey_host, g_valkey_port, g_valkey_pass, 1, &r, 3, "CONFIG",
                             "GET", need[i]);
        if (rc == 0 && r.type == 5 && r.count == 2) {
            rc = vkc_parse(&vk, &r) < 0 || vkc_parse(&vk, &r) < 0 ? -1 : 0;
            if (rc == 0 && strcmp(r.str, "0") == 0)
                guarded = 0;
        }
        if (rc < 0)
            vkc_drop(&vk);
        pthread_mutex_unlock(&g_vk_mutex);
        if (rc < 0)
            return;
    }
    if (known)
        snprintf(why, sizeof(why), "%s%s%s%s%s",
                 strcmp(aof, "1") != 0 ? " AOF is off (appendonly no): a restart loses the last "
                                         "changes, or everything;"
                                       : "",
                 strcmp(wr, "ok") != 0 ? " its last AOF write failed;" : "",
                 strcmp(rdb, "ok") != 0 ? " its last RDB save failed;" : "",
                 strcmp(max, "0") != 0 && strcmp(pol, "noeviction") != 0
                     ? " it deletes records when memory is full (maxmemory-policy);"
                     : "",
                 !guarded ? " a primary that is cut off goes on taking writes "
                            "(min-replicas-to-write);"
                          : "");
    else
        safe_strcpy(why, "?", sizeof(why));
    atomic_store(&g_store_durable, known ? !why[0] : -1);
    if (strcmp(why, said) == 0)
        return;
    if (!known)
        dns_log(LOG_NOTICE, "[Store] cannot tell whether Valkey keeps the data over a restart: "
                            "INFO is refused\n");
    else if (why[0])
        dns_log(LOG_WARNING, "[Store] Valkey can lose data:%s see README, \"Valkey settings\"\n",
                why);
    else
        dns_log(LOG_NOTICE, "[Store] Valkey keeps the data over a restart again\n");
    safe_strcpy(said, why, sizeof(said));
}

/* The certificate of the primary Valkey (CLAUDE-valkey-tls.md Add 3). A connection shows the
 * one it was made with, so this makes a new one each time. store_watch_thread only. The
 * certificates of the replicas and Sentinels: tools/vk-primary --certs. */
#define VK_CERT_WARN_DAYS 14
static atomic_llong g_vk_cert_end = 0; /* 0 = no TLS */
static void valkey_cert_check(void) {
    static vkc_conn_t c = {.fd = -1};
    static time_t said = 0;
    char who[256] = "";
    if (!vkc_tls_ctx() || valkey_connect(&c) < 0)
        return; /* the log says why; the last known date still counts */
    long long end = vkc_cert_end(&c, who, sizeof(who));
    vkc_drop(&c);
    atomic_store(&g_vk_cert_end, end);
    time_t now = time(NULL);
    int soon = end && end - now < VK_CERT_WARN_DAYS * 86400LL;
    if (soon && (!said || now - said >= 86400)) {
        dns_log(LOG_WARNING,
                "[Valkey] the certificate %s expires in %lld days: then no new connection to "
                "Valkey works. See RUNBOOK.md, section 11\n",
                who, (end - now) / 86400);
        said = now;
    } else if (!soon && said) {
        dns_log(LOG_NOTICE, "[Valkey] the certificate has been renewed\n");
        said = 0;
    }
}

/* At startup, before anything is read or written: 0, or -1 = do not start. */
static int store_open(void) {
    const char *want = getenv("DNS_STORE_ID");
    if (want && *want)
        safe_strcpy(g_store_id, want, sizeof(g_store_id));
    int pinned = g_store_id[0] != 0;
    char id[VKC_STORE_IDLEN] = "", sv[32] = "";
    int rc = -1;
    for (int i = 0; i < 30 && (rc = vk_get3(VKC_STORE_KEY, id, sizeof(id))) < 0; i++) {
        dns_log(LOG_WARNING, "[Store] Valkey does not give store:id, trying again\n");
        sleep(1);
    }
    if (rc < 0) {
        dns_log(LOG_ERR, "[Store] FATAL: cannot read store:id from Valkey\n");
        return -1;
    }
    if (pinned && strcmp(id, g_store_id) != 0) {
        dns_log(LOG_ERR,
                "[Store] FATAL: this is not the Valkey that DNS_STORE_ID names (%s, found %s): "
                "restore the data, or unset it to start with what is there\n",
                g_store_id, rc ? id : "none");
        return -1;
    }
    if (rc == 0 && vk_get3("store:restoring", sv, sizeof(sv)) == 1) {
        dns_log(LOG_ERR, "[Store] FATAL: a restore of this Valkey has not finished: run "
                         "tools/dns-backup restore again\n");
        return -1;
    }
    if (rc == 0) {
        uint8_t raw[(VKC_STORE_IDLEN - 1) / 2];
        if (RAND_bytes(raw, sizeof(raw)) != 1)
            return -1;
        hex_enc(raw, sizeof(raw), id);
        int fresh = vk_get3("schema:version", sv, sizeof(sv)) == 0;
        rc = vk_setnx(VKC_STORE_KEY, id);
        if (rc == 0) /* another dnsd was faster */
            rc = vk_get3(VKC_STORE_KEY, id, sizeof(id));
        if (rc != 1) {
            dns_log(LOG_WARNING, "[Store] cannot write store:id: a loss of Valkey's data will "
                                 "not be noticed\n");
            return 0;
        }
        dns_log(LOG_NOTICE, "[Store] %s\n",
                fresh ? "Valkey is empty: starting a new store" : "store:id added");
    }
    safe_strcpy(g_store_id, id, sizeof(g_store_id));
    dns_log(LOG_NOTICE, "[Store] id %s%s\n", g_store_id,
            pinned ? "" : " (set DNS_STORE_ID to it, and dnsd will not start on another one)");
    return 0;
}

/* ==========================================================================
 * Config: load all settings from Valkey
 * ======================================================================= */
static void primary_addrs_refresh(void); /* NOTIFY source check (CSA-DOS-006) */

static void config_load_from_valkey(void) {
    char val[MAX_PEM];
#define G(k, d)                                                                                    \
    do {                                                                                           \
        if (vk_get("config:" k, val, sizeof(val)) && val[0])                                       \
            safe_strcpy(d, val, sizeof(d));                                                        \
    } while (0)
#define GI(k, d)                                                                                   \
    do {                                                                                           \
        if (vk_get("config:" k, val, sizeof(val)) && val[0])                                       \
            d = atoi(val);                                                                         \
    } while (0)
#define GU(k, d)                                                                                   \
    do {                                                                                           \
        if (vk_get("config:" k, val, sizeof(val)) && val[0])                                       \
            d = (uint32_t) atol(val);                                                              \
    } while (0)
    /* CSA-CONC-002: set-or-default with a single write. The old pattern
     * (reset the global to its default, then G/GI it) let a request thread
     * read the default in between — an empty forwarder list, a cleared ACL.
     * GSD copies a string only when the value actually changed. */
#define GSD(k, d, def)                                                                             \
    do {                                                                                           \
        const char *nv_ = (vk_get("config:" k, val, sizeof(val)) && val[0]) ? val : (def);         \
        if (strcmp(d, nv_) != 0)                                                                   \
            safe_strcpy(d, nv_, sizeof(d));                                                        \
    } while (0)
#define GID(k, d, def)                                                                             \
    do {                                                                                           \
        int nv_ = (vk_get("config:" k, val, sizeof(val)) && val[0]) ? atoi(val) : (def);           \
        if ((d) != nv_)                                                                            \
            (d) = nv_;                                                                             \
    } while (0)
    GSD("ddns_allow_suffix", g_ddns_allow_suffix, "");
    /* CSA-AUTH-001: unsigned-UPDATE allow-list (empty = closed). Read into a
     * scratch buffer and only rewritten when it changed: config reloads run on
     * every SOA serial bump, and a reset-then-refill would briefly empty the
     * list under concurrent UPDATE workers (and re-log the warnings below). */
    {
        char ua[sizeof(g_update_unsigned_allow)] = "";
        G("update_unsigned_allow", ua);
        if (strcmp(ua, g_update_unsigned_allow) != 0) {
            safe_strcpy(g_update_unsigned_allow, ua, sizeof(g_update_unsigned_allow));
            ip_list_check("config:update_unsigned_allow", ua);
            /* DoH (apid) and DoQ (doqd) relay to dnsd over loopback, so their
             * clients arrive as 127.0.0.1 (CSA-AUTH-006): listing loopback
             * opens unsigned UPDATE to every DoH/DoQ client on this host. */
            client_addr_t lo4;
            client_addr_t lo6;
            memset(&lo4, 0, sizeof(lo4));
            memset(&lo6, 0, sizeof(lo6));
            lo4.family = AF_INET;
            lo4.u.v4.s_addr = htonl(INADDR_LOOPBACK);
            lo6.family = AF_INET6;
            lo6.u.v6 = in6addr_loopback;
            if (ip_list_allowed(ua, &lo4) || ip_list_allowed(ua, &lo6))
                dns_log(LOG_WARNING,
                        "[CONFIG] config:update_unsigned_allow matches loopback — any local "
                        "process can send unsigned UPDATEs (DoH/DoQ clients are judged by "
                        "their own address via PROXY v2, not as loopback)\n");
        }
    }
    GID("ddns_auto_ptr", g_ddns_auto_ptr, 0);
    GI("ddns_sweep_secs", g_ddns_sweep_secs);
    GID("srp_enabled", g_srp_enabled, 0);
    GU("srp_max_lease_secs", g_srp_max_lease);
    GU("srp_max_key_lease_secs", g_srp_max_key_lease);
    GI("srp_sweep_secs", g_srp_sweep_secs);
    /* Role: a "secondary" is a read-only replica (hidden-master plan Gap 2). */
    {
        char role[64] = "";
        int sec =
            vk_get("config:zone_role", role, sizeof(role)) && strcasecmp(role, "secondary") == 0;
        if (g_zone_secondary != sec)
            g_zone_secondary = sec;
    }
    /* Secondary transfer-client config (hidden-master plan Gap 3). */
    GSD("primary_host", g_primary_host, "");
    primary_addrs_refresh();
    GID("primary_port", g_primary_port, 53);
    GID("primary_tls", g_primary_tls, 0);
    GSD("xfr_ca_pem", g_xfr_ca_pem, "");
    GSD("xfr_client_cert_pem", g_xfr_client_cert_pem, "");
    {
        char pem[MAX_PEM];
        /* negative: keep the one in memory */
        if (vk_read_secret("config:xfr_client_key_pem", pem, sizeof(pem), NULL) >= 0 &&
            strcmp(g_xfr_client_key_pem, pem) != 0)
            safe_strcpy(g_xfr_client_key_pem, pem, sizeof(g_xfr_client_key_pem));
        if (vk_read_secret("config:tls_key_pem", pem, sizeof(pem), NULL) == 1 &&
            strcmp(g_tls_key_pem, pem) != 0)
            safe_strcpy(g_tls_key_pem, pem, sizeof(g_tls_key_pem));
        OPENSSL_cleanse(pem, sizeof(pem));
    }
    {
        /* LISTEN_PORT env overrides config:dns_port (per-launch DNS port;
         * documented in CLAUDE.md). Lets the test harness run dnsd off the mDNS
         * port 5353 — which collides with a desktop avahi-daemon — without
         * touching Valkey config. Computed first, written once. */
        int dp = g_dns_port;
        if (vk_get("config:dns_port", val, sizeof(val)) && val[0])
            dp = atoi(val);
        const char *lp = getenv("LISTEN_PORT");
        if (lp && *lp && atoi(lp) > 0 && atoi(lp) <= 65535)
            dp = atoi(lp);
        if (g_dns_port != dp)
            g_dns_port = dp;
    }
    GI("dot_port", g_dot_port);
    GI("http_port", g_http_port);
    GI("https_port", g_https_port);
    GI("metrics_port", g_metrics_port);
    {
        /* config value, env override, clamp — computed, then written once */
        int uw = g_udp_workers;
        if (vk_get("config:udp_workers", val, sizeof(val)) && val[0])
            uw = atoi(val);
        const char *e = getenv("UDP_WORKERS");
        if (e && e[0])
            uw = atoi(e);
        uw = uw < 1 ? 1 : (uw > 64 ? 64 : uw);
        if (g_udp_workers != uw)
            g_udp_workers = uw;
        int rb = g_udp_rx_batch;
        if (vk_get("config:udp_rx_batch", val, sizeof(val)) && val[0])
            rb = atoi(val);
        e = getenv("UDP_RX_BATCH");
        if (e && e[0])
            rb = atoi(e);
        rb = rb < 1 ? 1 : (rb > UDP_BATCH_MAX ? UDP_BATCH_MAX : rb);
        if (g_udp_rx_batch != rb)
            g_udp_rx_batch = rb;
    }
    /* In-process record cache (rcache). The TTL applies live, 0 included; the
     * table is allocated at startup, so its size, and turning on a cache that
     * was off at startup, need a restart. */
    {
        int ttl = g_rcache_ttl;
        int size = g_rcache_size;
        if (vk_get("config:record_cache_ttl", val, sizeof(val)) && val[0])
            ttl = atoi(val);
        if (vk_get("config:record_cache_size", val, sizeof(val)) && val[0])
            size = atoi(val);
        const char *e = getenv("RECORD_CACHE_TTL");
        if (e && e[0])
            ttl = atoi(e);
        e = getenv("RECORD_CACHE_SIZE");
        if (e && e[0])
            size = atoi(e);
        ttl = ttl < 0 ? 0 : ttl;
        size = size < 0 ? 0 : size;
        if (g_rcache_ttl != ttl)
            g_rcache_ttl = ttl;
        if (g_rcache_size != size)
            g_rcache_size = size;
    }
    /* Stale-shadow write throttle (1 = every GET, N = ~1/N, 0 = off). */
    GI("stale_refresh_sample", g_stale_sample);
    GI("stale_cache_size", g_stale_size); /* read at boot; resizing needs a restart */
    {
        const char *e = getenv("STALE_REFRESH_SAMPLE");
        if (e && e[0])
            g_stale_sample = atoi(e);
    }
    if (g_stale_sample < 0)
        g_stale_sample = 0;
    G("soa_mname", g_soa_mname);
    G("soa_rname", g_soa_rname);
    GU("soa_refresh", g_soa_refresh);
    GU("soa_retry", g_soa_retry);
    GU("soa_expire", g_soa_expire);
    GU("soa_minimum", g_soa_minimum);
    GU("soa_ttl", g_soa_ttl);
    {
        uint32_t was = xfr_get_serial(g_zone_name);
        was = was ? was : zone_serial_now(NULL);
        uint32_t now = was;
        GU("zone_serial", now);
        if (now != was)
            xfr_note_serial(g_zone_name, now, was);
    }
    G("tsig_key_name", g_tsig_key_name);
    G("nsid", g_nsid);
    GSD("error_report_agent", g_error_report_agent, "");
    G("axfr_allow", g_axfr_allow);
    {
        /* Log malformed ACL entries once per change, not on every reload. */
        static char s_axfr_checked[sizeof(g_axfr_allow)];
        if (strcmp(s_axfr_checked, g_axfr_allow) != 0) {
            safe_strcpy(s_axfr_checked, g_axfr_allow, sizeof(s_axfr_checked));
            ip_list_check("config:axfr_allow", g_axfr_allow);
        }
    }
    G("notify_targets", g_notify_targets);
    G("zone_name", g_zone_name);
    /* Query log */
    {
        char qlpath[512];
        /* Reopen only when the path changes: config_load runs on every serial
         * bump, and a reopen after the privilege drop could fail on a file the
         * root-started daemon created (the log then went to stderr). */
        if (vk_get("config:query_log_path", qlpath, sizeof(qlpath)) && qlpath[0] &&
            strcmp(qlpath, g_query_log_path) != 0) {
            safe_strcpy(g_query_log_path, qlpath, sizeof(g_query_log_path));
            qlog_open();
        }
    }
    /* RRL */
    {
        /* Write only on change (CSA-CONC-002): query threads read these. */
        char rrl_val[16];
#define RRL_SET(k, g)                                                                              \
    do {                                                                                           \
        if (vk_get("config:" k, rrl_val, sizeof(rrl_val)) && atoi(rrl_val) != (g))                 \
            (g) = atoi(rrl_val);                                                                   \
    } while (0)
        RRL_SET("rrl_enabled", g_rrl_enabled);
        RRL_SET("rrl_rate", g_rrl_rate);
        RRL_SET("rrl_window", g_rrl_window);
        RRL_SET("rrl_slip", g_rrl_slip);
#undef RRL_SET
    }
    /* Out-of-zone forwarding (CLAUDE-forwarder.md). */
    GSD("forwarders", g_forwarders, "");
    GSD("forward_allow", g_forward_allow, "");
    GSD("ecs_allow", g_ecs_allow, "");
    {
        static char s_ecs_checked[sizeof(g_ecs_allow)];
        if (strcmp(s_ecs_checked, g_ecs_allow) != 0) {
            safe_strcpy(s_ecs_checked, g_ecs_allow, sizeof(s_ecs_checked));
            ip_list_check("config:ecs_allow", g_ecs_allow);
        }
    }
    {
        int ft = 1500;
        if (vk_get("config:forward_timeout_ms", val, sizeof(val)) && val[0])
            ft = atoi(val);
        ft = ft < 100 ? 100 : (ft > 30000 ? 30000 : ft);
        if (g_forward_timeout_ms != ft)
            g_forward_timeout_ms = ft;
    }
    GID("forward_enabled", g_forward_enabled, 0); /* last: lists are in place first */
    /* Guard rails (CLAUDE-forwarder.md Gap 3): make an open-resolver
     * misconfiguration impossible to enable silently. */
    if (g_forward_enabled && g_forward_allow[0]) {
        dns_log(LOG_WARNING,
                "[FORWARD] *** RECURSION ENABLED *** out-of-zone queries are forwarded to "
                "[%s] for clients in [%s] (timeout %dms). Keep this OFF on any public-facing "
                "instance — an open resolver is an amplification/abuse target.\n",
                g_forwarders[0] ? g_forwarders : "(none configured!)", g_forward_allow,
                g_forward_timeout_ms);
        if (g_zone_secondary)
            dns_log(LOG_WARNING,
                    "[FORWARD] zone_role=secondary (public-facing) AND forwarding is enabled — "
                    "ensure this secondary is internal-only.\n");
    } else if (g_forward_enabled && !g_forward_allow[0]) {
        dns_log(LOG_WARNING, "[FORWARD] forward_enabled=1 but forward_allow is empty — "
                             "forwarding stays DISABLED (fail closed).\n");
    }
    /* Load-balancing rotation for A/AAAA RRsets (CLAUDE-loadbalance.md Gap 1). */
    {
        int mode = LB_NONE;
        char lb[32] = "";
        if (vk_get("config:lb_mode", lb, sizeof(lb)) && lb[0]) {
            if (strcasecmp(lb, "rr") == 0)
                mode = LB_RR;
            else if (strcasecmp(lb, "random") == 0)
                mode = LB_RANDOM;
            else if (strcasecmp(lb, "load") == 0)
                mode = LB_LOAD;
            else if (strcasecmp(lb, "none") != 0)
                dns_log(LOG_WARNING, "[LB] unknown lb_mode '%s' — rotation disabled\n", lb);
        }
        if ((int) g_lb_mode != mode)
            g_lb_mode = mode;
    }
    /* Load-balancing health checks (CLAUDE-loadbalance.md Gap 2). */
    GSD("lb_health_targets", g_lb_health_targets, "");
    GID("lb_load_answers", g_lb_load_answers, 0);
    GID("lb_load_ttl", g_lb_load_ttl, 0);
    GID("lb_health_interval", g_lb_health_interval, 10);
    GID("lb_health_timeout_ms", g_lb_health_timeout_ms, 1000);
    GID("lb_health_enabled", g_lb_health_enabled, 0);
    /* RFC 5782 DNSxL synthesis (config:dnsxl_zones, empty = disabled). */
    GSD("dnsxl_zones", g_dnsxl_zones, "");
    /* RFC 1794 per-name round-robin rotation (config:rr_rotate, default 0). */
    GID("rr_rotate", g_rr_rotate, 0);
    {
        int mc = 256;
        if (vk_get("config:tcp_max_conns", val, sizeof(val)) && val[0])
            mc = atoi(val);
        mc = mc < 1 ? 1 : mc;
        if (g_tcp_max_conns != mc)
            g_tcp_max_conns = mc;
    }
    /* RFC 6116 ENUM apex (config:enum_apex, e.g. "e164.arpa", empty = not set). */
    GSD("enum_apex", g_enum_apex, "");
    /* TSIG secret (base64). Decoded into a scratch buffer first so a reload
     * never exposes a half-written secret. An absent key disables TSIG; a key
     * that is present but does not decode must not silently disable
     * authentication (CSA-AUTH-001): flag it so UPDATE and transfers refuse
     * everything until it is fixed. The same if it cannot be opened. If Valkey
     * cannot be asked, a secret in memory stays in use; without one, refuse. */
    {
        uint8_t sec[sizeof(g_tsig_secret)];
        int slen = 0;
        int invalid = 0;
        int got = vk_read_secret("config:tsig_secret_b64", val, sizeof(val), NULL);
        if (got == SEC_READ_UNKNOWN && g_tsig_secret_len > 0 && !g_tsig_secret_invalid) {
            slen = g_tsig_secret_len;
            memcpy(sec, g_tsig_secret, (size_t) slen);
        } else if (got < 0) {
            if (!g_tsig_secret_invalid)
                dns_log(LOG_ERR, "[CONFIG] config:tsig_secret_b64 cannot be read — refusing all "
                                 "UPDATEs and zone transfers until it can\n");
            invalid = 1;
        } else if (got && val[0]) {
            slen = b64std_dec(val, sec, sizeof(sec));
            if (slen <= 0) {
                slen = 0;
                invalid = 1;
                if (!g_tsig_secret_invalid)
                    dns_log(LOG_ERR, "[CONFIG] config:tsig_secret_b64 is set but is not valid "
                                     "base64 — refusing all UPDATEs and zone transfers until "
                                     "fixed\n");
            }
        }
        /* The flag is read by every query: write it only when it changes. */
        if (invalid && !g_tsig_secret_invalid)
            g_tsig_secret_invalid = 1;
        if (slen > 0 &&
            (slen != g_tsig_secret_len || memcmp(g_tsig_secret, sec, (size_t) slen) != 0))
            memcpy(g_tsig_secret, sec, (size_t) slen);
        if (g_tsig_secret_len != slen)
            g_tsig_secret_len = slen;
        if (!invalid && g_tsig_secret_invalid)
            g_tsig_secret_invalid = 0;
        OPENSSL_cleanse(sec, sizeof(sec));
    }
    /* Cookie secret (32 hex chars = 16 bytes). Unset: a random one, generated
     * ONCE per process — regenerating it on every reload (every serial bump,
     * before CSA-CONC-002) invalidated every client's server cookie. */
    {
        static int s_cookie_random = 0, s_cookie_set = 0;
        uint8_t cs[16];
        int got = vk_read_secret("config:cookie_secret", val, sizeof(val), NULL);
        if (got < 0 && s_cookie_set) {
            ; /* cannot be read or opened: keep the one in use */
        } else if (got == 1 && val[0] && hex_dec(val, cs, sizeof(cs)) == (int) sizeof(cs)) {
            if (memcmp(cs, g_cookie_secret, sizeof(cs)) != 0)
                memcpy(g_cookie_secret, cs, sizeof(cs));
            s_cookie_random = 0;
            s_cookie_set = 1;
        } else if (!s_cookie_random) {
            if (RAND_bytes(cs, (int) sizeof(cs)) == 1) {
                memcpy(g_cookie_secret, cs, sizeof(cs));
                s_cookie_random = 1;
                s_cookie_set = 1;
            } else {
                dns_log(LOG_ERR, "[CONFIG] cannot generate a cookie secret (RAND_bytes)\n");
            }
        }
        OPENSSL_cleanse(cs, sizeof(cs));
    }
    /* NSEC3 params */
    if (vk_get("config:nsec3_iters", val, sizeof(val)) && val[0])
        g_nsec3_iters = atoi(val);
    if (vk_get("config:nsec3_salt", val, sizeof(val)) && val[0])
        safe_strcpy(g_nsec3_salt, val, sizeof(g_nsec3_salt));
    {
        char nmode[16];
        if (vk_get("config:dnssec_nsec_mode", nmode, sizeof(nmode)))
            g_dnssec_use_nsec3 = (strcasecmp(nmode, "nsec") == 0) ? 0 : 1;
    }
    /* If NSID empty, use hostname */
    if (!g_nsid[0])
        gethostname(g_nsid, sizeof(g_nsid) - 1);
    /* PEM blobs */
    vk_get("config:tls_cert_pem", g_tls_cert_pem, sizeof(g_tls_cert_pem));
    vk_get("config:mtls_ca_pem", g_mtls_ca_pem, sizeof(g_mtls_ca_pem));
    GID("dot_require_client_cert", g_dot_require_client_cert, 0);
    GID("dot_ask_client_cert", g_dot_ask_client_cert, 0);
    /* Console (stdout/stderr) level — env CONSOLE_LEVEL overrides config. */
    if (vk_get("config:console_level", val, sizeof(val)) && val[0])
        g_console_level = syslog_level_from_str(val);
    {
        const char *cl = getenv("CONSOLE_LEVEL");
        if (cl && cl[0])
            g_console_level = syslog_level_from_str(cl);
    }
    /* Local syslog config */
    if (vk_get("config:syslog_enabled", val, sizeof(val)) && val[0])
        g_syslog_enabled = atoi(val);
    if (vk_get("config:syslog_facility", val, sizeof(val)) && val[0])
        g_syslog_facility = syslog_facility_from_str(val);
    if (vk_get("config:syslog_level", val, sizeof(val)) && val[0])
        g_syslog_level = syslog_level_from_str(val);
    if (vk_get("config:syslog_ident", val, sizeof(val)) && val[0])
        safe_strcpy(g_syslog_ident, val, sizeof(g_syslog_ident));
    /* Remote syslog config */
    if (vk_get("config:syslog_remote_host", val, sizeof(val)) && val[0])
        safe_strcpy(g_rsyslog_host, val, sizeof(g_rsyslog_host));
    if (vk_get("config:syslog_remote_port", val, sizeof(val)) && val[0])
        g_rsyslog_port = atoi(val);
    else if (g_rsyslog_host[0] && g_rsyslog_port == 0)
        g_rsyslog_port = (g_rsyslog_proto == RSYSLOG_TLS) ? 6514 : 514;
    if (vk_get("config:syslog_remote_proto", val, sizeof(val)) && val[0]) {
        if (!strcasecmp(val, "tcp"))
            g_rsyslog_proto = RSYSLOG_TCP;
        else if (!strcasecmp(val, "tls"))
            g_rsyslog_proto = RSYSLOG_TLS;
        else
            g_rsyslog_proto = RSYSLOG_UDP;
    }
    if (vk_get("config:syslog_remote_level", val, sizeof(val)) && val[0])
        g_rsyslog_level = syslog_level_from_str(val);
    if (vk_get("config:syslog_remote_tls_verify", val, sizeof(val)) && val[0])
        g_rsyslog_tls_verify = atoi(val);
    if (vk_get("config:syslog_remote_format", val, sizeof(val)) && val[0])
        g_rsyslog_fmt = strcasecmp(val, "rfc3164") == 0 ? RFMT_RFC3164 : RFMT_RFC5424;
    /* Populate local hostname for syslog messages */
    if (!g_rsyslog_hostname[0])
        gethostname(g_rsyslog_hostname, sizeof(g_rsyslog_hostname) - 1);
    /* Record PID */
    g_log_pid = getpid();
    syslog_init();
#undef G
#undef GI
#undef GU
    pthread_mutex_lock(&g_zones_mutex);
    safe_strcpy(g_legacy_zone, g_zone_name, sizeof(g_legacy_zone));
    safe_strcpy(g_legacy_notify, g_notify_targets, sizeof(g_legacy_notify));
    pthread_mutex_unlock(&g_zones_mutex);
    dns_log(LOG_INFO, "[Config] dns:%d dot:%d http:%d https:%d zone:%s serial:%u\n", g_dns_port,
            g_dot_port, g_http_port, g_https_port, g_zone_name, zone_serial_now(NULL));
}
/* The serial `z` (NULL: the single-zone globals) is served with. */
static uint32_t zone_serial_now(const zone_entry_t *z) {
    pthread_mutex_lock(&g_soa_mutex);
    uint32_t s = z ? z->soa_serial : g_soa_serial;
    pthread_mutex_unlock(&g_soa_mutex);
    return s;
}

/* RFC 8976 ZONEMD recompute hook — defined later (needs the record encoders +
 * SOA/DNSKEY builders). Called at the end of serial_bump so the apex ZONEMD
 * digest always reflects the just-committed zone content (§3 — recompute on
 * change, never per query). */
static void zonemd_update(zone_entry_t *z, uint32_t new_serial);

/* Bump a zone's SOA serial.  The persistent counter lives at
 * config:zone:<zone>:serial; the primary zone keeps the legacy
 * config:zone_serial key for backward compatibility. */
/* The counter of `z` in Valkey was read, or stepped, and gave `ns`. `floor` is the lowest
 * value that it can have had: the serial in memory from before the command (plus 1 for a
 * step). Below that, Valkey has lost changes: a failover, or a restore while we run. The
 * serials from there on were given out before, for other content, and a secondary that
 * has one of them would miss the changes (ADR-007 Add 3). Then ours is kept, serial_repair()
 * moves the counter past it, and 0 is returned. */
static int serial_take(zone_entry_t *z, uint32_t ns, uint32_t floor) {
    int guard = z && !g_zone_secondary && atomic_load(&g_serials_live);
    if (guard && serial_lt(ns, floor)) {
        atomic_store(&z->serial_behind, 1);
        return 0;
    }
    int primary = !z || strcasecmp(z->name, g_zone_name) == 0;
    pthread_mutex_lock(&g_soa_mutex);
    if (guard && serial_lt(ns, z->soa_serial))
        ns = z->soa_serial; /* another thread has seen a later one meanwhile */
    if (z)
        z->soa_serial = ns;
    if (primary)
        g_soa_serial = ns;
    pthread_mutex_unlock(&g_soa_mutex);
    return 1;
}

/* Once a second, on a primary: move each counter that went back past what was given out.
 * The IXFR journal goes too: it does not say what was lost. */
static void serial_repair(void) {
    static vkc_reply_t out[2];
    static int failed = 0;
    if (g_zone_secondary || atomic_load(&g_store_lost))
        return;
    pthread_mutex_lock(&g_zones_mutex);
    int n = g_zone_count;
    pthread_mutex_unlock(&g_zones_mutex);
    for (int i = 0; i < n; i++) {
        zone_entry_t *z = &g_zones[i];
        if (!atomic_load(&z->serial_behind))
            continue;
        char key[600], jkey[256], v[32] = "", step[24];
        uint32_t given = zone_serial_now(z), next = given + 1 ? given + 1 : 1;
        zone_serial_key(z->name, key, sizeof(key));
        ixfr_journal_key(jkey, sizeof(jkey), z->name);
        int ok = vk_get3(key, v, sizeof(v)) >= 0;
        long long cur = strtoll(v, NULL, 10);
        if (!serial_lt((uint32_t) cur, next))
            next = (uint32_t) cur; /* changes have moved it past ours already */
        /* a step, not a SET: a change made by another daemon meanwhile still counts */
        snprintf(step, sizeof(step), "%lld", (long long) next - cur);
        pthread_mutex_lock(&g_vk_mutex);
        if (ok && valkey_ensure(&vk) >= 0) {
            vkc_txn_t t;
            vkc_txn_begin(&t, &vk);
            vkc_txn_queue(&t, 3, "INCRBY", key, step);
            vkc_txn_queue(&t, 2, "DEL", jkey);
            ok = vkc_txn_commit(&t, out) == 2 && out[0].type == 3;
        } else {
            ok = 0;
        }
        pthread_mutex_unlock(&g_vk_mutex);
        if (!ok) {
            if (!failed)
                dns_log(LOG_ERR,
                        "[Serial] %s: the serial in Valkey went back to %lld, but %u was given "
                        "out, and it cannot be corrected now; trying again\n",
                        z->name, cur, given);
            failed = 1;
            continue;
        }
        failed = 0;
        next = (uint32_t) out[0].integer;
        atomic_store(&z->serial_behind, 0);
        serial_take(z, next, given);
        zonemd_update(z, next);
        dns_log(LOG_WARNING,
                "[Serial] %s: the serial in Valkey went back to %lld, but %u was given out: it "
                "is %u now, and the secondaries transfer the whole zone\n",
                z->name, cur, given, next);
    }
}

/* Steps the serial of `z` and returns the new one, or 0 if there is none to journal: the
 * counter had gone back. */
static uint32_t serial_bump(zone_entry_t *z) {
    char ikey[320];
    uint32_t was = zone_serial_now(z);
    int primary = (!z || strcasecmp(z->name, g_zone_name) == 0);
    if (primary)
        safe_strcpy(ikey, "config:zone_serial", sizeof(ikey));
    else
        snprintf(ikey, sizeof(ikey), "config:zone:%s:serial", z->name);
    long ns = vk_incr(ikey);
    if (ns > 0) {
        if (!serial_take(z, (uint32_t) ns, was + 1))
            return 0;
        zonemd_update(z, (uint32_t) ns);
        return (uint32_t) ns;
    }
    pthread_mutex_lock(&g_soa_mutex);
    uint32_t nv;
    if (z)
        nv = ++z->soa_serial;
    else
        nv = ++g_soa_serial;
    if (primary)
        g_soa_serial = nv;
    pthread_mutex_unlock(&g_soa_mutex);
    char buf[32];
    snprintf(buf, sizeof(buf), "%u", nv);
    vk_set(ikey, buf, 0);
    zonemd_update(z, nv);
    return nv;
}

/* ADR-004: queue the SOA-serial INCR for `z` into an already-open
 * transaction — the transactional sibling of serial_bump(), so a record
 * write and its serial bump commit as one atomic unit (no reader can ever
 * observe one without the other). The caller must call
 * serial_bump_txn_apply() with vkc_txn_commit()'s reply for this command
 * (positionally) once the whole transaction has committed; queuing alone
 * changes no in-memory state. IXFR journal bookkeeping (ixfr_journal_append)
 * is deliberately NOT part of this transaction: a journal entry needs the
 * INCR's real committed value, which isn't known until after commit, so it
 * stays a separate step exactly as before — a journal write missed because
 * of a crash between the two is indistinguishable from today's existing
 * non-journaled-type gaps, already handled by ixfr_journal_fetch's
 * fall-back-to-AXFR. */
static _Thread_local uint32_t t_serial_was; /* before the step that is queued */
static void serial_bump_txn_queue(vkc_txn_t *t, zone_entry_t *z) {
    t_serial_was = zone_serial_now(z);
    char ikey[320];
    int primary = (!z || strcasecmp(z->name, g_zone_name) == 0);
    if (primary)
        safe_strcpy(ikey, "config:zone_serial", sizeof(ikey));
    else
        snprintf(ikey, sizeof(ikey), "config:zone:%s:serial", z->name);
    vkc_txn_queue(t, 2, "INCR", ikey);
}
/* Apply a committed serial INCR reply — mirrors serial_bump()'s success tail
 * (in-memory serial update + ZONEMD recompute). Returns the new serial, or 0
 * if the reply wasn't the expected integer (should not happen once commit()
 * itself returned success) — fails closed by leaving state untouched. */
static uint32_t serial_bump_txn_apply(zone_entry_t *z, vkc_reply_t *r) {
    if (r->type != 3)
        return 0;
    uint32_t ns = (uint32_t) r->integer;
    if (!serial_take(z, ns, t_serial_was + 1))
        return 0;
    zonemd_update(z, ns);
    return ns;
}

/* The changes of one UPDATE (RFC 2136 or SRP): collected while the message is read,
 * stored together by upd_commit(). A message that turns out to be malformed, or that
 * Valkey does not take, changes nothing (RFC 2136 §3.5, §3.7). Every change that is
 * replicated has a serial of its own, so an IXFR journal entry still holds one. */
typedef struct {
    zone_entry_t *z;
    int op;       /* index of the INCR in the batch */
    uint32_t was; /* the zone's serial before the batch */
    char jop;     /* 'A', 'D', or 0 = not journaled */
    char *name, *val;
} upd_bump_t;
typedef struct {
    vkc_batch_t b;
    upd_bump_t *bumps;
    int nbumps, cap;
    int locked; /* g_upd_mutex is held */
} upd_t;

static pthread_mutex_t g_upd_mutex;
static void upd_free(upd_t *u) {
    if (u->locked)
        pthread_mutex_unlock(&g_upd_mutex);
    vkc_batch_free(&u->b);
    for (int i = 0; i < u->nbumps; i++) {
        free(u->bumps[i].name);
        free(u->bumps[i].val);
    }
    free(u->bumps);
    memset(u, 0, sizeof(*u));
}

/* `key` as it will be with the changes collected so far. */
static int upd_get(const upd_t *u, const char *key, char *out, int olen) {
    int rc = vkc_batch_get(&u->b, key, out, (size_t) olen);
    return rc >= 0 ? rc : vk_get(key, out, olen);
}

/* The changes since the last call are one step of z's serial. */
static void upd_bump(upd_t *u, zone_entry_t *z, char jop, const char *name, const char *val) {
    if (u->nbumps == u->cap) {
        int cap = u->cap ? u->cap * 2 : 16;
        upd_bump_t *n = realloc(u->bumps, (size_t) cap * sizeof(*n));
        if (!n) {
            u->b.err = 1;
            return;
        }
        u->bumps = n;
        u->cap = cap;
    }
    char ikey[600];
    zone_serial_key(z->name, ikey, sizeof(ikey));
    upd_bump_t *e = &u->bumps[u->nbumps++];
    *e = (upd_bump_t) {.z = z, .op = u->b.n, .jop = jop};
    if (jop) {
        e->name = strdup(name);
        e->val = strdup(val);
        if (!e->name || !e->val)
            u->b.err = 1;
    }
    vkc_batch_incr(&u->b, ikey);
}

/* Store everything. 1 = stored, 0 = not: answer SERVFAIL. */
static int upd_commit(upd_t *u, const char *who) {
    /* What the changes were based on could not be read. */
    int ok = !t_vk_failed;
    for (int i = 0; i < u->nbumps; i++)
        u->bumps[i].was = zone_serial_now(u->bumps[i].z);
    if (ok) {
        pthread_mutex_lock(&g_vk_mutex);
        ok = vkc_batch_commit(&u->b, &vk, g_valkey_host, g_valkey_port, g_valkey_pass);
        pthread_mutex_unlock(&g_vk_mutex);
        for (int i = 0; i < u->b.n; i++) /* also when it failed: EXEC may have run */
            if (u->b.ops[i].key)
                rcache_invalidate(u->b.ops[i].key);
    }
    if (!ok) {
        dns_log(LOG_ERR, "[%s] Valkey did not store the update: SERVFAIL, nothing applied\n", who);
        return 0;
    }
    for (int i = 0; i < u->nbumps; i++) {
        upd_bump_t *e = &u->bumps[i];
        uint32_t ns = (uint32_t) u->b.ops[e->op].result;
        int last = 1, first = 0;
        while (u->bumps[first].z != e->z)
            first++;
        int back = serial_lt((uint32_t) u->b.ops[u->bumps[first].op].result, e->was + 1);
        for (int k = i + 1; last && k < u->nbumps; k++)
            last = u->bumps[k].z != e->z;
        if (last && serial_take(e->z, ns, back ? ns + 1 : ns))
            zonemd_update(e->z, ns);
        if (back) /* a journal entry would hide what is lost */
            continue;
        if (e->jop)
            ixfr_journal_append(e->z->name, ns, e->jop, e->name, e->val);
    }
    return 1;
}

/* ADR-004: a compact reply drain for bulk (potentially large-N) transactions
 * like AXFR's per-type GET batch — vkc_reply_t's str[MAX_PEM] (64KB) makes
 * an array of N of them impractical once N reaches the thousands, so this
 * keeps a copy of each string only. Mirrors vkc_txn_commit's success/failure
 * contract. The caller frees out[i].str, also after a failure. */
typedef struct {
    int type; /* vkc_reply_t.type: 2=bulk-string, 3=integer, 4=nil, ... */
    long integer;
    char *str; /* malloc'd, never cut; NULL if not a string */
} axfr_reply_t;

static int resp_txn_commit_compact(vkc_txn_t *t, axfr_reply_t *out, int n) {
    if (t->err) {
        if (t->c->fd >= 0) {
            vkc_reply_t d;
            vkc_cmd(t->c, &d, 1, "DISCARD");
        }
        return 0;
    }
    vkc_reply_t r;
    if (vkc_cmd(t->c, &r, 1, "EXEC") < 0) {
        vkc_drop(t->c);
        return 0;
    }
    if (r.type != 5 || r.count != n)
        return 0;
    for (int i = 0; i < n; i++) {
        vkc_reply_t item;
        if (vkc_parse(t->c, &item) < 0) {
            vkc_drop(t->c);
            return 0;
        }
        out[i].type = item.type;
        out[i].integer = item.integer;
        if (item.type == 2 && !(out[i].str = strdup(item.str))) {
            vkc_drop(t->c); /* the rest of the reply is unread */
            return 0;
        }
    }
    return 1;
}

/* ==========================================================================
 * TLS contexts from in-memory PEM
 *
 * tls_server_ctx_from_pem / dot_alpn_select_cb live in libdnswire — shared
 * with resolverd's own DoT listener (RFC 9462 DDR) so the cert-loading and
 * ALPN-selection code exists in exactly one place.
 * ======================================================================= */
static void tls_reload(void) {
    pthread_mutex_lock(&g_tls_mutex);
    if (g_dot_ctx) {
        SSL_CTX_free(g_dot_ctx);
        g_dot_ctx = NULL;
    }
    /* mTLS on the DoT/transfer listener (hidden-master plan Gap 1): require a
     * verified client cert only when explicitly enabled AND a CA is configured —
     * otherwise stay open for ordinary RFC 7858 clients (fail safe: a missing CA
     * never silently locks out clients). */
    int dot_mtls = (g_dot_require_client_cert && g_mtls_ca_pem[0]);
    int dot_ask = !dot_mtls && g_dot_ask_client_cert && g_mtls_ca_pem[0];
    if (!g_tls_cert_pem[0] || !g_tls_key_pem[0])
        dns_log(LOG_ERR, "[TLS] No cert/key PEM\n");
    g_dot_ctx =
        tls_server_ctx_from_pem(g_tls_cert_pem, g_tls_key_pem,
                                dot_mtls || dot_ask ? g_mtls_ca_pem : NULL, dot_mtls || dot_ask);
    if (g_dot_ctx && (dot_mtls || dot_ask)) {
        static const unsigned char sid[] = "dnsd-dot"; /* resumption needs one */
        SSL_CTX_set_session_id_context(g_dot_ctx, sid, sizeof(sid) - 1);
    }
    if (g_dot_ctx && dot_ask) {
        SSL_CTX_set_verify(g_dot_ctx, SSL_VERIFY_PEER, NULL);
        dns_log(LOG_NOTICE, "[DoT] client certificates are asked for, not required\n");
    }
    if (g_dot_require_client_cert && !g_mtls_ca_pem[0])
        dns_log(LOG_WARNING, "[DoT] dot_require_client_cert=1 but config:mtls_ca_pem is empty — "
                             "client-cert verification NOT enforced (no CA to verify against)\n");
    else if (dot_mtls)
        dns_log(LOG_NOTICE,
                "[DoT] client-cert verification REQUIRED (mTLS) on the DoT/transfer listener\n");
    /* RFC 7858 §3.2 / RFC 9103 §7.1: select "dot" ALPN on the DoT/XoT
     * listener. SSL_CTX_set_alpn_select_cb (not set_alpn_protos, which is the
     * client-side API and is a silent no-op on a server context) is what
     * actually makes the server answer the ClientHello's ALPN extension. */
    if (g_dot_ctx) {
        SSL_CTX_set_alpn_select_cb(g_dot_ctx, dot_alpn_select_cb, NULL);
        /* TLS session resumption — reduces reconnect latency for DoT clients.
         * Server-side session cache: stores session state keyed by session ID.
         * Session tickets: allows stateless resumption (client stores ticket). */
        SSL_CTX_set_session_cache_mode(g_dot_ctx,
                                       SSL_SESS_CACHE_SERVER | SSL_SESS_CACHE_NO_AUTO_CLEAR);
        SSL_CTX_sess_set_cache_size(g_dot_ctx, 1024);
        SSL_CTX_set_timeout(g_dot_ctx, 3600); /* 1h session lifetime */
        /* Session ticket: generate a random key so tickets work across
         * reloads within the same process lifetime.  On cert hot-reload,
         * the existing key is retained so in-flight tickets remain valid. */
        static uint8_t s_ticket_key[48] = {0};
        static int s_ticket_key_init = 0;
        if (!s_ticket_key_init) {
            RAND_bytes(s_ticket_key, sizeof(s_ticket_key));
            s_ticket_key_init = 1;
        }
        SSL_CTX_set_tlsext_ticket_keys(g_dot_ctx, s_ticket_key, sizeof(s_ticket_key));
    }
    pthread_mutex_unlock(&g_tls_mutex);
    dns_log(LOG_INFO, "[TLS] Contexts %s\n", g_dot_ctx ? "loaded" : "unavailable (no cert yet)");
}

/* cert:current handling (migration Step 2, CLAUDE.md Valkey contract).
 *
 * `cert:current` is written by certd as one PEM blob: certificate chain plus
 * private key, concatenated in either order. dnsd only reads it: on change it
 * splits the blob, swaps the in-memory cert/key and hot-reloads the TLS
 * contexts. dnsd never writes cert:* and does not speak ACME/EST.
 *
 * Step 6 drives this from Valkey keyspace notifications (see
 * keyspace_watch_thread) instead of polling. */
/* cert_current_split lives in libdnswire (dns_wire.c) — shared with apid and
 * mdnsd so the cert:current parsing exists once. */
/* Publish TLSA 3 1 1 for _443._tcp.<name>, _853._tcp.<name> (DoT) and
 * _853._udp.<name> (DoQ, RFC 9250 — doqd terminates the same cert:current),
 * bump the SOA serial and NOTIFY secondaries. This is dnsd's half of issuance: certd
 * writes cert:current only; the zone is dnsd's to write (ownership table).
 * The name comes from the certificate itself (first SAN dNSName, else CN),
 * so dnsd needs no knowledge of the ACME/EST configuration. */
static int pki_spki_sha256(X509 *cert, uint8_t out[32]);
static uint32_t serial_bump(zone_entry_t *z);
static void cert_publish_tlsa(const char *cert_pem) {
    BIO *b = BIO_new_mem_buf(cert_pem, -1);
    X509 *cert = PEM_read_bio_X509(b, NULL, NULL, NULL);
    BIO_free(b);
    if (!cert)
        return;
    char domain[256] = "";
    GENERAL_NAMES *sans = X509_get_ext_d2i(cert, NID_subject_alt_name, NULL, NULL);
    if (sans) {
        for (int i = 0; i < sk_GENERAL_NAME_num(sans); i++) {
            GENERAL_NAME *gn = sk_GENERAL_NAME_value(sans, i);
            if (gn->type == GEN_DNS) {
                const unsigned char *dn = ASN1_STRING_get0_data(gn->d.dNSName);
                int dl = ASN1_STRING_length(gn->d.dNSName);
                if (dl > 0 && dl < (int) sizeof(domain)) {
                    memcpy(domain, dn, dl);
                    domain[dl] = 0;
                    break;
                }
            }
        }
        GENERAL_NAMES_free(sans);
    }
    if (!domain[0])
        X509_NAME_get_text_by_NID(X509_get_subject_name(cert), NID_commonName, domain,
                                  sizeof(domain));
    uint8_t h[32];
    if (domain[0] && pki_spki_sha256(cert, h)) {
        /* Lowercase only the owner name. The old cert_post_issue lowercased
         * the whole key ("zone:tlsa:…"), which the lookup path — keyed
         * "zone:TLSA:<qname>" via type2str — could never match. */
        strlower(domain);
        char hex[65];
        hex_enc(h, 32, hex);
        char owner[300];
        snprintf(owner, sizeof(owner), "_443._tcp.%s", domain);
        zone_entry_t *z = zone_for_qname(owner);
        const char *zn = z ? z->name : g_zone_name;
        char tval[128];
        snprintf(tval, sizeof(tval), "3600|3|1|1|%s", hex);
        char tkey_443[700], tkey_dot[700], tkey_doq[700];
        snprintf(tkey_443, sizeof(tkey_443), "zone:%s:TLSA:_443._tcp.%s", zn, domain);
        snprintf(tkey_dot, sizeof(tkey_dot), "zone:%s:TLSA:_853._tcp.%s", zn, domain);
        /* DoQ (RFC 9250) is UDP-transported; _853._udp is its TLSA owner
         * name by analogy to DoT's _853._tcp — doqd terminates the same
         * cert:current material, so the SPKI hash is identical. */
        snprintf(tkey_doq, sizeof(tkey_doq), "zone:%s:TLSA:_853._udp.%s", zn, domain);
        /* ADR-004: the 3 TLSA writes + the serial bump commit as one atomic
         * unit — a reader can never see the serial advance without all three
         * TLSA records already in place, or vice versa. */
        pthread_mutex_lock(&g_vk_mutex);
        if (valkey_ensure(&vk) >= 0) {
            vkc_txn_t t;
            vkc_txn_begin(&t, &vk);
            vkc_txn_queue(&t, 3, "SET", tkey_443, tval);
            vkc_txn_queue(&t, 3, "SET", tkey_dot, tval);
            vkc_txn_queue(&t, 3, "SET", tkey_doq, tval);
            serial_bump_txn_queue(&t, z);
            vkc_reply_t out[4];
            if (vkc_txn_commit(&t, out) == 4) {
                pthread_mutex_unlock(&g_vk_mutex);
                serial_bump_txn_apply(z, &out[3]);
                dns_log(LOG_NOTICE, "[PKI] TLSA 3 1 1 published for %s (zone %s)\n", domain, zn);
                notify_send();
            } else {
                pthread_mutex_unlock(&g_vk_mutex);
                dns_log(LOG_ERR,
                        "[PKI] TLSA publish transaction failed for %s (zone %s) — "
                        "Valkey unreachable? Not published.\n",
                        domain, zn);
            }
        } else {
            pthread_mutex_unlock(&g_vk_mutex);
            dns_log(LOG_ERR, "[PKI] TLSA publish for %s (zone %s): Valkey unreachable\n", domain,
                    zn);
        }
    }
    X509_free(cert);
}
/* Apply cert:current if it has changed since the last apply. Used for the
 * boot/reconnect catch-up and on a cert:current keyspace notification. */
static char g_cert_last[MAX_PEM];
static void cert_current_reload(void) {
    static char cur[MAX_PEM], cert[MAX_PEM], key[MAX_PEM];
    /* cur is the opened text: a value sealed again is not a new certificate. If it
     * cannot be read or opened, the certificate in use stays. */
    if (vk_read_secret("cert:current", cur, sizeof(cur), NULL) != 1 || !cur[0])
        return;
    if (strcmp(cur, g_cert_last) == 0)
        return;
    if (cert_current_split(cur, cert, sizeof(cert), key, sizeof(key)) < 0) {
        dns_log(LOG_ERR, "[TLS] cert:current malformed — ignoring\n");
        safe_strcpy(g_cert_last, cur, sizeof(g_cert_last)); /* don't re-parse */
        return;
    }
    safe_strcpy(g_tls_cert_pem, cert, sizeof(g_tls_cert_pem));
    safe_strcpy(g_tls_key_pem, key, sizeof(g_tls_key_pem));
    safe_strcpy(g_cert_last, cur, sizeof(g_cert_last));
    dns_log(LOG_NOTICE, "[TLS] cert:current changed — hot-reloading\n");
    tls_reload();
    cert_publish_tlsa(cert);
}

/* ── Live reload via Valkey keyspace notifications (migration Step 6) ───────
 *
 * A dedicated subscriber connection (separate from the request/reply `vk`,
 * which a subscribed connection cannot share) enables keyspace events and
 * PSUBSCRIBEs to the namespaces dnsd owns, so dashboard/certd edits take
 * effect without a restart or SIGHUP. zone:* and ddns:* RECORDS are already
 * read live per query, so only these need action on change:
 *   config:*       reload runtime config (SOA, RRL, NSID, TSIG, TLS paths…)
 *   cert:current   hot-reload TLS + publish TLSA (replaces the old 30s poll)
 *   zone_table:*   rebuild the in-memory multi-zone list
 *   dnssec:*       reload that zone's keys live (current + rollover/next set)
 *
 * The thread re-runs a full catch-up after every (re)connect, so changes made
 * while it was disconnected are not missed; reconnects use capped backoff so a
 * Valkey restart cannot cause a reconnect storm. */
#define KEYSPACE_DB 0
/* ==========================================================================
 * Zone name index — zidx:<zone> (CSA-PROTO-001 Fix 2b, owner decision D2 = A)
 *
 * Empty non-terminals: "_tcp.example.com" has no records but
 * "_sip._tcp.example.com" does, so it EXISTS (RFC 8020) and must be answered
 * NODATA, never NXDOMAIN — a resolver applying RFC 8020 would otherwise
 * treat everything below it (SRV, DKIM "_domainkey", ...) as nonexistent.
 * The record schema can only answer "is anything below this name?" with a
 * keyspace SCAN, so dnsd keeps an index:
 *
 *   zidx:<zone>   sorted set, every score 0, one member per record key:
 *                   rev(owner) \x01 <record key>
 *                 rev(owner) = the owner's labels, lowercased, in reverse
 *                 order, joined by \x02 ("_sip._tcp.example.com" ->
 *                 "com\x02example\x02_tcp\x02_sip").
 *
 * A name exists or is an empty non-terminal iff some member starts with
 * rev(name)\x01 (records at the name) or rev(name)\x02 (records below it):
 * one ZRANGEBYLEX [rev\x01 (rev\x03 LIMIT 0 1, sent in the same pipelined
 * burst as the EXISTS probes. \x01/\x02 never occur in a label.
 *
 * Maintenance: dnsd is the only writer. It watches zone:*, ddns:* and srp:*
 * keyspace events and, per event, re-checks EXISTS on that key and ZADDs or
 * ZREMs its member — so every writer (apid, eppd, certd, the dashboard,
 * dnsd's own UPDATE/SRP/XFR paths) and Valkey's own TTL expiry of ddns/srp
 * leases are covered without any of them knowing the index exists. A full
 * reconcile (zidx_rebuild_all) runs on every subscriber (re)connect and
 * zone-table change, so missed events while disconnected self-heal.
 * ======================================================================= */
#define ZIDX_EXACT "\x01"
#define ZIDX_CHILD '\x02'
#define ZIDX_END "\x03"

/* rev(name) as above. Returns its length, or -1 if it does not fit. */
static int zidx_rev(const char *name, char *out, size_t cap) {
    char tmp[256];
    safe_strcpy(tmp, name, sizeof(tmp));
    strlower(tmp);
    size_t tl = strlen(tmp);
    if (tl > 0 && tmp[tl - 1] == '.')
        tmp[--tl] = 0;
    size_t pos = 0;
    int end = (int) tl;
    while (end > 0) {
        int start = end;
        while (start > 0 && tmp[start - 1] != '.')
            start--;
        size_t ll = (size_t) (end - start);
        if (pos + ll + 2 > cap)
            return -1;
        if (pos > 0)
            out[pos++] = ZIDX_CHILD;
        memcpy(out + pos, tmp + start, ll);
        pos += ll;
        end = start - 1;
    }
    if (pos >= cap)
        return -1;
    out[pos] = 0;
    return (int) pos;
}

/* Split an indexable record key "zone|ddns|srp:<zone>:<TYPE>:<name>[:...]"
 * into zone + owner. Returns 0 for keys that are not served records
 * (srp OWNER bookkeeping, KEY trust anchors) or are malformed. */
static int zidx_parse_key(const char *key, char *zone, size_t zc, char *owner, size_t oc) {
    int is_srp = 0;
    const char *p;
    if (strncmp(key, "zone:", 5) == 0 || strncmp(key, "ddns:", 5) == 0) {
        p = key + 5;
    } else if (strncmp(key, "srp:", 4) == 0) {
        p = key + 4;
        is_srp = 1;
    } else {
        return 0;
    }
    const char *c1 = strchr(p, ':');
    if (!c1 || (size_t) (c1 - p) >= zc || c1 == p)
        return 0;
    memcpy(zone, p, (size_t) (c1 - p));
    zone[c1 - p] = 0;
    const char *t = c1 + 1;
    const char *c2 = strchr(t, ':');
    if (!c2 || c2 == t)
        return 0;
    size_t tlen = (size_t) (c2 - t);
    if ((tlen == 3 && strncmp(t, "KEY", 3) == 0) || (tlen == 5 && strncmp(t, "OWNER", 5) == 0))
        return 0;
    const char *n = c2 + 1;
    size_t nl = strlen(n);
    if (is_srp && tlen == 3 && strncmp(t, "PTR", 3) == 0) {
        const char *c3 = strchr(n, ':'); /* srp:<z>:PTR:<browse>:<instance> */
        if (c3)
            nl = (size_t) (c3 - n);
    }
    if (nl == 0 || nl >= oc)
        return 0;
    memcpy(owner, n, nl);
    owner[nl] = 0;
    strlower(owner);
    const char *base = dns_view_base(zone); /* the names in a view are those of its zone */
    return name_in_zone(owner, base ? base : zone);
}

static int zidx_zone_configured(const char *zone) {
    int found = 0;
    pthread_mutex_lock(&g_zones_mutex);
    for (int i = 0; i < g_zone_count && !found; i++)
        if (strcasecmp(g_zones[i].name, zone) == 0)
            found = 1;
    pthread_mutex_unlock(&g_zones_mutex);
    return found;
}

/* Bring one record key's index member in line with whether the key exists
 * right now. Idempotent; safe to call for any key. */
static void zidx_apply_key(const char *key) {
    char zone[256];
    char owner[256];
    if (!zidx_parse_key(key, zone, sizeof(zone), owner, sizeof(owner)))
        return;
    if (!zidx_zone_configured(zone))
        return;
    char rev[300];
    if (zidx_rev(owner, rev, sizeof(rev)) < 0)
        return;
    char member[1200];
    char zk[300];
    int ml = snprintf(member, sizeof(member), "%s" ZIDX_EXACT "%s", rev, key);
    if (ml < 0 || ml >= (int) sizeof(member))
        return;
    snprintf(zk, sizeof(zk), "zidx:%s", zone);
    strlower(zk);
    int changed = 0;
    pthread_mutex_lock(&g_vk_mutex);
    if (valkey_ensure(&vk) >= 0) {
        vkc_reply_t r;
        if (vkc_cmd(&vk, &r, 2, "EXISTS", key) < 0) {
            vkc_drop(&vk);
        } else if (r.type == 3) {
            if (r.integer > 0) {
                if (vkc_cmd(&vk, &r, 4, "ZADD", zk, "0", member) < 0)
                    vkc_drop(&vk);
            } else {
                if (vkc_cmd(&vk, &r, 3, "ZREM", zk, member) < 0)
                    vkc_drop(&vk);
            }
            changed = r.type == 3 && r.integer > 0;
        }
    }
    pthread_mutex_unlock(&g_vk_mutex);
    if (changed)
        rcache_invalidate(key); /* the index is part of what is cached */
}

/* RFC 6672 2.3 and 2.4: say what a DNAME hides or must not stand next to. `mem` is the
 * sorted index of the zone: the members of a name, and after them those below it. */
static void zidx_check_dnames(const char *zone, char *const *mem, int nm) {
    const char *base = dns_view_base(zone);
    for (int i = 0; i < nm; i++) {
        const char *sep = strchr(mem[i], ZIDX_EXACT[0]);
        char z[256], owner[256], t[300];
        if (!sep || !zidx_parse_key(sep + 1, z, sizeof(z), owner, sizeof(owner)))
            continue;
        int tl = snprintf(t, sizeof(t), "zone:%s:DNAME:", z);
        if (strncasecmp(sep + 1, t, (size_t) tl) != 0)
            continue;
        size_t rl = (size_t) (sep - mem[i]);
        int below = 0, cname = 0, ns = 0, a = i;
        while (a > 0 && strncmp(mem[a - 1], mem[i], rl + 1) == 0)
            a--;
        for (; a < nm && strncmp(mem[a], mem[i], rl) == 0; a++) {
            if (mem[a][rl] == ZIDX_CHILD) {
                below++;
            } else if (mem[a][rl] == ZIDX_EXACT[0]) {
                const char *ty = strchr(mem[a] + rl + 1 + 5, ':'); /* after "zone:<z>" */
                cname |= ty && strncmp(ty, ":CNAME:", 7) == 0;
                ns |= ty && strncmp(ty, ":NS:", 4) == 0;
            }
        }
        if (below)
            dns_log(LOG_WARNING, "[Zone] %s: %d record(s) below the DNAME at %s are not served\n",
                    zone, below, owner);
        if (cname || (ns && !streq_ci(owner, base ? base : zone)))
            dns_log(LOG_WARNING, "[Zone] %s: %s has a DNAME and a%s: not allowed (RFC 6672)\n",
                    zone, owner, cname ? " CNAME" : "n NS");
        if (owner[0] == '*')
            dns_log(LOG_WARNING, "[Zone] %s: the DNAME at %s does not work as a wildcard\n", zone,
                    owner);
    }
}

/* Reconcile zidx:<zone> with the keyspace: index every existing record key,
 * then drop members whose key no longer exists. */
static void zidx_rebuild_zone(const char *zone) {
    static const char *nss[] = {"zone", "ddns", "srp"};
    int added = 0;
    for (int ni = 0; ni < 3; ni++) {
        char pat[320];
        snprintf(pat, sizeof(pat), "%s:%.255s:*", nss[ni], zone);
        char **keys = NULL;
        int nk = vk_list_keys(pat, &keys);
        for (int i = 0; i < nk; i++) {
            zidx_apply_key(keys[i]);
            free(keys[i]);
        }
        free(keys);
        added += nk;
    }
    char zk[300];
    snprintf(zk, sizeof(zk), "zidx:%.255s", zone);
    strlower(zk);
    /* Collect members first (ZREM while walking ranges would shift indexes). */
    char **mem = NULL;
    int nm = 0;
    int cap = 0;
    pthread_mutex_lock(&g_vk_mutex);
    if (valkey_ensure(&vk) >= 0) {
        vkc_reply_t r;
        if (vkc_cmd(&vk, &r, 4, "ZRANGE", zk, "0", "-1") < 0) {
            vkc_drop(&vk);
        } else if (r.type == 5) {
            int total = r.count;
            for (int i = 0; i < total; i++) {
                vkc_reply_t el;
                if (vkc_parse(&vk, &el) < 0) {
                    vkc_drop(&vk);
                    break;
                }
                if (el.type != 2)
                    continue;
                if (nm == cap) {
                    int ncap = cap ? cap * 2 : 256;
                    char **nmem = realloc(mem, (size_t) ncap * sizeof(*mem));
                    if (!nmem)
                        continue;
                    mem = nmem;
                    cap = ncap;
                }
                mem[nm] = strdup(el.str);
                if (mem[nm])
                    nm++;
            }
        }
    }
    pthread_mutex_unlock(&g_vk_mutex);
    zidx_check_dnames(zone, mem, nm);
    int stale = 0;
    for (int i = 0; i < nm; i++) {
        const char *sep = strchr(mem[i], ZIDX_EXACT[0]);
        if (sep)
            zidx_apply_key(sep + 1); /* ZREMs if the key is gone */
        else
            stale++;
        free(mem[i]);
    }
    free(mem);
    dns_log(LOG_DEBUG, "[ZIDX] %s reconciled: %d record keys, %d members checked\n", zone, added,
            nm);
    (void) stale;
}

static void zidx_rebuild_all(void) {
    char names[MAX_ZONES][256];
    int n = 0;
    pthread_mutex_lock(&g_zones_mutex);
    for (int i = 0; i < g_zone_count && n < MAX_ZONES; i++)
        safe_strcpy(names[n++], g_zones[i].name, sizeof(names[0]));
    pthread_mutex_unlock(&g_zones_mutex);
    for (int i = 0; i < n; i++)
        zidx_rebuild_zone(names[i]);
}

/* CSA-CONC-002: a zone's serial counter (config:zone_serial for the primary
 * zone, config:zone:<z>:serial for the others) changes on every UPDATE and
 * every apid/eppd write. Apply just that value instead of re-running the
 * whole config load — which rewrote every config global under the request
 * threads on each bump. Keeps what the full reload did for a serial change:
 * the zone's in-memory serial, a stale ZONEMD re-seed, and the catalog scan
 * (a catalog's membership changes arrive as a serial bump). Returns 1 if
 * `key` was a serial key. */
static int serial_key_apply(const char *key) {
    char zn[256] = "";
    if (strcmp(key, "config:zone_serial") == 0) {
        safe_strcpy(zn, g_zone_name, sizeof(zn));
    } else if (strncmp(key, "config:zone:", 12) == 0) {
        const char *z = key + 12;
        size_t kl = strlen(z);
        if (kl <= 7 || strcmp(z + kl - 7, ":serial") != 0 || kl - 7 >= sizeof(zn))
            return 0;
        memcpy(zn, z, kl - 7);
        zn[kl - 7] = 0;
    } else {
        return 0;
    }
    char v[32] = "";
    uint32_t was = xfr_get_serial(zn);
    if (!vk_get(key, v, sizeof(v)) || !v[0])
        return 1; /* deleted / unreadable: keep the current serial */
    uint32_t ns = (uint32_t) strtoul(v, NULL, 10);
    int primary = strcasecmp(zn, g_zone_name) == 0;
    zone_entry_t *z = NULL;
    pthread_mutex_lock(&g_zones_mutex);
    for (int i = 0; i < g_zone_count; i++)
        if (strcasecmp(g_zones[i].name, zn) == 0) {
            z = &g_zones[i];
            break;
        }
    pthread_mutex_unlock(&g_zones_mutex);
    int taken = 1;
    if (z || primary)
        taken = serial_take(z, ns, was);
    if (z && taken)
        zonemd_seed_if_stale(z);
    catalog_scan_all();
    dns_log(LOG_DEBUG, "[Reload] serial of %s is now %u\n", zn, ns);
    return 1;
}

static void keyspace_apply(const char *key) {
    if (strncmp(key, "cert:current", 12) == 0) {
        cert_current_reload();
    } else if (serial_key_apply(key)) {
        /* handled: no full config reload for a serial bump */
    } else if (strncmp(key, "config:", 7) == 0) {
        config_load_from_valkey();
        seed_primary_zone(); /* propagate SOA/zone config edits to the primary zone */
        zones_post_load();   /* re-apply per-zone NSEC3 config; load keys for new zones */
        catalog_scan_all();  /* per-zone catalog config may have changed (RFC 9432) */
        if (strstr(key, "tls_") || strstr(key, "mtls_") || strstr(key, "dot_require_client_cert") ||
            strstr(key, "dot_ask_client_cert"))
            tls_reload();
        dns_log(LOG_INFO, "[Reload] config applied after %s change\n", key);
    } else if (strncmp(key, "zone_table:", 11) == 0) {
        zones_load_from_valkey();
        zones_post_load();  /* apply per-zone config + load keys for any new zone */
        catalog_scan_all(); /* a new/removed zone_table entry may be a catalog */
        zidx_rebuild_all(); /* a new zone's existing records join the name index */
        dns_log(LOG_INFO, "[Reload] zone table reloaded after %s change\n", key);
    } else if (stale_eligible(key)) {
        /* A record changed (set, del and TTL expiry alike). The record cache has
         * its own subscription, rcache_watch_thread, but a query between that
         * and the index update below may have cached the old index. */
        stale_forget(key);
        zidx_apply_key(key);
        rcache_invalidate(key);
    } else if (strncmp(key, "dnssec:", 7) == 0) {
        /* dnssec:<zone>:... — reload that zone's key state live (current set +
         * rollover/next set). Legacy un-prefixed keys (dnssec:zsk) belong to the
         * primary zone. */
        char zn[256] = "";
        const char *p = key + 7;
        const char *colon = strchr(p, ':');
        if (colon && (size_t) (colon - p) < sizeof(zn)) {
            memcpy(zn, p, (size_t) (colon - p));
            zn[colon - p] = 0;
        }
        if (strstr(p, ":sigreq:"))
            return; /* one of our own (hsm_request) */
        zone_entry_t *z = NULL;
        pthread_mutex_lock(&g_zones_mutex);
        for (int i = 0; i < g_zone_count; i++) {
            if (strcasecmp(g_zones[i].name, zn) == 0 ||
                (!colon && strcasecmp(g_zones[i].name, g_zone_name) == 0)) {
                z = &g_zones[i];
                break;
            }
        }
        pthread_mutex_unlock(&g_zones_mutex);
        if (z) {
            if (zone_dnssec_reload(z) >= 0)
                dns_log(LOG_DEBUG, "[Reload] DNSSEC keys of zone %s checked after %s change\n",
                        z->name, key);
        }
    }
}

/* The record cache's own subscription (see "In-process record cache"). */
static void *rcache_watch_thread(void *arg) {
    (void) arg;
    static const char *const prefixes[] = {"zone:*", "ddns:*", "srp:*"};
    enum { NPREF = sizeof(prefixes) / sizeof(prefixes[0]) };
    static vkc_conn_t sub;
    static vkc_reply_t r, el;
    int backoff = 1;
    for (;; sleep((unsigned) backoff), backoff = backoff < 30 ? backoff * 2 : backoff) {
        memset(&sub, 0, sizeof(sub));
        sub.fd = -1;
        if (vkc_connect_to(&sub, g_valkey_host, g_valkey_port, g_valkey_pass) < 0)
            continue;
        if (vkc_cmd(&sub, &r, 4, "CONFIG", "SET", "notify-keyspace-events", "KEA") < 0 ||
            r.type == 1) {
            /* Without notifications a change would show only after the TTL. */
            dns_log(LOG_WARNING, "[rcache] off: Valkey does not let dnsd turn on keyspace "
                                 "notifications (CONFIG SET)\n");
            vkc_drop(&sub);
            backoff = 30;
            continue;
        }
        /* Events come when they come: no read timeout, but notice a peer that
         * vanished without closing. */
        struct timeval no_to = {0};
        int on = 1, idle = 5, intvl = 5, cnt = 2;
        setsockopt(sub.fd, SOL_SOCKET, SO_RCVTIMEO, &no_to, sizeof(no_to));
        setsockopt(sub.fd, SOL_SOCKET, SO_KEEPALIVE, &on, sizeof(on));
        setsockopt(sub.fd, IPPROTO_TCP, TCP_KEEPIDLE, &idle, sizeof(idle));
        setsockopt(sub.fd, IPPROTO_TCP, TCP_KEEPINTVL, &intvl, sizeof(intvl));
        setsockopt(sub.fd, IPPROTO_TCP, TCP_KEEPCNT, &cnt, sizeof(cnt));
        int ok = 1, acks = 0;
        for (int i = 0; ok && i < NPREF; i++) {
            char pat[160];
            snprintf(pat, sizeof(pat), "__keyspace@%d__:%s", KEYSPACE_DB, prefixes[i]);
            ok = vkc_send_cmd(&sub, 2, "PSUBSCRIBE", pat) == 0;
        }
        /* ["psubscribe", pattern, count] acknowledges; then come
         * ["pmessage", pattern, "__keyspace@<db>__:<key>", event]. */
        while (ok && vkc_wait_event(&sub) == 0 && vkc_parse(&sub, &r) == 0 && r.type != 1) {
            if (r.type != 5)
                continue;
            int msg = 0;
            for (int i = 0; ok && i < r.count; i++) {
                ok = vkc_parse(&sub, &el) == 0;
                if (ok && i == 0) {
                    msg = strcmp(el.str, "pmessage") == 0;
                    if (strcmp(el.str, "psubscribe") == 0 && ++acks == NPREF) {
                        rcache_flush();
                        dname_seen(); /* events were missed: look again */
                        atomic_store(&g_rcache_live, 1);
                        pthread_t t;
                        if (pthread_create(&t, NULL, dname_scan_thread, NULL) == 0)
                            pthread_detach(t);
                        backoff = 1;
                        dns_log(LOG_INFO, "[rcache] subscribed to record changes: in use\n");
                    }
                } else if (ok && i == 2 && msg) {
                    const char *sep = strstr(el.str, "__:");
                    if (sep)
                        rcache_invalidate(sep + 3);
                }
            }
        }
        if (atomic_exchange(&g_rcache_live, 0))
            dns_log(LOG_WARNING, "[rcache] subscription lost: not in use until it is back\n");
        vkc_drop(&sub);
    }
    return NULL;
}

static pthread_mutex_t g_keyspace_fd_mutex = PTHREAD_MUTEX_INITIALIZER;
static int g_keyspace_fd = -1; /* store_watch_thread shuts it down for a full reload */
static void keyspace_fd_set(int fd) {
    pthread_mutex_lock(&g_keyspace_fd_mutex);
    g_keyspace_fd = fd;
    pthread_mutex_unlock(&g_keyspace_fd_mutex);
}

/* Emptying Valkey (FLUSHALL) sends no notification: look once a second. When the data is
 * back, everything is read again, as after a lost connection. */
static void *store_watch_thread(void *arg) {
    (void) arg;
    for (unsigned n = 0;; n++) {
        if (n % 10 == 0)
            store_durable_check();
        if (n % 60 == 0)
            valkey_cert_check();
        sleep(1);
        serial_repair();
        int lost = atomic_load(&g_store_lost);
        if (store_check() == 1 && lost) {
            pthread_mutex_lock(&g_keyspace_fd_mutex);
            if (g_keyspace_fd >= 0)
                shutdown(g_keyspace_fd, SHUT_RDWR);
            pthread_mutex_unlock(&g_keyspace_fd_mutex);
        }
    }
    return NULL;
}

static void *keyspace_watch_thread(void *arg) {
    (void) arg;
    static vkc_conn_t sub;
    int backoff = 1, again = 0; /* Valkey was away */
    for (;; again = 1) {
        memset(&sub, 0, sizeof(sub));
        sub.fd = -1;
        if (vkc_connect_to(&sub, g_valkey_host, g_valkey_port, g_valkey_pass) < 0) {
            sleep(backoff);
            if (backoff < 30)
                backoff *= 2;
            continue;
        }
        /* A subscriber blocks waiting for events, so drop the 4s read timeout
         * vkc_connect_to set (else recv would time out and look like a
         * disconnect — a reconnect storm). */
        struct timeval no_to = {0};
        setsockopt(sub.fd, SOL_SOCKET, SO_RCVTIMEO, &no_to, sizeof(no_to));

        /* Enable keyspace notifications (idempotent). KEA = keyspace + keyevent
         * channels, all event classes — covers SET/DEL/EXPIRE on watched keys. */
        vkc_reply_t r;
        if (vkc_cmd(&sub, &r, 4, "CONFIG", "SET", "notify-keyspace-events", "KEA") < 0 ||
            r.type == 1)
            dns_log(LOG_WARNING, "[Reload] could not enable keyspace notifications "
                                 "(CONFIG SET denied?) — boot/reconnect catch-up only\n");

        /* zone:* / ddns:* / srp:* feed the zone name index (zidx). */
        static const char *prefixes[] = {"config:*", "cert:current", "zone_table:*", "dnssec:*",
                                         "zone:*",   "ddns:*",       "srp:*",        NULL};
        int subok = 1;
        for (int i = 0; prefixes[i]; i++) {
            char pat[160];
            snprintf(pat, sizeof(pat), "__keyspace@%d__:%s", KEYSPACE_DB, prefixes[i]);
            if (vkc_send_cmd(&sub, 2, "PSUBSCRIBE", pat) < 0) {
                subok = 0;
                break;
            }
        }
        if (!subok) {
            vkc_drop(&sub);
            sleep(backoff);
            if (backoff < 30)
                backoff *= 2;
            continue;
        }
        backoff = 1; /* connected + subscribed cleanly */
        /* Catch up AFTER subscribing (on the shared `vk` connection, not
         * `sub`), so there is no window in which a change is neither seen by
         * the catch-up nor notified. Catching up first lost the secondary's
         * own serial write when its boot-time AXFR finished between the
         * catch-up and the PSUBSCRIBE (check-ixfr-client flake: served
         * serial 1 after transferring serial 100). A change that lands during
         * the catch-up is now also notified, so a stale read is re-applied. */
        /* Nothing is caught up from a store that is not ours: every zone, key and
         * setting is absent there. */
        if (again)
            vkc_wait_backoff();
        int have;
        while ((have = store_check()) == 0)
            sleep(1);
        config_load_from_valkey();
        zones_load_from_valkey();
        cert_current_reload();
        zidx_rebuild_all(); /* events missed while disconnected */
        for (int i = 0; i < g_zone_count; i++)
            if (g_zones[i].active)
                zone_dnssec_reload(&g_zones[i]);
        keyspace_fd_set(sub.fd);
        if (have == 1 && atomic_load(&g_store_lost)) {
            rcache_flush();
            atomic_store(&g_store_lost, 0);
            dns_log(LOG_NOTICE, "[Store] the data is back: answering again\n");
        }
        dns_log(LOG_NOTICE, "[Reload] live reload active (keyspace notifications)\n");

        /* Each notification is a multi-bulk: ["pmessage", pattern, channel,
         * payload]; channel is "__keyspace@<db>__:<key>", payload the event.
         * PSUBSCRIBE acks ("psubscribe", …) flow through here too and are
         * skipped. */
        for (;;) {
            vkc_reply_t hdr;
            if (vkc_wait_event(&sub) < 0 || vkc_parse(&sub, &hdr) < 0)
                break; /* disconnect */
            if (hdr.type != 5 || hdr.count < 1)
                continue;
            char kind[16] = "", channel[512] = "";
            int rderr = 0;
            for (int i = 0; i < hdr.count; i++) {
                vkc_reply_t el;
                if (vkc_parse(&sub, &el) < 0) {
                    rderr = 1;
                    break;
                }
                if (i == 0)
                    safe_strcpy(kind, el.str, sizeof(kind));
                else if (i == 2)
                    safe_strcpy(channel, el.str, sizeof(channel));
            }
            if (rderr)
                break;
            if (strcmp(kind, "pmessage") != 0)
                continue;
            const char *sep = strstr(channel, "__:");
            if (sep && !atomic_load(&g_store_lost))
                keyspace_apply(sep + 3);
        }
        keyspace_fd_set(-1);
        dns_log(LOG_WARNING, "[Reload] keyspace connection lost — reconnecting\n");
        vkc_drop(&sub);
        sleep(backoff);
        if (backoff < 30)
            backoff *= 2;
    }
    return NULL;
}

/* ==========================================================================
 * DNSSEC helpers
 * ======================================================================= */
static int ec_pub_xy(EVP_PKEY *k, uint8_t xy[64]) {
    BIGNUM *x = NULL, *y = NULL;
    if (EVP_PKEY_get_bn_param(k, "qx", &x) != 1)
        return 0;
    if (EVP_PKEY_get_bn_param(k, "qy", &y) != 1) {
        BN_free(x);
        return 0;
    }
    BN_bn2binpad(x, xy, 32);
    BN_bn2binpad(y, xy + 32, 32);
    BN_free(x);
    BN_free(y);
    return 1;
}
static int dnskey_rdata_ecdsa(EVP_PKEY *k, uint8_t *rd, int rdlen) {
    if (rdlen < 68)
        return -1;
    rd[0] = DNS_DNSKEY_FLAG_ZSK >> 8;
    rd[1] = DNS_DNSKEY_FLAG_ZSK & 0xFF;
    rd[2] = 3;
    rd[3] = DNS_ALG_ECDSAP256SHA256;
    if (!ec_pub_xy(k, rd + 4))
        return -1;
    return 68;
}
static int dnskey_rdata_ed25519(EVP_PKEY *k, uint8_t *rd, int rdlen) {
    if (rdlen < 36)
        return -1;
    rd[0] = DNS_DNSKEY_FLAG_ZSK >> 8;
    rd[1] = DNS_DNSKEY_FLAG_ZSK & 0xFF;
    rd[2] = 3;
    rd[3] = DNS_ALG_ED25519;
    size_t pub_len = 32;
    if (EVP_PKEY_get_raw_public_key(k, rd + 4, &pub_len) != 1)
        return -1;
    return 36;
}
/* KSK variants — flag 257 */
static int dnskey_rdata_ksk_ecdsa(EVP_PKEY *k, uint8_t *rd, int rdlen) {
    if (rdlen < 68)
        return -1;
    rd[0] = DNS_DNSKEY_FLAG_KSK >> 8;
    rd[1] = DNS_DNSKEY_FLAG_KSK & 0xFF;
    rd[2] = 3;
    rd[3] = DNS_ALG_ECDSAP256SHA256;
    if (!ec_pub_xy(k, rd + 4))
        return -1;
    return 68;
}
static int dnskey_rdata_ksk_ed25519(EVP_PKEY *k, uint8_t *rd, int rdlen) {
    if (rdlen < 36)
        return -1;
    rd[0] = DNS_DNSKEY_FLAG_KSK >> 8;
    rd[1] = DNS_DNSKEY_FLAG_KSK & 0xFF;
    rd[2] = 3;
    rd[3] = DNS_ALG_ED25519;
    size_t pub_len = 32;
    if (EVP_PKEY_get_raw_public_key(k, rd + 4, &pub_len) != 1)
        return -1;
    return 36;
}

/* DNSKEY rdata exactly as published: KSKs carry flags 257 (SEP), ZSKs 256.
 * The key tag MUST be computed over this encoding — the one helper both the
 * generate/load path and the rollover path use, so they cannot diverge
 * again (CSA-DNSSEC-001: KSK tags were computed over the ZSK encoding). */
static int dnskey_rdata_for(EVP_PKEY *k, int alg, int is_ksk, uint8_t *rd, int rdlen) {
    int ed = (alg == DNS_ALG_ED25519);
    if (is_ksk)
        return ed ? dnskey_rdata_ksk_ed25519(k, rd, rdlen) : dnskey_rdata_ksk_ecdsa(k, rd, rdlen);
    return ed ? dnskey_rdata_ed25519(k, rd, rdlen) : dnskey_rdata_ecdsa(k, rd, rdlen);
}

static uint16_t keytag(const uint8_t *rd, int rdlen) {
    return dnskey_keytag(rd, rdlen); /* one implementation, in libdnswire */
}

/* Build DS-format rdata (RFC 4034 §5.1.1) for a KSK: keytag(2) | alg(1) |
 * digest_type=2 (SHA-256)(1) | SHA-256(owner_wire || dnskey_rdata)(32). This is
 * the rdata of both a DS record and an RFC 7344 CDS record (identical formats),
 * so the DS and CDS answers share one implementation and cannot diverge.
 * `dkrd`/`dklen` is the KSK DNSKEY rdata. Writes 36 bytes; returns 36 or -1. */
static int ds_rdata_from_dnskey(const char *owner, const uint8_t *dkrd, int dklen, uint16_t tag,
                                int alg, uint8_t *ds_out) {
    uint8_t hin[512];
    int hp = name_to_wire(owner, hin, sizeof(hin));
    if (hp <= 0 || hp + dklen > (int) sizeof(hin))
        return -1;
    ds_out[0] = (uint8_t) (tag >> 8);
    ds_out[1] = (uint8_t) (tag & 0xFF);
    ds_out[2] = (uint8_t) alg;
    ds_out[3] = 2; /* SHA-256 */
    memcpy(hin + hp, dkrd, (size_t) dklen);
    sha256(hin, hp + dklen, ds_out + 4);
    return 4 + 32;
}

/* Emit a DS or CDS record (identical DS-format rdata) for one KSK. `rrtype` is
 * DNS_TYPE_DS or DNS_TYPE_CDS. No-op (returns off unchanged) when ksk is NULL. */
static int emit_ds_like(uint8_t *resp, int off, int resp_len, const char *qname, uint16_t rrtype,
                        EVP_PKEY *ksk, int alg, uint16_t tag, int dnssec_ok, int *answers) {
    if (!ksk)
        return off;
    uint8_t dkrd[68], dsrd[4 + 32];
    int dklen = (alg == DNS_ALG_ED25519) ? dnskey_rdata_ksk_ed25519(ksk, dkrd, sizeof(dkrd))
                                         : dnskey_rdata_ksk_ecdsa(ksk, dkrd, sizeof(dkrd));
    if (dklen <= 0 || ds_rdata_from_dnskey(qname, dkrd, dklen, tag, alg, dsrd) <= 0)
        return off;
    return emit_rr(resp, off, resp_len, qname, rrtype, 3600, dsrd, 4 + 32, dnssec_ok, answers);
}

/* The DS or CDS set of a zone, from its KSKs. In a KSK rollover that is the old one until the
 * phase RETIRE, and the new one from the start. */
static int emit_zone_ds(uint8_t *resp, int off, int resp_len, const char *zone, uint16_t rrtype,
                        const zone_keys_t *k, int dnssec_ok, int *answers) {
    if (k->ksk_roll_phase != KROLL_RETIRE) {
        off = emit_ds_like(resp, off, resp_len, zone, rrtype, k->ksk, DNS_ALG_ECDSAP256SHA256,
                           k->ksk_tag, dnssec_ok, answers);
        off = emit_ds_like(resp, off, resp_len, zone, rrtype, k->ksk_ed, DNS_ALG_ED25519,
                           k->ksk_ed_tag, dnssec_ok, answers);
    }
    if (k->ksk_roll_phase != KROLL_NONE) {
        off = emit_ds_like(resp, off, resp_len, zone, rrtype, k->ksk_next, DNS_ALG_ECDSAP256SHA256,
                           k->ksk_next_tag, dnssec_ok, answers);
        off = emit_ds_like(resp, off, resp_len, zone, rrtype, k->ksk_ed_next, DNS_ALG_ED25519,
                           k->ksk_ed_next_tag, dnssec_ok, answers);
    }
    return off;
}

/* Emit a CDNSKEY record (KSK DNSKEY rdata) for one KSK. No-op when ksk is NULL. */
static int emit_cdnskey(uint8_t *resp, int off, int resp_len, const char *qname, EVP_PKEY *ksk,
                        int alg, int dnssec_ok, int *answers) {
    if (!ksk)
        return off;
    uint8_t dkrd[68];
    int dklen = (alg == DNS_ALG_ED25519) ? dnskey_rdata_ksk_ed25519(ksk, dkrd, sizeof(dkrd))
                                         : dnskey_rdata_ksk_ecdsa(ksk, dkrd, sizeof(dkrd));
    if (dklen <= 0)
        return off;
    return emit_rr(resp, off, resp_len, qname, DNS_TYPE_CDNSKEY, 3600, dkrd, dklen, dnssec_ok,
                   answers);
}

static int label_count(const char *n) {
    if (!n || !*n)
        return 0;
    const char *start = n;
    int c = 1;
    for (; *n; n++)
        if (*n == '.')
            c++;
    if (n > start && n[-1] == '.')
        c--;
    if (start[0] == '*' && (start[1] == '.' || !start[1]))
        c--; /* RFC 4034 3.1.3: a leftmost "*" is not counted */
    return c;
}
static int ecdsa_der_to_raw(const uint8_t *der, int dl, uint8_t raw[64]) {
    const uint8_t *p = der;
    ECDSA_SIG *s = d2i_ECDSA_SIG(NULL, &p, (long) dl);
    if (!s)
        return 0;
    const BIGNUM *r, *sg;
    ECDSA_SIG_get0(s, &r, &sg);
    BN_bn2binpad(r, raw, 32);
    BN_bn2binpad(sg, raw + 32, 32);
    ECDSA_SIG_free(s);
    return 1;
}

/* Build RRSIG rdata for one RR, using given ZSK key + algorithm */
/* Sign a whole RRset (RFC 4034 §3.1.8.1): the signed data is the RRSIG
 * rdata header followed by EVERY RR of the set in canonical form and
 * canonical order (§6.3: sorted by canonical rdata, duplicates removed).
 * `rdatas`/`lens` hold the `n` rdatas exactly as emitted. A signature over a
 * single member of a multi-RR set does not validate (the DNSKEY RRset was
 * signed one key at a time — found with an independent validator while
 * fixing CSA-DNSSEC-001). Returns the RRSIG rdata length or -1. */
#define RRSET_SIGN_MAX 32 /* >= LB_MAX_ADDRS: a whole A/AAAA RRset is one signed set */
static int make_rrsig_set(const char *owner, const char *signer, uint16_t rrtype, uint32_t ttl,
                          const uint8_t *const *rdatas, const uint16_t *lens, int n, EVP_PKEY *zsk,
                          uint8_t alg, uint16_t tag, uint8_t *outbuf) {
    if (!zsk || n < 1 || n > RRSET_SIGN_MAX)
        return -1;
    uint8_t hdr[512];
    int hp = 0;
    time_t now = time(NULL);
    uint32_t t_inc = (uint32_t) (now - 300), t_exp = (uint32_t) (now + DNSSEC_SIG_VALIDITY);
    hdr[hp++] = rrtype >> 8;
    hdr[hp++] = rrtype & 0xFF;
    hdr[hp++] = alg;
    hdr[hp++] = (uint8_t) label_count(owner);
    hdr[hp++] = ttl >> 24;
    hdr[hp++] = (ttl >> 16) & 0xFF;
    hdr[hp++] = (ttl >> 8) & 0xFF;
    hdr[hp++] = ttl & 0xFF;
    hdr[hp++] = t_exp >> 24;
    hdr[hp++] = (t_exp >> 16) & 0xFF;
    hdr[hp++] = (t_exp >> 8) & 0xFF;
    hdr[hp++] = t_exp & 0xFF;
    hdr[hp++] = t_inc >> 24;
    hdr[hp++] = (t_inc >> 16) & 0xFF;
    hdr[hp++] = (t_inc >> 8) & 0xFF;
    hdr[hp++] = t_inc & 0xFF;
    hdr[hp++] = tag >> 8;
    hdr[hp++] = tag & 0xFF;
    /* Signer's Name wire (RFC 4034 §3.1.7): the zone apex owning the DNSKEY
     * that validates this signature — NOT this RRset's own owner name. They
     * only coincide when signing apex data itself (SOA, DNSKEY, CDS/CDNSKEY,
     * the apex's own NSEC/NSEC3). For every other RRset (an ordinary A/AAAA/
     * MX/TXT/... below the apex, or a DS at a delegation cut) they differ,
     * and a validator resolves the signer field to find which DNSKEY to
     * fetch — get this wrong and validation fails, since no DNSKEY is
     * published at the RRset's own name. */
    char sgn[256];
    safe_strcpy(sgn, signer, sizeof(sgn));
    strlower(sgn);
    {
        char *sp1 = NULL;
        char tmp[256];
        safe_strcpy(tmp, sgn, sizeof(tmp));
        char *lbl = strtok_r(tmp, ".", &sp1);
        while (lbl) {
            int ll = (int) strlen(lbl);
            if (hp + ll + 2 > (int) sizeof(hdr)) {
                return -1;
            }
            hdr[hp++] = (uint8_t) ll;
            memcpy(hdr + hp, lbl, ll);
            hp += ll;
            lbl = strtok_r(NULL, ".", &sp1);
        }
        hdr[hp++] = 0;
    }
    /* Canonical RR — this RRset's own owner name (may differ from signer). */
    char sn[256];
    safe_strcpy(sn, owner, sizeof(sn));
    strlower(sn);
    uint8_t own_w[256];
    int ow = 0;
    {
        char *sp2 = NULL;
        char tmp[256];
        safe_strcpy(tmp, sn, sizeof(tmp));
        char *lbl = strtok_r(tmp, ".", &sp2);
        while (lbl) {
            int ll = (int) strlen(lbl);
            own_w[ow++] = (uint8_t) ll;
            memcpy(own_w + ow, lbl, ll);
            ow += ll;
            lbl = strtok_r(NULL, ".", &sp2);
        }
        own_w[ow++] = 0;
    }
    /* Canonicalize each rdata via the shared libdnswire codec (RFC 4034 §6.2)
     * so the signer's bytes match what a validator (resolverd) reconstructs:
     * name-bearing rdata (NS/MX/SOA/SRV/CNAME/PTR/DNAME) must be lowercased and
     * decompressed identically on both sides or the signature fails to verify
     * across the daemon boundary. canon_rdata copies all other rdata verbatim.
     * Each rdata is a standalone, already-uncompressed buffer, so it is its
     * own "packet" (off 0, plen = len); the canonical length never exceeds
     * the input length. */
    uint8_t *crd[RRSET_SIGN_MAX];
    int clen[RRSET_SIGN_MAX];
    int total = 0;
    int ok = 1;
    for (int i = 0; i < n; i++) {
        crd[i] = malloc(lens[i] > 0 ? lens[i] : 1);
        clen[i] = -1;
        if (!crd[i]) {
            ok = 0;
            continue;
        }
        clen[i] = canon_rdata(rdatas[i], lens[i], 0, lens[i], rrtype, crd[i], lens[i]);
        if (clen[i] < 0)
            ok = 0;
        else
            total += ow + 10 + clen[i];
    }
    /* §6.3 canonical order: insertion sort on (rdata octets, then length). */
    int ord[RRSET_SIGN_MAX];
    for (int i = 0; i < n; i++) {
        int j = i;
        while (ok && j > 0) {
            int a = ord[j - 1];
            int ml = clen[a] < clen[i] ? clen[a] : clen[i];
            int c = memcmp(crd[a], crd[i], (size_t) ml);
            if (c < 0 || (c == 0 && clen[a] <= clen[i]))
                break;
            ord[j] = a;
            j--;
        }
        ord[j] = i;
    }
    uint8_t *rr = ok ? malloc((size_t) (total > 0 ? total : 1)) : NULL;
    int rp = 0;
    if (rr) {
        for (int k = 0; k < n; k++) {
            int i = ord[k];
            if (k > 0) {
                int pi = ord[k - 1];
                if (clen[pi] == clen[i] && memcmp(crd[pi], crd[i], (size_t) clen[i]) == 0)
                    continue; /* duplicate RR: counted once (§6.3) */
            }
            memcpy(rr + rp, own_w, ow);
            rp += ow;
            rr[rp++] = rrtype >> 8;
            rr[rp++] = rrtype & 0xFF;
            rr[rp++] = 0;
            rr[rp++] = DNS_CLASS_IN;
            rr[rp++] = ttl >> 24;
            rr[rp++] = (ttl >> 16) & 0xFF;
            rr[rp++] = (ttl >> 8) & 0xFF;
            rr[rp++] = ttl & 0xFF;
            rr[rp++] = (uint8_t) (clen[i] >> 8);
            rr[rp++] = (uint8_t) (clen[i] & 0xFF);
            memcpy(rr + rp, crd[i], (size_t) clen[i]);
            rp += clen[i];
        }
    }
    for (int i = 0; i < n; i++)
        free(crd[i]);
    if (!rr)
        return -1;
    /* Sign. All OpenSSL return values are checked — fail closed on any error
     * rather than emit a bogus signature. */
    EVP_MD_CTX *mc = EVP_MD_CTX_new();
    if (!mc) {
        free(rr);
        return -1;
    }
    size_t sl = 0;
    uint8_t *der = NULL;
    if (alg == DNS_ALG_ED25519) {
        /* Ed25519 (RFC 8080) is a one-shot algorithm: it does NOT support the
         * streaming EVP_DigestSignUpdate/Final API — that misuse returns an
         * error on some OpenSSL builds and crashes inside libcrypto on others.
         * Assemble the full signed message and use the one-shot EVP_DigestSign. */
        int msglen = hp + rp;
        uint8_t *msg = malloc((size_t) msglen);
        if (!msg) {
            EVP_MD_CTX_free(mc);
            free(rr);
            return -1;
        }
        memcpy(msg, hdr, (size_t) hp);
        memcpy(msg + hp, rr, (size_t) rp);
        free(rr);
        if (EVP_DigestSignInit(mc, NULL, NULL, NULL, zsk) != 1 ||
            EVP_DigestSign(mc, NULL, &sl, msg, (size_t) msglen) != 1 || sl == 0 ||
            (der = malloc(sl)) == NULL || EVP_DigestSign(mc, der, &sl, msg, (size_t) msglen) != 1) {
            EVP_MD_CTX_free(mc);
            free(msg);
            free(der);
            return -1;
        }
        free(msg);
    } else {
        /* ECDSA-P256 (alg 13): SHA-256 digest, streaming API is fine. */
        if (EVP_DigestSignInit(mc, NULL, EVP_sha256(), NULL, zsk) != 1 ||
            EVP_DigestSignUpdate(mc, hdr, (size_t) hp) != 1 ||
            EVP_DigestSignUpdate(mc, rr, (size_t) rp) != 1) {
            EVP_MD_CTX_free(mc);
            free(rr);
            return -1;
        }
        free(rr);
        if (EVP_DigestSignFinal(mc, NULL, &sl) != 1 || sl == 0 || (der = malloc(sl)) == NULL ||
            EVP_DigestSignFinal(mc, der, &sl) != 1) {
            EVP_MD_CTX_free(mc);
            free(der);
            return -1;
        }
    }
    EVP_MD_CTX_free(mc);
    memcpy(outbuf, hdr, hp);
    if (alg == DNS_ALG_ED25519) {
        memcpy(outbuf + hp, der, sl);
        free(der);
        return hp + (int) sl;
    }
    uint8_t raw[64];
    if (!ecdsa_der_to_raw(der, sl, raw)) {
        free(der);
        return -1;
    }
    free(der);
    memcpy(outbuf + hp, raw, 64);
    return hp + 64;
}

/* ==========================================================================
 * DNSSEC keys: load, publish, share
 *
 * A key in Valkey is replaced only when Valkey says it does not exist. A read
 * that fails, or a value that is not the expected key, is an error: writing a
 * new KSK over it would cut the zone off from the parent's DS (CSA-KEY-001).
 * ======================================================================= */
enum {
    KEY_OK = 1,
    KEY_ABSENT = 0,   /* Valkey says there is none (and none may be created) */
    KEY_UNKNOWN = -1, /* Valkey unreachable or refuses the read: retry */
    KEY_BAD = -2,     /* a value is there but is not the expected key */
};

static zone_keys_t *zone_keys_get(zone_entry_t *z) {
    if (!z)
        return &g_no_keys;
    pthread_mutex_lock(&g_zsk_mutex);
    zone_keys_t *k = z->keys;
    if (k)
        k->refs++;
    pthread_mutex_unlock(&g_zsk_mutex);
    return k ? k : &g_no_keys;
}
/* A set that nobody else has seen, or whose last reference is gone. */
static void zone_keys_free(zone_keys_t *k) {
    EVP_PKEY_free(k->zsk); /* NULL is fine */
    EVP_PKEY_free(k->zsk_ed);
    EVP_PKEY_free(k->ksk);
    EVP_PKEY_free(k->ksk_ed);
    EVP_PKEY_free(k->zsk_next);
    EVP_PKEY_free(k->zsk_ed_next);
    EVP_PKEY_free(k->ksk_next);
    EVP_PKEY_free(k->ksk_ed_next);
    EVP_PKEY_free(k->ksk_rev);
    EVP_PKEY_free(k->ksk_ed_rev);
    free(k);
}

static void zone_keys_put(zone_keys_t *k) {
    if (!k || k == &g_no_keys)
        return;
    pthread_mutex_lock(&g_zsk_mutex);
    int left = --k->refs;
    pthread_mutex_unlock(&g_zsk_mutex);
#ifdef __clang_analyzer__
    /* The analyzer cannot see that the zone holds a reference of its own, so it
     * takes any put for the last one and reports the next zone_keys_get() as a
     * use after free. Real builds are unaffected; the counting is covered by
     * make check-dnssec-reload-race. */
    if (left <= 0)
        left = 1;
#endif
    if (left <= 0)
        zone_keys_free(k);
}

/* Generate a fresh private key (alg 13 or 15) as PEM.  Returns 0 on success. */
static int dnssec_generate_pem(int alg, char *pem_out, int sz) {
    EVP_PKEY_CTX *kctx;
    if (alg == DNS_ALG_ED25519) {
        kctx = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, NULL);
        if (!kctx || EVP_PKEY_keygen_init(kctx) <= 0) {
            if (kctx)
                EVP_PKEY_CTX_free(kctx);
            return -1;
        }
    } else {
        kctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
        if (!kctx || EVP_PKEY_keygen_init(kctx) <= 0 ||
            EVP_PKEY_CTX_set_ec_paramgen_curve_nid(kctx, NID_X9_62_prime256v1) <= 0) {
            if (kctx)
                EVP_PKEY_CTX_free(kctx);
            return -1;
        }
    }
    EVP_PKEY *k = NULL;
    if (EVP_PKEY_keygen(kctx, &k) <= 0 || !k) {
        EVP_PKEY_CTX_free(kctx);
        return -1;
    }
    EVP_PKEY_CTX_free(kctx);
    BIO *b = BIO_new(BIO_s_mem());
    if (!b || PEM_write_bio_PrivateKey(b, k, NULL, NULL, 0, NULL, NULL) != 1) {
        if (b)
            BIO_free(b);
        EVP_PKEY_free(k);
        return -1;
    }
    char *pp;
    long pl = BIO_get_mem_data(b, &pp);
    int n = (int) (pl < sz - 1 ? pl : sz - 1);
    memcpy(pem_out, pp, n);
    pem_out[n] = 0;
    OPENSSL_cleanse(pp, (size_t) pl);
    BIO_free(b);
    EVP_PKEY_free(k);
    return 0;
}

/* Parse a private key of the given algorithm and compute its key tag. The tag is
 * taken over the rdata as published: KSK rdata carries the SEP flag (257), ZSK
 * carries 256. NULL if it is anything else. */
static EVP_PKEY *dnssec_parse_pem(const char *pem, int alg, int is_ksk, uint16_t *tag) {
    BIO *b = BIO_new_mem_buf(pem, -1);
    /* "" as passphrase: an encrypted PEM fails instead of asking the terminal */
    static char nopass[1] = "";
    EVP_PKEY *k = b ? PEM_read_bio_PrivateKey(b, NULL, NULL, nopass) : NULL;
    BIO_free(b);
    ERR_clear_error();
    if (!k)
        return NULL;
    int ok = EVP_PKEY_base_id(k) == (alg == DNS_ALG_ED25519 ? EVP_PKEY_ED25519 : EVP_PKEY_EC);
    if (ok && alg != DNS_ALG_ED25519) {
        char grp[64] = "";
        ok = EVP_PKEY_get_group_name(k, grp, sizeof(grp), NULL) == 1 &&
             OBJ_txt2nid(grp) == NID_X9_62_prime256v1;
    }
    uint8_t rd[68];
    int rl = ok ? dnskey_rdata_for(k, alg, is_ksk, rd, sizeof(rd)) : 0;
    if (rl <= 0) {
        EVP_PKEY_free(k);
        return NULL;
    }
    *tag = keytag(rd, rl);
    return k;
}

/* Load one key that must not be created here. KEY_*; *out is set on KEY_OK. */
static int dnssec_load_existing(const char *vk_key, EVP_PKEY **out, uint16_t *tag, int alg,
                                int is_ksk) {
    char pem[MAX_PEM] = "";
    int got = vk_read_secret(vk_key, pem, sizeof(pem), NULL);
    if (got == SEC_READ_ABSENT)
        return KEY_ABSENT;
    if (got == SEC_READ_BAD)
        return KEY_BAD; /* sealed and cannot be opened: logged by sec_vk_get */
    if (got < 0) {
        dns_log(LOG_ERR, "[DNSSEC] cannot read %s from Valkey\n", vk_key);
        return KEY_UNKNOWN;
    }
    *out = dnssec_parse_pem(pem, alg, is_ksk, tag);
    OPENSSL_cleanse(pem, sizeof(pem));
    if (!*out) {
        dns_log(LOG_ERR,
                "[DNSSEC] %s is not a usable %s private key — left as it is. Restore it from a "
                "backup, or delete it to have a new one made (a new KSK needs a new DS at the "
                "parent)\n",
                vk_key, alg == DNS_ALG_ED25519 ? "Ed25519" : "P-256");
        return KEY_BAD;
    }
    return KEY_OK;
}

/* Load the public key of a KSK in an HSM. Only sealed: whoever could write another one here
 * would have it published and signed. */
static int dnssec_load_public(const char *vk_key, EVP_PKEY **out, uint16_t *tag, int alg) {
    char pem[2048] = "";
    int sealed = 0, got = vk_read_secret(vk_key, pem, sizeof(pem), &sealed);
    if (got == SEC_READ_ABSENT) {
        dns_log(LOG_ERR, "[DNSSEC] %s is missing: the KSK is in an HSM, so none is made here\n",
                vk_key);
        return KEY_UNKNOWN;
    }
    if (got == SEC_READ_UNKNOWN)
        return KEY_UNKNOWN;
    BIO *b = got == SEC_READ_OK && sealed ? BIO_new_mem_buf(pem, -1) : NULL;
    EVP_PKEY *k = b ? PEM_read_bio_PUBKEY(b, NULL, NULL, NULL) : NULL;
    BIO_free(b);
    ERR_clear_error();
    uint8_t rd[68];
    int ed = alg == DNS_ALG_ED25519;
    int ok = k && EVP_PKEY_base_id(k) == (ed ? EVP_PKEY_ED25519 : EVP_PKEY_EC) &&
             (ed || EVP_PKEY_bits(k) == 256);
    int rl = ok ? dnskey_rdata_for(k, alg, 1, rd, sizeof(rd)) : 0;
    if (rl <= 0) {
        EVP_PKEY_free(k);
        dns_log(LOG_ERR, "[DNSSEC] %s is not a sealed %s public key (class ksksign)\n", vk_key,
                ed ? "Ed25519" : "P-256");
        return KEY_BAD;
    }
    *tag = keytag(rd, rl);
    *out = k;
    return KEY_OK;
}

/* Bring a secret into the form it is stored in under vk_key, in place: sealed for that
 * name on schema 2.x, or when it was read sealed. 1, or a SEC_READ_* failure: then do
 * not store it. Not inside a transaction: this reads Valkey. */
static int secret_to_store(const char *vk_key, char *val, size_t valsz, int was_sealed) {
    sec_vk_t v = {&vk, &g_vk_mutex, g_valkey_host, g_valkey_port, g_valkey_pass, dns_log};
    char *box = malloc(valsz);
    if (!box)
        return SEC_READ_UNKNOWN;
    int rc = sec_vk_prepare(&v, vk_key, val, was_sealed, box, valsz);
    OPENSSL_cleanse(val, strlen(val));
    if (rc == SEC_READ_OK) {
        safe_strcpy(val, box, valsz);
        OPENSSL_cleanse(box, strlen(box));
    }
    free(box);
    return rc;
}

/* Load one of a zone's current keys; make one only if Valkey says there is none
 * and the zone has none in use.
 * An absent per-zone key first adopts legacy_key (pre-multi-zone layout). */
static int dnssec_init_key(const char *vk_key, const char *legacy_key, EVP_PKEY **out,
                           uint16_t *tag, int alg, int is_ksk, int in_use, const char *label) {
    static atomic_int unconfirmed = 0; /* a new key that no replica may have */
    if (atomic_load(&unconfirmed)) {
        if (!vk_confirm_all())
            return KEY_UNKNOWN;
        atomic_store(&unconfirmed, 0);
    }
    int rc = dnssec_load_existing(vk_key, out, tag, alg, is_ksk);
    if (rc != KEY_ABSENT)
        return rc;
    char pem[MAX_PEM] = "";
    int legacy = 0, sealed = 0;
    if (legacy_key) {
        rc = dnssec_load_existing(legacy_key, out, tag, alg, is_ksk);
        if (rc < 0)
            return rc;
        legacy = rc == KEY_OK;
        EVP_PKEY_free(*out);
        *out = NULL;
        if (legacy && vk_read_secret(legacy_key, pem, sizeof(pem), &sealed) != 1)
            return KEY_UNKNOWN;
    }
    /* A secondary must LOAD keys (replicated from the master out of band) but
     * never GENERATE them: a freshly minted key would publish a DNSKEY/DS that
     * diverges from the parent's DS, breaking validation for clients hitting
     * this replica. Serve unsigned instead, loudly. Hidden-master plan Gap 8. */
    if (!legacy && g_zone_secondary) {
        dns_log(LOG_WARNING,
                "[DNSSEC] %s ABSENT on a secondary — NOT generating (would fork the trust "
                "anchor). Replicate the master's dnssec:* keys before start; serving unsigned.\n",
                label);
        return KEY_ABSENT;
    }
    if (!legacy) {
        if (!store_ok()) /* absent with everything else */
            return KEY_UNKNOWN;
        if (in_use) { /* another KSK would match no DS: the one in memory stays */
            dns_log(LOG_ERR,
                    "[DNSSEC] %s was deleted from Valkey. It is still in use, but only in memory: "
                    "put %s back before a restart (RUNBOOK.md)\n",
                    label, vk_key);
            return KEY_UNKNOWN;
        }
        dns_log(LOG_INFO, "[DNSSEC] Generating %s...\n", label);
        if (dnssec_generate_pem(alg, pem, sizeof(pem)) != 0) {
            dns_log(LOG_ERR, "[DNSSEC] %s: key generation failed\n", label);
            return KEY_UNKNOWN;
        }
    }
    rc = secret_to_store(vk_key, pem, sizeof(pem), sealed);
    if (rc != SEC_READ_OK)
        return rc == SEC_READ_BAD ? KEY_BAD : KEY_UNKNOWN;
    /* NX: another dnsd on the same Valkey may have just done the same */
    int set = vk_setnx(vk_key, pem);
    OPENSSL_cleanse(pem, sizeof(pem));
    if (set < 0) {
        dns_log(LOG_ERR, "[DNSSEC] %s: cannot store %s — not using the new key\n", label, vk_key);
        return KEY_UNKNOWN;
    }
    if (set == 1)
        dns_log(LOG_INFO, "[DNSSEC] %s %s\n", label,
                legacy ? "adopted from the legacy key" : "generated and stored");
    if (set == 1)
        backup_wanted();
    if (!vk_confirm_all()) {
        atomic_store(&unconfirmed, 1);
        dns_log(LOG_ERR, "[DNSSEC] %s: no replica of Valkey has confirmed it — not used yet\n",
                label);
        return KEY_UNKNOWN;
    }
    /* use what is stored, whoever stored it */
    rc = dnssec_load_existing(vk_key, out, tag, alg, is_ksk);
    return rc == KEY_ABSENT ? KEY_UNKNOWN : rc;
}

/* Read dnssec:<zone>:<suffix>, an epoch; written as "now" when absent. */
static int zone_created_load(const zone_entry_t *z, const char *suffix, time_t *out) {
    char k[360], v[64] = "";
    snprintf(k, sizeof(k), "dnssec:%.255s:%s", z->name, suffix);
    int got = vk_get3(k, v, sizeof(v));
    if (got < 0)
        return KEY_UNKNOWN;
    if (got == 1 && v[0]) {
        *out = (time_t) atoll(v);
        return KEY_OK;
    }
    *out = time(NULL);
    snprintf(v, sizeof(v), "%lld", (long long) *out);
    vk_set(k, v, 0);
    return KEY_OK;
}

/* Load one rollover: the phase marker dnssec:<zone>:<t>sk_rollover
 * ("<phase>|<epoch>", absent = none) and, while one runs, the incoming keys
 * <t>sk_next and <t>sk_ed25519_next. */
static int ksk_from_hsm(const char *zone, const char *which) {
    char k[360], v[16] = "";
    snprintf(k, sizeof(k), "dnssec:%.255s:%s", zone, which);
    int got = vk_get3(k, v, sizeof(v));
    if (got < 0)
        return KEY_UNKNOWN;
    if (got == 1 && v[0] && strcmp(v, "hsm") != 0) {
        dns_log(LOG_ERR, "[DNSSEC] %s has an unknown value\n", k);
        return KEY_BAD;
    }
    return got == 1 && v[0];
}

/* *prep: the phase is one in which the incoming keys are not published yet (KPREP_*); *phase
 * stays "none" then. *hsm: the incoming KSK is in an HSM. */
static int zone_roll_load(const zone_entry_t *z, int is_ksk, int *phase, int *prep, int *hsm,
                          time_t *since, EVP_PKEY **n1, uint16_t *t1, EVP_PKEY **n2, uint16_t *t2) {
    const char *t = is_ksk ? "ksk" : "zsk";
    char k[360], v[64] = "";
    snprintf(k, sizeof(k), "dnssec:%.255s:%s_rollover", z->name, t);
    int got = vk_get3(k, v, sizeof(v));
    if (got < 0)
        return KEY_UNKNOWN;
    char ph[16] = "";
    long long si = 0;
    if (got == 1)
        sscanf(v, "%15[^|]|%lld", ph, &si);
    if (strcmp(ph, is_ksk ? "double" : "publish") == 0)
        *phase = is_ksk ? KROLL_DOUBLE : ROLL_PUBLISH;
    else if (strcmp(ph, is_ksk ? "retire" : "commit") == 0)
        *phase = is_ksk ? KROLL_RETIRE : ROLL_COMMIT;
    else if (strcmp(ph, "prepare") == 0)
        *prep = KPREP_SIGN;
    else if (is_ksk && strcmp(ph, "replace") == 0)
        *prep = KPREP_REPLACE;
    else
        return KEY_OK;
    *since = (time_t) si;
    if (is_ksk && (*hsm = ksk_from_hsm(z->name, "ksk_next_source")) < 0)
        return *hsm;
    int r1, r2;
    if (*hsm) {
        snprintf(k, sizeof(k), "dnssec:%.255s:ksk_next_pub", z->name);
        r1 = dnssec_load_public(k, n1, t1, DNS_ALG_ECDSAP256SHA256);
        snprintf(k, sizeof(k), "dnssec:%.255s:ksk_ed25519_next_pub", z->name);
        r2 = dnssec_load_public(k, n2, t2, DNS_ALG_ED25519);
    } else {
        snprintf(k, sizeof(k), "dnssec:%.255s:%s_next", z->name, t);
        r1 = dnssec_load_existing(k, n1, t1, DNS_ALG_ECDSAP256SHA256, is_ksk);
        snprintf(k, sizeof(k), "dnssec:%.255s:%s_ed25519_next", z->name, t);
        r2 = dnssec_load_existing(k, n2, t2, DNS_ALG_ED25519, is_ksk);
    }
    if (r1 < 0 || r2 < 0)
        return r1 < 0 ? r1 : r2;
    if (r1 == KEY_ABSENT || r2 == KEY_ABSENT) {
        dns_log(LOG_WARNING, "[Rollover] %s: incoming %s missing — aborting rollover\n", z->name,
                is_ksk ? "KSK" : "keys");
        EVP_PKEY_free(*n1);
        EVP_PKEY_free(*n2);
        *n1 = *n2 = NULL;
        *t1 = *t2 = 0;
        *phase = *prep = *hsm = 0; /* ROLL_NONE == KROLL_NONE */
        *since = 0;
    }
    return KEY_OK;
}

/* ── Sets that a KSK in an HSM signs ──────────────────────────────────────────
 * What the zone publishes in rollover state (rp, kp), and which HSM keys sign it. Besides
 * the phases, ROLL_DONE is the state after the last one: only the new keys. The query path
 * publishes the same (own_keyset, cds_old / cds_new). */
#define ROLL_DONE 9

static void zone_sets(const zone_keys_t *k, int rp, int kp, ksig_set_t s[KSET_N]) {
    const struct {
        EVP_PKEY *key;
        int alg, is_ksk, hsm;
        int on;  /* in DNSKEY; a KSK there also signs all three */
        int cds; /* in CDS and CDNSKEY */
    } all[] = {
        {k->zsk, DNS_ALG_ECDSAP256SHA256, 0, 0, rp != ROLL_DONE, 0},
        {k->zsk_ed, DNS_ALG_ED25519, 0, 0, rp != ROLL_DONE, 0},
        {k->zsk_next, DNS_ALG_ECDSAP256SHA256, 0, 0, rp != ROLL_NONE, 0},
        {k->zsk_ed_next, DNS_ALG_ED25519, 0, 0, rp != ROLL_NONE, 0},
        {k->ksk, DNS_ALG_ECDSAP256SHA256, 1, k->ksk_hsm, kp != ROLL_DONE,
         kp == KROLL_NONE || kp == KROLL_DOUBLE},
        {k->ksk_ed, DNS_ALG_ED25519, 1, k->ksk_hsm, kp != ROLL_DONE,
         kp == KROLL_NONE || kp == KROLL_DOUBLE},
        {k->ksk_next, DNS_ALG_ECDSAP256SHA256, 1, k->ksk_next_hsm, kp != KROLL_NONE,
         kp != KROLL_NONE},
        {k->ksk_ed_next, DNS_ALG_ED25519, 1, k->ksk_next_hsm, kp != KROLL_NONE, kp != KROLL_NONE},
    };
    memset(s, 0, KSET_N * sizeof(*s));
    s[KSET_DNSKEY].type = DNS_TYPE_DNSKEY;
    s[KSET_CDS].type = DNS_TYPE_CDS;
    s[KSET_CDNSKEY].type = DNS_TYPE_CDNSKEY;
    for (size_t i = 0; i < sizeof(all) / sizeof(all[0]); i++) {
        uint8_t rd[68];
        int n = all[i].key ? dnskey_rdata_for(all[i].key, all[i].alg, all[i].is_ksk, rd, sizeof(rd))
                           : -1;
        if (n <= 0)
            continue;
        if (all[i].on)
            ksig_add(&s[KSET_DNSKEY], rd, n);
        for (int j = 0; all[i].on && all[i].hsm && j < KSET_N; j++)
            ksig_add_by(&s[j], (uint8_t) all[i].alg, keytag(rd, n));
        if (all[i].cds)
            ksig_add(&s[KSET_CDNSKEY], rd, n);
    }
}

/* The CDS set follows from CDNSKEY. */
static int zone_sets_named(const char *zone, const zone_keys_t *k, int rp, int kp,
                           ksig_set_t s[KSET_N]) {
    zone_sets(k, rp, kp, s);
    for (int i = 0; i < s[KSET_CDNSKEY].n; i++) {
        uint8_t ds[36];
        if (ksig_cds(zone, s[KSET_CDNSKEY].rd[i], s[KSET_CDNSKEY].len[i], ds) != 0 ||
            ksig_add(&s[KSET_CDS], ds, sizeof(ds)) != 0)
            return -1;
    }
    return 0;
}

/* The DNSKEY rdata of the HSM key alg/tag among this zone's. Length, or 0. */
static int hsm_key(const zone_keys_t *k, uint8_t alg, uint16_t tag, int which, uint8_t rd[68]) {
    EVP_PKEY *key[2] = {k->ksk_hsm ? (alg == DNS_ALG_ED25519 ? k->ksk_ed : k->ksk) : NULL,
                        k->ksk_next_hsm ? (alg == DNS_ALG_ED25519 ? k->ksk_ed_next : k->ksk_next)
                                        : NULL};
    int n = key[which] ? dnskey_rdata_for(key[which], alg, 1, rd, 68) : 0;
    return n > 0 && keytag(rd, n) == tag ? n : 0;
}

/* Look up the stored signatures over everything that is published in state (rp, kp), and
 * check them. 1 all there (in out, if given), 0 not, -1 Valkey does not say. *expiry: the
 * earliest. */
static int hsm_sigs(const char *zone, const zone_keys_t *k, int rp, int kp, hsig_t *out,
                    uint32_t *expiry) {
    ksig_set_t s[KSET_N];
    *expiry = 0;
    if (!k->ksk_hsm && !k->ksk_next_hsm)
        return 1;
    if (zone_sets_named(zone, k, rp, kp, s) != 0)
        return -1;
    for (int i = 0; i < KSET_N; i++) {
        char key[400], hash[65], v[KSIG_STORED_MAX] = "";
        if (!s[i].nby)
            continue;
        if (ksig_hash(zone, &s[i], hash) != 0)
            return -1;
        snprintf(key, sizeof(key), "dnssec:%.255s:sig:%s", zone, hash);
        int got = vk_get3(key, v, sizeof(v));
        if (got < 0)
            return -1;
        for (int b = 0; b < s[i].nby; b++) {
            const char *p = v;
            uint8_t sig[KSIG_RRSIG_MAX], rd[68];
            int n, ok = 0;
            while (!ok && (n = ksig_stored_next(&p, sig)) > 0) {
                if (sig[2] != s[i].by[b].alg || get16(sig, 16) != s[i].by[b].tag)
                    continue;
                for (int w = 0; w < 2 && !ok; w++) {
                    int kl = hsm_key(k, s[i].by[b].alg, s[i].by[b].tag, w, rd);
                    ok = kl > 0 && ksig_verify(zone, &s[i], rd, kl, sig, n);
                }
            }
            if (!ok)
                return 0;
            if (!*expiry || (int32_t) (ksig_expiry(sig) - *expiry) < 0)
                *expiry = ksig_expiry(sig);
            if (out) {
                hsig_t *o = &out[i];
                memcpy(o->rd[o->n], sig, (size_t) n);
                o->len[o->n++] = (uint16_t) n;
            }
        }
    }
    return 1;
}

static void hsm_ask(const char *zone, const zone_keys_t *k);

/* Is the revoked KSK set published? Not beside a KSK in an HSM: that has signed the DNSKEY set
 * without it. */
static int revoked_on(const zone_keys_t *k) {
    return (k->ksk_rev || k->ksk_ed_rev) && !k->ksk_hsm && !k->ksk_next_hsm;
}

static const char *const k_revoked_name[2] = {"ksk_revoked", "ksk_ed25519_revoked"};

/* Load the revoked KSK set, if there is one. One that cannot be used is left out: no name
 * depends on it. */
static int zone_revoked_load(const zone_entry_t *z, zone_keys_t *k) {
    char key[360], v[64] = "";
    snprintf(key, sizeof(key), "dnssec:%.255s:ksk_revoke", z->name);
    int got = vk_get3(key, v, sizeof(v));
    if (got < 0)
        return KEY_UNKNOWN;
    if (got == 0 || !v[0])
        return KEY_OK;
    k->ksk_rev_since = (time_t) atoll(v);
    for (int i = 0; i < 2; i++) {
        snprintf(key, sizeof(key), "dnssec:%.255s:%s", z->name, k_revoked_name[i]);
        if (dnssec_load_existing(key, i ? &k->ksk_ed_rev : &k->ksk_rev,
                                 i ? &k->ksk_ed_rev_tag : &k->ksk_rev_tag,
                                 i ? DNS_ALG_ED25519 : DNS_ALG_ECDSAP256SHA256, 1) == KEY_UNKNOWN)
            return KEY_UNKNOWN;
    }
    return KEY_OK;
}

/* Read a zone's complete key state from Valkey into k. The primary zone
 * (== g_zone_name) falls back to the legacy un-prefixed dnssec:* keys so an
 * existing single-zone deployment keeps its established DS/keytags. */
static int zone_keys_load(const zone_entry_t *z, zone_keys_t *k, int in_use) {
    int primary = (strcasecmp(z->name, g_zone_name) == 0);
    struct {
        const char *suffix, *what;
        EVP_PKEY **key;
        uint16_t *tag;
        int alg, is_ksk;
    } want[4] = {
        {"zsk", "ZSK-P256", &k->zsk, &k->zsk_tag, DNS_ALG_ECDSAP256SHA256, 0},
        {"zsk_ed25519", "ZSK-Ed25519", &k->zsk_ed, &k->zsk_ed_tag, DNS_ALG_ED25519, 0},
        {"ksk", "KSK-P256", &k->ksk, &k->ksk_tag, DNS_ALG_ECDSAP256SHA256, 1},
        {"ksk_ed25519", "KSK-Ed25519", &k->ksk_ed, &k->ksk_ed_tag, DNS_ALG_ED25519, 1},
    };
    int bad = KEY_OK, hsm = ksk_from_hsm(z->name, "ksk_source");
    if (hsm < 0)
        return hsm;
    k->ksk_hsm = hsm;
    for (int i = 0; i < 4; i++) { /* all four, so the log names every bad key */
        char key[360], legacy[64], label[300];
        snprintf(key, sizeof(key), "dnssec:%.255s:%s", z->name, want[i].suffix);
        snprintf(legacy, sizeof(legacy), "dnssec:%s", want[i].suffix);
        snprintf(label, sizeof(label), "%.255s %s", z->name, want[i].what);
        int rc;
        char pub[366], v[2048];
        snprintf(pub, sizeof(pub), "%s_pub", key);
        if (want[i].is_ksk && hsm) {
            rc = dnssec_load_public(pub, want[i].key, want[i].tag, want[i].alg);
        } else if (want[i].is_ksk && (rc = vk_get3(pub, v, sizeof(v))) != 0) {
            /* ksk_source is gone, but not the keys: do not make a KSK that no DS knows */
            if (rc > 0)
                dns_log(LOG_ERR, "[DNSSEC] %s is there, but dnssec:%s:ksk_source is not \"hsm\"\n",
                        pub, z->name);
            rc = rc < 0 ? KEY_UNKNOWN : KEY_BAD;
        } else {
            rc = dnssec_init_key(key, primary ? legacy : NULL, want[i].key, want[i].tag,
                                 want[i].alg, want[i].is_ksk, in_use, label);
        }
        if (rc < 0)
            bad = rc;
    }
    if (bad < 0)
        return bad;
    int rc, none = 0;
    if ((rc = zone_created_load(z, "zsk_created", &k->zsk_created)) < 0 ||
        (rc =
             zone_roll_load(z, 0, &k->roll_phase, &k->zsk_prep, &none, &k->roll_since, &k->zsk_next,
                            &k->zsk_next_tag, &k->zsk_ed_next, &k->zsk_ed_next_tag)) < 0 ||
        (rc = zone_created_load(z, "ksk_created", &k->ksk_created)) < 0 ||
        (rc = zone_roll_load(z, 1, &k->ksk_roll_phase, &k->ksk_prep, &k->ksk_next_hsm,
                             &k->ksk_roll_since, &k->ksk_next, &k->ksk_next_tag, &k->ksk_ed_next,
                             &k->ksk_ed_next_tag)) < 0 ||
        (rc = zone_revoked_load(z, k)) < 0)
        return rc;
    if ((rc = hsm_sigs(z->name, k, k->roll_phase, k->ksk_roll_phase, k->hsig, &k->hsig_expiry)) ==
        1)
        return KEY_OK;
    if (rc == 0 && !g_zone_secondary)
        hsm_ask(z->name, k); /* rollover_tick does not come to this zone */
    if (rc == 0)
        dns_log(LOG_ERR,
                "[DNSSEC] %s: there is no signature by the KSK in the HSM over what these keys "
                "make up: not used (RUNBOOK.md)\n",
                z->name);
    return KEY_UNKNOWN;
}

static int same_key(const EVP_PKEY *a, const EVP_PKEY *b) {
    return a == b || (a && b && EVP_PKEY_eq(a, b) == 1);
}
static int zone_keys_same(const zone_keys_t *a, const zone_keys_t *b) {
    return a->bad == b->bad && same_key(a->zsk, b->zsk) && same_key(a->zsk_ed, b->zsk_ed) &&
           same_key(a->ksk, b->ksk) && same_key(a->ksk_ed, b->ksk_ed) &&
           same_key(a->zsk_next, b->zsk_next) && same_key(a->zsk_ed_next, b->zsk_ed_next) &&
           same_key(a->ksk_next, b->ksk_next) && same_key(a->ksk_ed_next, b->ksk_ed_next) &&
           a->roll_phase == b->roll_phase && a->roll_since == b->roll_since &&
           a->ksk_roll_phase == b->ksk_roll_phase && a->ksk_roll_since == b->ksk_roll_since &&
           a->zsk_created == b->zsk_created && a->ksk_created == b->ksk_created &&
           same_key(a->ksk_rev, b->ksk_rev) && same_key(a->ksk_ed_rev, b->ksk_ed_rev) &&
           a->ksk_rev_since == b->ksk_rev_since && a->ksk_hsm == b->ksk_hsm &&
           a->ksk_next_hsm == b->ksk_next_hsm && a->zsk_prep == b->zsk_prep &&
           a->ksk_prep == b->ksk_prep && memcmp(a->hsig, b->hsig, sizeof(a->hsig)) == 0;
}

/* Load a zone's keys (boot, a new zone, a dnssec:<zone>:* event, a rollover step)
 * and publish them in one step. If they cannot be read, the set in memory stays in
 * use; a zone that has none yet answers SERVFAIL until a later call succeeds. */
static int zone_dnssec_reload(zone_entry_t *z) {
    if (z->is_view)
        return KEY_OK; /* its records are signed with the keys of its zone */
    /* one load at a time: the keyspace and rollover threads both come here, and an
     * older read must not be published over a newer one */
    static pthread_mutex_t load_mutex = PTHREAD_MUTEX_INITIALIZER;
    zone_keys_t *nk = calloc(1, sizeof(*nk));
    if (!nk)
        return KEY_UNKNOWN;
    nk->refs = 1;
    pthread_mutex_lock(&load_mutex);
    zone_keys_t *cur = zone_keys_get(z);
    int loaded = cur != &g_no_keys && !cur->bad;
    int rc = zone_keys_load(z, nk, loaded && cur->ksk);
    if (rc < 0 && loaded) {
        dns_log(LOG_ERR, "[DNSSEC] %s: keys not reloaded — still using the ones in memory\n",
                z->name);
        zone_keys_free(nk);
        nk = NULL;
    } else {
        if (rc < 0) {
            zone_keys_free(nk);
            nk = calloc(1, sizeof(*nk));
            if (nk) {
                nk->refs = 1;
                nk->bad = 1;
            }
            dns_log(LOG_ERR, "[DNSSEC] %s: keys cannot be read — answering SERVFAIL\n", z->name);
        }
        if (nk && !(cur != &g_no_keys && zone_keys_same(cur, nk))) {
            if (cur->bad && !nk->bad)
                dns_log(LOG_NOTICE, "[DNSSEC] %s: keys readable again\n", z->name);
            if (!nk->bad)
                dns_log(LOG_INFO, "[DNSSEC] %s key tags: ZSK %u/%u KSK %u/%u (P-256/Ed25519)\n",
                        z->name, nk->zsk_tag, nk->zsk_ed_tag, nk->ksk_tag, nk->ksk_ed_tag);
            pthread_mutex_lock(&g_zsk_mutex);
            zone_keys_t *old = z->keys;
            z->keys = nk;
            pthread_mutex_unlock(&g_zsk_mutex);
            nk = old; /* the zone's own reference */
        }
    }
    pthread_mutex_lock(&g_zsk_mutex);
    z->keys_stale = rc < 0;
    pthread_mutex_unlock(&g_zsk_mutex);
    pthread_mutex_unlock(&load_mutex);
    zone_keys_put(cur);
    zone_keys_put(nk);
    return rc;
}

/* First load, or another try after one that failed. */
static int zone_dnssec_ensure(zone_entry_t *z) {
    pthread_mutex_lock(&g_zsk_mutex);
    int need = !z->keys || z->keys_stale;
    pthread_mutex_unlock(&g_zsk_mutex);
    return need ? zone_dnssec_reload(z) : KEY_OK;
}
static int zone_keys_bad(zone_entry_t *z) {
    pthread_mutex_lock(&g_zsk_mutex);
    int bad = z->keys && z->keys->bad;
    pthread_mutex_unlock(&g_zsk_mutex);
    return bad;
}

/* What to do at startup when a zone's keys cannot be read: 1 = serve the other
 * zones and answer SERVFAIL for this one, 0 = do not start (the default).
 * config:zone:<z>:dnssec_key_error overrides config:dnssec_key_error; env
 * DNS_DNSSEC_KEY_ERROR overrides both. Anything unclear means "exit". */
static int zone_key_error_servfail(const char *zone) {
    char k[360], v[32] = "";
    int got = 1;
    sandbox_env_override(v, sizeof(v), "DNS_DNSSEC_KEY_ERROR");
    if (!v[0]) {
        snprintf(k, sizeof(k), "config:zone:%.255s:dnssec_key_error", zone);
        got = vk_get3(k, v, sizeof(v));
        if (got == 0 || (got == 1 && !v[0]))
            got = vk_get3("config:dnssec_key_error", v, sizeof(v));
    }
    if (got == 1 && strcasecmp(v, "servfail") == 0)
        return 1;
    if (got < 0 || (got == 1 && v[0] && strcasecmp(v, "exit") != 0))
        dns_log(LOG_ERR, "[DNSSEC] %s: dnssec_key_error %s — using \"exit\"\n", zone,
                got < 0 ? "cannot be read" : "is neither exit nor servfail");
    return 0;
}

/* Startup gate, after the first load of every zone's keys. 0 = go on. */
#define KEY_RETRY_SECS 30
static int dnssec_startup_gate(void) {
    int fatal = 0;
    for (int i = 0; i < g_zone_count; i++) {
        zone_entry_t *z = &g_zones[i];
        if (!z->active || !zone_keys_bad(z))
            continue;
        /* Valkey may still be loading its data; a damaged key will not improve */
        int rc = zone_dnssec_ensure(z);
        for (int t = 0; rc == KEY_UNKNOWN && t < KEY_RETRY_SECS; t += 2) {
            sleep(2);
            rc = zone_dnssec_ensure(z);
        }
        if (rc >= 0)
            continue;
        if (zone_key_error_servfail(z->name)) {
            dns_log(LOG_ERR, "[DNSSEC] %s: starting without its keys (dnssec_key_error=servfail)\n",
                    z->name);
            continue;
        }
        dns_log(LOG_ERR,
                "[DNSSEC] FATAL: the keys of %s cannot be read — not starting. Fix the key named "
                "above, or set config:dnssec_key_error to servfail to serve the other zones\n",
                z->name);
        fatal = 1;
    }
    return fatal ? -1 : 0;
}

/* ==========================================================================
 * ZSK rollover engine (RFC 6781 §4.1.1.1 Pre-Publish)
 *
 * publish:  DNSKEY = {current, next}, RRSIGs by current.  Held long enough for
 *           the old DNSKEY RRset to expire from caches (rollover_publish_hold,
 *           ~ DNSKEY TTL) so every validator sees `next` before it is used.
 * commit:   DNSKEY = {current, next}, RRSIGs by next.  Held long enough for
 *           RRSIGs made by `current` to expire from caches (rollover_commit_hold
 *           ~ max record TTL) so no validator still needs `current`.
 * finish:   promote next -> current, drop the old key, rollover over.
 * At no point is an in-use key absent from the published DNSKEY RRset.
 * ======================================================================= */
static uint32_t serial_bump(zone_entry_t *z);

/* Read a rollover timing knob: per-zone config:zone:<z>:<suffix> overrides the
 * global config:<suffix>, else the default. */
static long roll_cfg(const char *zone, const char *suffix, long def) {
    char k[360], v[64];
    snprintf(k, sizeof(k), "config:zone:%s:%s", zone, suffix);
    if (vk_get(k, v, sizeof(v)) && v[0])
        return atol(v);
    snprintf(k, sizeof(k), "config:%s", suffix);
    if (vk_get(k, v, sizeof(v)) && v[0])
        return atol(v);
    return def;
}

/* String equivalent of roll_cfg: per-zone config:zone:<z>:<suffix> overrides
 * the global config:<suffix>, else out[0] stays 0. */
static void zone_str_cfg(const char *zone, const char *suffix, char *out, size_t outsz) {
    char k[360];
    out[0] = 0;
    snprintf(k, sizeof(k), "config:zone:%s:%s", zone, suffix);
    if (vk_get(k, out, (int) outsz) && out[0])
        return;
    snprintf(k, sizeof(k), "config:%s", suffix);
    vk_get(k, out, (int) outsz);
}

/* Begin a rollover: generate + store the incoming ZSK set, enter `publish`. */
static void rollover_start(zone_entry_t *z) {
    char pem1[MAX_PEM], pem2[MAX_PEM], k1[360], k2[360], k3[360];
    if (dnssec_generate_pem(DNS_ALG_ECDSAP256SHA256, pem1, sizeof(pem1)) != 0) {
        dns_log(LOG_ERR, "[Rollover] %s: P-256 keygen failed\n", z->name);
        return;
    }
    if (dnssec_generate_pem(DNS_ALG_ED25519, pem2, sizeof(pem2)) != 0) {
        dns_log(LOG_ERR, "[Rollover] %s: Ed25519 keygen failed\n", z->name);
        return;
    }
    snprintf(k1, sizeof(k1), "dnssec:%.255s:zsk_next", z->name);
    snprintf(k2, sizeof(k2), "dnssec:%.255s:zsk_ed25519_next", z->name);
    snprintf(k3, sizeof(k3), "dnssec:%.255s:zsk_rollover", z->name);
    char st[64];
    zone_keys_t *zk = zone_keys_get(z);
    int hsm = zk->ksk_hsm || zk->ksk_next_hsm; /* the set with the new keys needs a signature */
    zone_keys_put(zk);
    snprintf(st, sizeof(st), "%s|%lld", hsm ? "prepare" : "publish", (long long) time(NULL));
    if (secret_to_store(k1, pem1, sizeof(pem1), 0) != SEC_READ_OK ||
        secret_to_store(k2, pem2, sizeof(pem2), 0) != SEC_READ_OK) {
        OPENSSL_cleanse(pem1, sizeof(pem1));
        OPENSSL_cleanse(pem2, sizeof(pem2));
        dns_log(LOG_ERR, "[Rollover] %s: cannot store a new ZSK — not started\n", z->name);
        return;
    }
    /* ADR-004: both next-keys, the phase marker, and the serial bump commit
     * as one atomic unit — no reader ever sees a phase change without the
     * keys it refers to (or vice versa). The read-back below (zone_dnssec_
     * reload) moves to after commit, since a read inside a MULTI cannot see
     * its own not-yet-executed queued writes. */
    pthread_mutex_lock(&g_vk_mutex);
    if (valkey_ensure(&vk) < 0) {
        pthread_mutex_unlock(&g_vk_mutex);
        dns_log(LOG_ERR, "[Rollover] %s: Valkey unreachable — not started\n", z->name);
        return;
    }
    vkc_txn_t t;
    vkc_txn_begin(&t, &vk);
    vkc_txn_queue(&t, 3, "SET", k1, pem1);
    vkc_txn_queue(&t, 3, "SET", k2, pem2);
    vkc_txn_queue(&t, 3, "SET", k3, st);
    serial_bump_txn_queue(&t, z);
    vkc_reply_t out[4];
    int ok = vkc_txn_commit(&t, out) == 4;
    pthread_mutex_unlock(&g_vk_mutex);
    OPENSSL_cleanse(pem1, sizeof(pem1));
    OPENSSL_cleanse(pem2, sizeof(pem2));
    if (!ok) {
        dns_log(LOG_ERR, "[Rollover] %s: start transaction failed — not started\n", z->name);
        return;
    }
    backup_wanted();
    zone_dnssec_reload(z); /* bring the next keys + phase into memory */
    serial_bump_txn_apply(z, &out[3]);
    notify_send();
    zone_keys_t *tk = zone_keys_get(z);
    dns_log(LOG_NOTICE, "[Rollover] %s: started — %s (new ZSK tags %u/%u)\n", z->name,
            hsm ? "prepare" : "publish", tk->zsk_next_tag, tk->zsk_ed_next_tag);
    zone_keys_put(tk);
}

/* publish -> commit: keep both keys published, switch the signer to `next`. And with a KSK in
 * an HSM, prepare -> publish. */
static void rollover_to(zone_entry_t *z, const char *phase) {
    char k[360], st[64];
    snprintf(st, sizeof(st), "%s|%lld", phase, (long long) time(NULL));
    snprintf(k, sizeof(k), "dnssec:%.255s:zsk_rollover", z->name);
    pthread_mutex_lock(&g_vk_mutex);
    if (valkey_ensure(&vk) < 0) {
        pthread_mutex_unlock(&g_vk_mutex);
        dns_log(LOG_ERR, "[Rollover] %s: Valkey unreachable — %s phase not advanced\n", z->name,
                phase);
        return;
    }
    vkc_txn_t t;
    vkc_txn_begin(&t, &vk);
    vkc_txn_queue(&t, 3, "SET", k, st);
    serial_bump_txn_queue(&t, z);
    vkc_reply_t out[2];
    int ok = vkc_txn_commit(&t, out) == 2;
    pthread_mutex_unlock(&g_vk_mutex);
    if (!ok) {
        dns_log(LOG_ERR, "[Rollover] %s: %s-phase transaction failed\n", z->name, phase);
        return;
    }
    zone_dnssec_reload(z);
    serial_bump_txn_apply(z, &out[1]);
    notify_send();
    zone_keys_t *tk = zone_keys_get(z);
    dns_log(LOG_NOTICE, "[Rollover] %s: %s — %s ZSK tags %u/%u\n", z->name, phase,
            tk->roll_phase == ROLL_COMMIT ? "now signing with" : "published", tk->zsk_next_tag,
            tk->zsk_ed_next_tag);
    zone_keys_put(tk);
}

/* commit -> done: promote `next` to current, drop the retired key. */
static void rollover_finish(zone_entry_t *z) {
    char k1[360], k2[360], k3[360], pem1[MAX_PEM] = "", pem2[MAX_PEM] = "";
    snprintf(k1, sizeof(k1), "dnssec:%.255s:zsk_next", z->name);
    snprintf(k2, sizeof(k2), "dnssec:%.255s:zsk_ed25519_next", z->name);
    char ck1[360], ck2[360];
    snprintf(ck1, sizeof(ck1), "dnssec:%.255s:zsk", z->name);
    snprintf(ck2, sizeof(ck2), "dnssec:%.255s:zsk_ed25519", z->name);
    /* Read both incoming keys first. If either is not there and usable, change
     * nothing and try again on the next tick: going on would delete the only copy
     * of the key the zone is moving to (CSA-KEY-001). */
    uint16_t pt1, pt2;
    EVP_PKEY *p1 = NULL, *p2 = NULL;
    int s1, s2;
    int usable = vk_read_secret(k1, pem1, sizeof(pem1), &s1) == 1 &&
                 vk_read_secret(k2, pem2, sizeof(pem2), &s2) == 1 &&
                 (p1 = dnssec_parse_pem(pem1, DNS_ALG_ECDSAP256SHA256, 0, &pt1)) != NULL &&
                 (p2 = dnssec_parse_pem(pem2, DNS_ALG_ED25519, 0, &pt2)) != NULL;
    EVP_PKEY_free(p1);
    EVP_PKEY_free(p2);
    usable = usable && secret_to_store(ck1, pem1, sizeof(pem1), s1) == SEC_READ_OK &&
             secret_to_store(ck2, pem2, sizeof(pem2), s2) == SEC_READ_OK;
    if (!usable) {
        OPENSSL_cleanse(pem1, sizeof(pem1));
        OPENSSL_cleanse(pem2, sizeof(pem2));
        dns_log(LOG_ERR,
                "[Rollover] %s: incoming ZSK cannot be read or stored — not finished, will retry\n",
                z->name);
        return;
    }
    snprintf(k3, sizeof(k3), "dnssec:%.255s:zsk_rollover", z->name);
    char now_s[32], k4[360];
    snprintf(now_s, sizeof(now_s), "%lld", (long long) time(NULL));
    snprintf(k4, sizeof(k4), "dnssec:%.255s:zsk_created", z->name);
    pthread_mutex_lock(&g_vk_mutex);
    if (valkey_ensure(&vk) < 0) {
        pthread_mutex_unlock(&g_vk_mutex);
        dns_log(LOG_ERR, "[Rollover] %s: Valkey unreachable — not finished\n", z->name);
        return;
    }
    vkc_txn_t t;
    vkc_txn_begin(&t, &vk);
    int n = 0;
    vkc_txn_queue(&t, 3, "SET", ck1, pem1);
    n++;
    vkc_txn_queue(&t, 2, "DEL", k1);
    n++;
    vkc_txn_queue(&t, 3, "SET", ck2, pem2);
    n++;
    vkc_txn_queue(&t, 2, "DEL", k2);
    n++;
    vkc_txn_queue(&t, 2, "DEL", k3);
    n++;
    vkc_txn_queue(&t, 3, "SET", k4, now_s);
    n++;
    serial_bump_txn_queue(&t, z);
    n++;
    vkc_reply_t out[8];
    int ok = vkc_txn_commit(&t, out) == n;
    pthread_mutex_unlock(&g_vk_mutex);
    OPENSSL_cleanse(pem1, sizeof(pem1));
    OPENSSL_cleanse(pem2, sizeof(pem2));
    if (!ok) {
        dns_log(LOG_ERR, "[Rollover] %s: finish transaction failed\n", z->name);
        return;
    }
    zone_dnssec_reload(z); /* current = promoted key; next/phase cleared */
    serial_bump_txn_apply(z, &out[n - 1]);
    notify_send();
    zone_keys_t *tk = zone_keys_get(z);
    dns_log(LOG_NOTICE, "[Rollover] %s: complete — active ZSK tags %u/%u\n", z->name, tk->zsk_tag,
            tk->zsk_ed_tag);
    zone_keys_put(tk);
}

/* ==========================================================================
 * KSK rollover engine (RFC 6781 §4.1.2 Double-Signature)
 *
 * double:  DNSKEY = {ZSK.., old KSK, new KSK}, the DNSKEY RRset signed by BOTH
 *          KSKs; CDS/CDNSKEY advertises {old, new} so the parent publishes both
 *          DS. Lasts ksk_publish_hold at least, and until every server of the
 *          parent has a DS for the new KSK (ksk_parent_ready).
 * retire:  same double-signed DNSKEY, but CDS/CDNSKEY now advertises {new} only,
 *          telling the parent to drop DS(old). Lasts ksk_commit_hold at least, and
 *          until the parent has done so and DS(old) has expired from caches.
 * finish:  promote new KSK -> current; rollover over. The old one stays in DNSKEY with the
 *          REVOKE bit for ksk_revoke_hold, and signs it, so that resolvers that follow RFC
 *          5011 stop trusting it. That is not a phase: other rollovers can run meanwhile.
 * Both KSKs sign the DNSKEY RRset throughout, so whichever DS the parent serves
 * (old, new, or both) always points at a KSK that signed it — no validation gap.
 * ======================================================================= */

#define REVOKE_HOLD (30L * 86400) /* such a resolver asks every 15 days at least */

/* Begin a KSK rollover: generate + store the incoming KSK set, enter `double`. */
static void ksk_rollover_start(zone_entry_t *z) {
    char pem1[MAX_PEM], pem2[MAX_PEM], k1[360], k2[360], k3[360];
    if (dnssec_generate_pem(DNS_ALG_ECDSAP256SHA256, pem1, sizeof(pem1)) != 0) {
        dns_log(LOG_ERR, "[Rollover] %s: KSK P-256 keygen failed\n", z->name);
        return;
    }
    if (dnssec_generate_pem(DNS_ALG_ED25519, pem2, sizeof(pem2)) != 0) {
        dns_log(LOG_ERR, "[Rollover] %s: KSK Ed25519 keygen failed\n", z->name);
        return;
    }
    snprintf(k1, sizeof(k1), "dnssec:%.255s:ksk_next", z->name);
    snprintf(k2, sizeof(k2), "dnssec:%.255s:ksk_ed25519_next", z->name);
    snprintf(k3, sizeof(k3), "dnssec:%.255s:ksk_rollover", z->name);
    char st[64];
    snprintf(st, sizeof(st), "double|%lld", (long long) time(NULL));
    if (secret_to_store(k1, pem1, sizeof(pem1), 0) != SEC_READ_OK ||
        secret_to_store(k2, pem2, sizeof(pem2), 0) != SEC_READ_OK) {
        OPENSSL_cleanse(pem1, sizeof(pem1));
        OPENSSL_cleanse(pem2, sizeof(pem2));
        dns_log(LOG_ERR, "[Rollover] %s: cannot store a new KSK — not started\n", z->name);
        return;
    }
    pthread_mutex_lock(&g_vk_mutex);
    if (valkey_ensure(&vk) < 0) {
        pthread_mutex_unlock(&g_vk_mutex);
        dns_log(LOG_ERR, "[Rollover] %s: Valkey unreachable — KSK not started\n", z->name);
        return;
    }
    vkc_txn_t t;
    vkc_txn_begin(&t, &vk);
    vkc_txn_queue(&t, 3, "SET", k1, pem1);
    vkc_txn_queue(&t, 3, "SET", k2, pem2);
    vkc_txn_queue(&t, 3, "SET", k3, st);
    serial_bump_txn_queue(&t, z);
    vkc_reply_t out[4];
    int ok = vkc_txn_commit(&t, out) == 4;
    pthread_mutex_unlock(&g_vk_mutex);
    OPENSSL_cleanse(pem1, sizeof(pem1));
    OPENSSL_cleanse(pem2, sizeof(pem2));
    if (!ok) {
        dns_log(LOG_ERR, "[Rollover] %s: KSK start transaction failed\n", z->name);
        return;
    }
    backup_wanted();
    zone_dnssec_reload(z); /* bring the next KSK set + phase into memory */
    serial_bump_txn_apply(z, &out[3]);
    notify_send();
    /* RFC 9859: tell a configured parent (registry/registrar) directly rather
     * than waiting for its own DS-polling interval — the CDS/CDNSKEY RRset
     * just changed from {old} to {old, new}. */
    notify_parent(z, DNS_TYPE_CDS);
    notify_parent(z, DNS_TYPE_CDNSKEY);
    zone_keys_t *tk = zone_keys_get(z);
    dns_log(LOG_NOTICE,
            "[Rollover] %s: KSK started — double (new KSK tags %u/%u); CDS/CDNSKEY = {old, new}\n",
            z->name, tk->ksk_next_tag, tk->ksk_ed_next_tag);
    zone_keys_put(tk);
}

/* double -> retire: keep both KSKs published and double-signing, but advertise
 * only the new KSK in CDS/CDNSKEY so the parent drops DS(old). And for a KSK in an HSM,
 * prepare -> double. */
static void ksk_rollover_to(zone_entry_t *z, const char *phase) {
    char k[360], st[64];
    snprintf(st, sizeof(st), "%s|%lld", phase, (long long) time(NULL));
    snprintf(k, sizeof(k), "dnssec:%.255s:ksk_rollover", z->name);
    pthread_mutex_lock(&g_vk_mutex);
    if (valkey_ensure(&vk) < 0) {
        pthread_mutex_unlock(&g_vk_mutex);
        dns_log(LOG_ERR, "[Rollover] %s: Valkey unreachable — KSK %s not advanced\n", z->name,
                phase);
        return;
    }
    vkc_txn_t t;
    vkc_txn_begin(&t, &vk);
    vkc_txn_queue(&t, 3, "SET", k, st);
    serial_bump_txn_queue(&t, z);
    vkc_reply_t out[2];
    int ok = vkc_txn_commit(&t, out) == 2;
    pthread_mutex_unlock(&g_vk_mutex);
    if (!ok) {
        dns_log(LOG_ERR, "[Rollover] %s: KSK %s transaction failed\n", z->name, phase);
        return;
    }
    zone_dnssec_reload(z);
    serial_bump_txn_apply(z, &out[1]);
    notify_send();
    /* RFC 9859: CDS/CDNSKEY just changed — tell the parent to re-pull. */
    notify_parent(z, DNS_TYPE_CDS);
    notify_parent(z, DNS_TYPE_CDNSKEY);
    dns_log(LOG_NOTICE, "[Rollover] %s: KSK %s — CDS/CDNSKEY = %s\n", z->name, phase,
            strcmp(phase, "retire") == 0 ? "{new} only (parent drops old)" : "{old, new}");
}

/* The current KSKs of `z`, as they are to be stored under their names as revoked ones. 0 = they
 * are not to be revoked, or cannot be. */
static int revoked_prepare(const zone_entry_t *z, char key[2][360], char pem[2][MAX_PEM]) {
    zone_keys_t *zk = zone_keys_get((zone_entry_t *) z);
    int hsm = zk->ksk_hsm || zk->ksk_next_hsm, again = zk->ksk_rev || zk->ksk_ed_rev;
    zone_keys_put(zk);
    if (roll_cfg(z->name, "ksk_revoke_hold", REVOKE_HOLD) <= 0)
        return 0;
    if (hsm) {
        dns_log(LOG_NOTICE, "[Rollover] %s: the old KSK is not revoked, as one is in an HSM\n",
                z->name);
        return 0;
    }
    for (int i = 0; i < 2; i++) {
        char from[360];
        int sealed = 0;
        snprintf(from, sizeof(from), "dnssec:%.255s:%s", z->name, i ? "ksk_ed25519" : "ksk");
        snprintf(key[i], 360, "dnssec:%.255s:%s", z->name, k_revoked_name[i]);
        if (vk_read_secret(from, pem[i], MAX_PEM, &sealed) != 1 ||
            secret_to_store(key[i], pem[i], MAX_PEM, sealed) != SEC_READ_OK) {
            dns_log(LOG_ERR, "[Rollover] %s: the old KSK cannot be read: it is not revoked\n",
                    z->name);
            return 0;
        }
    }
    if (again)
        dns_log(LOG_WARNING,
                "[Rollover] %s: the KSK revoked before this one goes now, before its time\n",
                z->name);
    return 1;
}

/* The revoked KSKs have been there for long enough: delete them. */
static void revoked_finish(zone_entry_t *z) {
    static const char *const gone[3] = {"ksk_revoked", "ksk_ed25519_revoked", "ksk_revoke"};
    char k[360];
    vkc_reply_t out[4];
    vkc_txn_t t;
    pthread_mutex_lock(&g_vk_mutex);
    int ok = valkey_ensure(&vk) >= 0;
    if (ok) {
        vkc_txn_begin(&t, &vk);
        for (int i = 0; i < 3; i++) {
            snprintf(k, sizeof(k), "dnssec:%.255s:%s", z->name, gone[i]);
            vkc_txn_queue(&t, 2, "DEL", k);
        }
        serial_bump_txn_queue(&t, z);
        ok = vkc_txn_commit(&t, out) == 4;
    }
    pthread_mutex_unlock(&g_vk_mutex);
    if (!ok) {
        dns_log(LOG_ERR, "[Rollover] %s: cannot delete the revoked KSK, will retry\n", z->name);
        return;
    }
    zone_dnssec_reload(z);
    serial_bump_txn_apply(z, &out[3]);
    notify_send();
    dns_log(LOG_NOTICE, "[Rollover] %s: the revoked KSK is deleted\n", z->name);
}

/* retire -> done: promote the new KSK to current, and revoke the old one. */
static void ksk_rollover_finish(zone_entry_t *z) {
    /* a KSK in an HSM is stored as ksk_pub, another as ksk */
    static const char *const pem_name[2] = {"ksk", "ksk_ed25519"};
    char from[2][360], to[2][360], pem[2][MAX_PEM] = {"", ""};
    zone_keys_t *zk = zone_keys_get(z);
    int hsm = zk->ksk_next_hsm, usable = 1;
    zone_keys_put(zk);
    /* Read both incoming keys first. If either is not there and usable, change
     * nothing and try again on the next tick: going on would delete the only copy
     * of the key the zone is moving to (CSA-KEY-001). */
    for (int i = 0; i < 2; i++) {
        int alg = i ? DNS_ALG_ED25519 : DNS_ALG_ECDSAP256SHA256, sealed = 0;
        uint16_t tag;
        EVP_PKEY *p = NULL;
        snprintf(from[i], sizeof(from[i]), "dnssec:%.255s:%s_next%s", z->name, pem_name[i],
                 hsm ? "_pub" : "");
        snprintf(to[i], sizeof(to[i]), "dnssec:%.255s:%s%s", z->name, pem_name[i],
                 hsm ? "_pub" : "");
        usable = usable && vk_read_secret(from[i], pem[i], sizeof(pem[i]), &sealed) == 1 &&
                 (hsm ? sealed && dnssec_load_public(from[i], &p, &tag, alg) == KEY_OK
                      : (p = dnssec_parse_pem(pem[i], alg, 1, &tag)) != NULL) &&
                 secret_to_store(to[i], pem[i], sizeof(pem[i]), sealed) == SEC_READ_OK;
        EVP_PKEY_free(p);
    }
    if (!usable) {
        OPENSSL_cleanse(pem, sizeof(pem));
        dns_log(LOG_ERR,
                "[Rollover] %s: incoming KSK cannot be read or stored — not finished, will retry\n",
                z->name);
        return;
    }
    char now_s[32], k[360], rkey[2][360], rpem[2][MAX_PEM] = {"", ""};
    int revoke = revoked_prepare(z, rkey, rpem);
    snprintf(now_s, sizeof(now_s), "%lld", (long long) time(NULL));
    pthread_mutex_lock(&g_vk_mutex);
    if (valkey_ensure(&vk) < 0) {
        pthread_mutex_unlock(&g_vk_mutex);
        OPENSSL_cleanse(pem, sizeof(pem));
        OPENSSL_cleanse(rpem, sizeof(rpem));
        dns_log(LOG_ERR, "[Rollover] %s: Valkey unreachable — KSK not finished\n", z->name);
        return;
    }
    /* what belongs to the old key, or to the rollover */
    static const char *const gone_hsm[] = {"ksk", "ksk_ed25519"};
    static const char *const gone_pem[] = {"ksk_pub", "ksk_ed25519_pub", "ksk_source"};
    static const char *const gone[] = {"ksk_next_source", "ksk_rollover"};
    vkc_txn_t t;
    int n = 0;
    vkc_txn_begin(&t, &vk);
    for (int i = 0; i < 2; i++, n += 2) {
        vkc_txn_queue(&t, 3, "SET", to[i], pem[i]);
        vkc_txn_queue(&t, 2, "DEL", from[i]);
    }
    for (int i = 0; i < (hsm ? 2 : 3); i++, n++) {
        snprintf(k, sizeof(k), "dnssec:%.255s:%s", z->name, hsm ? gone_hsm[i] : gone_pem[i]);
        vkc_txn_queue(&t, 2, "DEL", k);
    }
    for (int i = 0; i < 2; i++, n++) {
        snprintf(k, sizeof(k), "dnssec:%.255s:%s", z->name, gone[i]);
        vkc_txn_queue(&t, 2, "DEL", k);
    }
    if (hsm) {
        snprintf(k, sizeof(k), "dnssec:%.255s:ksk_source", z->name);
        vkc_txn_queue(&t, 3, "SET", k, "hsm");
        n++;
    }
    for (int i = 0; i < 3; i++, n++) {
        snprintf(k, sizeof(k), "dnssec:%.255s:%s", z->name,
                 i < 2 ? k_revoked_name[i] : "ksk_revoke");
        if (revoke)
            vkc_txn_queue(&t, 3, "SET", k, i < 2 ? rpem[i] : now_s);
        else
            vkc_txn_queue(&t, 2, "DEL", k);
    }
    snprintf(k, sizeof(k), "dnssec:%.255s:ksk_created", z->name);
    vkc_txn_queue(&t, 3, "SET", k, now_s);
    serial_bump_txn_queue(&t, z);
    n += 2;
    vkc_reply_t out[17];
    int ok = vkc_txn_commit(&t, out) == n;
    pthread_mutex_unlock(&g_vk_mutex);
    OPENSSL_cleanse(pem, sizeof(pem));
    OPENSSL_cleanse(rpem, sizeof(rpem));
    if (!ok) {
        dns_log(LOG_ERR, "[Rollover] %s: KSK finish transaction failed\n", z->name);
        return;
    }
    zone_dnssec_reload(z); /* current = promoted KSK; next/phase cleared */
    serial_bump_txn_apply(z, &out[n - 1]);
    notify_send();
    zone_keys_t *tk = zone_keys_get(z);
    dns_log(LOG_NOTICE, "[Rollover] %s: KSK complete — active KSK tags %u/%u%s\n", z->name,
            tk->ksk_tag, tk->ksk_ed_tag,
            hsm              ? ", in an HSM"
            : revoked_on(tk) ? "; the old ones are published as revoked"
                             : "");
    if (!hsm)
        hsm_ask(z->name, tk); /* nothing now: drops what is left of an HSM before */
    zone_keys_put(tk);
}

/* ── Asking for signatures (tools/ksk-signer makes them) ───────────────────── */
#define SIGREQ_REFRESH 43200 /* a request older than KSIG_REQ_MAX_AGE is not signed */

/* Store the request for one set, unless it is there and recent. */
static void hsm_request(const char *zone, const ksig_set_t *s, const char *hash) {
    char key[400], old[KSIG_REQ_MAX] = "", new[KSIG_REQ_MAX], box[2 * KSIG_REQ_MAX], z2[256];
    ksig_set_t was;
    time_t at = 0, now = time(NULL);
    int sealed = 0;
    snprintf(key, sizeof(key), "dnssec:%.255s:sigreq:%.64s", zone, hash);
    int got = vk_read_secret(key, old, sizeof(old), &sealed);
    if (got == SEC_READ_UNKNOWN)
        return;
    if (got == SEC_READ_OK && sealed && ksig_req_read(old, z2, &was, &at) == 0 && at <= now + 300 &&
        now - at < SIGREQ_REFRESH && ksig_req_write(zone, s, at, new, sizeof(new)) > 0 &&
        strcmp(old, new) == 0)
        return;
    /* never in plaintext: the signer takes only what is sealed */
    if (ksig_req_write(zone, s, now, new, sizeof(new)) < 0 ||
        sec_seal(key, new, box, sizeof(box)) != SEC_OK || !vk_set(key, box, 0))
        dns_log(LOG_ERR, "[DNSSEC] %s: cannot ask for a signature by the KSK in the HSM: %s\n",
                zone,
                sec_can_seal(key) ? "Valkey refuses it" : "no ksksign key in DNS_SECRETS_FILE");
}

/* Ask for the signatures over what the zone publishes now and after its next step, and drop
 * what belongs to neither, so that no old set is signed again. */
static void hsm_ask(const char *zone, const zone_keys_t *k) {
    ksig_set_t s[KSET_N], want[3 * KSET_N];
    char hash[3 * KSET_N][65];
    int nw = 0, rp = k->roll_phase, kp = k->ksk_roll_phase;
    int rn = k->zsk_prep ? ROLL_PUBLISH : rp == ROLL_COMMIT ? ROLL_DONE : rp;
    int kn = k->ksk_prep == KPREP_SIGN      ? KROLL_DOUBLE
             : k->ksk_prep == KPREP_REPLACE ? ROLL_DONE
             : kp == KROLL_DOUBLE           ? KROLL_RETIRE
             : kp == KROLL_RETIRE           ? ROLL_DONE
                                            : kp;
    const int state[3][2] = {{rp, kp}, {rn, kp}, {rp, kn}};
    for (int i = 0; i < 3; i++) {
        if (i && state[i][0] == rp && state[i][1] == kp)
            continue;
        if (zone_sets_named(zone, k, state[i][0], state[i][1], s) != 0)
            return;
        for (int j = 0; j < KSET_N; j++) {
            char h[65];
            int at = 0;
            if (!s[j].nby)
                continue;
            if (ksig_hash(zone, &s[j], h) != 0)
                return;
            while (at < nw && strcmp(hash[at], h) != 0)
                at++;
            if (at == nw) {
                want[nw] = s[j];
                memcpy(hash[nw++], h, sizeof(h));
            }
            for (int b = 0; b < s[j].nby; b++) /* the same set may need others later */
                ksig_add_by(&want[at], s[j].by[b].alg, s[j].by[b].tag);
        }
    }
    for (int i = 0; i < nw; i++)
        hsm_request(zone, &want[i], hash[i]);
    static const char *const kind[] = {"sigreq", "sig"};
    for (int t = 0; t < 2; t++) {
        char pat[400], **keys = NULL;
        int pl = snprintf(pat, sizeof(pat), "dnssec:%.255s:%s:", zone, kind[t]);
        snprintf(pat + pl, sizeof(pat) - (size_t) pl, "*");
        int n = vk_list_keys_strict(pat, &keys);
        for (int i = 0; i < n; i++) {
            int keep = 0;
            for (int w = 0; w < nw && !keep; w++)
                keep = strcmp(keys[i] + pl, hash[w]) == 0;
            if (!keep)
                vk_del(keys[i]);
            free(keys[i]);
        }
        free(keys);
    }
}

/* May the zone go over to state (rp, kp)? Not before its KSK in the HSM has signed what it
 * publishes then. */
static int hsm_may_go_to(zone_entry_t *z, int rp, int kp) {
    zone_keys_t *k = zone_keys_get(z);
    uint32_t e;
    time_t now = time(NULL);
    int rc = hsm_sigs(z->name, k, rp, kp, NULL, &e);
    zone_keys_put(k);
    if (rc == 1) {
        z->hsm_told = 0;
        return 1;
    }
    if (rc == 0 && now - z->hsm_told >= 3600) {
        /* not at once: the signer runs every minute */
        if (z->hsm_told)
            dns_log(LOG_WARNING,
                    "[Rollover] %s: the next step waits for signatures by the KSK in the HSM. Does "
                    "ksk-signer run?\n",
                    z->name);
        z->hsm_told = z->hsm_told ? now : now - 3600 + 300;
    }
    return 0;
}

#define HSIG_WARN (5 * 86400)
static void hsm_check_expiry(zone_entry_t *z, const zone_keys_t *k) {
    time_t now = time(NULL);
    long left = (long) (int32_t) (k->hsig_expiry - (uint32_t) now);
    if (!k->hsig_expiry || left >= HSIG_WARN) {
        z->hsm_sig_told = 0;
        return;
    }
    if (now - z->hsm_sig_told < 21600)
        return;
    z->hsm_sig_told = now;
    dns_log(LOG_ERR,
            left > 0 ? "[DNSSEC] %s: the signatures by the KSK in the HSM end in %ld hours, and "
                       "nobody renews them (RUNBOOK.md)\n"
                     : "[DNSSEC] %s: the signatures by the KSK in the HSM have ended (%ld hours): "
                       "the zone is bogus. RUNBOOK.md\n",
            z->name, left / 3600);
}

/* Drive each zone's rollover state machine one step (time- and request-based). */
/* The keys that this server publishes for a zone, and those that sign its records. */
static void own_keyset(const zone_keys_t *k, dns_keyset_t *ks) {
    int commit = k->roll_phase == ROLL_COMMIT, roll = k->roll_phase != ROLL_NONE;
    int kroll = k->ksk_roll_phase != KROLL_NONE, rev = revoked_on(k);
    const struct {
        EVP_PKEY *key;
        int alg, is_ksk, on;
    } all[KEYSET_MAX] = {
        {k->ksk, DNS_ALG_ECDSAP256SHA256, 1, 1},
        {k->ksk_ed, DNS_ALG_ED25519, 1, 1},
        {k->ksk_next, DNS_ALG_ECDSAP256SHA256, 1, kroll},
        {k->ksk_ed_next, DNS_ALG_ED25519, 1, kroll},
        {k->zsk, DNS_ALG_ECDSAP256SHA256, 0, 1},
        {k->zsk_ed, DNS_ALG_ED25519, 0, 1},
        {k->zsk_next, DNS_ALG_ECDSAP256SHA256, 0, roll},
        {k->zsk_ed_next, DNS_ALG_ED25519, 0, roll},
        {k->ksk_rev, DNS_ALG_ECDSAP256SHA256, 1, rev},
        {k->ksk_ed_rev, DNS_ALG_ED25519, 1, rev},
    };
    memset(ks, 0, sizeof(*ks));
    for (int i = 0; i < KEYSET_MAX; i++) {
        if (!all[i].on || !all[i].key)
            continue;
        int n = dnskey_rdata_for(all[i].key, all[i].alg, all[i].is_ksk, ks->key[ks->nkey],
                                 sizeof(ks->key[0]));
        if (n < 0)
            continue;
        if (i >= 8)
            ks->key[ks->nkey][1] |= 0x80; /* REVOKE */
        ks->len[ks->nkey] = n;
        if (i == (commit ? 6 : 4) || i == (commit ? 7 : 5))
            ks->sig[ks->nsig++] = keytag(ks->key[ks->nkey], n);
        ks->nkey++;
    }
}

/* May the rollover of `z` leave its phase, which began at `since` and has to last `hold`
 * seconds (ADR-007 Add 4)? A resolver takes the keys from one server of the zone and an
 * answer from another, so the time counts only from when every NOTIFY target has the same
 * keys, and signs with the same ones, as we do: they get them by `dns-secret copy`.
 * config:zone:<z>:roll_wait_peers = 0 switches this off. */
static int roll_may_go_on(zone_entry_t *z, int is_ksk, int phase, time_t since, long hold) {
    time_t now = time(NULL), *ok_since = &z->peers[is_ksk].ok_since, *told = &z->peers[is_ksk].told;
    char targets[1024] = "", why[512] = "";
    if (roll_cfg(z->name, "roll_wait_peers", 1) != 0) {
        pthread_mutex_lock(&g_zones_mutex);
        safe_strcpy(targets, z->notify_targets, sizeof(targets));
        if (!targets[0] && strcasecmp(z->name, g_legacy_zone) == 0)
            safe_strcpy(targets, g_legacy_notify, sizeof(targets));
        pthread_mutex_unlock(&g_zones_mutex);
    }
    if (z->peers[is_ksk].phase != phase) {
        z->peers[is_ksk].phase = phase;
        *ok_since = *told = 0;
    }
    dns_keyset_t want, got;
    zone_keys_t *k = zone_keys_get(z);
    own_keyset(k, &want);
    zone_keys_put(k);
    int waiting = 0;
    char *sp = NULL;
    for (char *t = strtok_r(targets, ", ", &sp); t; t = strtok_r(NULL, ", ", &sp)) {
        int port = 53, same = 0;
        char *colon = strchr(t, ':');
        if (colon) {
            *colon = 0;
            port = atoi(colon + 1);
        }
        int rc = dns_served_keys(t, port, z->name, &got);
        if (rc == 0 && (same = dns_keyset_same(&want, &got)) == 1)
            continue;
        waiting++;
        size_t l = strlen(why);
        snprintf(why + l, sizeof(why) - l, "%s%s:%d %s", l ? ", " : "", t, port,
                 rc < 0          ? "does not answer for it"
                 : got.nkey == 0 ? "has no keys"
                 : same < 0      ? "signs with another key"
                                 : "has other keys");
    }
    atomic_store(&z->peers_waiting, waiting);
    if (waiting) {
        *ok_since = 0;
        if (now - since >= hold && now - *told >= 3600) { /* it could go on now */
            dns_log(LOG_WARNING,
                    "[Rollover] %s: the %s rollover waits: %s. Run dns-secret copy (README), or "
                    "set config:zone:%s:roll_wait_peers to 0\n",
                    z->name, is_ksk ? "KSK" : "ZSK", why, z->name);
            *told = now;
        }
        return 0;
    }
    if (!*ok_since)
        *ok_since = targets[0] ? now : since;
    if (*ok_since > since)
        since = *ok_since;
    return now - since >= hold;
}

#define PARENT_DS_MAX_AGE 3600

/* Is one of the DS in `list` ("tag/alg/digesttype/hex,...") for this KSK? A digest that
 * cannot be computed here counts only if `unsure` is set. */
static int ds_list_has(const char *list, const char *zone, EVP_PKEY *key, int alg, int unsure) {
    uint8_t in[256 + 68], md[EVP_MAX_MD_SIZE];
    int nl = key ? name_to_wire(zone, in, 256) : -1;
    if (nl < 0)
        return 0;
    for (int i = 0; i < nl; i++) /* no label length is a capital letter */
        in[i] = (uint8_t) tolower(in[i]);
    int kl = dnskey_rdata_for(key, alg, 1, in + nl, 68);
    if (kl < 0)
        return 0;
    unsigned tag = keytag(in + nl, kl);
    while (*list) {
        unsigned t = 0, a = 0, d = 0;
        int at = 0;
        size_t len = strcspn(list, ",");
        if (sscanf(list, "%u/%u/%u/%n", &t, &a, &d, &at) == 3 && at && t == tag &&
            a == (unsigned) alg) {
            const EVP_MD *h = d == 1   ? EVP_sha1()
                              : d == 2 ? EVP_sha256()
                              : d == 4 ? EVP_sha384()
                                       : NULL;
            unsigned ml = 0;
            char hex[2 * EVP_MAX_MD_SIZE + 1] = "";
            if (h && EVP_Digest(in, (size_t) (nl + kl), md, &ml, h, NULL) == 1) {
                for (unsigned i = 0; i < ml; i++)
                    snprintf(hex + 2 * i, 3, "%02x", md[i]);
                if (len - (size_t) at == 2 * (size_t) ml &&
                    strncmp(list + at, hex, 2 * (size_t) ml) == 0)
                    return 1;
            } else if (unsure) {
                return 1;
            }
        }
        list += len + (list[len] == ',');
    }
    return 0;
}

/* Not a phase: the KSK in the HSM is lost, so it cannot sign a set with another one. The
 * parent takes the DS of the new one first, beside the old; then the zone changes over in one
 * step (RFC 6781 section 4.1.2, "Double-DS"). */
#define KROLL_REPLACE 7

/* Has the parent done its part, so that the KSK rollover of `z` may leave its phase
 * (CSA-KEY-004)? Double: every server of the parent has a DS for a new KSK. Retire: and
 * none has one for an old KSK, for as long as a resolver can still know it. If the parent
 * has no DS at all, there is no chain to break. `dns-secret ds-check` writes what it sees
 * to parent_ds:<zone>, "checked|unchanged since|TTL|on all servers|on any server".
 * config:zone:<z>:ksk_wait_ds = 0 switches this off. */
static int ksk_parent_ready(zone_entry_t *z, int phase, time_t since, long hold) {
    char k[300], v[8192] = "", *f[5] = {0}, *p = v;
    const char *why = NULL;
    time_t now = time(NULL);
    /* without the old KSK there is no other way than to have the new DS first */
    if (phase != KROLL_REPLACE && roll_cfg(z->name, "ksk_wait_ds", 1) == 0) {
        atomic_store(&z->ds_waiting, 0);
        return 1;
    }
    snprintf(k, sizeof(k), "parent_ds:%.255s", z->name);
    int rc = vk_get3(k, v, sizeof(v)), n = 0;
    while (n < 5 && p) {
        f[n++] = p;
        if ((p = strchr(p, '|')))
            *p++ = 0;
    }
    long long checked = atoll(f[0]);
    if (rc <= 0 || n != 5 || checked > now + 300 || now - checked > PARENT_DS_MAX_AGE) {
        why = "nobody has looked at its DS in the last hour: run dns-secret ds-check from a "
              "timer (README)";
    } else if (f[4][0]) {
        zone_keys_t *zk = zone_keys_get(z);
        const struct {
            EVP_PKEY *old, *new;
            int alg;
        } pair[2] = {{zk->ksk, zk->ksk_next, DNS_ALG_ECDSAP256SHA256},
                     {zk->ksk_ed, zk->ksk_ed_next, DNS_ALG_ED25519}};
        int has_new = 0, has_old = 0;
        for (int i = 0; i < 2; i++) {
            has_new |= ds_list_has(f[3], z->name, pair[i].new, pair[i].alg, 0);
            has_old |= ds_list_has(f[4], z->name, pair[i].old, pair[i].alg, 1);
        }
        zone_keys_put(zk);
        if (!has_new)
            why = "not every server of the parent has a DS for the new key";
        else if (phase == KROLL_RETIRE && has_old)
            why = "the parent still has the DS of the old key";
        else if (phase == KROLL_REPLACE && now - atoll(f[1]) <= atoll(f[2]))
            why = "resolvers may not have the DS of the new key yet";
        else if (phase == KROLL_RETIRE && now - atoll(f[1]) <= atoll(f[2]))
            why = "resolvers may still have the DS of the old key";
    }
    if (atomic_load(&z->ds_waiting) != phase)
        z->ds_told = 0;
    atomic_store(&z->ds_waiting, why ? phase : 0);
    if (why && now - since >= hold && now - z->ds_told >= 3600) {
        dns_log(LOG_WARNING,
                "[Rollover] %s: the KSK rollover waits for the parent zone: %s. Without a DS "
                "that matches, the zone would be bogus\n",
                z->name, why);
        z->ds_told = now;
    }
    return !why;
}

/* The next step only when no failover can undo the last one any more. */
static int roll_confirmed(const zone_entry_t *z) {
    static atomic_int waiting = 0;
    int ok = vk_confirm_all();
    if (!ok && !atomic_exchange(&waiting, 1))
        dns_log(LOG_ERR,
                "[Rollover] %s: no replica of Valkey confirms what is stored — the next "
                "step waits\n",
                z->name);
    else if (ok)
        atomic_store(&waiting, 0);
    return ok;
}

static void rollover_tick(void) {
    time_t now = time(NULL);
    pthread_mutex_lock(&g_zones_mutex);
    int n = g_zone_count;
    pthread_mutex_unlock(&g_zones_mutex);
    for (int i = 0; i < n; i++) {
        zone_entry_t *z = &g_zones[i];
        if (!z->active || z->is_view)
            continue; /* deprovisioned catalog member, or a view — no key rollover */
        if (zone_dnssec_ensure(z) < 0)
            continue; /* keys unreadable: this was the retry */
        zone_keys_t *zk = zone_keys_get(z);
        hsm_check_expiry(z, zk);
        if (g_zone_secondary) {
            zone_keys_put(zk);
            continue; /* its keys, and the phase, are copies: the primary decides */
        }
        if (zk->ksk_hsm || zk->ksk_next_hsm)
            hsm_ask(z->name, zk);
        int phase = zk->roll_phase, kphase = zk->ksk_roll_phase, zprep = zk->zsk_prep;
        time_t since = zk->roll_since, created = zk->zsk_created, revoked = zk->ksk_rev_since;
        zone_keys_put(zk);
        if (revoked && now - revoked >= roll_cfg(z->name, "ksk_revoke_hold", REVOKE_HOLD) &&
            roll_confirmed(z))
            revoked_finish(z);
        if (zprep) {
            if (hsm_may_go_to(z, ROLL_PUBLISH, kphase) && roll_confirmed(z))
                rollover_to(z, "publish");
        } else if (phase == ROLL_NONE) {
            /* Manual request: control plane sets a new value at
             * config:zone:<z>:zsk_rollover_request; dnsd records the last value
             * it handled in its own namespace (dnssec:*), so it is edge-triggered
             * without dnsd writing config:*. */
            long req = roll_cfg(z->name, "zsk_rollover_request", 0);
            char sk[360], sv[64] = "";
            snprintf(sk, sizeof(sk), "dnssec:%.255s:zsk_rollover_seen", z->name);
            if (vk_get3(sk, sv, sizeof(sv)) < 0)
                continue; /* cannot tell whether this request was already done */
            long seen = sv[0] ? atol(sv) : 0;
            int manual = (req > 0 && req != seen);
            long validity = roll_cfg(z->name, "zsk_validity", 0); /* 0 = no auto-roll */
            int age_due = (validity > 0 && (now - created) >= validity);
            if ((manual || age_due) && roll_confirmed(z)) {
                rollover_start(z);
                if (manual) {
                    char b[32];
                    snprintf(b, sizeof(b), "%ld", req);
                    vk_set(sk, b, 0);
                }
            }
        } else if (phase == ROLL_PUBLISH) {
            if (roll_may_go_on(z, 0, phase, since,
                               roll_cfg(z->name, "rollover_publish_hold", 3600)) &&
                roll_confirmed(z))
                rollover_to(z, "commit");
        } else if (phase == ROLL_COMMIT) {
            if (roll_may_go_on(z, 0, phase, since,
                               roll_cfg(z->name, "rollover_commit_hold", 3600)) &&
                hsm_may_go_to(z, ROLL_DONE, kphase) && roll_confirmed(z))
                rollover_finish(z);
        }

        /* KSK rollover (RFC 6781 §4.1.2). Independent of the ZSK roll, but we do
         * not *start* one while a ZSK roll is mid-flight, to limit DNSKEY churn. */
        zk = zone_keys_get(z);
        kphase = zk->ksk_roll_phase;
        phase = zk->roll_phase;
        time_t ksince = zk->ksk_roll_since, kcreated = zk->ksk_created;
        int zsk_idle = (zk->roll_phase == ROLL_NONE && !zk->zsk_prep);
        int kprep = zk->ksk_prep, khsm = zk->ksk_hsm;
        zone_keys_put(zk);
        if (zsk_idle && kphase == KROLL_NONE)
            atomic_store(&z->peers_waiting, 0);
        if (kphase == KROLL_NONE && kprep != KPREP_REPLACE)
            atomic_store(&z->ds_waiting, 0);
        if (kprep == KPREP_SIGN) {
            if (zsk_idle && hsm_may_go_to(z, phase, KROLL_DOUBLE) && roll_confirmed(z))
                ksk_rollover_to(z, "double");
        } else if (kprep == KPREP_REPLACE) {
            if (ksk_parent_ready(z, KROLL_REPLACE, ksince, 0) &&
                hsm_may_go_to(z, phase, ROLL_DONE) && roll_confirmed(z))
                ksk_rollover_finish(z);
        } else if (kphase == KROLL_NONE) {
            long req = roll_cfg(z->name, "ksk_rollover_request", 0);
            char sk[360], sv[64] = "";
            snprintf(sk, sizeof(sk), "dnssec:%.255s:ksk_rollover_seen", z->name);
            if (vk_get3(sk, sv, sizeof(sv)) < 0)
                continue; /* cannot tell whether this request was already done */
            long seen = sv[0] ? atol(sv) : 0;
            int manual = (req > 0 && req != seen);
            long validity = roll_cfg(z->name, "ksk_validity", 0); /* 0 = no auto-roll */
            int age_due = (validity > 0 && (now - kcreated) >= validity);
            if (khsm && (manual || age_due)) {
                if (now - z->hsm_told >= 86400) {
                    dns_log(LOG_WARNING,
                            "[Rollover] %s: its KSK is in an HSM: only ksk-signer starts a "
                            "rollover. The request or ksk_validity is ignored\n",
                            z->name);
                    z->hsm_told = now;
                }
            } else if ((manual || age_due) && zsk_idle && roll_confirmed(z)) {
                ksk_rollover_start(z);
                if (manual) {
                    char b[32];
                    snprintf(b, sizeof(b), "%ld", req);
                    vk_set(sk, b, 0);
                }
            }
        } else if (kphase == KROLL_DOUBLE) {
            long hold = roll_cfg(z->name, "ksk_publish_hold", 3600);
            int same = roll_may_go_on(z, 1, kphase, ksince, hold);
            if (ksk_parent_ready(z, kphase, ksince, hold) && same &&
                hsm_may_go_to(z, phase, KROLL_RETIRE) && roll_confirmed(z))
                ksk_rollover_to(z, "retire");
        } else if (kphase == KROLL_RETIRE) {
            long hold = roll_cfg(z->name, "ksk_commit_hold", 3600);
            int same = roll_may_go_on(z, 1, kphase, ksince, hold);
            if (ksk_parent_ready(z, kphase, ksince, hold) && same &&
                hsm_may_go_to(z, phase, ROLL_DONE) && roll_confirmed(z))
                ksk_rollover_finish(z);
        }
    }
    /* Catalog membership lives under zone:* (not subscribed), so the periodic
     * tick is the live-pickup path for RFC 9432 provisioning/deprovisioning. */
    catalog_scan_all();
}

static void *rollover_thread(void *arg) {
    (void) arg;
    for (;;) {
        long tick = roll_cfg("", "rollover_tick_secs", 30);
        if (tick < 1)
            tick = 1;
        sleep((unsigned) tick);
        if (store_ok())
            rollover_tick();
    }
    return NULL;
}
/* Per-zone NSEC3 / denial config (config:zone:<z>:*), defaulting to the legacy
 * global config:* values which seed the primary zone. */
static void zone_apply_config(zone_entry_t *z) {
    /* CSA-CONC-002: work out the final values first and write only what changes.
     * Queries read these without a lock; writing the global value and then the
     * zone's own let them see the wrong one on every config reload. */
    int iters = g_nsec3_iters, use3 = g_dnssec_use_nsec3;
    char salt[sizeof(z->nsec3_salt)];
    safe_strcpy(salt, g_nsec3_salt, sizeof(salt));
    if (strcasecmp(z->name, g_zone_name) != 0) { /* the primary uses the globals as-is */
        char k[320], v[128];
        snprintf(k, sizeof(k), "config:zone:%s:nsec3_iters", z->name);
        if (vk_get(k, v, sizeof(v)) && v[0])
            iters = atoi(v);
        snprintf(k, sizeof(k), "config:zone:%s:nsec3_salt", z->name);
        if (vk_get(k, v, sizeof(v)))
            safe_strcpy(salt, v, sizeof(salt));
        snprintf(k, sizeof(k), "config:zone:%s:dnssec_nsec_mode", z->name);
        if (vk_get(k, v, sizeof(v)) && v[0])
            use3 = (strcasecmp(v, "nsec") == 0) ? 0 : 1;
        snprintf(k, sizeof(k), "config:zone:%s:soa_ttl", z->name);
        if (vk_get(k, v, sizeof(v)) && v[0]) {
            uint32_t ttl = (uint32_t) strtoul(v, NULL, 10);
            if (z->soa_ttl != ttl)
                z->soa_ttl = ttl;
        }
    }
    if (z->nsec3_iters != iters)
        z->nsec3_iters = iters;
    if (strcmp(z->nsec3_salt, salt) != 0)
        safe_strcpy(z->nsec3_salt, salt, sizeof(z->nsec3_salt));
    if (z->dnssec_use_nsec3 != use3)
        z->dnssec_use_nsec3 = use3;
}
/* Seed/refresh the primary zone (config:zone_name) from the legacy global
 * config:* values, so a single-zone deployment with no zone_table:* entry still
 * has one fully-populated zone, and live config:* edits propagate to it. */
static void seed_primary_zone(void) {
    if (!g_zone_name[0])
        return;
    char mname[300], rname[300];
    snprintf(mname, sizeof(mname), "ns1.%s", g_zone_name);
    snprintf(rname, sizeof(rname), "hostmaster.%s", g_zone_name);
    zone_upsert(g_zone_name, g_soa_mname[0] ? g_soa_mname : mname,
                g_soa_rname[0] ? g_soa_rname : rname, zone_serial_now(NULL), g_soa_refresh,
                g_soa_retry, g_soa_expire, g_soa_minimum, g_soa_ttl, g_axfr_allow,
                g_notify_targets);
}
static void zones_post_load(void) {
    pthread_mutex_lock(&g_zones_mutex);
    int n = g_zone_count;
    pthread_mutex_unlock(&g_zones_mutex);
    for (int i = 0; i < n; i++) {
        if (!g_zones[i].active)
            continue; /* deprovisioned catalog member — leave its keys untouched */
        zone_apply_config(&g_zones[i]);
        zone_dnssec_ensure(&g_zones[i]);
        zonemd_seed_if_stale(&g_zones[i]);
        const char *base = g_zones[i].is_view ? dns_view_base(g_zones[i].name) : NULL;
        const zone_entry_t *of = base ? zone_for_qname(base) : NULL;
        if (base && (!of || strcasecmp(of->name, base) != 0))
            dns_log(LOG_WARNING, "[Zone] %s is a view of a zone that is not served: ignored\n",
                    g_zones[i].name);
    }
}
static void dnssec_init(void) {
    zones_post_load();
}

/* ==========================================================================
 * Catalog zones (RFC 9432) — bulk provisioning of member zones
 *
 * A catalog zone is an ordinary authoritative zone (it has a zone_table:<cat>
 * entry, so dnsd serves it and secondaries can AXFR it) that additionally
 * carries the RFC 9432 schema-version record  version.<cat> TXT "2"  and a list
 * of member zones as  <id>.zones.<cat> PTR <member-zone>.  dnsd consumes that
 * list and provisions each member into its in-memory zone table — deriving SOA
 * names from the member, inheriting the catalog's SOA timers / transfer ACL /
 * NOTIFY targets, and generating per-zone DNSSEC keys via the normal path — so
 * an operator gets a new signed zone just by adding a PTR, with no per-zone
 * zone_table:* edit.  Members dropped from the catalog are deactivated.
 *
 * Boundary (CLAUDE.md): dnsd only READS the catalog (zone:<cat>:* records,
 * written by the control plane) and writes only what it already owns for a
 * provisioned zone (dnssec:<member>:* keys).  It never writes zone_table:* —
 * provisioning is purely in-memory, re-derived from the catalog on every scan.
 *
 * Scans run at boot, on config:* / zone_table:* changes, and once per rollover
 * tick.  Catalog membership lives under zone:* (which dnsd does not subscribe
 * to), so the periodic tick is the live-pickup path — the same poll model a
 * catalog consumer uses anyway.
 * ======================================================================= */

/* True if `cat` carries the RFC 9432 §4.1 schema-version record
 * (version.<cat> TXT "2").  Creating that record is what opts a zone in. */
static int catalog_is_catalog_zone(const char *cat) {
    char k[768];
    snprintf(k, sizeof(k), "zone:%.255s:TXT:version.%.255s", cat, cat);
    char v[128] = "";
    if (!vk_get(k, v, sizeof(v)) || !v[0])
        return 0;
    const char *p = strchr(v, '|'); /* value is the usual ttl|rdata */
    p = p ? p + 1 : v;
    while (*p == ' ' || *p == '"') /* tolerate quoting / whitespace */
        p++;
    return p[0] == '2' && (p[1] == 0 || p[1] == ' ' || p[1] == '"');
}

/* Enumerate member zone names from a catalog: keys
 *   zone:<cat>:PTR:<id>.zones.<cat>  →  value = PTR target (the member zone).
 * Returns the count and fills out[] (each NUL-terminated, <256 chars). */
static int catalog_members(const char *cat, char out[][256], int max) {
    char pat[768];
    snprintf(pat, sizeof(pat), "zone:%.255s:PTR:*.zones.%.255s", cat, cat);
    char **keys;
    int nk = vk_list_keys(pat, &keys); /* SCAN cursor loop, ADR-004 */
    int n = 0;
    for (int i = 0; i < nk; i++) {
        char v[512] = "";
        if (n < max && vk_get(keys[i], v, sizeof(v)) && v[0]) {
            const char *p = strchr(v, '|'); /* strip optional ttl| prefix */
            p = p ? p + 1 : v;
            char m[256];
            safe_strcpy(m, p, sizeof(m));
            size_t ml = strlen(m);
            if (ml && m[ml - 1] == '.')
                m[ml - 1] = 0; /* drop trailing dot */
            if (m[0]) {
                int dup = 0; /* a member listed twice is provisioned once */
                for (int j = 0; j < n; j++)
                    if (strcasecmp(out[j], m) == 0) {
                        dup = 1;
                        break;
                    }
                if (!dup)
                    safe_strcpy(out[n++], m, sizeof(out[0]));
            }
        }
        free(keys[i]);
    }
    free(keys);
    return n;
}

/* Find a zone slot by name (caller holds g_zones_mutex). */
static int catalog_find_zone_idx(const char *name) {
    for (int i = 0; i < g_zone_count; i++)
        if (strcasecmp(g_zones[i].name, name) == 0)
            return i;
    return -1;
}

/* SOA/transfer template a catalog hands to its members. Copied out of the live
 * zone_entry_t so we never read its key pointers as if they were template data. */
typedef struct {
    char name[256];
    uint32_t refresh, retry, expire, minimum, soa_ttl;
    char axfr_allow[1024];
    char notify_targets[1024];
} catalog_tmpl_t;

/* Provision (or re-affirm) one catalog member zone. Returns its slot index, or
 * -1 on capacity exhaustion. Never overrides an operator-defined zone or a
 * member owned by a different catalog, and never disturbs the SOA serial / keys
 * of a member it has already provisioned (re-affirm is just active=1). */
static int catalog_provision_member(const char *cat, const char *member,
                                    const catalog_tmpl_t *tmpl) {
    pthread_mutex_lock(&g_zones_mutex);
    int idx = catalog_find_zone_idx(member);
    if (idx >= 0) {
        const char *orig = g_zones[idx].catalog_origin;
        if (!orig[0]) { /* operator-defined zone with this name — leave it alone */
            pthread_mutex_unlock(&g_zones_mutex);
            return idx;
        }
        if (strcasecmp(orig, cat) != 0) { /* owned by another catalog */
            pthread_mutex_unlock(&g_zones_mutex);
            dns_log(LOG_WARNING,
                    "[Catalog] %s: member %s already provisioned by catalog %s — skipping\n", cat,
                    member, orig);
            return idx;
        }
        g_zones[idx].active = 1; /* ours: re-affirm without touching serial/keys */
        pthread_mutex_unlock(&g_zones_mutex);
        return idx;
    }
    pthread_mutex_unlock(&g_zones_mutex);

    /* Fresh provisioning: derive SOA names from the member, inherit timers / ACL
     * / NOTIFY from the catalog, restore the persisted serial if any. */
    char mname[300], rname[300];
    snprintf(mname, sizeof(mname), "ns1.%.255s", member);
    snprintf(rname, sizeof(rname), "hostmaster.%.255s", member);
    uint32_t serial = zone_serial_load(member, 1);
    idx = zone_upsert(member, mname, rname, serial, tmpl->refresh, tmpl->retry, tmpl->expire,
                      tmpl->minimum, tmpl->soa_ttl, tmpl->axfr_allow, tmpl->notify_targets);
    if (idx < 0) {
        dns_log(LOG_WARNING, "[Catalog] %s: cannot provision %s — zone table full (MAX_ZONES=%d)\n",
                cat, member, MAX_ZONES);
        return -1;
    }
    pthread_mutex_lock(&g_zones_mutex);
    safe_strcpy(g_zones[idx].catalog_origin, cat, sizeof(g_zones[idx].catalog_origin));
    g_zones[idx].active = 1;
    pthread_mutex_unlock(&g_zones_mutex);
    zone_apply_config(&g_zones[idx]);
    zone_dnssec_ensure(&g_zones[idx]);
    dns_log(LOG_NOTICE, "[Catalog] %s: provisioned member zone %s\n", cat, member);
    return idx;
}

/* Reconcile every catalog zone's membership against the in-memory zone table:
 * provision newly-listed members, deactivate members no longer listed. */
static void catalog_scan_all(void) {
    pthread_mutex_lock(&g_catalog_mutex); /* one scan at a time (boot/keyspace/rollover) */

    /* Snapshot candidate catalog zones (a catalog must be a served zone) and the
     * template each would hand its members; detection needs Valkey, so it is done
     * below outside g_zones_mutex. */
    catalog_tmpl_t cand[MAX_ZONES];
    int ncand = 0;
    pthread_mutex_lock(&g_zones_mutex);
    for (int i = 0; i < g_zone_count && ncand < MAX_ZONES; i++) {
        if (!g_zones[i].active || g_zones[i].catalog_origin[0] || g_zones[i].is_view)
            continue; /* inactive, a view, or itself a catalog member — not a catalog */
        zone_entry_t *z = &g_zones[i];
        catalog_tmpl_t *t = &cand[ncand++];
        safe_strcpy(t->name, z->name, sizeof(t->name));
        t->refresh = z->soa_refresh;
        t->retry = z->soa_retry;
        t->expire = z->soa_expire;
        t->minimum = z->soa_minimum;
        t->soa_ttl = z->soa_ttl;
        safe_strcpy(t->axfr_allow, z->axfr_allow, sizeof(t->axfr_allow));
        safe_strcpy(t->notify_targets, z->notify_targets, sizeof(t->notify_targets));
    }
    pthread_mutex_unlock(&g_zones_mutex);

    int seen[MAX_ZONES];
    memset(seen, 0, sizeof(seen));
    for (int c = 0; c < ncand; c++) {
        if (!catalog_is_catalog_zone(cand[c].name))
            continue;
        char members[MAX_ZONES][256];
        int nm = catalog_members(cand[c].name, members, MAX_ZONES);
        for (int m = 0; m < nm; m++) {
            if (strcasecmp(members[m], cand[c].name) == 0)
                continue; /* a catalog cannot be its own member */
            int idx = catalog_provision_member(cand[c].name, members[m], &cand[c]);
            if (idx >= 0 && idx < MAX_ZONES)
                seen[idx] = 1;
        }
    }

    /* Deprovision: catalog-owned slots not reaffirmed this scan. */
    pthread_mutex_lock(&g_zones_mutex);
    for (int i = 0; i < g_zone_count && i < MAX_ZONES; i++) {
        zone_entry_t *z = &g_zones[i];
        if (z->active && z->catalog_origin[0] && !seen[i]) {
            z->active = 0;
            dns_log(LOG_NOTICE,
                    "[Catalog] deprovisioned member zone %s (no longer in catalog %s)\n", z->name,
                    z->catalog_origin);
        }
    }
    pthread_mutex_unlock(&g_zones_mutex);

    pthread_mutex_unlock(&g_catalog_mutex);
}

/* ==========================================================================
 * NSEC3 helpers (RFC 5155) — hashed denial of existence
 * ======================================================================= */

/* RFC 5155 Sec 5: base32hex encoding */

/* RFC 9824 §4 compact NSEC3: owner = base32hex(H(qname)).<zone>, Next Hashed
 * Owner Name = H(qname) + 1 (the immediate successor of the hash, so the
 * record covers no other name), flags 0. Bitmap: NXNAME only for a name that
 * does not exist; otherwise the types present plus RRSIG. Uses the zone's
 * configured salt/iterations (RFC 9824/9276 recommend 0 iterations and an
 * empty salt — the defaults). Returns the rdata length or -1. */
static int nsec3_compact_rdata(const char *qname, const uint16_t *types, int ntypes, int nxname,
                               uint8_t *out, int outlen, char *owner, size_t ownersz) {
    const char *zsalt = t_zone ? t_zone->nsec3_salt : g_nsec3_salt;
    int ziters = t_zone ? t_zone->nsec3_iters : g_nsec3_iters;
    const char *zname = t_zone ? t_zone->name : g_zone_name;
    uint8_t salt[16] = {0};
    int saltlen = 0;
    if (zsalt[0]) {
        saltlen = hex_dec(zsalt, salt, sizeof(salt));
        if (saltlen < 0)
            return -1;
    }
    uint8_t h[20];
    nsec3_hash_raw(qname, salt, saltlen, ziters, h);
    char b32[64];
    base32hex_enc(h, 20, b32, sizeof(b32));
    int on = snprintf(owner, ownersz, "%s.%s", b32, zname);
    if (on < 0 || (size_t) on >= ownersz)
        return -1;
    strlower(owner);
    uint8_t next[20];
    memcpy(next, h, 20);
    for (int i = 19; i >= 0; i--) /* 160-bit big-endian increment (wraps) */
        if (++next[i] != 0)
            break;
    if (outlen < 6 + saltlen + 21)
        return -1;
    int op = 0;
    out[op++] = NSEC3_ALG_SHA1;
    out[op++] = 0; /* flags: no opt-out */
    out[op++] = (uint8_t) ((ziters >> 8) & 0xFF);
    out[op++] = (uint8_t) (ziters & 0xFF);
    out[op++] = (uint8_t) saltlen;
    memcpy(out + op, salt, (size_t) saltlen);
    op += saltlen;
    out[op++] = 20;
    memcpy(out + op, next, 20);
    op += 20;
    uint16_t bt[64];
    int nb = 0;
    if (nxname) {
        bt[nb++] = DNS_TYPE_NXNAME;
    } else {
        for (int i = 0; i < ntypes && nb < 62; i++)
            bt[nb++] = types[i];
        if (nb > 1 || (nb == 1 && bt[0] != DNS_TYPE_NS)) /* NS alone: a delegation, not signed */
            bt[nb++] = DNS_TYPE_RRSIG;
    }
    int bl = type_bitmap_encode(bt, nb, out + op, outlen - op);
    if (bl < 0)
        return -1;
    return op + bl;
}

/* ==========================================================================
 * TSIG authentication (RFC 8945)
 * ======================================================================= */
typedef struct {
    char key_name[256];
    char alg_name[64]; /* e.g. "hmac-sha256." — for algorithm negotiation */
    uint8_t mac[64];   /* enlarged for SHA-512 (64 bytes) */
    int mac_len;
    uint32_t time_high;
    uint64_t time_low;
    uint16_t fudge;
    uint16_t orig_id;
    uint16_t error;
} tsig_rr_t;

/* RFC 8945 §5.4.2: a response's MAC input is prepended with the request's MAC
 * (length-prefixed).  tsig_verify stashes the request MAC here on success;
 * tsig_append consumes (and clears) it when computing the response MAC.
 * Per-thread because each request runs on its own worker. */
static __thread uint8_t g_tsig_req_mac[64];
static __thread int g_tsig_req_mac_len;
/* Bytes the reply being built must leave for its TSIG RR (0: it gets none). */
static __thread int t_tsig_room;

/* Find and parse a TSIG RR from the additional section.
   Returns pointer to start of TSIG record in pkt, fills t, or NULL if absent. */
static const uint8_t *tsig_find(const uint8_t *pkt, int plen, tsig_rr_t *t) {
    if (plen < 12)
        return NULL;
    const dns_hdr_t *h = (const dns_hdr_t *) pkt;
    int ar = ntohs(h->arcount);
    if (ar == 0)
        return NULL;
    /* Skip header, questions, answers, authority */
    int off = 12;
    int skip = ntohs(h->qdcount) + ntohs(h->ancount) + ntohs(h->nscount);
    for (int i = 0; i < skip; i++) {
        int a = /* name_from_wire inline: */ off;
        /* skip name */
        for (;;) {
            if (a >= plen)
                return NULL;
            uint8_t c = pkt[a];
            if ((c & 0xC0) == 0xC0) {
                a += 2;
                break;
            }
            if (c == 0) {
                a++;
                break;
            }
            a += c + 1;
        }
        if (a + 4 > plen)
            return NULL;
        a += 4; /* type+class */
        /* skip rdlen if RR (not question) */
        if (i >= ntohs(h->qdcount)) {
            if (a + 6 > plen)
                return NULL;
            uint16_t rdlen = ((uint16_t) pkt[a + 4] << 8) | pkt[a + 5];
            a += 6 + rdlen;
        }
        off = a;
    }
    /* Scan additional RRs for TSIG */
    for (int i = 0; i < ar; i++) {
        int a = off;
        int orig_off = a;
        /* skip name */
        for (;;) {
            if (a >= plen)
                return NULL;
            uint8_t c = pkt[a];
            if ((c & 0xC0) == 0xC0) {
                a += 2;
                break;
            }
            if (c == 0) {
                a++;
                break;
            }
            a += c + 1;
        }
        if (a + 10 > plen)
            return NULL;
        uint16_t rtype = ((uint16_t) pkt[a] << 8) | pkt[a + 1];
        uint16_t rdlen = ((uint16_t) pkt[a + 8] << 8) | pkt[a + 9];
        if (rtype == 250 /*TSIG*/) {
            /* Parse TSIG RDATA */
            int rd_off = a + 10;
            if (rd_off + rdlen > plen)
                return NULL;
            /* key name already in name[] – re-parse */
            {
                const uint8_t *p2 = pkt + orig_off;
                int opos = 0;
                for (;;) {
                    uint8_t c2 = *p2;
                    if (c2 == 0) {
                        break;
                    }
                    if ((c2 & 0xC0) == 0xC0) {
                        /* compression pointer: the name ends here */
                        break;
                    }
                    /* bounds: dot + label (c2 bytes) must fit in 255 chars */
                    int dot = (opos > 0) ? 1 : 0;
                    if (opos + dot + c2 >= (int) sizeof(t->key_name) - 1) {
                        opos = 0;
                        break;
                    }
                    if (dot)
                        t->key_name[opos++] = '.';
                    memcpy(t->key_name + opos, p2 + 1, c2);
                    opos += c2;
                    p2 += c2 + 1;
                }
                t->key_name[opos] = 0;
                strlower(t->key_name);
            }
            /* capture alg name — CSA-MEM-002: each label must lie inside the
             * TSIG RDATA and be a plain label (RFC 8945 §4.2: no compression) */
            int rp = rd_off;
            const int rd_end = rd_off + rdlen;
            {
                int apos = 0;
                for (;;) {
                    if (rp >= rd_end)
                        return NULL;
                    uint8_t c = pkt[rp];
                    if (c == 0) {
                        rp++;
                        break;
                    }
                    if (c > 63 || rp + 1 + c > rd_end)
                        return NULL;
                    int dot = (apos > 0) ? 1 : 0;
                    if (apos + dot + (int) c < (int) sizeof(t->alg_name) - 1) {
                        if (dot)
                            t->alg_name[apos++] = '.';
                        memcpy(t->alg_name + apos, pkt + rp + 1, c);
                        apos += c;
                    }
                    rp += c + 1;
                }
                if (apos < (int) sizeof(t->alg_name))
                    t->alg_name[apos] = '.';
                t->alg_name[sizeof(t->alg_name) - 1] = 0;
                strlower(t->alg_name);
            }
            if (rp + 10 > plen)
                return NULL;
            t->time_high = ((uint32_t) pkt[rp] << 8) | pkt[rp + 1];
            rp += 2;
            t->time_low = ((uint64_t) pkt[rp] << 24) | ((uint64_t) pkt[rp + 1] << 16) |
                          ((uint64_t) pkt[rp + 2] << 8) | pkt[rp + 3];
            rp += 4;
            t->fudge = ((uint16_t) pkt[rp] << 8) | pkt[rp + 1];
            rp += 2;
            t->mac_len = ((uint16_t) pkt[rp] << 8) | pkt[rp + 1];
            rp += 2;
            if (t->mac_len > 64 || rp + t->mac_len > plen)
                return NULL;
            memcpy(t->mac, pkt + rp, t->mac_len);
            rp += t->mac_len;
            if (rp + 6 > plen)
                return NULL;
            t->orig_id = ((uint16_t) pkt[rp] << 8) | pkt[rp + 1];
            rp += 2;
            t->error = ((uint16_t) pkt[rp] << 8) | pkt[rp + 1];
            return pkt + orig_off;
        }
        off = a + 10 + rdlen;
    }
    return NULL;
}

/* TSIG verification results (RFC 8945 §5.2). TSIG_OK is the only "accepted"
 * value; every caller compares against it explicitly. The negative values are
 * the RFC 8945 TSIG error codes, negated. */
enum { TSIG_OK = 1, TSIG_ABSENT = 0, TSIG_BADSIG = -16, TSIG_BADKEY = -17, TSIG_BADTIME = -18 };

#define TSIG_ERR_BADSIG 16
#define TSIG_ERR_BADKEY 17
#define TSIG_ERR_BADTIME 18
/* The one algorithm this server speaks (RFC 8945 §6: mandatory to implement).
 * No negotiation: anything else is BADKEY. */
#define TSIG_ALG_NAME "hmac-sha256."
#define TSIG_ALG_WIRE "\x0bhmac-sha256\x00"
#define TSIG_ALG_WIRE_LEN 13
#define TSIG_DIGEST "SHA256"

/* Copy a wire-derived (attacker-controlled) name for logging, replacing any
 * non-printable byte so it cannot forge log lines. */
static const char *tsig_log_name(char *dst, size_t dsz, const char *src) {
    size_t i = 0;
    for (; src[i] && i + 1 < dsz; i++)
        dst[i] = (src[i] >= 0x20 && src[i] < 0x7f) ? src[i] : '?';
    dst[i] = 0;
    return dst;
}

/* Key names compare case-insensitively, ignoring one trailing dot. */
static int tsig_name_eq(const char *a, const char *b) {
    size_t la = strlen(a);
    size_t lb = strlen(b);
    if (la > 0 && a[la - 1] == '.')
        la--;
    if (lb > 0 && b[lb - 1] == '.')
        lb--;
    return la > 0 && la == lb && strncasecmp(a, b, la) == 0;
}

/* Verify the TSIG on a request (RFC 8945 §5.2), in the RFC's order: key name,
 * algorithm, MAC, and only then the time window — an unauthenticated time
 * value must not influence the outcome. The accepted fudge is the request's,
 * capped at TSIG_FUDGE so a client cannot widen its own window.
 * On TSIG_OK or TSIG_BADTIME the request MAC is stashed in g_tsig_req_mac for
 * the (signed) response; BADSIG/BADKEY responses are unsigned. If `out` is
 * non-NULL it receives the parsed TSIG RR (zeroed when absent). */
static int tsig_verify(const uint8_t *pkt, int plen, tsig_rr_t *out) {
    g_tsig_req_mac_len = 0; /* clear any stale state */
    tsig_rr_t t;
    memset(&t, 0, sizeof(t));
    if (out)
        memset(out, 0, sizeof(*out));
    if (g_tsig_secret_len <= 0)
        return TSIG_ABSENT;
    const uint8_t *tsig_rr = tsig_find(pkt, plen, &t);
    if (!tsig_rr)
        return TSIG_ABSENT;
    if (out)
        *out = t;
    if (!tsig_name_eq(t.key_name, g_tsig_key_name))
        return TSIG_BADKEY;
    if (strcmp(t.alg_name, TSIG_ALG_NAME) != 0)
        return TSIG_BADKEY;
    /* Build signing data: (pkt minus TSIG) + TSIG variables */
    int pkt_minus_tsig_len = (int) (tsig_rr - pkt);
    if (pkt_minus_tsig_len <= 0)
        return TSIG_BADSIG;
    /* Patch arcount -= 1 */
    uint8_t *tmp = malloc((size_t) pkt_minus_tsig_len);
    if (!tmp)
        return TSIG_BADSIG;
    memcpy(tmp, pkt, pkt_minus_tsig_len);
    uint16_t ar = ((uint16_t) tmp[10] << 8) | tmp[11];
    ar--;
    tmp[10] = ar >> 8;
    tmp[11] = ar & 0xFF;
    /* TSIG variables */
    uint8_t vars[512];
    int vp = 0;
    /* key name wire */
    {
        char *sp5 = NULL;
        char tmp2[256];
        safe_strcpy(tmp2, t.key_name, sizeof(tmp2));
        char *lbl = strtok_r(tmp2, ".", &sp5);
        while (lbl) {
            int ll = (int) strlen(lbl);
            vars[vp++] = (uint8_t) ll;
            memcpy(vars + vp, lbl, ll);
            vp += ll;
            lbl = strtok_r(NULL, ".", &sp5);
        }
        vars[vp++] = 0;
    }
    /* class=ANY, ttl=0 */
    vars[vp++] = 0;
    vars[vp++] = 255;
    vars[vp++] = 0;
    vars[vp++] = 0;
    vars[vp++] = 0;
    vars[vp++] = 0;
    memcpy(vars + vp, TSIG_ALG_WIRE, TSIG_ALG_WIRE_LEN);
    vp += TSIG_ALG_WIRE_LEN;
    /* time signed */
    vars[vp++] = (uint8_t) (t.time_high >> 8);
    vars[vp++] = (uint8_t) (t.time_high & 0xFF);
    vars[vp++] = (uint8_t) ((t.time_low >> 24) & 0xFF);
    vars[vp++] = (uint8_t) ((t.time_low >> 16) & 0xFF);
    vars[vp++] = (uint8_t) ((t.time_low >> 8) & 0xFF);
    vars[vp++] = (uint8_t) (t.time_low & 0xFF);
    vars[vp++] = t.fudge >> 8;
    vars[vp++] = t.fudge & 0xFF;
    vars[vp++] = t.error >> 8;
    vars[vp++] = t.error & 0xFF;
    vars[vp++] = 0;
    vars[vp++] = 0; /* other len = 0 */
    /* Compute HMAC — any OpenSSL failure fails closed (BADSIG). */
    uint8_t mac[64];
    size_t ml2 = 0;
    int crypto_ok = 0;
    EVP_MAC *evp_mac = EVP_MAC_fetch(NULL, "HMAC", NULL);
    EVP_MAC_CTX *mctx = evp_mac ? EVP_MAC_CTX_new(evp_mac) : NULL;
    if (mctx) {
        OSSL_PARAM params[2];
        params[0] = OSSL_PARAM_construct_utf8_string("digest", (char *) TSIG_DIGEST, 0);
        params[1] = OSSL_PARAM_construct_end();
        crypto_ok = EVP_MAC_init(mctx, g_tsig_secret, g_tsig_secret_len, params) == 1 &&
                    EVP_MAC_update(mctx, tmp, pkt_minus_tsig_len) == 1 &&
                    EVP_MAC_update(mctx, vars, vp) == 1 &&
                    EVP_MAC_final(mctx, mac, &ml2, sizeof(mac)) == 1;
    }
    free(tmp);
    EVP_MAC_CTX_free(mctx);
    EVP_MAC_free(evp_mac);
    if (!crypto_ok)
        return TSIG_BADSIG;
    /* Full-length MAC only — a truncated MAC is never accepted. */
    if (ml2 != (size_t) t.mac_len || CRYPTO_memcmp(mac, t.mac, ml2) != 0)
        return TSIG_BADSIG;
    /* MAC is valid: a BADTIME response is signed with it too. */
    if (t.mac_len > 0 && t.mac_len <= (int) sizeof(g_tsig_req_mac)) {
        memcpy(g_tsig_req_mac, t.mac, t.mac_len);
        g_tsig_req_mac_len = t.mac_len;
    }
    uint64_t signed_at = ((uint64_t) t.time_high << 32) | t.time_low;
    uint64_t fudge = t.fudge < TSIG_FUDGE ? t.fudge : TSIG_FUDGE;
    uint64_t now = (uint64_t) time(NULL);
    uint64_t skew = now > signed_at ? now - signed_at : signed_at - now;
    if (skew > fudge)
        return TSIG_BADTIME;
    return TSIG_OK;
}

/* Our key name in canonical wire form: lower case, uncompressed (RFC 8945 §4.3.3).
 * -1 if config:tsig_key_name is not a valid name. */
static int tsig_key_wire(uint8_t out[256]) {
    char name[256];
    safe_strcpy(name, g_tsig_key_name, sizeof(name));
    strlower(name);
    return name_to_wire(name, out, 256);
}

static int tsig_put_timers(uint8_t *p, uint64_t time_signed, uint16_t fudge) {
    put16(p, 0, (uint16_t) (time_signed >> 32));
    put32(p, 2, (uint32_t) time_signed);
    put16(p, 6, fudge);
    return 8;
}

/* The TSIG variables of a MAC (RFC 8945 §4.3.3). Returns their length, -1 if
 * the key name is unusable. */
static int tsig_vars_build(uint8_t vars[512], uint64_t time_signed, uint16_t fudge, uint16_t error,
                           const uint8_t *other, int other_len) {
    int vp = tsig_key_wire(vars);
    if (vp < 0)
        return -1;
    put16(vars, vp, 255); /* class ANY */
    put32(vars, vp + 2, 0);
    vp += 6;
    memcpy(vars + vp, TSIG_ALG_WIRE, TSIG_ALG_WIRE_LEN);
    vp += TSIG_ALG_WIRE_LEN;
    vp += tsig_put_timers(vars + vp, time_signed, fudge);
    put16(vars, vp, error);
    put16(vars, vp + 2, (uint16_t) other_len);
    vp += 4;
    if (other_len > 0)
        memcpy(vars + vp, other, (size_t) other_len);
    return vp + other_len;
}

/* Bytes a TSIG RR of ours takes, -1 if the key name is unusable. */
static int tsig_rr_size(int mac_len, int other_len) {
    uint8_t name[256];
    int nl = tsig_key_wire(name);
    return nl < 0 ? -1 : nl + 10 + TSIG_ALG_WIRE_LEN + 8 + 2 + mac_len + 6 + other_len;
}

/* Write a TSIG RR at off and count it in arcount. Returns the new length, or
 * off unchanged when it does not fit: the reply then goes out unsigned, which
 * the client refuses. */
static int tsig_rr_write(uint8_t *buf, int off, int blen, uint16_t orig_id, uint16_t error,
                         uint64_t time_signed, const uint8_t *mac, int mac_len,
                         const uint8_t *other, int other_len) {
    int size = tsig_rr_size(mac_len, other_len);
    if (size < 0 || off + size > blen)
        return off;
    uint8_t name[256];
    int nl = tsig_key_wire(name);
    if (nl < 0)
        return off;
    memcpy(buf + off, name, (size_t) nl);
    off += nl;
    put16(buf, off, 250);     /* TSIG */
    put16(buf, off + 2, 255); /* class ANY */
    put32(buf, off + 4, 0);
    put16(buf, off + 8, (uint16_t) (size - nl - 10));
    off += 10;
    memcpy(buf + off, TSIG_ALG_WIRE, TSIG_ALG_WIRE_LEN);
    off += TSIG_ALG_WIRE_LEN;
    off += tsig_put_timers(buf + off, time_signed, TSIG_FUDGE);
    put16(buf, off, (uint16_t) mac_len);
    off += 2;
    memcpy(buf + off, mac, (size_t) mac_len);
    off += mac_len;
    put16(buf, off, orig_id);
    put16(buf, off + 2, error);
    put16(buf, off + 4, (uint16_t) other_len);
    off += 6;
    if (other_len > 0)
        memcpy(buf + off, other, (size_t) other_len);
    dns_hdr_t *rh = (dns_hdr_t *) buf;
    rh->arcount = htons((uint16_t) (ntohs(rh->arcount) + 1));
    return off + other_len;
}

/* An HMAC keyed with g_tsig_secret and, when there is one, already fed the
 * previous MAC with its length (RFC 8945 §4.3.1). NULL on failure. */
static EVP_MAC_CTX *tsig_hmac_new(const uint8_t *prior, int prior_len) {
    EVP_MAC *em = EVP_MAC_fetch(NULL, "HMAC", NULL);
    EVP_MAC_CTX *ctx = em ? EVP_MAC_CTX_new(em) : NULL; /* holds its own reference */
    EVP_MAC_free(em);
    if (!ctx)
        return NULL;
    OSSL_PARAM p[2] = {OSSL_PARAM_construct_utf8_string("digest", (char *) TSIG_DIGEST, 0),
                       OSSL_PARAM_construct_end()};
    uint8_t len[2] = {(uint8_t) (prior_len >> 8), (uint8_t) prior_len};
    if (EVP_MAC_init(ctx, g_tsig_secret, (size_t) g_tsig_secret_len, p) == 1 &&
        (prior_len <= 0 ||
         (EVP_MAC_update(ctx, len, 2) == 1 && EVP_MAC_update(ctx, prior, (size_t) prior_len) == 1)))
        return ctx;
    EVP_MAC_CTX_free(ctx);
    return NULL;
}

/* MAC = HMAC(prior MAC | msg | vars). Returns its length, 0 on failure. */
static int tsig_mac(const uint8_t *prior, int prior_len, const uint8_t *msg, int mlen,
                    const uint8_t *vars, int vlen, uint8_t mac[64]) {
    size_t ml = 0;
    EVP_MAC_CTX *ctx = tsig_hmac_new(prior, prior_len);
    int ok = ctx && EVP_MAC_update(ctx, msg, (size_t) mlen) == 1 &&
             EVP_MAC_update(ctx, vars, (size_t) vlen) == 1 && EVP_MAC_final(ctx, mac, &ml, 64) == 1;
    EVP_MAC_CTX_free(ctx);
    return ok ? (int) ml : 0;
}

/* Append a TSIG RR signed with the server key. `time_signed` goes in the
 * Time Signed field; `other`/`other_len` (0 or 6 octets) in Other Data. The
 * MAC covers the stashed request MAC (if any), the message and the TSIG
 * variables (RFC 8945 §5.3, §4.3.3). */
static int tsig_append_ex(uint8_t *buf, int off, int blen, uint16_t orig_id, uint16_t error,
                          uint64_t time_signed, const uint8_t *other, int other_len) {
    if (g_tsig_secret_len <= 0 || other_len < 0 || other_len > 6)
        return off;
    uint8_t vars[512];
    uint8_t mac[64];
    int vl = tsig_vars_build(vars, time_signed, TSIG_FUDGE, error, other, other_len);
    int ml = vl < 0 ? 0 : tsig_mac(g_tsig_req_mac, g_tsig_req_mac_len, buf, off, vars, vl, mac);
    g_tsig_req_mac_len = 0; /* consumed — clear so a stray future call won't reuse it */
    if (ml == 0)
        return off; /* fail closed: no (wrong) signature rather than a bogus one */
    return tsig_rr_write(buf, off, blen, orig_id, error, time_signed, mac, ml, other, other_len);
}

/* Append TSIG RR to a response (success path, or an error the request MAC
 * verified for): Time Signed = now, no Other Data. */
static int tsig_append(uint8_t *buf, int off, int blen, uint16_t orig_id, uint16_t error) {
    return tsig_append_ex(buf, off, blen, orig_id, error, (uint64_t) time(NULL), NULL, 0);
}

/* RFC 8945 §5.2.3 BADTIME response: signed with the request MAC (already
 * stashed by tsig_verify), Time Signed = the client's time, Other Data = the
 * server's current time (48-bit). */
static int tsig_append_badtime(uint8_t *buf, int off, int blen, uint16_t orig_id,
                               const tsig_rr_t *req) {
    uint64_t now = (uint64_t) time(NULL);
    uint8_t other[6];
    other[0] = (uint8_t) ((now >> 40) & 0xFF);
    other[1] = (uint8_t) ((now >> 32) & 0xFF);
    other[2] = (uint8_t) ((now >> 24) & 0xFF);
    other[3] = (uint8_t) ((now >> 16) & 0xFF);
    other[4] = (uint8_t) ((now >> 8) & 0xFF);
    other[5] = (uint8_t) (now & 0xFF);
    uint64_t client_time = ((uint64_t) req->time_high << 32) | req->time_low;
    return tsig_append_ex(buf, off, blen, orig_id, TSIG_ERR_BADTIME, client_time, other, 6);
}

/* RFC 8945 §5.3.2 BADSIG/BADKEY response: an UNSIGNED TSIG RR (MAC size 0)
 * echoing the request's key name and algorithm, carrying the error code.
 * Nothing secret-derived goes into it. */
static int tsig_append_error_unsigned(uint8_t *buf, int off, int blen, uint16_t orig_id,
                                      const tsig_rr_t *req, uint16_t error) {
    uint8_t owner[256];
    uint8_t alg[256];
    int ol = name_to_wire(req->key_name[0] ? req->key_name : ".", owner, sizeof(owner));
    int al = name_to_wire(req->alg_name[0] ? req->alg_name : TSIG_ALG_NAME, alg, sizeof(alg));
    if (ol <= 0 || al <= 0)
        return off;
    int rdlen = al + 6 + 2 + 2 + 2 + 2 + 2; /* alg, time, fudge, maclen=0, id, error, otherlen */
    if (off + ol + 10 + rdlen > blen)
        return off;
    uint64_t now = (uint64_t) time(NULL);
    memcpy(buf + off, owner, (size_t) ol);
    off += ol;
    buf[off++] = 0;
    buf[off++] = 250; /* type TSIG */
    buf[off++] = 0;
    buf[off++] = 255; /* class ANY */
    buf[off++] = 0;
    buf[off++] = 0;
    buf[off++] = 0;
    buf[off++] = 0; /* ttl=0 */
    buf[off++] = (uint8_t) (rdlen >> 8);
    buf[off++] = (uint8_t) (rdlen & 0xFF);
    memcpy(buf + off, alg, (size_t) al);
    off += al;
    buf[off++] = (uint8_t) ((now >> 40) & 0xFF);
    buf[off++] = (uint8_t) ((now >> 32) & 0xFF);
    buf[off++] = (uint8_t) ((now >> 24) & 0xFF);
    buf[off++] = (uint8_t) ((now >> 16) & 0xFF);
    buf[off++] = (uint8_t) ((now >> 8) & 0xFF);
    buf[off++] = (uint8_t) (now & 0xFF);
    buf[off++] = TSIG_FUDGE >> 8;
    buf[off++] = TSIG_FUDGE & 0xFF;
    buf[off++] = 0;
    buf[off++] = 0; /* MAC size 0 */
    buf[off++] = (uint8_t) (orig_id >> 8);
    buf[off++] = (uint8_t) (orig_id & 0xFF);
    buf[off++] = (uint8_t) (error >> 8);
    buf[off++] = (uint8_t) (error & 0xFF);
    buf[off++] = 0;
    buf[off++] = 0; /* other len = 0 */
    dns_hdr_t *rh = (dns_hdr_t *) buf;
    rh->arcount = htons(ntohs(rh->arcount) + 1);
    return off;
}

/* Sign one message of an AXFR/IXFR reply (RFC 8945 §5.3.1). Every message is
 * signed. The first covers the request MAC and all the TSIG variables; each
 * later one covers the MAC before it and only the timers. mac/mac_len hold the
 * chain: mac_len is 0 before the first message. No-op if the request was not
 * signed. A message that cannot be signed breaks the chain, so the client
 * refuses the transfer. */
static int tsig_xfr_sign(uint8_t *buf, int off, int blen, uint16_t qid, uint8_t mac[64],
                         int *mac_len) {
    int first = *mac_len == 0;
    if (g_tsig_secret_len <= 0 || (first && g_tsig_req_mac_len == 0))
        return off;
    uint64_t now = (uint64_t) time(NULL);
    uint8_t vars[512];
    int vl = first ? tsig_vars_build(vars, now, TSIG_FUDGE, 0, NULL, 0)
                   : tsig_put_timers(vars, now, TSIG_FUDGE);
    uint8_t out[64];
    int ml = 0;
    if (vl > 0)
        ml = tsig_mac(first ? g_tsig_req_mac : mac, first ? g_tsig_req_mac_len : *mac_len, buf, off,
                      vars, vl, out);
    g_tsig_req_mac_len = 0;
    if (ml == 0)
        return off;
    memcpy(mac, out, (size_t) ml);
    *mac_len = ml;
    return tsig_rr_write(buf, off, blen, qid, 0, now, out, ml, NULL, 0);
}

/* ==========================================================================
 * DNS wire helpers
 * ======================================================================= */

/* ==========================================================================
 * Response Rate Limiting (RRL)
 *
 * Protects against DNS amplification attacks by rate-limiting identical
 * (or similar) responses sent to the same client subnet (/24).
 *
 * Algorithm: token-bucket, refilled once per rrl_window seconds.
 *   - Key: (client /24 network address) XOR (qname hash)
 *   - Each key gets rrl_rate tokens per window.
 *   - When tokens reach 0: either drop the response (slip=1) or send a
 *     truncated (TC) response every rrl_slip-th request so legitimate
 *     TCP-capable clients can retry over TCP.
 *
 * config:rrl_enabled   "1" to enable (default: 0)
 * config:rrl_rate      max responses per window per source/name (default: 5)
 * config:rrl_window    token refill interval in seconds (default: 1)
 * config:rrl_slip      1 = always drop; N>1 = send TC every N-th (default: 2)
 *
 * Table size: 4096 buckets (power-of-two for cheap masking).
 * ======================================================================= */
#define RRL_BUCKETS 4096
#define RRL_BUCKET_MASK (RRL_BUCKETS - 1)

typedef struct {
    uint64_t key;          /* hash of (client prefix, class, zone|qname+qtype) */
    int32_t tokens;        /* current token count */
    time_t last_refill;    /* last refill timestamp */
    uint32_t slip_counter; /* counts drops to implement slip */
} rrl_entry_t;

static rrl_entry_t g_rrl[RRL_BUCKETS];
static pthread_mutex_t g_rrl_mutex = PTHREAD_MUTEX_INITIALIZER;

/*
 * rrl_check — returns 0 if the packet should be sent normally,
 *             1 if it should be dropped,
 *             2 if it should be sent as TC-only (truncated, no answers).
 *
 * CSA-DOS-004: keyed on the CLIENT PREFIX (IPv4 /24, IPv6 /56 — the v6
 * client is real now, CSA-NET-003) plus, for negative answers (NXDOMAIN /
 * NODATA) and referrals, the ZONE — so a random-subdomain flood shares one
 * bucket instead of getting a fresh one per name — and for positive answers
 * the qname + qtype. Called after the response is classified. A colliding
 * key no longer resets a bucket whose window is still live (that let an
 * attacker refill a victim's tokens): the newcomer shares the occupant's
 * tokens until the window ends.
 */
static int rrl_check(const client_addr_t *cip, const char *name, uint16_t qtype, int negative) {
    if (!g_rrl_enabled)
        return 0;
    uint64_t key = 1469598103934665603ULL; /* FNV-1a 64 */
#define RRL_MIX(byte) (key = (key ^ (uint8_t) (byte)) * 1099511628211ULL)
    int fam = cip ? cip->family : 0;
    RRL_MIX(fam);
    if (fam == AF_INET) {
        const uint8_t *b4 = (const uint8_t *) &cip->u.v4;
        for (int i = 0; i < 3; i++) /* /24 */
            RRL_MIX(b4[i]);
    } else if (fam == AF_INET6) {
        for (int i = 0; i < 7; i++) /* /56 */
            RRL_MIX(cip->u.v6.s6_addr[i]);
    }
    RRL_MIX(negative ? 'N' : 'P');
    for (const char *p = name; p && *p; p++)
        RRL_MIX(tolower((unsigned char) *p));
    if (!negative) {
        RRL_MIX(qtype >> 8);
        RRL_MIX(qtype & 0xFF);
    }
#undef RRL_MIX
    uint32_t idx = (uint32_t) (key ^ (key >> 32)) & RRL_BUCKET_MASK;
    pthread_mutex_lock(&g_rrl_mutex);
    rrl_entry_t *e = &g_rrl[idx];
    time_t now = time(NULL);
    if (e->key != key && (e->last_refill == 0 || now - e->last_refill >= g_rrl_window)) {
        /* Take over a bucket whose occupant's window has ended. */
        e->key = key;
        e->tokens = g_rrl_rate;
        e->last_refill = now;
        e->slip_counter = 0;
    }
    /* Refill tokens if window has passed */
    if (now - e->last_refill >= g_rrl_window) {
        e->tokens = g_rrl_rate;
        e->last_refill = now;
    }
    int result = 0;
    if (e->tokens > 0) {
        e->tokens--;
    } else {
        e->slip_counter++;
        if (g_rrl_slip > 1 && (e->slip_counter % (uint32_t) g_rrl_slip) == 0)
            result = 2; /* send TC */
        else
            result = 1; /* drop */
    }
    pthread_mutex_unlock(&g_rrl_mutex);
    return result;
}

/* ==========================================================================
 * SOA record builder
 * ======================================================================= */
/* Emit SOA rdata for the current zone (t_zone) but with an explicit serial —
 * used to frame IXFR difference sequences (the old/new serial of each step). */
static int build_soa_rdata_serial(uint8_t *rd, int rdlen, uint32_t serial) {
    const char *mname = (t_zone && t_zone->soa_mname[0]) ? t_zone->soa_mname : g_soa_mname;
    const char *rname = (t_zone && t_zone->soa_rname[0]) ? t_zone->soa_rname : g_soa_rname;
    int pos = 0;
    int n = name_to_wire(mname, rd, rdlen);
    if (n < 0)
        return -1;
    pos += n;
    n = name_to_wire(rname, rd + pos, rdlen - pos);
    if (n < 0)
        return -1;
    pos += n;
    if (pos + 20 > rdlen)
        return -1;
    put32(rd, pos, serial);
    pos += 4;
    pthread_mutex_lock(&g_soa_mutex);
    put32(rd, pos, t_zone ? t_zone->soa_refresh : g_soa_refresh);
    pos += 4;
    put32(rd, pos, t_zone ? t_zone->soa_retry : g_soa_retry);
    pos += 4;
    put32(rd, pos, t_zone ? t_zone->soa_expire : g_soa_expire);
    pos += 4;
    put32(rd, pos, t_zone ? t_zone->soa_minimum : g_soa_minimum);
    pos += 4;
    pthread_mutex_unlock(&g_soa_mutex);
    return pos;
}

static int build_soa_rdata(uint8_t *rd, int rdlen) {
    /* Emit SOA for the current request's zone (t_zone), falling back to the
     * legacy single-zone globals when no zone has been selected. */
    return build_soa_rdata_serial(rd, rdlen, zone_serial_now(t_zone));
}

/* SOA MINIMUM field for the current zone (the RDATA value; also the legacy
 * negative-cache TTL). */
static uint32_t zone_soa_minimum(void) {
    return t_zone ? t_zone->soa_minimum : g_soa_minimum;
}

/* TTL the SOA RR is served with for the current zone. Configured soa_ttl, or
 * soa_minimum when unset (0) — preserving the legacy single-TTL behavior. */
static uint32_t zone_soa_ttl(void) {
    uint32_t t = t_zone ? t_zone->soa_ttl : g_soa_ttl;
    return t ? t : zone_soa_minimum();
}

/* RFC 9077: the TTL for NSEC/NSEC3 (and their RRSIGs) and the authority-section
 * SOA in a negative response is min(SOA.MINIMUM, the SOA's TTL), so a validator
 * doing aggressive-NSEC use cannot cache a denial past the negative window. */
static uint32_t zone_negative_ttl(void) {
    uint32_t mn = zone_soa_minimum();
    uint32_t st = zone_soa_ttl();
    return st < mn ? st : mn;
}

/* Number of DNS labels in a dotted zone name ("example.local" -> 2; "" -> 0).
 * Zone names in g_zones[] are stored without a trailing dot (see zone_table:
 * loading above), so this is just dot-count + 1 for a non-empty name. */
static int zone_label_count(const char *name) {
    if (!name || !name[0])
        return 0;
    int n = 1;
    for (const char *p = name; *p; p++)
        if (*p == '.')
            n++;
    return n;
}

/* RFC 9567 §4: the configured report agent MUST NOT be a subdomain of the
 * zone it is reporting on (a self-referential reporting loop). Case-
 * insensitive equality-or-suffix check against the zone currently being
 * answered; skipped (agent allowed) when no zone context is available. */
static int report_agent_is_subdomain_of(const char *agent, const char *zone) {
    size_t al = strlen(agent), zl = strlen(zone);
    if (zl == 0 || al < zl)
        return 0;
    if (al == zl)
        return strcasecmp(agent, zone) == 0;
    return agent[al - zl - 1] == '.' && strcasecmp(agent + al - zl, zone) == 0;
}

/* ==========================================================================
 * EDNS(0) — edns_info_t, edns_parse, edns_append_opt live in libdnswire.
 * dnsd_edns_opt wraps edns_append_opt with daemon-specific NSID, IP-bound
 * server-cookie computation (RFC 9018 §4.2), the ZONEVERSION option
 * (RFC 9660) and the Report-Channel option (RFC 9567) — both sourced from
 * t_zone, the zone this request was matched to (NULL when no configured
 * zone matched, e.g. REFUSED).
 * ======================================================================= */
static int dnsd_edns_opt(uint8_t *buf, int off, int blen, int is_tcp, int do_bit,
                         uint16_t rcode_ext, const edns_info_t *ei, const client_addr_t *cip,
                         int ede_code, const char *ede_text) {
    uint8_t sc[DNS_COOKIE_SERVER_LEN];
    if (ei && ei->has_client_cookie) {
        compute_server_cookie(ei->client_cookie, cip, (uint32_t) time(NULL), sc);
    }
    int zv_labels = t_zone ? zone_label_count(t_zone->name) : -1;
    uint32_t zv_serial = 0;
    if (t_zone) {
        zv_serial = zone_serial_now(t_zone);
    }
    const char *report_agent = g_error_report_agent[0] ? g_error_report_agent : NULL;
    if (report_agent && t_zone && report_agent_is_subdomain_of(report_agent, t_zone->name))
        report_agent = NULL; /* fail closed on the RFC 9567 §4 MUST NOT */
    int start = off;
    int end = edns_append_opt(buf, off, blen, is_tcp, do_bit, rcode_ext, ei,
                              g_nsid[0] ? g_nsid : NULL, (ei && ei->has_client_cookie) ? sc : NULL,
                              ede_code, ede_text, zv_labels, zv_serial, report_agent, 0, 0, 0, 0);
    /* RFC 9824 §5.1: this server implements compact denial + its signaling,
     * so it sets Compact Answers OK in responses to queries that carried it.
     * OPT layout: root(1) type(2) class(2) ext-rcode(1) version(1) flags(2). */
    if (ei && ei->co_bit && end >= start + 11)
        buf[start + 7] |= 0x40;
    return end;
}

/* ==========================================================================
 * DNS Cookie verification (RFC 9018)
 *   Returns 1  = cookie ok (or no cookie present — unenforced).
 *           0  = BADCOOKIE; caller must respond with rcode 23 plus a fresh
 *                server cookie so the client can retry.
 *
 * Policy: clients that opt into cookies are required to complete the
 * handshake. A client sending only the client cookie triggers BADCOOKIE so
 * the server can return a freshly minted server cookie; the client then
 * replays with both halves and the server validates the MAC + timestamp.
 * Clients that don't send any cookie are unaffected.
 * ======================================================================= */
static int cookie_verify(const edns_info_t *ei, const client_addr_t *cip) {
    if (!ei->has_client_cookie)
        return 1; /* no cookie, no requirement */
    if (!ei->has_server_cookie)
        return 0; /* client must echo our server cookie */
    if (ei->server_cookie_len != DNS_COOKIE_SERVER_LEN)
        return 0;
    uint32_t ts = ((uint32_t) ei->server_cookie[4] << 24) |
                  ((uint32_t) ei->server_cookie[5] << 16) | ((uint32_t) ei->server_cookie[6] << 8) |
                  ei->server_cookie[7];
    uint32_t now = (uint32_t) time(NULL);
    if (ts > now || now - ts > DNS_COOKIE_VALIDITY)
        return 0; /* stale or future-dated */
    uint8_t expected[DNS_COOKIE_SERVER_LEN];
    compute_server_cookie(ei->client_cookie, cip, ts, expected);
    return CRYPTO_memcmp(expected, ei->server_cookie, DNS_COOKIE_SERVER_LEN) == 0;
}

/* Forward declaration needed by NSEC functions */
static int emit_rr(uint8_t *resp, int off, int resp_len, const char *name, uint16_t type,
                   uint32_t ttl, const uint8_t *rdata, uint16_t rdlen, int dnssec_ok, int *answers);

/* ==========================================================================
 * Authenticated denial — RFC 9824 Compact Denial of Existence
 *
 * dnsd signs on the fly, so instead of a precomputed NSEC/NSEC3 chain every
 * negative answer carries ONE record that matches the query name:
 *   - name exists, type absent (NODATA): bitmap = the types at the name;
 *   - name does not exist: bitmap = NXNAME (+ RRSIG, NSEC for NSEC), and the
 *     rcode is NOERROR unless the client set Compact Answers OK (CO), in
 *     which case NXDOMAIN (RFC 9824 §5.1).
 * NSEC or NSEC3 is selected per zone by config:[zone:<z>:]dnssec_nsec_mode
 * (CSA-DNSSEC-002: the previous builders emitted records that did not prove
 * what the rcode claimed — a fixed bitmap / next name, or an NSEC3 matching
 * the qname with an NXDOMAIN rcode).
 * ======================================================================= */

/* NSEC rdata: Next Domain Name = the immediate successor of qname ("\000."
 * prepended, RFC 9824 §3.1), then the type bitmap. Returns length, or -1 when
 * the successor does not fit in 255 octets (RFC 9824 gives no rule for that
 * case; the caller then emits no NSEC rather than an unprovable one). */
static int nsec_rdata(const char *qname, const uint16_t *types, int ntypes, int nxname, uint8_t *rd,
                      int rdlen) {
    uint8_t qw[256];
    int ql = name_to_wire(qname, qw, sizeof(qw));
    if (ql <= 0 || ql + 2 > 255 || ql + 2 > rdlen)
        return -1;
    int pos = 0;
    rd[pos++] = 1; /* one-octet label ... */
    rd[pos++] = 0; /* ... containing \000 */
    memcpy(rd + pos, qw, (size_t) ql);
    pos += ql;
    uint16_t bt[64];
    int nb = 0;
    if (!nxname)
        for (int i = 0; i < ntypes && nb < 60; i++)
            bt[nb++] = types[i];
    bt[nb++] = DNS_TYPE_RRSIG;
    bt[nb++] = DNS_TYPE_NSEC;
    if (nxname)
        bt[nb++] = DNS_TYPE_NXNAME;
    int bl = type_bitmap_encode(bt, nb, rd + pos, rdlen - pos);
    if (bl < 0)
        return -1;
    return pos + bl;
}

/* Emit the single compact-denial record (NSEC or NSEC3 per the zone's mode)
 * for qname. `types` are the RR types present at qname (ignored if nxname). */
static int nsec3_compact_rdata(const char *qname, const uint16_t *types, int ntypes, int nxname,
                               uint8_t *out, int outlen, char *owner, size_t ownersz);
static int add_compact_denial(uint8_t *resp, int off, int resp_len, const char *qname,
                              const uint16_t *types, int ntypes, int nxname, int dnssec_ok,
                              int *auth_count) {
    uint8_t rd[512];
    int use_nsec3 = t_zone ? t_zone->dnssec_use_nsec3 : g_dnssec_use_nsec3;
    if (use_nsec3) {
        char owner[320];
        int rl =
            nsec3_compact_rdata(qname, types, ntypes, nxname, rd, sizeof(rd), owner, sizeof(owner));
        if (rl < 0)
            return off;
        return emit_rr(resp, off, resp_len, owner, DNS_TYPE_NSEC3, zone_negative_ttl(), rd,
                       (uint16_t) rl, dnssec_ok, auth_count);
    }
    int rl = nsec_rdata(qname, types, ntypes, nxname, rd, sizeof(rd));
    if (rl < 0) {
        dns_log(LOG_DEBUG, "[DNSSEC] no NSEC successor fits for a 254/255-octet name\n");
        return off;
    }
    return emit_rr(resp, off, resp_len, qname, DNS_TYPE_NSEC, zone_negative_ttl(), rd,
                   (uint16_t) rl, dnssec_ok, auth_count);
}

/* ==========================================================================
 * Query response builder
 * ======================================================================= */
/* ── RRset-level signing ──────────────────────────────────────────────────
 * An RRSIG covers a whole RRset (RFC 4034 §3.1.8.1), so signed RRs are not
 * signed one at a time: emit_rr appends each RR immediately but holds its
 * rdata in a per-thread pending set; consecutive RRs with the same owner,
 * type and section counter join the set, and the set is signed once per ZSK
 * when it is flushed — on the next RR of a different RRset, or explicitly
 * before a direct append_rr / before a section's count is written into the
 * header. Previously every member of a multi-RR RRset (multi-address A/AAAA,
 * multi-value NS, two-key DS/CDS, ...) got its own RRSIG, none of which a
 * validator accepts. */
#define PEND_RD_MAX 32768 /* all rdata of one RRset; more than a response can hold */
typedef struct {
    int active;
    char name[256];
    uint16_t type;
    uint32_t ttl;
    int *counter;
    int n;
    uint16_t len[RRSET_SIGN_MAX];
    int at[RRSET_SIGN_MAX]; /* offset in rd */
    int used;
    uint8_t rd[PEND_RD_MAX];
} pending_rrset_t;
static __thread pending_rrset_t t_pend;

/* The stored signatures by a KSK in an HSM over one of the zone's three sets. */
static int append_hsm_sigs(uint8_t *resp, int off, int resp_len, const char *name, uint32_t ttl,
                           int set, int *counter) {
    const hsig_t *h = &t_keys->hsig[set];
    for (int i = 0; i < h->n; i++) {
        int so = append_rr(resp, off, resp_len, name, DNS_TYPE_RRSIG, DNS_CLASS_IN, ttl, h->rd[i],
                           h->len[i]);
        if (so > 0) {
            off = so;
            (*counter)++;
        }
    }
    return off;
}

static int rrset_flush(uint8_t *resp, int off, int resp_len) {
    if (!t_pend.active)
        return off;
    t_pend.active = 0;
    if (!t_zone || t_pend.n == 0)
        return off;
    /* During a rollover's commit phase the incoming ("next") ZSK set is the
     * active signer (RFC 6781 Pre-Publish); otherwise the current set signs. */
    int use_next = (t_keys->roll_phase == ROLL_COMMIT && t_keys->zsk_next);
    const uint8_t *rds[RRSET_SIGN_MAX];
    for (int i = 0; i < t_pend.n; i++)
        rds[i] = t_pend.rd + t_pend.at[i];
    STAT_INC(g_stat_signed);
    struct {
        EVP_PKEY *key;
        uint16_t tag;
    } by[4] = {{use_next ? t_keys->zsk_next : t_keys->zsk,
                use_next ? t_keys->zsk_next_tag : t_keys->zsk_tag},
               {use_next ? t_keys->zsk_ed_next : t_keys->zsk_ed,
                use_next ? t_keys->zsk_ed_next_tag : t_keys->zsk_ed_tag}};
    if (t_pend.type == DNS_TYPE_CDS || t_pend.type == DNS_TYPE_CDNSKEY) {
        /* RFC 7344 section 4.1: by a key that the parent's DS points at, so the KSKs, like
         * DNSKEY. During a rollover both, as the parent may have either. */
        int roll = t_keys->ksk_roll_phase != KROLL_NONE;
        int old = !t_keys->ksk_hsm, new = roll && !t_keys->ksk_next_hsm;
        by[0].key = old ? t_keys->ksk : NULL;
        by[0].tag = t_keys->ksk_tag;
        by[1].key = old ? t_keys->ksk_ed : NULL;
        by[1].tag = t_keys->ksk_ed_tag;
        by[2].key = new ? t_keys->ksk_next : NULL;
        by[2].tag = t_keys->ksk_next_tag;
        by[3].key = new ? t_keys->ksk_ed_next : NULL;
        by[3].tag = t_keys->ksk_ed_next_tag;
        off =
            append_hsm_sigs(resp, off, resp_len, t_pend.name, t_pend.ttl,
                            t_pend.type == DNS_TYPE_CDS ? KSET_CDS : KSET_CDNSKEY, t_pend.counter);
    }
    for (int k = 0; k < 4; k++) { /* ECDSA P-256 (alg 13), then Ed25519 (alg 15) */
        if (!by[k].key)
            continue;
        uint8_t sig[512];
        int sl = make_rrsig_set(
            t_pend.name, t_zone->name, t_pend.type, t_pend.ttl, rds, t_pend.len, t_pend.n,
            by[k].key, k % 2 == 0 ? DNS_ALG_ECDSAP256SHA256 : DNS_ALG_ED25519, by[k].tag, sig);
        if (sl <= 0)
            continue;
        int so = append_rr(resp, off, resp_len, t_pend.name, DNS_TYPE_RRSIG, DNS_CLASS_IN,
                           t_pend.ttl, sig, (uint16_t) sl);
        if (so > 0) {
            off = so;
            (*t_pend.counter)++;
        }
    }
    return off;
}

static int emit_rr(uint8_t *resp, int off, int resp_len, const char *name, uint16_t type,
                   uint32_t ttl, const uint8_t *rdata, uint16_t rdlen, int dnssec_ok,
                   int *answers) {
    ttl = ttl_clamp(ttl); /* RFC 2181 §8 */
    if (t_pol.ttl_max && ttl > t_pol.ttl_max)
        ttl = t_pol.ttl_max;
    if (((type == DNS_TYPE_A && rdlen == 4) || (type == DNS_TYPE_AAAA && rdlen == 16)) &&
        pol_addr_hidden(type, rdata))
        return off;
    int sign = dnssec_ok && t_zone && t_keys->zsk;
    /* Close the pending RRset unless this RR belongs to it. */
    if (t_pend.active && (!sign || t_pend.counter != answers || t_pend.type != type ||
                          !streq_ci(t_pend.name, name) || t_pend.n >= RRSET_SIGN_MAX ||
                          t_pend.used + rdlen > PEND_RD_MAX))
        off = rrset_flush(resp, off, resp_len);
    int noff = append_rr(resp, off, resp_len, name, type, DNS_CLASS_IN, ttl, rdata, rdlen);
    if (noff < 0)
        return off;
    (*answers)++;
    off = noff;
    if (!sign)
        return off;
    if (rdlen > PEND_RD_MAX) {
        /* Unreachable: rdata is at most RDATA_MAX. Logged loudly if that ever changes. */
        dns_log(LOG_WARNING, "[DNSSEC] %u-octet rdata exceeds the RRset buffer — not signed\n",
                rdlen);
        return off;
    }
    if (!t_pend.active) {
        t_pend.active = 1;
        safe_strcpy(t_pend.name, name, sizeof(t_pend.name));
        t_pend.type = type;
        t_pend.ttl = ttl;
        t_pend.counter = answers;
        t_pend.n = 0;
        t_pend.used = 0;
    }
    memcpy(t_pend.rd + t_pend.used, rdata, rdlen);
    t_pend.at[t_pend.n] = t_pend.used;
    t_pend.used += rdlen;
    t_pend.len[t_pend.n] = rdlen;
    t_pend.n++;
    return off;
}

typedef struct {
    uint8_t *resp;
    int off, resp_len, dnssec_ok, *count;
} emit_ctx_t;
static void emit_stored_cb(void *arg, const char *name, uint16_t type, uint32_t ttl,
                           const uint8_t *rd, uint16_t rdlen) {
    emit_ctx_t *c = arg;
    /* RFC 6116 §3: warn when service does not match E2U+<type> under an ENUM apex
     * (advisory only, the record is served). order, preference, then flags, service. */
    if (type == DNS_TYPE_NAPTR && g_enum_apex[0]) {
        const uint8_t *svc = rd + 5 + rd[4];
        if (svc[0] && (svc[0] < 4 || strncasecmp((const char *) svc + 1, "E2U+", 4) != 0))
            dns_log(LOG_WARNING,
                    "[ENUM] NAPTR service '%.*s' is not an Enumservice (E2U+...) — "
                    "verify RFC 6117 registration\n",
                    svc[0], (const char *) svc + 1);
    }
    c->off =
        emit_rr(c->resp, c->off, c->resp_len, name, type, ttl, rd, rdlen, c->dnssec_ok, c->count);
}

/* Is `name` the health target `target`, or a name its wildcard covers? */
static int lb_target_covers(const char *target, const char *name) {
    if (strcasecmp(target, name) == 0)
        return 1;
    if (target[0] != '*' || target[1] != '.')
        return 0;
    size_t sl = strlen(target + 1), nl = strlen(name);
    return nl > sl && strcasecmp(name + nl - sl, target + 1) == 0;
}

/* Health-table lookup (CLAUDE-loadbalance.md Gap 2). Returns 0 only if `ip` was
 * explicitly probed down, 1 otherwise (unknown = fail-open).
 * A name that is a target goes by its own checks, and all of them must pass. Any
 * other name that shares the address goes by the TCP and ICMP checks, and is only
 * refused it when none passes; an SCTP or UDP service says nothing about other names.
 * Caller must hold g_lb_health_mutex. */
static int lb_ip_is_up(const char *name, const char *ip) {
    int own = 0, shared_down = 0, shared_ok = 0;
    for (int i = 0; i < g_lb_health_count; i++) {
        const lb_health_entry_t *e = &g_lb_health[i];
        if (strcmp(e->ip, ip) != 0)
            continue;
        if (lb_target_covers(e->name, name)) {
            if (e->up == LB_DOWN)
                return 0;
            own = 1;
        } else if (e->proto == LB_PROBE_TCP || e->proto == LB_PROBE_ICMP) {
            if (e->up == LB_DOWN)
                shared_down = 1;
            else
                shared_ok = 1;
        }
    }
    return own || shared_ok || !shared_down;
}

/* The load of `ip` for the order of answers: the highest that the checks of this name
 * found, in steps of 10 percent, so that servers about equally loaded take turns.
 * Not known: behind all others. Caller must hold g_lb_health_mutex. */
#define LB_LOAD_UNKNOWN INT_MAX
static int lb_ip_load(const char *name, const char *ip) {
    int load = -1;
    for (int i = 0; i < g_lb_health_count; i++) {
        const lb_health_entry_t *e = &g_lb_health[i];
        if (e->load > load && strcmp(e->ip, ip) == 0 && lb_target_covers(e->name, name))
            load = e->load;
    }
    return load < 0 ? LB_LOAD_UNKNOWN : load / 10;
}

/* Emit a multi-address A/AAAA RRset from a stored "ttl|ip|ip|..." value,
 * applying load-balancing rotation (config:lb_mode) to the emission order
 * (CLAUDE-loadbalance.md Gap 1) and, when health checking is enabled (Gap 2),
 * dropping addresses currently marked down — unless every address is down, in
 * which case all are emitted (fail-open: a degraded answer beats an empty
 * NOERROR resolvers negative-cache). `val` is mutated (tokenised) in place.
 * Rotation is signature-neutral: emit_rr signs each address RR on its own. */
static int emit_addr_rrset(uint8_t *resp, int off, int resp_len, const char *name, uint16_t type,
                           char *val, int dnssec_ok, int *answers) {
    const int af = (type == DNS_TYPE_AAAA) ? AF_INET6 : AF_INET;
    const uint16_t addrlen = (type == DNS_TYPE_AAAA) ? 16 : 4;
    uint32_t ttl = DEFAULT_TTL;
    char *pipe = strchr(val, '|');
    if (pipe) {
        ttl = (uint32_t) atoi(val);
        pipe++;
    } else {
        pipe = val;
    }
    /* 1. collect */
    char *ips[LB_MAX_ADDRS];
    int n = 0;
    char *sp = NULL;
    for (char *ip = strtok_r(pipe, "|", &sp); ip && n < LB_MAX_ADDRS; ip = strtok_r(NULL, "|", &sp))
        ips[n++] = ip;
    if (n == 0)
        return off;
    /* 1a. policy filter, ahead of the health filter: that one falls back to
     * every address it is given when none is up. */
    if (t_pol.action == POL_FILTER) {
        int kept = 0;
        for (int i = 0; i < n; i++) {
            uint8_t a[16];
            if (inet_pton(af, ips[i], a) == 1 && !pol_addr_hidden(type, a))
                ips[kept++] = ips[i];
        }
        n = kept;
        if (n == 0)
            return off;
    }
    /* 1b. health filter (opt-in). Keep only up addresses; if that leaves none,
     * fall back to all of them (fail-open). No lock/scan when disabled. */
    char *healthy[LB_MAX_ADDRS];
    int hn = 0;
    if (g_lb_health_enabled) {
        pthread_mutex_lock(&g_lb_health_mutex);
        for (int i = 0; i < n; i++)
            if (lb_ip_is_up(name, ips[i]))
                healthy[hn++] = ips[i];
        pthread_mutex_unlock(&g_lb_health_mutex);
    }
    char **set = ips;
    int sn = n;
    if (g_lb_health_enabled && hn > 0) {
        set = healthy;
        sn = hn;
        if (hn < n) {
            pthread_mutex_lock(&g_stat_mutex);
            g_stat_lb_down_skips += (uint64_t) (n - hn);
            pthread_mutex_unlock(&g_stat_mutex);
        }
    }
    /* 1c. least loaded first. Equals take turns; if nothing is known, all do. */
    if (g_lb_mode == LB_LOAD && g_lb_health_enabled) {
        char *by_load[LB_MAX_ADDRS];
        int load[LB_MAX_ADDRS], known = 0;
        const int turn = (int) (atomic_fetch_add(&g_lb_counter, 1u) % (uint32_t) sn);
        pthread_mutex_lock(&g_lb_health_mutex);
        for (int i = 0; i < sn; i++) {
            char *ip = set[(turn + i) % sn];
            int l = lb_ip_load(name, ip), at = i;
            known |= l != LB_LOAD_UNKNOWN;
            for (; at > 0 && load[at - 1] > l; at--) {
                load[at] = load[at - 1];
                by_load[at] = by_load[at - 1];
            }
            load[at] = l;
            by_load[at] = ip;
        }
        pthread_mutex_unlock(&g_lb_health_mutex);
        for (int i = 0; i < sn; i++)
            healthy[i] = by_load[i];
        set = healthy;
        if (known && g_lb_load_answers > 0 && g_lb_load_answers < sn)
            sn = g_lb_load_answers;
        /* A cache, resolverd's for one, keeps the order as long as the records: not
         * longer than until the next round finds other loads. */
        if (known) {
            int cap = g_lb_load_ttl > 0          ? g_lb_load_ttl
                      : g_lb_health_interval > 0 ? g_lb_health_interval
                                                 : 10;
            if (ttl > (uint32_t) cap)
                ttl = (uint32_t) cap;
        }
    }
    /* 2. pick rotation start (over the emitted set).
     * lb_mode takes precedence; RFC 1794 per-name rotation applies when none. */
    int start = 0;
    if (g_lb_mode == LB_RR)
        start = (int) (atomic_fetch_add(&g_lb_counter, 1u) % (uint32_t) sn);
    else if (g_lb_mode == LB_RANDOM)
        start = rand() % sn;
    else if (g_lb_mode == LB_LOAD)
        start = 0;
    else
        start = rr_rotate_offset(name, sn);
    /* 3. emit rotated */
    for (int i = 0; i < sn; i++) {
        const char *ip = set[(start + i) % sn];
        uint8_t rd[16];
        if (inet_pton(af, ip, rd) == 1)
            off = emit_rr(resp, off, resp_len, name, type, ttl, rd, addrlen, dnssec_ok, answers);
    }
    return off;
}

/* Emit a multi-value NS RRset from a stored "ttl|ns1|ns2|..." value (mirrors
 * emit_addr_rrset's split-and-emit-per-value shape, without the LB/health
 * logic which is meaningless for nameserver names). `val` is mutated
 * (tokenised) in place. `dnssec_ok` should be 0 for a referral (delegation NS
 * is never signed — RFC 4035 §2.2) and the caller's normal value at the zone
 * apex (an ordinary, signed NS RRset). */
static int emit_ns_rrset(uint8_t *resp, int off, int resp_len, const char *name, char *val,
                         int dnssec_ok, int *count) {
    emit_ctx_t c = {resp, off, resp_len, dnssec_ok, count};
    stored_each("zone", DNS_TYPE_NS, name, val, emit_stored_cb, &c);
    return c.off;
}

/* Emit a DS RRset for a delegation-cut owner name from a stored
 * "ttl|keytag,alg,digtype,hexdigest|..." value (RFC 5910 — `eppd` is the
 * only writer of zone:<zone>:DS:<name>, either from EPP <domain:ds> data a
 * registrar submitted directly or, in a future add, scanned child CDS).
 * Unlike the NS/glue at the same cut, this DS RRset IS authoritative parent
 * data and is signed with the parent zone's ZSK (RFC 4035 §3.1.4) — the
 * caller passes dnssec_ok accordingly, not the referral's fixed 0. `val` is
 * mutated (tokenised) in place, same convention as emit_ns_rrset. Malformed
 * entries (bad field count, undecodable hex) are skipped rather than
 * aborting the whole RRset — fail closed per-entry, not per-name, since a
 * corrupt entry is not distinguishable from a partial write here and the
 * other entries may still be valid. */
static int emit_ds_rrset(uint8_t *resp, int off, int resp_len, const char *name, char *val,
                         int dnssec_ok, int *count) {
    emit_ctx_t c = {resp, off, resp_len, dnssec_ok, count};
    stored_each("zone", DNS_TYPE_DS, name, val, emit_stored_cb, &c);
    return c.off;
}

/* Add SOA to authority section (RFC 2308 negative caching) */
static int add_soa_authority(uint8_t *resp, int off, int resp_len, int dnssec_ok, int *auth_count) {
    uint8_t soa_rd[512];
    int soa_len = build_soa_rdata(soa_rd, sizeof(soa_rd));
    if (soa_len < 0)
        return off;
    off = emit_rr(resp, off, resp_len, t_zone ? t_zone->name : g_zone_name, DNS_TYPE_SOA,
                  zone_negative_ttl(), soa_rd, (uint16_t) soa_len, dnssec_ok, auth_count);
    return off;
}

/* ==========================================================================
 * Out-of-zone forwarder (CLAUDE-forwarder.md) — relay queries we are not
 * authoritative for to one or more upstream resolvers. OFF by default and
 * gated by a client ACL (see g_forward_*). This is NOT a validating resolver:
 * DO-bit queries pass through unsigned-verified; clients do their own DNSSEC
 * validation. The trusted core only relays bytes — it never parses the answer
 * RRs beyond the header/question echo it validates for anti-spoofing.
 * ======================================================================= */

/* Read exactly `n` bytes from a (blocking, timeout-armed) TCP socket. Returns 0
 * on success, -1 on EOF/error/timeout. */
static int fwd_read_full(int fd, uint8_t *buf, int n) {
    int got = 0;
    while (got < n) {
        ssize_t r = recv(fd, buf + got, (size_t) (n - got), 0);
        if (r <= 0)
            return -1;
        got += (int) r;
    }
    return 0;
}

/* Validate an upstream reply against the original query (RFC 5452): the ID must
 * match and the (single) question must be byte-identical to ours. `qsec` points
 * at the original question section (qname+qtype+qclass), `qsec_len` its length.
 * Returns 1 if the reply is acceptable. */
static int fwd_reply_valid(const uint8_t *resp, int rlen, uint16_t qid, const uint8_t *qsec,
                           int qsec_len) {
    if (rlen < 12)
        return 0;
    if (get16(resp, 0) != qid)
        return 0;
    if (get16(resp, 4) != 1) /* QDCOUNT must echo our single question */
        return 0;
    if (rlen < 12 + qsec_len)
        return 0;
    if (memcmp(resp + 12, qsec, (size_t) qsec_len) != 0)
        return 0;
    return 1;
}

/* One UDP exchange with a single upstream. Fresh socket → OS-random ephemeral
 * source port (anti-spoofing). Returns reply length, or -1 on timeout/invalid.
 * Off-path spoofed packets are discarded and we keep waiting until the deadline,
 * so a flood of forgeries cannot knock out the legitimate answer. */
static int fwd_exchange_udp(const uint8_t *query, int qlen, uint8_t *resp, int resp_len,
                            const struct sockaddr_in *up, uint16_t qid, const uint8_t *qsec,
                            int qsec_len) {
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0)
        return -1;
    if (sendto(s, query, (size_t) qlen, 0, (const struct sockaddr *) up, sizeof(*up)) != qlen) {
        close(s);
        return -1;
    }
    struct timespec start;
    clock_gettime(CLOCK_MONOTONIC, &start);
    for (;;) {
        struct timespec now;
        clock_gettime(CLOCK_MONOTONIC, &now);
        long elapsed =
            (now.tv_sec - start.tv_sec) * 1000L + (now.tv_nsec - start.tv_nsec) / 1000000L;
        int remaining = g_forward_timeout_ms - (int) elapsed;
        if (remaining <= 0)
            break;
        struct pollfd pfd = {.fd = s, .events = POLLIN};
        int pr = poll(&pfd, 1, remaining);
        if (pr <= 0)
            break; /* timeout or error */
        struct sockaddr_in from = {0};
        socklen_t fl = sizeof(from);
        ssize_t n = recvfrom(s, resp, (size_t) resp_len, 0, (struct sockaddr *) &from, &fl);
        if (n < 12)
            continue;
        /* Source must be the forwarder we queried (RFC 5452). */
        if (fl != sizeof(from) || from.sin_addr.s_addr != up->sin_addr.s_addr ||
            from.sin_port != up->sin_port)
            continue;
        if (!fwd_reply_valid(resp, (int) n, qid, qsec, qsec_len))
            continue;
        close(s);
        return (int) n;
    }
    close(s);
    return -1;
}

/* One TCP exchange with a single upstream (used to follow a truncated UDP reply
 * when the client can carry the full answer). Length-prefixed framing per
 * RFC 1035 §4.2.2. Returns reply length, or -1 on failure. */
static int fwd_exchange_tcp(const uint8_t *query, int qlen, uint8_t *resp, int resp_len,
                            const struct sockaddr_in *up, uint16_t qid, const uint8_t *qsec,
                            int qsec_len) {
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0)
        return -1;
    struct timeval tv = {.tv_sec = g_forward_timeout_ms / 1000,
                         .tv_usec = (g_forward_timeout_ms % 1000) * 1000};
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    if (connect(s, (const struct sockaddr *) up, sizeof(*up)) != 0) {
        close(s);
        return -1;
    }
    uint8_t lb[2] = {(uint8_t) (qlen >> 8), (uint8_t) (qlen & 0xFF)};
    if (send(s, lb, 2, 0) != 2 || send(s, query, (size_t) qlen, 0) != qlen) {
        close(s);
        return -1;
    }
    if (fwd_read_full(s, lb, 2) != 0) {
        close(s);
        return -1;
    }
    int rlen = (lb[0] << 8) | lb[1];
    if (rlen < 12 || rlen > resp_len) {
        close(s);
        return -1;
    }
    if (fwd_read_full(s, resp, rlen) != 0) {
        close(s);
        return -1;
    }
    close(s);
    if (!fwd_reply_valid(resp, rlen, qid, qsec, qsec_len))
        return -1;
    return rlen;
}

/* Build a minimal SERVFAIL response echoing the original ID/question, with RD
 * copied and RA set. Used when every forwarder fails. Returns its length. */
static int fwd_servfail(const uint8_t *query, int qlen, uint8_t *resp, int resp_len) {
    int qsec_len = 0;
    char qn[256];
    int after = name_from_wire(query, qlen, 12, qn, sizeof(qn));
    if (after > 0 && after + 4 <= qlen)
        qsec_len = after - 12 + 4;
    dns_hdr_t *rh = (dns_hdr_t *) resp;
    rh->id = ((const dns_hdr_t *) query)->id;
    uint16_t rd = (ntohs(((const dns_hdr_t *) query)->flags) & DNS_RD);
    rh->flags = htons(DNS_QR | rd | DNS_RA | DNS_RCODE_SERVFAIL);
    rh->qdcount = htons(qsec_len ? 1 : 0);
    rh->ancount = rh->nscount = rh->arcount = 0;
    int off = 12;
    if (qsec_len && 12 + qsec_len <= resp_len) {
        memcpy(resp + 12, query + 12, (size_t) qsec_len);
        off = 12 + qsec_len;
    }
    return off;
}

/* Relay one query to the configured upstreams, in order. The original query
 * bytes are sent unchanged (EDNS/DO pass through). On a valid reply we set RA
 * and return it verbatim; on truncation with a TCP-capable client we retry the
 * same forwarder over TCP. Always returns a valid response (SERVFAIL on total
 * failure) so callers can relay it directly. */
static int forward_query(const uint8_t *query, int qlen, uint8_t *resp, int resp_len, int is_tcp) {
    char qn[256];
    int after = name_from_wire(query, qlen, 12, qn, sizeof(qn));
    if (after < 0 || after + 4 > qlen) {
        STAT_INC(g_stat_forward_fail);
        return fwd_servfail(query, qlen, resp, resp_len);
    }
    int qsec_len = after - 12 + 4; /* qname + qtype + qclass */
    uint16_t qid = get16(query, 0);
    const uint8_t *qsec = query + 12;

    char list[1024];
    safe_strcpy(list, g_forwarders, sizeof(list));
    char *sp = NULL;
    for (char *tok = strtok_r(list, ",", &sp); tok; tok = strtok_r(NULL, ",", &sp)) {
        while (*tok == ' ')
            tok++;
        char ipbuf[128];
        safe_strcpy(ipbuf, tok, sizeof(ipbuf));
        /* Strip a trailing space. */
        for (char *e = ipbuf + strlen(ipbuf); e > ipbuf && e[-1] == ' '; e--)
            e[-1] = 0;
        int port = DNS_PORT_DEFAULT;
        char *colon = strchr(ipbuf, ':'); /* IPv4[:port] only */
        if (colon) {
            *colon = 0;
            int p = atoi(colon + 1);
            if (p > 0 && p <= 65535)
                port = p;
        }
        struct sockaddr_in up = {.sin_family = AF_INET, .sin_port = htons((uint16_t) port)};
        if (inet_pton(AF_INET, ipbuf, &up.sin_addr) != 1)
            continue;
        int n = fwd_exchange_udp(query, qlen, resp, resp_len, &up, qid, qsec, qsec_len);
        if (n < 0)
            continue; /* timeout/invalid — try the next forwarder */
        uint8_t rc = (uint8_t) (get16(resp, 2) & 0xF);
        /* Treat SERVFAIL as a failure and fall through to the next upstream. */
        if (rc == DNS_RCODE_SERVFAIL)
            continue;
        /* Follow truncation over TCP only if the client itself is on TCP. */
        if (is_tcp && (get16(resp, 2) & DNS_TC)) {
            int t = fwd_exchange_tcp(query, qlen, resp, resp_len, &up, qid, qsec, qsec_len);
            if (t > 0)
                n = t;
        }
        /* Set RA on the relayed response; everything else is verbatim. */
        put16(resp, 2, (uint16_t) (get16(resp, 2) | DNS_RA));
        STAT_INC(g_stat_forwarded);
        return n;
    }
    STAT_INC(g_stat_forward_fail);
    return fwd_servfail(query, qlen, resp, resp_len);
}

/* Cheap pre-dispatch predicate for the UDP listeners: would this raw query be
 * forwarded? (enabled + QUERY opcode + RD set + single question + client in ACL
 * + name out-of-zone and not locally served). Mirrors the decision in
 * build_query_resp so a forwardable UDP query is dispatched to a worker thread
 * rather than blocking the listener. */
static int forward_should(const uint8_t *pkt, int plen, const client_addr_t *cip) {
    if (!g_forward_enabled || !g_forward_allow[0])
        return 0; /* fail closed */
    if (plen < 12)
        return 0;
    const dns_hdr_t *h = (const dns_hdr_t *) pkt;
    uint16_t flags = ntohs(h->flags);
    if ((flags & DNS_OPCODE_MASK) != DNS_OPCODE_QUERY)
        return 0;
    if (!(flags & DNS_RD))
        return 0;
    if (ntohs(h->qdcount) != 1)
        return 0;
    if (!ip_list_allowed(g_forward_allow, cip))
        return 0;
    char qname[256];
    int after = name_from_wire(pkt, plen, 12, qname, sizeof(qname));
    if (after < 0)
        return 0;
    if (zone_for_qname(qname) != NULL)
        return 0; /* authoritative for it */
    if (is_local_zone(qname))
        return 0; /* RFC 6303 locally served */
    return 1;
}

/* RFC 5782 DNSxL synthesis.  Returns 1 and emits A/TXT if qname ends in a
 * configured dnsxl suffix AND the un-reversed IP is listed in Valkey; returns 0
 * to fall through.  Not-listed falls through so the normal NXDOMAIN path fires.
 * Enabled only when config:dnsxl_zones is non-empty (g_dnsxl_zones).
 *
 * On-Valkey encoding:  dnsxl:<zone>:<ip>  →  "<low_octet>|<reason>"
 * RFC 5782 §5 mandates: 2.0.0.127.<zone> listed, 1.0.0.127.<zone> not listed. */
static int dnsxl_try(uint8_t *resp, int *offp, int resp_len, const char *qname, uint16_t qtype,
                     int dnssec_ok, int *answers) {
    if (!g_dnsxl_zones[0])
        return 0;
    char zones[sizeof(g_dnsxl_zones)];
    safe_strcpy(zones, g_dnsxl_zones, sizeof(zones));
    char *sp = NULL;
    for (char *z = strtok_r(zones, ",", &sp); z; z = strtok_r(NULL, ",", &sp)) {
        size_t zl = strlen(z);
        size_t nl = strlen(qname);
        if (nl <= zl + 1 || strcasecmp(qname + nl - zl, z) != 0 || qname[nl - zl - 1] != '.')
            continue;
        /* Leading labels must be a reversed IPv4 dotted-quad: d.c.b.a */
        unsigned a = 0, b = 0, c = 0, d = 0;
        if (sscanf(qname, "%u.%u.%u.%u.", &d, &c, &b, &a) != 4)
            return 0;
        if (a > 255 || b > 255 || c > 255 || d > 255)
            return 0;
        char ip[16];
        snprintf(ip, sizeof(ip), "%u.%u.%u.%u", a, b, c, d);
        char key[768];
        snprintf(key, sizeof(key), "dnsxl:%s:%s", z, ip);
        char val[256];
        if (!vk_get(key, val, sizeof(val)))
            return 0; /* not listed — fall through to NXDOMAIN */
        char *bar = strchr(val, '|');
        unsigned code = (unsigned) atoi(val); /* leading digits before '|' */
        if (code == 0)
            code = 2; /* default: 127.0.0.2 */
        const char *reason = bar ? bar + 1 : "listed";
        if (qtype == DNS_TYPE_A || qtype == DNS_TYPE_ANY) {
            uint8_t rd[4] = {127, 0, 0, (uint8_t) code};
            *offp =
                emit_rr(resp, *offp, resp_len, qname, DNS_TYPE_A, 3600, rd, 4, dnssec_ok, answers);
        }
        if (qtype == DNS_TYPE_TXT || qtype == DNS_TYPE_ANY) {
            uint8_t rd[256];
            int tl = txt_encode(reason, rd, sizeof(rd));
            if (tl > 0)
                *offp = emit_rr(resp, *offp, resp_len, qname, DNS_TYPE_TXT, 3600, rd, (uint16_t) tl,
                                dnssec_ok, answers);
        }
        return 1; /* handled — caller sets found=1 */
    }
    return 0;
}

/* Every RR type the query path answers from Valkey, with the namespace it is
 * read from (derived from build_query_resp's lookups: the provisioned-type
 * loop, NS/DS/PTR/A/AAAA, ddns:, srp:). Not listed: KEY (SIG(0) trust
 * anchors, never answered) and srp PTR (keyed by browse name + instance, so
 * only a SCAN could find it). Keep in sync when a served type is added. */
#define NAME_TYPES_MAX 48 /* > |k_served_types| + static + apex types */
static const struct {
    const char *ns;
    uint16_t type;
} k_served_types[] = {
    {"zone", DNS_TYPE_A},      {"zone", DNS_TYPE_AAAA},  {"zone", DNS_TYPE_CNAME},
    {"zone", DNS_TYPE_MX},     {"zone", DNS_TYPE_TXT},   {"zone", DNS_TYPE_SRV},
    {"zone", DNS_TYPE_CAA},    {"zone", DNS_TYPE_SSHFP}, {"zone", DNS_TYPE_TLSA},
    {"zone", DNS_TYPE_DNAME},  {"zone", DNS_TYPE_LOC},   {"zone", DNS_TYPE_URI},
    {"zone", DNS_TYPE_NAPTR},  {"zone", DNS_TYPE_SVCB},  {"zone", DNS_TYPE_HTTPS},
    {"zone", DNS_TYPE_ZONEMD}, {"zone", DNS_TYPE_CSYNC}, {"zone", DNS_TYPE_NS},
    {"zone", DNS_TYPE_PTR},    {"zone", DNS_TYPE_DS},    {"ddns", DNS_TYPE_A},
    {"ddns", DNS_TYPE_AAAA},   {"ddns", DNS_TYPE_PTR},   {"srp", DNS_TYPE_A},
    {"srp", DNS_TYPE_AAAA},    {"srp", DNS_TYPE_SRV},    {"srp", DNS_TYPE_TXT},
};

static void types_add(uint16_t *types, int *n, int max, uint16_t t) {
    for (int i = 0; i < *n; i++)
        if (types[i] == t)
            return;
    if (*n < max)
        types[(*n)++] = t;
}

/* Types present at `name` in the compiled-in static zone. */
static void static_types_at(const char *name, uint16_t *types, int *n, int max) {
    for (int i = 0; i < static_zone_sz; i++)
        if (streq_ci(static_zone[i].name, name))
            types_add(types, n, max, static_zone[i].type);
}

/* Which RR types exist at `name` in the current zone (t_zone)? Fills
 * types[] (distinct) and returns their count; -1 if Valkey could not be
 * asked (callers fail closed). One round trip: every EXISTS is written in a
 * single burst, then the integer replies are read back in order on the same
 * connection vk_get would use (CSA-PROTO-001 — NODATA vs NXDOMAIN must be
 * decided by name existence, not by whether the queried type was found).
 * Called only for negative answers. */
static int zone_types_at(const char *zn, const char *name, unsigned *out, int *ent);

static int name_types_present(const char *name, uint16_t *types, int max, int *ent) {
    int n = 0;
    unsigned own = t_view ? view_types(name) : 0, mask = 0;
    int below = 0, vbelow = 0, apex = t_zone && streq_ci(name, t_zone->name);
    if (t_view_failed)
        return -1;
    if (ent) {
        /* Empty non-terminal in the static zone: a static owner below `name`. */
        *ent = 0;
        size_t nl = strlen(name);
        for (int i = 0; i < static_zone_sz && !*ent; i++) {
            size_t sl = strlen(static_zone[i].name);
            if (sl > nl + 1 && static_zone[i].name[sl - nl - 1] == '.' &&
                strcasecmp(static_zone[i].name + sl - nl, name) == 0)
                *ent = 1;
        }
    }
    if (!own || apex)
        static_types_at(name, types, &n, max);
    if (apex) {
        types_add(types, &n, max, DNS_TYPE_SOA);
        if (t_keys->zsk)
            types_add(types, &n, max, DNS_TYPE_DNSKEY);
        if (t_keys->ksk) {
            types_add(types, &n, max, DNS_TYPE_CDS);
            types_add(types, &n, max, DNS_TYPE_CDNSKEY);
        }
    }
    if ((!own || apex || ent) &&
        zone_types_at(t_zone ? t_zone->name : "", name, &mask, ent ? &below : NULL) < 0)
        return -1;
    if (own && !apex)
        mask = 0; /* the view's records are the only ones at a name that it has */
    if (t_view && ent) {
        unsigned again;
        if (zone_types_at(t_view->name, name, &again, &vbelow) < 0)
            return -1;
    }
    for (size_t i = 0; i < sizeof(k_served_types) / sizeof(k_served_types[0]); i++)
        if (((mask | own) & (1u << i)) &&
            (!apex || !(own & (1u << i)) || view_owns(name, k_served_types[i].type) ||
             (mask & (1u << i))))
            types_add(types, &n, max, k_served_types[i].type);
    if (ent && (below || vbelow || (t_zone && !apex && zone_hosted_below(name, t_zone))))
        *ent = 1;
    return n;
}

/* The records of one zone at `name`: a bit per k_served_types entry, and with `ent`
 * whether anything exists at or below it. 0, or -1 if Valkey could not be asked. */
static int zone_types_at(const char *zn, const char *name, unsigned *out, int *ent) {
    const int nk = (int) (sizeof(k_served_types) / sizeof(k_served_types[0]));
    /* "<bit per k_served_types entry, hex>|<1 = something exists at or below>" */
    _Static_assert(sizeof(k_served_types) / sizeof(k_served_types[0]) <= 32, "mask too small");
    char tk[RCACHE_KEYLEN], tv[32];
    int cached = 0;
    unsigned mask = 0, epoch = atomic_load(&g_rcache_epoch);
    rcache_types_key(tk, sizeof(tk), zn, name);
    if (rcache_lookup(tk, tv, sizeof(tv), &cached) && cached) {
        char *bar = NULL;
        *out = (unsigned) strtoul(tv, &bar, 16);
        if (ent)
            *ent = bar && strcmp(bar, "|1") == 0;
        return 0;
    }
    int below = 0;
    char cmds[16384];
    int pos = 0;
    for (int i = 0; i < nk; i++) {
        char key[640];
        int kl = snprintf(key, sizeof(key), "%s:%s:%s:%s", k_served_types[i].ns, zn,
                          type2str(k_served_types[i].type), name);
        if (kl < 0 || kl >= (int) sizeof(key))
            return -1;
        int w = snprintf(cmds + pos, sizeof(cmds) - (size_t) pos,
                         "*2\r\n$6\r\nEXISTS\r\n$%d\r\n%s\r\n", kl, key);
        if (w < 0 || w >= (int) sizeof(cmds) - pos)
            return -1;
        pos += w;
    }
    /* D2 / Fix 2b: does any record exist AT or BELOW the name? (zidx) */
    if (ent) {
        char rev[300];
        if (zidx_rev(name, rev, sizeof(rev)) < 0)
            return -1;
        char zk[300];
        char lo[320];
        char hi[320];
        int zl = snprintf(zk, sizeof(zk), "zidx:%s", zn);
        strlower(zk);
        int ll = snprintf(lo, sizeof(lo), "[%s" ZIDX_EXACT, rev);
        int hl = snprintf(hi, sizeof(hi), "(%s" ZIDX_END, rev);
        int w = snprintf(cmds + pos, sizeof(cmds) - (size_t) pos,
                         "*7\r\n$11\r\nZRANGEBYLEX\r\n$%d\r\n%s\r\n$%d\r\n%s\r\n$%d\r\n%s\r\n"
                         "$5\r\nLIMIT\r\n$1\r\n0\r\n$1\r\n1\r\n",
                         zl, zk, ll, lo, hl, hi);
        if (zl < 0 || ll < 0 || hl < 0 || w < 0 || w >= (int) sizeof(cmds) - pos)
            return -1;
        pos += w;
    }
    /* An emptied Valkey has no name either: ask in the same round trip. */
    int w = snprintf(cmds + pos, sizeof(cmds) - (size_t) pos,
                     "*2\r\n$3\r\nGET\r\n$%zu\r\n" VKC_STORE_KEY "\r\n", strlen(VKC_STORE_KEY));
    if (w < 0 || w >= (int) sizeof(cmds) - pos)
        return -1;
    pos += w;
    int slot;
    vkc_conn_t *c = vk_read_take(&slot);
    int rc = 0, lost = 0;
    if (valkey_ensure(c) < 0 || vkc_send(c, cmds, pos) < 0) {
        rc = -1;
    } else {
        for (int i = 0; i < nk; i++) {
            char line[64];
            if (vkc_readline(c, line, sizeof(line)) < 0) {
                rc = -1;
                break; /* stream lost — valkey_ensure reconnects next time */
            }
            if (line[0] != ':') {
                rc = -1; /* error reply: keep reading so the stream stays in sync */
                continue;
            }
            if (atol(line + 1) > 0)
                mask |= 1u << i;
        }
        if (ent && rc == 0) {
            /* ZRANGEBYLEX reply: "*0" or "*1" + one bulk member. */
            char line[64];
            if (vkc_readline(c, line, sizeof(line)) < 0 || line[0] != '*') {
                rc = -1;
            } else {
                int cnt = atoi(line + 1);
                for (int i = 0; i < cnt && rc == 0; i++) {
                    char bl[64];
                    char member[1300];
                    int len = -1;
                    if (vkc_readline(c, bl, sizeof(bl)) < 0 || bl[0] != '$' ||
                        (len = atoi(bl + 1)) < 0 || len >= (int) sizeof(member) ||
                        vkc_readbytes(c, member, len) < 0)
                        rc = -1;
                }
                if (rc == 0 && cnt > 0)
                    below = 1;
            }
        }
        if (rc == 0) {
            char line[64], id[64] = "";
            int len =
                vkc_readline(c, line, sizeof(line)) >= 0 && line[0] == '$' ? atoi(line + 1) : -2;
            if (len < -1 || len >= (int) sizeof(id) ||
                (len >= 0 && vkc_readbytes(c, id, len) < 0)) {
                rc = -1;
            } else if (g_store_id[0]) {
                id[len > 0 ? len : 0] = 0;
                lost = strcmp(id, g_store_id) != 0;
            }
        }
    }
    if (rc < 0)
        vkc_drop(c);
    vk_read_give(slot);
    if (lost)
        store_mark_lost();
    if (rc < 0 || lost)
        return -1;
    if (ent) { /* else the names below were not looked for */
        snprintf(tv, sizeof(tv), "%x|%d", mask, below);
        rcache_store(tk, tv, 1, epoch);
        *ent = below;
    }
    *out = mask;
    return 0;
}

/* RFC 4592 3.3.1: the source of synthesis for `qname`, "*.<closest encloser>". 1, or 0
 * if qname exists or there is no such wildcard, -1 if Valkey could not be asked.
 * From the apex down, and never past the first name that does not exist: nothing is
 * below that one (RFC 8020), so a query with many labels costs no more than one. */
static int synth_source(const char *qname, char *out, size_t cap) {
    uint16_t t[NAME_TYPES_MAX];
    size_t ql = strlen(qname), zl = t_zone ? strlen(t_zone->name) : 0;
    if (!t_zone || ql <= zl)
        return 0;
    const char *ce = qname + ql - zl;
    for (;;) {
        const char *next = ce - 1; /* the dot before `ce` */
        while (next > qname && next[-1] != '.')
            next--;
        int ent = 0, n = name_types_present(next, t, NAME_TYPES_MAX, &ent);
        if (n < 0)
            return -1;
        if (n == 0 && !ent)
            break;
        if (next == qname)
            return 0;
        ce = next;
    }
    int ent = 0;
    snprintf(out, cap, "*.%s", ce);
    int n = name_types_present(out, t, NAME_TYPES_MAX, &ent);
    if (n > 0 || ent)
        return 1;
    out[0] = 0;
    return n;
}

/* Answer `qtype` with the records stored at `look`, under the owner name `owner`.
 * Returns whether there were any. Not here: SOA, NS, DS, DNAME, ZONEMD, CSYNC. */
static int answer_at(emit_ctx_t *c, const char *look, const char *owner, uint16_t qtype) {
    static const uint16_t pts[] = {DNS_TYPE_CNAME, DNS_TYPE_MX,    DNS_TYPE_TXT,  DNS_TYPE_SRV,
                                   DNS_TYPE_CAA,   DNS_TYPE_SSHFP, DNS_TYPE_TLSA, DNS_TYPE_LOC,
                                   DNS_TYPE_URI,   DNS_TYPE_NAPTR, DNS_TYPE_SVCB, DNS_TYPE_HTTPS,
                                   DNS_TYPE_PTR};
    char k[768], val[ZVAL_MAX];
    int any = 0;
    for (int v6 = 0; v6 < 2; v6++) {
        uint16_t t = v6 ? DNS_TYPE_AAAA : DNS_TYPE_A;
        if (qtype != t && qtype != DNS_TYPE_ANY)
            continue;
        zkey(k, sizeof(k), type2str(t), look);
        if (vk_get(k, val, LB_VAL_MAX)) {
            any = 1;
            c->off = emit_addr_rrset(c->resp, c->off, c->resp_len, owner, t, val, c->dnssec_ok,
                                     c->count);
        }
    }
    for (size_t i = 0; i < sizeof(pts) / sizeof(pts[0]); i++) {
        if (qtype != pts[i] && qtype != DNS_TYPE_ANY)
            continue;
        zkey(k, sizeof(k), type2str(pts[i]), look);
        if (vk_get(k, val, sizeof(val))) {
            any = 1;
            stored_each("zone", pts[i], owner, val, emit_stored_cb, c);
        }
    }
    return any;
}

/* The DNAME that redirects `name`: the one highest up, if no delegation is above it (RFC
 * 6672 2.3 and 3.2). Names at the DNAME itself are not redirected. Returns 1 and its owner,
 * or 0. Records stored below a DNAME are never looked at.
 * From the apex down, as in synth_source: the first name that does not exist is the end. */
static int dname_above(const char *name, char *out, size_t cap) {
    uint16_t t[NAME_TYPES_MAX];
    size_t nl = strlen(name), zl = t_zone ? strlen(t_zone->name) : 0;
    if (!t_zone || nl <= zl || (atomic_load(&g_dname_none) && rcache_on()))
        return 0;
    int down = 0; /* Valkey did not say which names exist */
    int failed = t_view_failed;
    for (const char *at = name + nl - zl; at > name;) {
        int ent = 0, hit = 0, n = down ? -1 : name_types_present(at, t, NAME_TYPES_MAX, &ent);
        for (int i = 0; i < n && !hit; i++)
            hit = t[i] == DNS_TYPE_DNAME;
        if (n < 0 && atomic_load(&g_dname_none)) {
            /* There was none when Valkey was last there. Like the records from then, that is
             * good enough while it is away. Not to know the view here is no reason to fail. */
            t_view_failed = failed;
            t_vk_failed = 1;
            return 0;
        }
        if (n < 0) {
            /* Then a denial will be SERVFAIL. But what is still in the cache is served, so
             * a DNAME that is there has to count too. */
            char k[768], val[ZVAL_MAX];
            down = t_vk_failed = 1;
            zkey(k, sizeof(k), "DNAME", at);
            hit = vk_get(k, val, sizeof(val));
        } else if (n == 0 && !ent) {
            return 0;
        }
        if (hit) {
            char cut[256], cutval[ZVAL_MAX];
            safe_strcpy(out, at, cap);
            return !zone_delegation_cut(t_zone, out, cut, sizeof(cut), cutval, sizeof(cutval));
        }
        at--; /* the dot before it */
        while (at > name && at[-1] != '.')
            at--;
    }
    return 0;
}

/* What an answer has gone through so far: each name once, each DNAME once. */
#define CHAIN_MAX 8
typedef struct {
    char name[CHAIN_MAX + 1][256], dname[CHAIN_MAX + 1][256];
    int nn, nd;
} chain_t;

/* Note `name`. 0 if the chain was there already, or is too long. */
static int chain_step(chain_t *ch, const char *name) {
    for (int i = 0; i < ch->nn; i++)
        if (streq_ci(ch->name[i], name))
            return 0;
    if (ch->nn > CHAIN_MAX)
        return 0;
    safe_strcpy(ch->name[ch->nn++], name, sizeof(ch->name[0]));
    return 1;
}

typedef struct {
    uint8_t rd[256];
    uint16_t len;
    uint32_t ttl;
} first_rr_t;

static void first_rr_cb(void *arg, const char *name, uint16_t type, uint32_t ttl, const uint8_t *rd,
                        uint16_t rdlen) {
    first_rr_t *f = arg;
    (void) name;
    (void) type;
    if (f->len || rdlen > sizeof(f->rd))
        return;
    memcpy(f->rd, rd, rdlen);
    f->len = rdlen;
    f->ttl = ttl;
}

/* RFC 6672 3.1: the DNAME at `owner`, and the CNAME that it makes for `name`, which goes
 * without a signature (5.3.1). The new name is put in `next`. 0 if there is none: the DNAME
 * cannot be read, or the new name is too long (2.2: YXDOMAIN, with the DNAME as the proof). */
static int answer_dname(emit_ctx_t *c, chain_t *ch, const char *owner, const char *name, char *next,
                        size_t cap) {
    char k[768], val[ZVAL_MAX], target[256] = "";
    first_rr_t d = {.len = 0};
    zkey(k, sizeof(k), "DNAME", owner);
    if (!vk_get(k, val, sizeof(val)))
        return 0;
    stored_each("zone", DNS_TYPE_DNAME, owner, val, first_rr_cb, &d); /* there is only one: 2.4 */
    if (!d.len || name_from_wire(d.rd, d.len, 0, target, sizeof(target)) < 0)
        return 0;
    int again = 0;
    for (int i = 0; i < ch->nd; i++)
        again |= streq_ci(ch->dname[i], owner);
    if (!again) {
        if (ch->nd <= CHAIN_MAX)
            safe_strcpy(ch->dname[ch->nd++], owner, sizeof(ch->dname[0]));
        c->off = emit_rr(c->resp, c->off, c->resp_len, owner, DNS_TYPE_DNAME, d.ttl, d.rd, d.len,
                         c->dnssec_ok, c->count);
    }
    size_t keep = strlen(name) - strlen(owner); /* the labels below it, with their last dot */
    size_t tl = strlen(target);
    while (tl && target[tl - 1] == '.')
        target[--tl] = 0;
    if (!tl)
        keep--; /* to the root */
    if (keep + tl + 2 > 255 || keep + tl + 1 > cap) {
        ((dns_hdr_t *) c->resp)->flags = htons(DNS_QR | DNS_AA | DNS_RCODE_YXDOMAIN);
        return 0;
    }
    snprintf(next, cap, "%.*s%s", (int) keep, name, target);
    strlower(next);
    uint8_t rd[256];
    int rl = name_to_wire(next, rd, sizeof(rd));
    uint32_t ttl = ttl_clamp(d.ttl);
    if (t_pol.ttl_max && ttl > t_pol.ttl_max)
        ttl = t_pol.ttl_max;
    c->off = rrset_flush(c->resp, c->off, c->resp_len);
    int off = rl > 0 ? append_rr(c->resp, c->off, c->resp_len, name, DNS_TYPE_CNAME, DNS_CLASS_IN,
                                 ttl, rd, (uint16_t) rl)
                     : -1;
    if (off < 0)
        return 0;
    c->off = off;
    (*c->count)++;
    return 1;
}

/* The CNAME stored at `look`, under `owner`. Returns 1 and the target in `next`; 0 if there
 * is none, -1 if it cannot be sent. */
static int answer_one_cname(emit_ctx_t *c, const char *look, const char *owner, char *next,
                            size_t cap) {
    char val[ZVAL_MAX], k[768];
    zkey(k, sizeof(k), "CNAME", look);
    if (!vk_get(k, val, sizeof(val)))
        return 0;
    char *bar = strchr(val, '|');
    safe_strcpy(next, bar ? bar + 1 : val, cap);
    size_t tl = strlen(next);
    if (tl && next[tl - 1] == '.')
        next[tl - 1] = 0;
    strlower(next);
    int before = *c->count;
    stored_each("zone", DNS_TYPE_CNAME, owner, val, emit_stored_cb, c);
    return *c->count == before ? -1 : 1;
}

/* RFC 1034 4.3.2, from step 1 again at each new name: answer `qtype` at `cur`, where a CNAME
 * or DNAME has led, as far as that is in the zone. */
static void answer_chain(emit_ctx_t *c, chain_t *ch, char *cur, size_t cap, uint16_t qtype) {
    while (chain_step(ch, cur)) {
        char up[256], next[256], w[256] = "", cutval[ZVAL_MAX];
        if (!t_zone || !name_in_zone(cur, t_zone->name))
            return;
        if (dname_above(cur, up, sizeof(up))) {
            if (!answer_dname(c, ch, up, cur, next, sizeof(next)))
                return;
        } else if (zone_delegation_cut(t_zone, cur, up, sizeof(up), cutval, sizeof(cutval)) ||
                   answer_at(c, cur, cur, qtype)) {
            return;
        } else {
            int n = answer_one_cname(c, cur, cur, next, sizeof(next));
            if (n == 0 && synth_source(cur, w, sizeof(w)) == 1) {
                if (answer_at(c, w, cur, qtype))
                    return;
                n = answer_one_cname(c, w, cur, next, sizeof(next));
            }
            if (n <= 0)
                return;
        }
        safe_strcpy(cur, next, cap);
    }
}

/* RFC 1034 4.3.2 step 3a and RFC 4592 3.3.3: if `look` has a CNAME, answer with it under
 * `owner`, and go on at its target. Returns whether it has one. */
static int answer_cname(emit_ctx_t *c, const char *look, const char *owner, uint16_t qtype) {
    chain_t ch = {.nn = 0};
    char next[256];
    int n = answer_one_cname(c, look, owner, next, sizeof(next));
    chain_step(&ch, owner);
    if (n > 0)
        answer_chain(c, &ch, next, sizeof(next), qtype);
    return n != 0;
}

/* The types that the client's view has at `name`, as in zone_types_at; 0 = the name is not
 * in it. If that cannot be found out, t_view_failed is set. */
static unsigned view_types(const char *name) {
    for (int i = 0; i < t_vmemo.n && i < VIEW_MEMO; i++)
        if (streq_ci(t_vmemo.name[i], name))
            return t_vmemo.mask[i];
    unsigned mask = 0;
    int below;
    char tk[RCACHE_KEYLEN], tv[32];
    rcache_types_key(tk, sizeof(tk), t_view->name, name);
    if (zone_types_at(t_view->name, name, &mask, &below) == 0) {
        if (stale_due()) {
            snprintf(tv, sizeof(tv), "%x", mask);
            stale_store(tk, tv);
        }
    } else if (!atomic_load(&g_store_lost) && stale_lookup(tk, tv, sizeof(tv))) {
        mask = (unsigned) strtoul(tv, NULL, 16); /* like the records: what it was last */
    } else {
        t_view_failed = 1;
    }
    int at = t_vmemo.n++ % VIEW_MEMO;
    safe_strcpy(t_vmemo.name[at], name, sizeof(t_vmemo.name[at]));
    t_vmemo.mask[at] = mask;
    return mask;
}

/* Does the client get this type at `name` from its view? At the apex, only the types that
 * the view has, and never those that make up the zone. */
static int view_owns(const char *name, uint16_t type) {
    unsigned mask = view_types(name);
    if (!mask || !t_zone || !streq_ci(name, t_zone->name))
        return mask != 0;
    if (type == DNS_TYPE_SOA || type == DNS_TYPE_NS || type == DNS_TYPE_DS ||
        type == DNS_TYPE_CNAME || type == DNS_TYPE_ZONEMD || type == DNS_TYPE_CSYNC)
        return 0;
    for (size_t i = 0; i < sizeof(k_served_types) / sizeof(k_served_types[0]); i++)
        if (k_served_types[i].type == type && (mask & (1u << i)))
            return 1;
    return 0;
}

static int axfr_ip_allowed(const client_addr_t *cip, const char *allow_list);

/* Who is asking, for the policy engine. The address is proven on TCP and TLS,
 * on a relayed query, and with a valid server cookie (a client that sent no
 * cookie passes cookie_verify too, so test for one). */
static void dnsd_policy_client(pol_client_t *c, const client_addr_t *cip, int is_tcp,
                               const edns_info_t *ei) {
    memset(c, 0, sizeof(*c));
    if (cip)
        c->addr = *cip;
    c->verified =
        is_tcp || t_relayed ||
        (ei && cip && ei->has_client_cookie && ei->has_server_cookie && cookie_verify(ei, cip));
    c->token = t_token_ok ? t_token : NULL;
    c->cert = t_cert_ok ? t_cert : NULL;
}

/* 1 if the decision stops the query here, without looking at any record. */
static int dnsd_policy_blocks(const pol_decision_t *d, int is_tcp) {
    return d->not_ready || d->action == POL_REFUSE || d->action == POL_DROP ||
           (d->action == POL_TCP && !is_tcp);
}

/* The reply for a blocked query, or for nxdomain/nodata on a name outside the
 * zones. Returns its length, or -1 for no reply. */
static int dnsd_policy_reply(const uint8_t *query, int qsec_end, const char *qname, uint16_t qtype,
                             uint8_t *resp, int resp_len, int is_tcp, const edns_info_t *ei,
                             const client_addr_t *cip) {
    const pol_decision_t *d = &t_pol;
    if (d->action == POL_DROP)
        return -1;
    dns_hdr_t *rh = (dns_hdr_t *) resp;
    uint16_t rcode = DNS_RCODE_NOERROR;
    int ede = d->ede;
    if (d->not_ready)
        rcode = DNS_RCODE_SERVFAIL;
    else if (d->action == POL_REFUSE) {
        rcode = DNS_RCODE_REFUSED;
        if (ede < 0)
            ede = POL_EDE_PROHIBITED;
        STAT_INC(g_stat_refused);
    } else if (d->action == POL_NXDOMAIN)
        rcode = DNS_RCODE_NXDOMAIN;
    int truncate = d->action == POL_TCP;
    if (!is_tcp && g_rrl_enabled) {
        /* RRL still applies to what policy refuses or truncates */
        int rrl = rrl_check(cip, qname, qtype, 1);
        if (rrl == 1) {
            STAT_INC(g_stat_rrl_drop);
            return -1;
        }
        truncate |= rrl == 2;
    }
    int off = qsec_end;
    if (off > resp_len)
        return -1;
    memcpy(resp + 12, query + 12, (size_t) (off - 12));
    rh->id = ((const dns_hdr_t *) query)->id;
    rh->flags = htons((uint16_t) (DNS_QR | (truncate ? DNS_TC : 0) | rcode));
    rh->qdcount = htons(1);
    rh->ancount = rh->nscount = rh->arcount = 0;
    return dnsd_edns_opt(resp, off, resp_len, is_tcp, 0, 0, ei, cip, ede, NULL);
}

/* A forwarded answer under the current decision. Returns its length, or 0 if
 * the caller must send dnsd_policy_reply() instead. */
static int dnsd_policy_forwarded(uint8_t *resp, int rlen, int resp_len, int is_tcp) {
    if (pol_live_answer(&t_pol, resp, &rlen, resp_len) != 0) {
        /* it cannot be filtered, so it must not be sent: SERVFAIL */
        t_pol.not_ready = 1;
        t_pol.ede = -1;
        return 0;
    }
    if (dnsd_policy_blocks(&t_pol, is_tcp) || t_pol.action == POL_NXDOMAIN ||
        t_pol.action == POL_NODATA)
        return 0;
    return rlen;
}

/* 1 for the apex records that hiding would break validation of the zone. */
static int pol_apex_keeps(const zone_entry_t *z, const char *qname, uint16_t qtype) {
    return z && streq_ci(qname, z->name) &&
           (qtype == DNS_TYPE_SOA || qtype == DNS_TYPE_NS || qtype == DNS_TYPE_DNSKEY ||
            qtype == DNS_TYPE_CDS || qtype == DNS_TYPE_CDNSKEY || qtype == DNS_TYPE_DS);
}

/* The client subnet as an address to look up, or family 0 if it says nothing:
 * not from an allowed resolver, no prefix, or not a public address (RFC 7871
 * §11.1: then the resolver's own address is used). */
static client_addr_t dnsd_ecs_addr(const edns_info_t *ei) {
    client_addr_t a = {0};
    if (ei->has_ecs && ei->ecs_source) {
        if (ei->ecs_family == 1) {
            a.family = AF_INET;
            memcpy(&a.u.v4, ei->ecs_addr, 4);
        } else if (ei->ecs_family == 2) {
            a.family = AF_INET6;
            memcpy(&a.u.v6, ei->ecs_addr, 16);
        }
        if (!pol_geo_public(&a))
            a.family = 0;
    }
    return a;
}

/* 1 if the verdict gives the client records: only then may it depend on the
 * subnet. A resolver takes a negative answer as true for all its users. */
static int pol_positive(const pol_decision_t *d) {
    return !d->not_ready && (d->action == POL_ALLOW || d->action == POL_FILTER);
}

/* Is there data to answer from for `z`? Not if Valkey has lost it, nor on a secondary
 * that has not transferred the zone. */
enum { XFR_ZONE_OK, XFR_ZONE_UNLOADED, XFR_ZONE_EXPIRED, XFR_ZONE_LOST };
static atomic_int g_xfr_running = 0; /* the zone-maintenance thread is there */
static int xfr_zone_state(const zone_entry_t *z) {
    if (atomic_load(&g_store_lost))
        return XFR_ZONE_LOST;
    if (!g_zone_secondary || !atomic_load(&g_xfr_running))
        return XFR_ZONE_OK;
    if (!atomic_load(&z->xfr_loaded))
        return XFR_ZONE_UNLOADED;
    time_t last = __atomic_load_n(&z->xfr_last_ok, __ATOMIC_RELAXED);
    return last && time(NULL) - last > (time_t) z->soa_expire ? XFR_ZONE_EXPIRED : XFR_ZONE_OK;
}

/* Evaluate policy for one query. A secondary checks a zone's serial before it
 * transfers it, and policy does not affect transfers. */
static void dnsd_policy_eval(const char *qname, uint16_t qtype, const client_addr_t *cip,
                             int is_tcp, const edns_info_t *ei) {
    if (qtype == DNS_TYPE_SOA && t_zone && cip) {
        const char *allow = t_zone->axfr_allow[0] ? t_zone->axfr_allow : g_axfr_allow;
        if (streq_ci(qname, t_zone->name) && axfr_ip_allowed(cip, allow))
            return;
    }
    pol_client_t c;
    char view[DNS_VIEW_LEN + 1] = "";
    dnsd_policy_client(&c, cip, is_tcp, ei);
    /* ecs_echo: the sender is allowed. Only answers from a zone use it. */
    if (ei && ei->ecs_echo && !t_ecs_ignore && t_zone) {
        client_addr_t subnet = dnsd_ecs_addr(ei);
        if (subnet.family) {
            pol_decision_t own, moved;
            pol_live_eval(&c, qname, qtype, 0, &own);
            c.geo_addr = subnet;
            pol_live_eval(&c, qname, qtype, 0, &moved);
            /* Only the addresses a filter keeps may differ. A resolver may give an answer
             * with a scope to all of the subnet, so never one from a view that its own
             * address is not in, or the other way round. */
            safe_strcpy(view, own.view ? own.view : "", sizeof(view));
            t_ecs_used = pol_positive(&own) && pol_positive(&moved) &&
                         strcmp(view, moved.view ? moved.view : "") == 0;
            pol_live_release(&own);
            pol_live_release(&moved);
            if (!t_ecs_used)
                memset(&c.geo_addr, 0, sizeof(c.geo_addr));
        }
    }
    pol_live_eval(&c, qname, qtype, !t_ecs_ignore, &t_pol);
    if (t_ecs_used && (!pol_positive(&t_pol) || strcmp(view, t_pol.view ? t_pol.view : "") != 0)) {
        /* the policy changed between the two */
        pol_live_release(&t_pol);
        t_ecs_used = 0;
        memset(&c.geo_addr, 0, sizeof(c.geo_addr));
        pol_live_eval(&c, qname, qtype, 0, &t_pol);
    }
}

static void dnsd_policy_reset(void) {
    pol_live_release(&t_pol);
    memset(&t_pol, 0, sizeof(t_pol));
    t_pol.action = POL_ALLOW;
    t_pol_hid_a = t_pol_hid_aaaa = 0;
    t_pol_kept = 0;
    t_ecs_used = 0;
}

static int build_query_inner(const uint8_t *query, int qlen, uint8_t *resp, int resp_len,
                             int is_tcp, const client_addr_t *cip) {
    if (qlen < 12)
        return -1;
    compress_reset();
    t_pend.active = 0;
    zone_select(NULL); /* selected after the qname is parsed (see below) */
    const dns_hdr_t *qh = (const dns_hdr_t *) query;
    dns_hdr_t *rh = (dns_hdr_t *) resp;
    /* RFC 9619 / 2181: QDCOUNT must be 1 for QUERY */
    if (ntohs(qh->qdcount) != 1) {
        rh->id = qh->id;
        rh->flags = htons(DNS_QR | DNS_RCODE_FORMERR);
        rh->qdcount = rh->ancount = rh->nscount = rh->arcount = 0;
        return 12;
    }
    if (!t_ecs_ignore)
        STAT_INC(g_stat_queries);
    rh->id = qh->id;
    rh->flags = htons(DNS_QR | DNS_AA | DNS_RCODE_NOERROR);
    rh->qdcount = htons(1);
    rh->ancount = rh->nscount = rh->arcount = 0;
    int off = 12;
    char qname[256] = {0};
    int after = name_from_wire(query, qlen, off, qname, sizeof(qname));
    if (after < 0 || after + 3 >= qlen)
        return -1;
    int qsec = after - off + 4;
    if (off + qsec > resp_len)
        return -1;
    memcpy(resp + off, query + off, qsec);
    uint16_t qtype = get16(query, after);
    uint16_t qclass = get16(query, after + 2);
    off += qsec;
    edns_info_t ei;
    edns_parse(query, qlen, &ei);
    /* RFC 6891 §6.1.3: respond with BADVERS for any EDNS version != 0.
     * Extended rcode = 1 (value 16, low nibble 0 in header, high byte 1 in OPT). */
    if (ei.present && ei.version != 0) {
        rh->flags = htons(DNS_QR | DNS_AA | (DNS_RCODE_BADVERS & 0xF));
        rh->ancount = rh->nscount = htons(0);
        off = dnsd_edns_opt(resp, off, resp_len, is_tcp, 0,
                            (uint16_t) ((DNS_RCODE_BADVERS >> 4) & 0xFF), &ei, cip, -1, NULL);
        return off;
    }
    if (!cookie_verify(&ei, cip)) {
        /* RFC 9018: emit BADCOOKIE with a fresh server cookie so the client
         * can retry.  Header rcode = low 4 bits of 23; OPT TTL carries the
         * high 8 bits per RFC 6891 §6.1.3. */
        rh->flags = htons(DNS_QR | DNS_AA | (DNS_RCODE_BADCOOKIE & 0xF));
        rh->ancount = rh->nscount = htons(0);
        off = dnsd_edns_opt(resp, off, resp_len, is_tcp, 0,
                            (uint16_t) ((DNS_RCODE_BADCOOKIE >> 4) & 0xFF), &ei, cip, -1, NULL);
        dns_log(LOG_DEBUG, "[COOKIE] BADCOOKIE %s %s\n", type2str(qtype), qname);
        return off;
    }
    int dnssec_ok = ei.do_bit;
    /* RFC 7871: only for the resolvers config:ecs_allow names. For the others
     * the option is unknown: not read, not echoed. */
    if ((ei.has_ecs || ei.ecs_bad) && g_ecs_allow[0] && cip && ip_list_allowed(g_ecs_allow, cip)) {
        if (ei.ecs_bad) {
            rh->flags = htons(DNS_QR | DNS_RCODE_FORMERR);
            rh->ancount = rh->nscount = htons(0);
            return dnsd_edns_opt(resp, off, resp_len, is_tcp, dnssec_ok, 0, &ei, cip, -1, NULL);
        }
        ei.ecs_echo = 1;
    }
    /* RFC 9824 §3.5: NXNAME is a meta-type, never a valid QTYPE. */
    if (qtype == DNS_TYPE_NXNAME) {
        rh->flags = htons(DNS_QR | DNS_RCODE_FORMERR);
        rh->ancount = rh->nscount = htons(0);
        off = dnsd_edns_opt(resp, off, resp_len, is_tcp, dnssec_ok, 0, &ei, cip,
                            EDE_INVALID_QUERY_TYPE, "NXNAME is not a valid QTYPE");
        return off;
    }
    /* RFC 4892 / BIND convention: CHAOS-class id.server / hostname.bind TXT
     * query returns this node's identity — the classic anycast/cluster
     * debugging aid (CLAUDE-rfc-additions-batch4.md, RFC 3258 optional add).
     * Reuses g_nsid (the same identity NSID already discloses over EDNS)
     * rather than a separate config knob. Answered ahead of the zone-authority
     * check below: these names are not part of any configured zone. */
    if (qclass == DNS_CLASS_CH && qtype == DNS_TYPE_TXT &&
        (strcasecmp(qname, "id.server") == 0 || strcasecmp(qname, "hostname.bind") == 0)) {
        uint8_t rd[256];
        int rdl = txt_encode(g_nsid[0] ? g_nsid : "unknown", rd, sizeof(rd));
        if (rdl > 0) {
            int n = append_rr(resp, off, resp_len, qname, DNS_TYPE_TXT, DNS_CLASS_CH, 0, rd,
                              (uint16_t) rdl);
            if (n > 0) {
                off = n;
                rh->ancount = htons(1);
            }
        }
        off = dnsd_edns_opt(resp, off, resp_len, is_tcp, 0, 0, &ei, cip, -1, NULL);
        return off;
    }
    zone_entry_t *ds_child = NULL; /* asked for the DS of this zone, and t_zone is its parent */
    /* RFC 1035 §4.3.1: return REFUSED for names outside our zone.
     * This prevents systemd-resolved (and other validators) from
     * caching false NXDOMAIN when they accidentally route public
     * names to us.  Locally-served zones (RFC 6303) are exempt. */
    {
        /* Multi-zone: pick the most specific configured zone for this qname.
         * t_zone drives SOA, NSEC/NSEC3 and DNSSEC signing for the whole
         * response below. */
        zone_select(zone_for_qname(qname));
        int in_zone = (t_zone != NULL);
        if (pol_live_enabled()) {
            dnsd_policy_eval(qname, qtype, cip, is_tcp, &ei);
            /* the apex records a validator needs are never hidden by nodata */
            if ((t_pol.action == POL_NODATA || t_pol.action == POL_NXDOMAIN) &&
                pol_apex_keeps(t_zone, qname, qtype))
                t_pol.action = POL_ALLOW;
            if (dnsd_policy_blocks(&t_pol, is_tcp) ||
                (!in_zone && (t_pol.action == POL_NXDOMAIN || t_pol.action == POL_NODATA)))
                return dnsd_policy_reply(query, off, qname, qtype, resp, resp_len, is_tcp, &ei,
                                         cip);
        }
        /* RFC 4035 §3.1.4.1: the DS of a zone is in its parent. If that is here too, it
         * answers, and not the zone itself. */
        const char *up = strchr(qname, '.');
        if (qtype == DNS_TYPE_DS && in_zone && up && streq_ci(qname, t_zone->name)) {
            zone_entry_t *parent = zone_for_qname(up + 1);
            if (parent) {
                ds_child = t_zone;
                zone_select(parent);
            }
        }
        if (in_zone && t_pol.view && !ds_child) /* a view never has the DS */
            view_select(view_zone(t_zone, t_pol.view));
        if (!in_zone && !is_local_zone(qname)) {
            /* Out-of-zone forwarding (CLAUDE-forwarder.md Gap 2). Only here for
             * TCP/DoT/DoH, which already run one thread per connection so the
             * 1.5s upstream wait is contained. UDP is dispatched to a worker
             * thread *before* dns_process (forward_should/forward_dispatch_udp)
             * so it never blocks a listener — by the time a UDP query reaches
             * here it is, by construction, not forwardable, so it falls through
             * to REFUSED exactly as before. */
            if (is_tcp && g_forward_enabled && (ntohs(qh->flags) & DNS_RD) && g_forward_allow[0] &&
                ip_list_allowed(g_forward_allow, cip)) {
                int fr = forward_query(query, qlen, resp, resp_len, is_tcp);
                if (fr > 0 && pol_live_wants_answer(&t_pol)) {
                    fr = dnsd_policy_forwarded(resp, fr, resp_len, is_tcp);
                    if (fr == 0)
                        return dnsd_policy_reply(query, off, qname, qtype, resp, resp_len, is_tcp,
                                                 &ei, cip);
                }
                if (fr > 0)
                    return fr;
            }
            rh->flags = htons(DNS_QR | DNS_RCODE_REFUSED);
            rh->qdcount = htons(1);
            /* Copy question section so the client knows which query was refused */
            int qsec2 = after - 12 + 4;
            if (12 + qsec2 <= resp_len) {
                memcpy(resp + 12, query + 12, qsec2);
                off = 12 + qsec2;
            } else
                off = 12;
            off = dnsd_edns_opt(resp, off, resp_len, is_tcp, 0, 0, &ei, cip, EDE_NOT_AUTHORITATIVE,
                                "Not authoritative for this zone");
            dns_log(LOG_DEBUG, "[REFUSED] %s %s\n", type2str(qtype), qname);
            STAT_INC(g_stat_refused);
            return off;
        }
    }
    /* Secondary: a zone that was never loaded has no answers yet, and one past its
     * SOA expire has none any more (RFC 1035 §4.3.5), until a transfer succeeds. */
    int xs = t_zone ? xfr_zone_state(t_zone) : XFR_ZONE_OK;
    if (xs == XFR_ZONE_OK && t_view)
        xs = xfr_zone_state(t_view); /* not the public answer instead */
    if (xs != XFR_ZONE_OK) {
        dns_log(LOG_DEBUG, "[XFR] %s %s — SERVFAIL\n", t_zone->name,
                xs == XFR_ZONE_EXPIRED ? "is past its SOA expire"
                : xs == XFR_ZONE_LOST  ? "is lost from Valkey"
                                       : "is not loaded yet");
        rh->flags = htons(DNS_QR | DNS_RCODE_SERVFAIL);
        return xs == XFR_ZONE_EXPIRED
                   ? dnsd_edns_opt(resp, off, resp_len, is_tcp, dnssec_ok, 0, &ei, cip,
                                   EDE_INVALID_DATA, "zone expired")
                   : dnsd_edns_opt(resp, off, resp_len, is_tcp, dnssec_ok, 0, &ei, cip,
                                   EDE_NOT_READY,
                                   xs == XFR_ZONE_LOST ? "zone data lost" : "zone not loaded yet");
    }
    /* The zone's keys cannot be read (CSA-KEY-001). Unsigned answers would look like
     * an attack to a validator; SERVFAIL sends the resolver to another server. */
    if (t_keys->bad) {
        rh->flags = htons(DNS_QR | DNS_RCODE_SERVFAIL);
        return dnsd_edns_opt(resp, off, resp_len, is_tcp, dnssec_ok, 0, &ei, cip, EDE_NOT_READY,
                             "zone keys unavailable");
    }
    int answers = 0, auth_count = 0, found = 0;
    char wname[256] = ""; /* the wildcard that qname is answered from */
    int any_minimal = 0;  /* RFC 8482: limit ANY responses */
    if (qtype == DNS_TYPE_ANY)
        any_minimal = 1;
    int is_referral = 0; /* set below, after the zone's DNSSEC keys are in scope */
    int no_ds = 0;       /* qname is a delegation, and it has no DS */
    /* RFC 6303: locally served zones — answer authoritatively with NXDOMAIN+SOA */
    if (is_local_zone(qname) && qtype != DNS_TYPE_SOA && qtype != DNS_TYPE_NS) {
        /* These zones are authoritative here: return SOA for them, NXDOMAIN for children */
        /* Signed only if this name also falls in a configured, keyed zone;
         * then the RFC 9824 rules apply (NOERROR unless CO). Otherwise it is
         * an unsigned, insecure answer and carries no NSEC/NSEC3 at all. */
        int lsigned = dnssec_ok && t_zone && t_keys->zsk;
        rh->flags = htons(DNS_QR | DNS_AA |
                          ((lsigned && !ei.co_bit) ? DNS_RCODE_NOERROR : DNS_RCODE_NXDOMAIN));
        off = add_soa_authority(resp, off, resp_len, dnssec_ok, &auth_count);
        if (lsigned)
            off =
                add_compact_denial(resp, off, resp_len, qname, NULL, 0, 1, dnssec_ok, &auth_count);
        off = rrset_flush(resp, off, resp_len);
        rh->nscount = htons((uint16_t) auth_count);
        /* A locally-served RFC 6303 blackhole zone answering NXDOMAIN is a
         * normal, correct authoritative answer, not an error — EDE isn't for
         * this (see the identical reasoning at the ede_code assignment
         * below). */
        off = dnsd_edns_opt(resp, off, resp_len, is_tcp, dnssec_ok, 0, &ei, cip, -1, NULL);
        return off;
    }
    /* DNSSEC signing keys for the matched zone (NULL for locally-served zones). */
    EVP_PKEY *g_zsk = t_keys->zsk;
    EVP_PKEY *g_zsk_ed = t_keys->zsk_ed;
    EVP_PKEY *g_ksk = t_keys->ksk;
    EVP_PKEY *g_ksk_ed = t_keys->ksk_ed;
    uint16_t g_ksk_tag = t_keys->ksk_tag;
    uint16_t g_ksk_ed_tag = t_keys->ksk_ed_tag;
    /* Incoming ZSK set published during a rollover (NULL otherwise). */
    int roll_active = (t_keys->roll_phase != ROLL_NONE);
    EVP_PKEY *g_zsk_next = roll_active ? t_keys->zsk_next : NULL;
    EVP_PKEY *g_zsk_ed_next = roll_active ? t_keys->zsk_ed_next : NULL;
    /* Incoming KSK set during a KSK rollover (RFC 6781 §4.1.2 Double-Signature).
     * Published + double-signs the DNSKEY RRset throughout the roll. CDS/CDNSKEY
     * (and the apex DS answer) advertise the old KSK while phase != RETIRE and
     * the new KSK while phase != NONE — so DOUBLE = {old,new}, RETIRE = {new}. */
    int ksk_phase = t_keys->ksk_roll_phase;
    EVP_PKEY *g_ksk_next = (ksk_phase != KROLL_NONE) ? t_keys->ksk_next : NULL;
    EVP_PKEY *g_ksk_ed_next = (ksk_phase != KROLL_NONE) ? t_keys->ksk_ed_next : NULL;
    uint16_t g_ksk_next_tag = t_keys->ksk_next_tag;
    uint16_t g_ksk_ed_next_tag = t_keys->ksk_ed_next_tag;
    int cds_old = (ksk_phase != KROLL_RETIRE); /* advertise current KSK's DS */
    int cds_new = (ksk_phase != KROLL_NONE);   /* advertise incoming KSK's DS */
    if (t_pol.action == POL_NXDOMAIN || t_pol.action == POL_NODATA)
        goto finish_answer; /* policy: the signed negative path answers */
    /* RFC 9471 / delegation support: a qname at or below a configured NS
     * delegation point gets a non-authoritative referral, not an ordinary
     * in-zone answer — dnsd is not authoritative for content below a cut it
     * delegates away. Only applies within a real configured zone (t_zone;
     * RFC 6303 locally-served zones return above and never reach here).
     * Exception: a DS query exactly at the cut is answered by the PARENT
     * (RFC 4035 §3.1.4) from zone:<zone>:DS:<name> (RFC 5910 — eppd is the
     * writer, Phase 2) rather than referred: DS is the one RRset a parent
     * zone is authoritative for at a name it otherwise delegates away, and
     * unlike NS/glue at the same cut it IS signed with the parent's ZSK. If
     * the child is a zone of this server too and no DS is stored, it is made
     * from the child's KSKs. Without any DS the answer is a signed denial. */
    if (t_zone) {
        /* PERF-003: fetch what the steps below may read in one round trip. */
        char pk[VK_PF_MAX][RCACHE_KEYLEN];
        char absent_key[RCACHE_KEYLEN] = "";
        unsigned own = 0; /* the keys at qname itself */
        int pn = 0;
        size_t zl = strlen(t_zone->name);
        const char *cand = qname;
        for (int d = 0; d < 4 && strlen(cand) > zl && pn < VK_PF_MAX; d++) {
            snprintf(pk[pn++], RCACHE_KEYLEN, "zone:%s:NS:%s", t_zone->name, cand);
            const char *dot = strchr(cand, '.');
            if (!dot)
                break;
            cand = dot + 1;
        }
        if (qtype == DNS_TYPE_A || qtype == DNS_TYPE_AAAA) {
            const char *tn = type2str(qtype);
            rcache_absent_key(absent_key, sizeof(absent_key), t_zone->name, tn, qname);
            own = (pn > 0 ? 1u : 0u) | (0xfu << pn); /* NS (not at the apex) and these four */
            snprintf(pk[pn++], RCACHE_KEYLEN, "ddns:%s:%s:%s", t_zone->name, tn, qname);
            snprintf(pk[pn++], RCACHE_KEYLEN, "zone:%s:%s:%s", t_zone->name, tn, qname);
            snprintf(pk[pn++], RCACHE_KEYLEN, "srp:%s:%s:%s", t_zone->name, tn, qname);
            snprintf(pk[pn++], RCACHE_KEYLEN, "zone:%s:CNAME:%s", t_zone->name, qname);
            const char *parent = strchr(qname, '.');
            if (parent && strlen(parent + 1) >= zl)
                snprintf(pk[pn++], RCACHE_KEYLEN, "zone:%s:%s:*.%s", t_zone->name, tn, parent + 1);
        }
        int own_name = t_view && view_types(qname) != 0;
        if (own_name)
            atomic_fetch_add(&t_view->view_answers, 1);
        if (pn > 1 && !own_name) /* those are the zone's keys */
            vk_prefetch(pk, pn, absent_key, own);
        char cut[256], cutval[ZVAL_MAX];
        if (!ds_child &&
            dname_above(qname, cut, sizeof(cut))) { /* before what is stored below it */
            emit_ctx_t c = {resp, off, resp_len, dnssec_ok, &answers};
            chain_t ch = {.nn = 0};
            char next[256];
            chain_step(&ch, qname);
            if (!answer_dname(&c, &ch, cut, qname, next, sizeof(next)))
                t_vk_failed |= answers == 0; /* it was there a moment ago: SERVFAIL */
            else if (qtype != DNS_TYPE_CNAME && qtype != DNS_TYPE_ANY)
                answer_chain(&c, &ch, next, sizeof(next), qtype);
            off = c.off;
            goto finish_answer;
        }
        int at_cut = !ds_child &&
                     zone_delegation_cut(t_zone, qname, cut, sizeof(cut), cutval, sizeof(cutval));
        if (ds_child || (at_cut && qtype == DNS_TYPE_DS && streq_ci(qname, cut))) {
            char dsval[900], dk[900];
            zkey(dk, sizeof(dk), "DS", qname);
            found = 1;
            rh->flags = htons(DNS_QR | DNS_AA | DNS_RCODE_NOERROR); /* parent-authoritative */
            if (vk_get(dk, dsval, sizeof(dsval))) {
                off = emit_ds_rrset(resp, off, resp_len, qname, dsval, dnssec_ok, &answers);
                t_vk_failed |= answers == 0; /* unreadable: SERVFAIL, not "there is none" */
            } else if (ds_child && !t_vk_failed) {
                /* none is stored, but the child's keys are here */
                zone_keys_t *ck = zone_keys_get(ds_child);
                t_vk_failed |= ck->bad;
                if (!ck->bad)
                    off = emit_zone_ds(resp, off, resp_len, qname, DNS_TYPE_DS, ck, dnssec_ok,
                                       &answers);
                zone_keys_put(ck);
            }
            no_ds = answers == 0;
            goto finish_answer;
        }
        if (at_cut) {
            is_referral = 1;
            found = 1;
            rh->flags = htons(DNS_QR | DNS_RCODE_NOERROR); /* AA cleared: non-authoritative */
            /* emit_ns_rrset tokenises its `val` argument in place (strtok_r),
             * so it must run on a disposable copy — cutval is read again
             * below for the glue loop and must survive intact. */
            char ns_emit_buf[sizeof(cutval)];
            safe_strcpy(ns_emit_buf, cutval, sizeof(ns_emit_buf));
            off = emit_ns_rrset(resp, off, resp_len, cut, ns_emit_buf, 0 /* unsigned at a cut */,
                                &auth_count);
            /* RFC 4035 §3.1.4: the DS, or the proof that there is none. Without it a
             * validator takes what the child answers for false. */
            if (dnssec_ok && g_zsk) {
                char dsval[900], dk[900];
                const uint16_t only_ns = DNS_TYPE_NS;
                zkey(dk, sizeof(dk), "DS", cut);
                if (vk_get(dk, dsval, sizeof(dsval)))
                    off = emit_ds_rrset(resp, off, resp_len, cut, dsval, 1, &auth_count);
                else if (!t_vk_failed)
                    off = add_compact_denial(resp, off, resp_len, cut, &only_ns, 1, 0, 1,
                                             &auth_count);
            }
            off = rrset_flush(resp, off, resp_len);
            rh->nscount = htons((uint16_t) auth_count);
            /* In-bailiwick glue (RFC 9471): A/AAAA for any NS target this zone
             * can itself answer for — the only glue eppd's publish pipeline
             * can ever have written, since it only owns zone:<parent>:*. */
            int glue_count = 0;
            char nslist[sizeof(cutval)];
            safe_strcpy(nslist, cutval, sizeof(nslist));
            char *gpipe = strchr(nslist, '|');
            char *sp = NULL;
            for (char *ns = strtok_r(gpipe ? gpipe + 1 : nslist, "|", &sp); ns;
                 ns = strtok_r(NULL, "|", &sp)) {
                if (!name_in_zone(ns, t_zone->name))
                    continue; /* out of bailiwick — not ours to glue */
                char gk[900], gval[LB_VAL_MAX];
                zkey(gk, sizeof(gk), "A", ns);
                if (vk_get(gk, gval, sizeof(gval)))
                    off = emit_addr_rrset(resp, off, resp_len, ns, DNS_TYPE_A, gval,
                                          0 /* unsigned */, &glue_count);
                zkey(gk, sizeof(gk), "AAAA", ns);
                if (vk_get(gk, gval, sizeof(gval)))
                    off = emit_addr_rrset(resp, off, resp_len, ns, DNS_TYPE_AAAA, gval,
                                          0 /* unsigned */, &glue_count);
            }
            rh->arcount = htons((uint16_t) glue_count);
            goto finish_answer;
        }
    }
    /* RFC 5782 DNSxL synthesis: before the record-lookup path so a listed IP
     * gets its synthesized A/TXT; not-listed falls through to NXDOMAIN. */
    if (dnsxl_try(resp, &off, resp_len, qname, qtype, dnssec_ok, &answers)) {
        found = 1;
        goto finish_answer;
    }
    /* DNSKEY — the whole RRset (ZSKs flag 256, KSKs flag 257, plus the incoming
     * set during a ZSK Pre-Publish / KSK Double-Signature rollover, RFC 6781)
     * is emitted, then EACH KSK signs the WHOLE RRset (RFC 4034 §3.1.8.1). */
    /* DNSKEY, CDS, CDNSKEY and the zone's own DS exist only at the zone apex
     * (they used to be answered at ANY owner name in the zone). */
    int at_apex = t_zone && streq_ci(qname, t_zone->name);
    if (at_apex && (qtype == DNS_TYPE_DNSKEY || qtype == DNS_TYPE_ANY)) {
        off = rrset_flush(resp, off, resp_len); /* direct append_rr below */
        int rev = revoked_on(t_keys);
        uint8_t dk[10][68];
        const uint8_t *dkp[10];
        uint16_t dkl[10];
        int ndk = 0;
        struct {
            EVP_PKEY *k;
            int alg;
            int ksk;
            uint16_t tag;
        } pub[10] = {
            {g_zsk, DNS_ALG_ECDSAP256SHA256, 0, 0},
            {g_zsk_ed, DNS_ALG_ED25519, 0, 0},
            {g_zsk_next, DNS_ALG_ECDSAP256SHA256, 0, 0},
            {g_zsk_ed_next, DNS_ALG_ED25519, 0, 0},
            {g_ksk, DNS_ALG_ECDSAP256SHA256, 1, g_ksk_tag},
            {g_ksk_ed, DNS_ALG_ED25519, 1, g_ksk_ed_tag},
            {g_ksk_next, DNS_ALG_ECDSAP256SHA256, 1, g_ksk_next_tag},
            {g_ksk_ed_next, DNS_ALG_ED25519, 1, g_ksk_ed_next_tag},
            {rev ? t_keys->ksk_rev : NULL, DNS_ALG_ECDSAP256SHA256, 1, 0},
            {rev ? t_keys->ksk_ed_rev : NULL, DNS_ALG_ED25519, 1, 0},
        };
        for (int i = 0; i < 10; i++) {
            if (!pub[i].k)
                continue;
            int l = dnskey_rdata_for(pub[i].k, pub[i].alg, pub[i].ksk, dk[ndk], sizeof(dk[ndk]));
            if (l <= 0)
                continue;
            if (i >= 8) { /* RFC 5011 2.1: with the REVOKE bit, and signed by itself */
                dk[ndk][1] |= 0x80;
                pub[i].tag = keytag(dk[ndk], l);
            }
            int n2 = append_rr(resp, off, resp_len, qname, DNS_TYPE_DNSKEY, DNS_CLASS_IN, 3600,
                               dk[ndk], (uint16_t) l);
            if (n2 > 0) {
                off = n2;
                answers++;
                found = 1;
            }
            dkp[ndk] = dk[ndk];
            dkl[ndk] = (uint16_t) l;
            ndk++;
        }
        if (dnssec_ok && ndk > 0) {
            off = append_hsm_sigs(resp, off, resp_len, qname, KSIG_TTL, KSET_DNSKEY, &answers);
            for (int i = 4; i < 10; i++) { /* the KSK entries */
                if (!pub[i].k || (i < 6 ? t_keys->ksk_hsm : i < 8 && t_keys->ksk_next_hsm))
                    continue;
                uint8_t sig[512];
                int sl = make_rrsig_set(qname, t_zone->name, DNS_TYPE_DNSKEY, 3600, dkp, dkl, ndk,
                                        pub[i].k, (uint8_t) pub[i].alg, pub[i].tag, sig);
                if (sl <= 0)
                    continue;
                int so = append_rr(resp, off, resp_len, qname, DNS_TYPE_RRSIG, DNS_CLASS_IN, 3600,
                                   sig, (uint16_t) sl);
                if (so > 0) {
                    off = so;
                    answers++;
                }
            }
        }
        if (any_minimal && answers > 0)
            goto finish_answer;
    }
    /* RFC 7344: CDS (child DS) — the DS the child wants the parent to publish.
     * DS-format rdata over the *KSK* (the SEP that signs the DNSKEY RRset), so it
     * matches the DS answer below. During a KSK rollover this advertises the old
     * KSK (phase != RETIRE) and/or the new KSK (phase != NONE), driving the
     * parent's DS swap (cds_old / cds_new computed above). */
    if (at_apex && (qtype == DNS_TYPE_CDS || qtype == DNS_TYPE_ANY)) {
        int before = off;
        off = emit_zone_ds(resp, off, resp_len, qname, DNS_TYPE_CDS, t_keys, dnssec_ok, &answers);
        if (off > before)
            found = 1;
    }
    /* RFC 7344: CDNSKEY — the DNSKEY the child wants the parent to publish a DS
     * for: the KSK(s), in DNSKEY rdata format. Same old/new phase logic as CDS. */
    if (at_apex && (qtype == DNS_TYPE_CDNSKEY || qtype == DNS_TYPE_ANY)) {
        int before = off;
        if (cds_old) {
            off = emit_cdnskey(resp, off, resp_len, qname, g_ksk, DNS_ALG_ECDSAP256SHA256,
                               dnssec_ok, &answers);
            off = emit_cdnskey(resp, off, resp_len, qname, g_ksk_ed, DNS_ALG_ED25519, dnssec_ok,
                               &answers);
        }
        if (cds_new) {
            off = emit_cdnskey(resp, off, resp_len, qname, g_ksk_next, DNS_ALG_ECDSAP256SHA256,
                               dnssec_ok, &answers);
            off = emit_cdnskey(resp, off, resp_len, qname, g_ksk_ed_next, DNS_ALG_ED25519,
                               dnssec_ok, &answers);
        }
        if (off > before)
            found = 1;
    }
    /* Only if the parent zone is not here, or it has answered above.
     * RFC 4034 §5: DS — Delegation Signer over the zone's KSK(s). Kept identical
     * to CDS (same emit_ds_like + old/new phase logic) so CDS == DS always. */
    if (at_apex && (qtype == DNS_TYPE_DS || qtype == DNS_TYPE_ANY)) {
        int before = off;
        off = emit_zone_ds(resp, off, resp_len, qname, DNS_TYPE_DS, t_keys, dnssec_ok, &answers);
        if (off > before)
            found = 1;
    }
    /* SOA at the zone apex (RFC 1035) — answer authoritatively from the
     * selected zone's SOA parameters. */
    if ((qtype == DNS_TYPE_SOA || qtype == DNS_TYPE_ANY) && t_zone &&
        streq_ci(qname, t_zone->name)) {
        uint8_t soa_rd[512];
        int soa_len = build_soa_rdata(soa_rd, sizeof(soa_rd));
        if (soa_len > 0) {
            found = 1;
            off = emit_rr(resp, off, resp_len, qname, DNS_TYPE_SOA, zone_soa_ttl(), soa_rd,
                          (uint16_t) soa_len, dnssec_ok, &answers);
            if (any_minimal && answers > 0)
                goto finish_answer;
        }
    }
    /* Static zone */
    for (int i = 0; i < static_zone_sz; i++) {
        dns_rec_t *r = &static_zone[i];
        if (!streq_ci(r->name, qname) || (t_view && view_owns(qname, r->type)))
            continue;
        found = 1;
        if (r->type != qtype && qtype != DNS_TYPE_ANY)
            continue;
        uint8_t rd[256];
        uint16_t rdlen = 0;
        switch (r->type) {
            case DNS_TYPE_A:
                memcpy(rd, r->rdata_a, 4);
                rdlen = 4;
                break;
            case DNS_TYPE_AAAA: {
                struct in6_addr a6;
                if (inet_pton(AF_INET6, r->rdata_str, &a6) != 1)
                    continue;
                memcpy(rd, &a6, 16);
                rdlen = 16;
                break;
            }
            case DNS_TYPE_CNAME:
            case DNS_TYPE_NS:
            case DNS_TYPE_DNAME: {
                int n = name_to_wire(r->rdata_str, rd, sizeof(rd));
                if (n < 0)
                    continue;
                rdlen = (uint16_t) n;
                break;
            }
            case DNS_TYPE_MX: {
                rd[0] = r->rdata_pref >> 8;
                rd[1] = r->rdata_pref & 0xFF;
                int n = name_to_wire(r->rdata_str, rd + 2, sizeof(rd) - 2);
                if (n < 0)
                    continue;
                rdlen = (uint16_t) (2 + n);
                break;
            }
            case DNS_TYPE_TXT: {
                int tl = txt_encode(r->rdata_str, rd, (int) sizeof(rd));
                if (tl < 0)
                    continue;
                rdlen = (uint16_t) tl;
                break;
            }
            default:
                continue;
        }
        off =
            emit_rr(resp, off, resp_len, r->name, r->type, r->ttl, rd, rdlen, dnssec_ok, &answers);
        if (any_minimal && answers > 0)
            goto finish_answer;
    }
    /* NS — multi-value ("ttl|ns1|ns2|..."), mirrors the A/AAAA emit_addr_rrset
     * shape via emit_ns_rrset. At the zone apex this is an ordinary signed
     * RRset; below the apex it is a delegation cut, handled non-authoritatively
     * by the referral check earlier in this function (RFC 9471). */
    if (qtype == DNS_TYPE_NS || qtype == DNS_TYPE_ANY) {
        char val[ZVAL_MAX], k[768];
        zkey(k, sizeof(k), "NS", qname);
        if (vk_get(k, val, sizeof(val))) {
            found = 1;
            off = emit_ns_rrset(resp, off, resp_len, qname, val, dnssec_ok, &answers);
        }
    }
    /* Dynamic A */
    if (qtype == DNS_TYPE_A || qtype == DNS_TYPE_ANY) {
        char val[LB_VAL_MAX], k[768];
        dkey(k, sizeof(k), "A", qname);
        if (vk_get(k, val, sizeof(val))) {
            found = 1;
            struct in_addr a4;
            if (inet_pton(AF_INET, val, &a4) == 1) {
                uint8_t rd[4];
                memcpy(rd, &a4, 4);
                long tl = vk_ttl(k);
                if (tl < 1)
                    tl = 1;
                off = emit_rr(resp, off, resp_len, qname, DNS_TYPE_A, (uint32_t) tl, rd, 4,
                              dnssec_ok, &answers);
            }
        }
        zkey(k, sizeof(k), "A", qname);
        if (vk_get(k, val, sizeof(val))) {
            found = 1;
            off = emit_addr_rrset(resp, off, resp_len, qname, DNS_TYPE_A, val, dnssec_ok, &answers);
        }
        skey(k, sizeof(k), "A", qname); /* RFC 9665 SRP registration, "ttl|ip|ip|..." */
        if (vk_get(k, val, sizeof(val))) {
            found = 1;
            off = emit_addr_rrset(resp, off, resp_len, qname, DNS_TYPE_A, val, dnssec_ok, &answers);
        }
    }
    /* Dynamic AAAA */
    if (qtype == DNS_TYPE_AAAA || qtype == DNS_TYPE_ANY) {
        char val[LB_VAL_MAX], k[768];
        dkey(k, sizeof(k), "AAAA", qname);
        if (vk_get(k, val, sizeof(val))) {
            found = 1;
            struct in6_addr a6;
            if (inet_pton(AF_INET6, val, &a6) == 1) {
                uint8_t rd[16];
                memcpy(rd, &a6, 16);
                long tl = vk_ttl(k);
                if (tl < 1)
                    tl = 1;
                off = emit_rr(resp, off, resp_len, qname, DNS_TYPE_AAAA, (uint32_t) tl, rd, 16,
                              dnssec_ok, &answers);
            }
        }
        zkey(k, sizeof(k), "AAAA", qname);
        if (vk_get(k, val, sizeof(val))) {
            found = 1;
            off = emit_addr_rrset(resp, off, resp_len, qname, DNS_TYPE_AAAA, val, dnssec_ok,
                                  &answers);
        }
        skey(k, sizeof(k), "AAAA", qname); /* RFC 9665 SRP registration */
        if (vk_get(k, val, sizeof(val))) {
            found = 1;
            off = emit_addr_rrset(resp, off, resp_len, qname, DNS_TYPE_AAAA, val, dnssec_ok,
                                  &answers);
        }
    }
    /* PTR (reverse DNS). Served from both the dynamic lease (ddns:<zone>:PTR:*,
     * TTL = remaining lease — auto-PTR registrations) and the static store
     * (zone:<zone>:PTR:*, "ttl|<target>"). The owning in-addr.arpa / ip6.arpa
     * zone is picked by the same longest-suffix match as any other zone. */
    if (qtype == DNS_TYPE_PTR || qtype == DNS_TYPE_ANY) {
        char val[ZVAL_MAX], k[768];
        dkey(k, sizeof(k), "PTR", qname);
        if (vk_get(k, val, sizeof(val)) && val[0]) {
            found = 1;
            uint8_t rd[300];
            int rl = name_to_wire(val, rd, sizeof(rd));
            if (rl > 0) {
                long tl = vk_ttl(k);
                if (tl < 1)
                    tl = 1;
                off = emit_rr(resp, off, resp_len, qname, DNS_TYPE_PTR, (uint32_t) tl, rd,
                              (uint16_t) rl, dnssec_ok, &answers);
            }
        }
        zkey(k, sizeof(k), "PTR", qname);
        if (vk_get(k, val, sizeof(val)) && val[0]) {
            found = 1;
            emit_ctx_t c = {resp, off, resp_len, dnssec_ok, &answers};
            stored_each("zone", DNS_TYPE_PTR, qname, val, emit_stored_cb, &c);
            off = c.off;
        }
        /* RFC 9665 SRP Service Discovery: srp:<zone>:PTR:<browse>:<instance> —
         * one key per instance (a shared browse name can have many), unlike
         * every other type above which is one key per owner name. Enumerate
         * via KEYS glob (vk_list_keys_strict, same helper the DDNS/SRP
         * sweepers use) rather than a single vk_get. */
        {
            char pat[900];
            snprintf(pat, sizeof(pat), "srp:%s:PTR:%s:*", rec_zone("PTR", qname), qname);
            char **keys = NULL;
            int nk = vk_list_keys_strict(pat, &keys);
            for (int i = 0; i < nk; i++) {
                const char *prefix = pat; /* "...:PTR:<qname>:" up to the trailing '*' */
                size_t plen2 = strlen(prefix) - 1;
                const char *target = (strlen(keys[i]) > plen2) ? keys[i] + plen2 : NULL;
                if (target && target[0]) {
                    found = 1;
                    long tl = vk_ttl(keys[i]);
                    if (tl < 1)
                        tl = 1;
                    uint8_t rd2[300];
                    int rl2 = name_to_wire(target, rd2, sizeof(rd2));
                    if (rl2 > 0)
                        off = emit_rr(resp, off, resp_len, qname, DNS_TYPE_PTR, (uint32_t) tl, rd2,
                                      (uint16_t) rl2, dnssec_ok, &answers);
                }
                free(keys[i]);
            }
            free(keys);
        }
    }
    /* RFC 9665 SRP: SRV + TXT at a registered service instance name. SRV
     * shares zone:*'s "ttl|prio|weight|port|target" pipe format (reuses
     * stored_rdata); TXT stores the raw rdata bytes hex-encoded (not
     * zone:*'s presentation-text format — SRP TXT rdata can be multi-segment
     * / binary, so it is replayed verbatim rather than lossily re-encoded). */
    if (qtype == DNS_TYPE_SRV || qtype == DNS_TYPE_ANY) {
        char val[600], k[768];
        skey(k, sizeof(k), "SRV", qname);
        if (vk_get(k, val, sizeof(val)) && val[0]) {
            found = 1;
            uint32_t ttl = DEFAULT_TTL;
            char *pipe = strchr(val, '|');
            if (pipe) {
                ttl = (uint32_t) atoi(val);
                pipe++;
            } else {
                pipe = val;
            }
            uint8_t rd[300];
            int rl = stored_rdata(DNS_TYPE_SRV, pipe, rd, (int) sizeof(rd));
            if (rl > 0)
                off = emit_rr(resp, off, resp_len, qname, DNS_TYPE_SRV, ttl, rd, (uint16_t) rl,
                              dnssec_ok, &answers);
        }
    }
    if (qtype == DNS_TYPE_TXT || qtype == DNS_TYPE_ANY) {
        char val[950], k[768];
        skey(k, sizeof(k), "TXT", qname);
        if (vk_get(k, val, sizeof(val)) && val[0]) {
            found = 1;
            uint32_t ttl = DEFAULT_TTL;
            char *pipe = strchr(val, '|');
            if (pipe) {
                ttl = (uint32_t) atoi(val);
                pipe++;
            } else {
                pipe = val;
            }
            uint8_t rd[400];
            int rl = hex_dec(pipe, rd, sizeof(rd));
            if (rl > 0)
                off = emit_rr(resp, off, resp_len, qname, DNS_TYPE_TXT, ttl, rd, (uint16_t) rl,
                              dnssec_ok, &answers);
        }
    }
    /* Provisioned record types from Valkey */
    {
        uint16_t pts[] = {DNS_TYPE_CNAME, DNS_TYPE_MX,     DNS_TYPE_TXT,   DNS_TYPE_SRV,
                          DNS_TYPE_CAA,   DNS_TYPE_SSHFP,  DNS_TYPE_TLSA,  DNS_TYPE_DNAME,
                          DNS_TYPE_LOC,   DNS_TYPE_URI,    DNS_TYPE_NAPTR, DNS_TYPE_SVCB,
                          DNS_TYPE_HTTPS, DNS_TYPE_ZONEMD, DNS_TYPE_CSYNC, 0};
        for (int pi = 0; pts[pi]; pi++) {
            uint16_t pt = pts[pi];
            if (qtype != pt && qtype != DNS_TYPE_ANY)
                continue;
            char k[768];
            zkey(k, sizeof(k), type2str(pt), qname);
            char val[ZVAL_MAX];
            if (!vk_get(k, val, sizeof(val)))
                continue;
            found = 1;
            emit_ctx_t c = {resp, off, resp_len, dnssec_ok, &answers};
            stored_each("zone", pt, qname, val, emit_stored_cb, &c);
            off = c.off;
            if (any_minimal && answers > 0)
                goto finish_answer;
        }
    }
    /* RFC 1034 §3.6.2 — CNAME synthesis for non-CNAME queries */
    if (!found && answers == 0 && qtype != DNS_TYPE_CNAME && qtype != DNS_TYPE_ANY) {
        emit_ctx_t c = {resp, off, resp_len, dnssec_ok, &answers};
        if (answer_cname(&c, qname, qname, qtype))
            found = 1;
        off = c.off;
    }

    /* RFC 4592: no record of this type at qname. If qname does not exist, answer from
     * the wildcard below its closest encloser, if there is one. */
    int synth = found ? 0 : synth_source(qname, wname, sizeof(wname));
    if (synth < 0)
        t_vk_failed = 1; /* SERVFAIL, not a denial */
    if (synth == 1) {
        found = 1; /* the name exists through the wildcard: never NXDOMAIN */
        {
            /* Search static zone for wildcard */
            for (int i = 0; i < static_zone_sz; i++) {
                dns_rec_t *r = &static_zone[i];
                if (!streq_ci(r->name, wname))
                    continue;
                if (r->type != qtype && qtype != DNS_TYPE_ANY)
                    continue;
                uint8_t rd[256];
                uint16_t rdlen = 0;
                switch (r->type) {
                    case DNS_TYPE_A:
                        memcpy(rd, r->rdata_a, 4);
                        rdlen = 4;
                        break;
                    case DNS_TYPE_AAAA: {
                        struct in6_addr a6w;
                        if (inet_pton(AF_INET6, r->rdata_str, &a6w) != 1)
                            continue;
                        memcpy(rd, &a6w, 16);
                        rdlen = 16;
                        break;
                    }
                    case DNS_TYPE_CNAME:
                    case DNS_TYPE_NS:
                    case DNS_TYPE_DNAME: {
                        int nw = name_to_wire(r->rdata_str, rd, sizeof(rd));
                        if (nw < 0)
                            continue;
                        rdlen = (uint16_t) nw;
                        break;
                    }
                    case DNS_TYPE_MX: {
                        rd[0] = r->rdata_pref >> 8;
                        rd[1] = r->rdata_pref & 0xFF;
                        int nw = name_to_wire(r->rdata_str, rd + 2, sizeof(rd) - 2);
                        if (nw < 0)
                            continue;
                        rdlen = (uint16_t) (2 + nw);
                        break;
                    }
                    case DNS_TYPE_TXT: {
                        int tl = txt_encode(r->rdata_str, rd, (int) sizeof(rd));
                        if (tl < 0)
                            continue;
                        rdlen = (uint16_t) tl;
                        break;
                    }
                    default:
                        continue;
                }
                /* Emit with synthesised owner name (qname, not wildcard) */
                off = emit_rr(resp, off, resp_len, qname, r->type, r->ttl, rd, rdlen, dnssec_ok,
                              &answers);
            }
            emit_ctx_t c = {resp, off, resp_len, dnssec_ok, &answers};
            if (!answer_at(&c, wname, qname, qtype) && answers == 0 && qtype != DNS_TYPE_CNAME &&
                qtype != DNS_TYPE_ANY)
                answer_cname(&c, wname, qname, qtype);
            off = c.off;
        }
    }

finish_answer:
    if (t_view_failed) {
        t_pend.active = 0;
        rh->ancount = rh->nscount = rh->arcount = 0;
        rh->flags = htons(DNS_QR | DNS_RCODE_SERVFAIL);
        STAT_INC(g_stat_servfail);
        return dnsd_edns_opt(resp, 12 + qsec, resp_len, is_tcp, dnssec_ok, 0, &ei, cip,
                             EDE_NETWORK_ERROR, "zone data unavailable");
    }
    if (t_ecs_used && (t_pol_hid_a || t_pol_hid_aaaa) && !t_pol_kept)
        return DNSD_ECS_RETRY;
    off = rrset_flush(resp, off, resp_len);
    rh->ancount = htons((uint16_t) answers);
    /* RFC 4035 §3.1.6: set AD bit when DO=1 and we returned signed answers */
    if (dnssec_ok && answers > 0 && g_zsk)
        rh->flags = htons(ntohs(rh->flags) | DNS_AD);
    /* NXDOMAIN/NODATA answered authoritatively from a configured zone are
     * normal, correct DNS answers, not errors — RFC 8914 EDE is for
     * surfacing failure causes, so neither branch attaches one (an actual
     * REFUSED/failure path still does, above and in the caller's SERVFAIL
     * branches). */
    int ede_code = -1;
    const char *ede_text = NULL;
    if (answers == 0 && !is_referral) {
        /* CSA-PROTO-001: NODATA vs NXDOMAIN is decided by whether the NAME
         * exists (any type, any namespace, or the apex), not by whether the
         * queried type was found. One pipelined Valkey round trip. */
        uint16_t ptypes[NAME_TYPES_MAX];
        int ent = 0;
        int np = name_types_present(qname, ptypes, NAME_TYPES_MAX, &ent);
        if (np < 0 || t_vk_failed) {
            /* Cannot tell whether the name exists: fail closed. */
            rh->flags = htons(DNS_QR | DNS_RCODE_SERVFAIL);
            ede_code = EDE_NETWORK_ERROR;
            ede_text = "zone data unavailable";
            STAT_INC(g_stat_servfail);
        } else {
            if (np == 0 && found) {
                /* RFC 9824 §3.3: the NODATA bitmap is that of the wildcard. */
                int went = 0;
                if (wname[0])
                    np = name_types_present(wname, ptypes, NAME_TYPES_MAX, &went);
                if (np < 0)
                    np = 0;
            }
            int is_apex = t_zone && streq_ci(qname, t_zone->name);
            /* An empty non-terminal (D2) exists: NODATA, and its compact-
             * denial bitmap is RRSIG NSEC (NSEC) / empty (NSEC3), never
             * NXNAME (RFC 9824 §3.2, §4). */
            int exists = (np > 0 || found || is_apex || ent);
            if (t_pol.action == POL_NXDOMAIN) {
                exists = 0;
                np = 0;
            } else if (pol_live_enabled()) {
                /* the denial must not list a type this client is not shown */
                if (t_pol.action == POL_NODATA)
                    exists = 1;
                int kept = 0;
                for (int i = 0; i < np; i++) {
                    uint16_t t = ptypes[i];
                    int hidden =
                        (t == DNS_TYPE_A && t_pol_hid_a) || (t == DNS_TYPE_AAAA && t_pol_hid_aaaa);
                    if (t_pol.action == POL_NODATA)
                        hidden = t == qtype || (t == DNS_TYPE_CNAME && qtype != DNS_TYPE_CNAME) ||
                                 (!pol_apex_keeps(t_zone, qname, t) &&
                                  pol_live_peek(&t_pol, qname, t) == POL_NODATA);
                    if (!hidden)
                        ptypes[kept++] = t;
                }
                np = kept;
            }
            if (no_ds) { /* glue at the same name is not the parent's (RFC 4035 §2.3) */
                ptypes[0] = DNS_TYPE_NS;
                np = 1;
            }
            int signed_denial = dnssec_ok && t_zone && t_keys->zsk;
            uint16_t rcode = DNS_RCODE_NOERROR;
            if (!exists) {
                /* RFC 9824 §5.1: a signed compact denial answers a nonexistent
                 * name NOERROR unless the client set Compact Answers OK. A DO
                 * client without CO would look for an NXDOMAIN proof that
                 * compact denial does not provide. */
                if (!signed_denial || ei.co_bit)
                    rcode = DNS_RCODE_NXDOMAIN;
                STAT_INC(g_stat_nxdomain);
            } else {
                STAT_INC(g_stat_noerror);
            }
            rh->flags = htons(DNS_QR | DNS_AA | rcode);
            if (t_pol.action == POL_NXDOMAIN || t_pol.action == POL_NODATA) {
                /* no EDE unless the rule gives a reason: it would reveal that
                 * the name exists */
                ede_code = t_pol.ede;
            }
            /* RFC 2308: SOA in authority for NXDOMAIN / NODATA */
            off = add_soa_authority(resp, off, resp_len, dnssec_ok, &auth_count);
            if (signed_denial)
                off = add_compact_denial(resp, off, resp_len, qname, ptypes, np, !exists, dnssec_ok,
                                         &auth_count);
            off = rrset_flush(resp, off, resp_len);
            rh->nscount = htons((uint16_t) auth_count);
        }
    }
    /* RRL (CSA-DOS-004): after the response is classified. Negative answers
     * and referrals are keyed on the zone, positive answers on qname+qtype. */
    if (!is_tcp && g_rrl_enabled) {
        int negative = (answers == 0) || is_referral;
        const char *rkey = (negative && t_zone) ? t_zone->name : qname;
        int rrl_action = rrl_check(cip, rkey, qtype, negative);
        if (rrl_action == 1) {
            dns_log(LOG_DEBUG, "[RRL] DROP %s %s\n", type2str(qtype), qname);
            STAT_INC(g_stat_rrl_drop);
            return -1; /* caller discards — no response sent */
        }
        if (rrl_action == 2) {
            /* Send truncated response — client should retry over TCP */
            dns_log(LOG_DEBUG, "[RRL] TC %s %s\n", type2str(qtype), qname);
            STAT_INC(g_stat_rrl_tc);
            rh->flags = htons(ntohs(rh->flags) | DNS_TC);
            rh->ancount = rh->nscount = rh->arcount = 0;
            off = 12 + (after - 12) + 4; /* header + question only */
        }
    }
    /* RFC 8482: set HINFO hint for ANY minimal responses */
    if (any_minimal && answers > 0) {
        /* Add HINFO record as hint per RFC 8482 */
        const uint8_t hinfo_rd[] = {3, 'R', 'F', 'C', 1, '1'};
        append_rr(resp, off, resp_len, qname, 13 /*HINFO*/, DNS_CLASS_IN, 3600, hinfo_rd,
                  sizeof(hinfo_rd));
    /* We don't count this in answers to avoid recursion */ }
    /* RFC 1035 §4.2.1: set TC bit if response exceeds negotiated UDP size */
    if (!is_tcp) {
        uint16_t max_udp = ei.present ? ei.max_udp : 512;
        if (max_udp < 512)
            max_udp = 512;
        /* RFC 9715 / DNS Flag Day 2020: never emit a UDP datagram larger than
         * the fragmentation-safe size, even if the client advertised a bigger
         * EDNS buffer — cap and fall back to TC/TCP instead of fragmenting. */
        if (max_udp > EDNS_MAX_UDP)
            max_udp = EDNS_MAX_UDP;
        if (off + t_tsig_room > max_udp) {
            /* Truncate: keep header + question, set TC, drop answers */
            int qend = 12 + (after - 12) + 4; /* header + question section */
            rh->flags = htons(ntohs(rh->flags) | DNS_TC);
            rh->ancount = rh->nscount = rh->arcount = 0;
            off = qend;
        }
    }
    /* EDNS OPT in response */
    /* The scope is the source prefix when the policy has rules the subnet
     * could decide and this answer holds records; negative answers are true
     * for everyone (RFC 7871 §7.4). */
    if (ei.ecs_echo && t_zone && (answers > 0 || is_referral) && pol_live_places(&t_pol))
        ei.ecs_scope = ei.ecs_source;
    off = dnsd_edns_opt(resp, off, resp_len, is_tcp, dnssec_ok, 0, &ei, cip, ede_code, ede_text);
    return off;
}

static int build_query_resp(const uint8_t *query, int qlen, uint8_t *resp, int resp_len, int is_tcp,
                            const client_addr_t *cip) {
    dnsd_policy_reset();
    int rc = build_query_inner(query, qlen, resp, resp_len, is_tcp, cip);
    if (rc == DNSD_ECS_RETRY) {
        dnsd_policy_reset();
        t_ecs_ignore = 1;
        rc = build_query_inner(query, qlen, resp, resp_len, is_tcp, cip);
        t_ecs_ignore = 0;
    }
    dnsd_policy_reset();
    return rc;
}

/* ==========================================================================
 * RFC 2136 §2.4 prerequisite helpers
 * ======================================================================= */
/* Returns 1 if at least one RR exists for `name` (any type, any namespace),
 * 0 if none, -1 if Valkey could not be asked. Same answer the query path
 * uses for NODATA vs NXDOMAIN (name_types_present). */
static int prereq_name_exists(const char *name) {
    uint16_t t[NAME_TYPES_MAX];
    /* RFC 2136 §2.4.4 "name is in use" = an RR exists AT the name; an empty
     * non-terminal is not in use, so the zidx probe is not asked for. */
    int n = name_types_present(name, t, NAME_TYPES_MAX, NULL);
    return n < 0 ? -1 : (n > 0);
}
/* Returns 1 if at least one RR of type `rtype` exists for `name`. */
static int prereq_rrset_exists(const char *name, uint16_t rtype) {
    char vk[768];
    char tmp[8];
    const char *ts = type2str(rtype);
    if (!ts)
        return 0;
    dkey(vk, sizeof(vk), ts, name);
    if (vk_get(vk, tmp, sizeof(tmp)))
        return 1;
    zkey(vk, sizeof(vk), ts, name);
    if (vk_get(vk, tmp, sizeof(tmp)))
        return 1;
    for (int i = 0; i < static_zone_sz; i++)
        if (streq_ci(static_zone[i].name, name) && static_zone[i].type == rtype)
            return 1;
    return 0;
}

/* RFC 2136 / discovery Gap 3: is `name` permitted by config:ddns_allow_suffix?
 * Empty suffix = unrestricted (legacy). Otherwise `name` must equal the suffix
 * (a leading dot is ignored) or sit strictly under it at a label boundary.
 * Case-insensitive. */
static int ddns_name_allowed(const char *name) {
    return dns_name_in_suffix(name, g_ddns_allow_suffix);
}

/* discovery Gap 4: build the reverse-DNS owner name for an IPv4/IPv6 address
 * string. "10.0.0.42" -> "42.0.0.10.in-addr.arpa"; "2001:db8::1" -> its nibble-
 * reversed ip6.arpa name. Returns the address family on success, -1 if `ipstr`
 * is not a valid address or the name would not fit. */
static int ddns_reverse_name(const char *ipstr, char *out, size_t cap) {
    struct in_addr a4;
    struct in6_addr a6;
    if (inet_pton(AF_INET, ipstr, &a4) == 1) {
        const uint8_t *b = (const uint8_t *) &a4;
        int n = snprintf(out, cap, "%u.%u.%u.%u.in-addr.arpa", b[3], b[2], b[1], b[0]);
        return (n > 0 && (size_t) n < cap) ? AF_INET : -1;
    }
    if (inet_pton(AF_INET6, ipstr, &a6) == 1) {
        char *p = out;
        size_t left = cap;
        /* Least-significant nibble first: low then high nibble of each byte,
         * walking the address from its last byte to its first. */
        for (int i = 15; i >= 0; i--) {
            int n = snprintf(p, left, "%x.%x.", a6.s6_addr[i] & 0x0f, (a6.s6_addr[i] >> 4) & 0x0f);
            if (n < 0 || (size_t) n >= left)
                return -1;
            p += n;
            left -= (size_t) n;
        }
        int n = snprintf(p, left, "ip6.arpa");
        return (n > 0 && (size_t) n < left) ? AF_INET6 : -1;
    }
    return -1;
}

/* discovery Gap 4: keep the reverse PTR lease in step with a forward A/AAAA
 * DDNS registration. No-op unless config:ddns_auto_ptr is set and an
 * in-addr.arpa / ip6.arpa zone covering `ipstr` is configured locally (picked by
 * the same longest-suffix match as any query). `del` removes the PTR, otherwise
 * it is written/renewed as ddns:<revzone>:PTR:<revname> -> <fqdn> with the
 * forward lease's TTL. `bump` advances the reverse zone's serial + IXFR journal
 * so the change replicates; an unchanged refresh passes bump=0 to renew the
 * lease TTL without churning the serial. The reverse zone is a different zone
 * than the forward one, so its key/serial/journal are addressed explicitly. Part
 * of the forward change `u`: stored with it or not at all. */
static void auto_ptr_apply(upd_t *u, const char *fqdn, const char *ipstr, uint32_t ttl, int del,
                           int bump) {
    if (!g_ddns_auto_ptr)
        return;
    char rev[320];
    if (ddns_reverse_name(ipstr, rev, sizeof(rev)) < 0)
        return;
    zone_entry_t *rz = zone_for_qname(rev);
    if (!rz)
        return; /* no reverse zone here — reverse DNS simply isn't served */
    char key[800];
    snprintf(key, sizeof(key), "ddns:%s:PTR:%s", rz->name, rev);
    if (del) {
        char had[256] = "";
        if (!(upd_get(u, key, had, sizeof(had)) && had[0]))
            return; /* nothing to retract → no replication event */
        vkc_batch_del(&u->b, key);
    } else {
        vkc_batch_set(&u->b, key, fqdn, ttl ? ttl : DEFAULT_TTL);
    }
    /* An unchanged refresh only renews the lease: no serial step. */
    if (bump)
        upd_bump(u, rz, del ? 'D' : 'A', rev, fqdn);
}

/* ==========================================================================
 * RFC 2931 SIG(0) transaction signatures
 *
 * An asymmetric alternative to TSIG for authenticating an UPDATE: instead of
 * a shared secret, the client signs the message with its own private key and
 * the server verifies against a KEY RR it already trusts. Trusted keys are
 * provisioned per-zone as ordinary KEY (type 25) records —
 * zone:<zone>:KEY:<signer-name> -> "flags|protocol|algorithm|base64(pubkey)"
 * — the same zone:* store every other RR type already lives in (owned by the
 * control plane per CLAUDE.md's ownership table; no new namespace). This is
 * the verification half only: dnsd does not sign its own UPDATE responses
 * (RFC 2931 doesn't require it, and doing so would need dnsd's own SIG(0)
 * signing identity — a separate concern from DNSSEC zone-signing keys).
 *
 * Reuses the exact same "hash the message with the trailing RR's ARCOUNT
 * patched out" technique as tsig_verify above, and the same
 * verify_ecdsa_p256 / verify_ed25519 primitives (via libdnswire) that
 * resolverd uses to validate RRSIGs — same algorithms (13, 15), same raw
 * 64-byte signature encoding, just different "data" being verified.
 * ======================================================================= */
typedef struct {
    uint8_t algorithm;
    uint32_t sig_expiration;
    uint32_t sig_inception;
    uint16_t key_tag;
    char signer_name[256];
    const uint8_t *rdata_prefix; /* SIG rdata up to (not including) the signature, as received */
    int rdata_prefix_len;
    const uint8_t *signature;
    int siglen;
} sig0_rr_t;

/* Find the trailing SIG(0) RR (type SIG=24, type-covered=0) in the
 * additional section — mirrors tsig_find's structure exactly. Returns a
 * pointer to the RR's start (owner name) in pkt, or NULL if absent/
 * malformed/not actually a transaction signature (a genuine type-covered!=0
 * SIG record is simply not ours to interpret here). Fills *out on success. */
static const uint8_t *sig0_find(const uint8_t *pkt, int plen, sig0_rr_t *out) {
    if (plen < 12)
        return NULL;
    const dns_hdr_t *h = (const dns_hdr_t *) pkt;
    int ar = ntohs(h->arcount);
    if (ar == 0)
        return NULL;
    int off = 12;
    int skip = ntohs(h->qdcount) + ntohs(h->ancount) + ntohs(h->nscount);
    for (int i = 0; i < skip; i++) {
        int a = off;
        for (;;) {
            if (a >= plen)
                return NULL;
            uint8_t c = pkt[a];
            if ((c & 0xC0) == 0xC0) {
                a += 2;
                break;
            }
            if (c == 0) {
                a++;
                break;
            }
            a += c + 1;
        }
        if (a + 4 > plen)
            return NULL;
        a += 4;
        if (i >= ntohs(h->qdcount)) {
            if (a + 6 > plen)
                return NULL;
            uint16_t rdlen = ((uint16_t) pkt[a + 4] << 8) | pkt[a + 5];
            a += 6 + rdlen;
        }
        off = a;
    }
    for (int i = 0; i < ar; i++) {
        int orig_off = off;
        int a = off;
        for (;;) {
            if (a >= plen)
                return NULL;
            uint8_t c = pkt[a];
            if ((c & 0xC0) == 0xC0) {
                a += 2;
                break;
            }
            if (c == 0) {
                a++;
                break;
            }
            a += c + 1;
        }
        if (a + 10 > plen)
            return NULL;
        uint16_t rtype = ((uint16_t) pkt[a] << 8) | pkt[a + 1];
        uint16_t rdlen = ((uint16_t) pkt[a + 8] << 8) | pkt[a + 9];
        int rd_off = a + 10;
        if (rd_off + rdlen > plen)
            return NULL;
        if (rtype == DNS_TYPE_SIG) {
            if (rdlen < 18)
                return NULL; /* shorter than the fixed SIG rdata prefix */
            uint16_t type_covered = get16(pkt, rd_off);
            if (type_covered != 0) {
                off = rd_off + rdlen;
                continue; /* a real zone SIG record, not SIG(0) — skip it */
            }
            out->algorithm = pkt[rd_off + 2];
            out->sig_expiration = get32(pkt, rd_off + 8);
            out->sig_inception = get32(pkt, rd_off + 12);
            out->key_tag = get16(pkt, rd_off + 16);
            int name_end =
                name_from_wire(pkt, plen, rd_off + 18, out->signer_name, sizeof(out->signer_name));
            if (name_end < 0 || name_end > rd_off + rdlen)
                return NULL;
            strlower(out->signer_name);
            out->rdata_prefix = pkt + rd_off;
            out->rdata_prefix_len = name_end - rd_off;
            out->signature = pkt + name_end;
            out->siglen = (rd_off + rdlen) - name_end;
            return pkt + orig_off;
        }
        off = rd_off + rdlen;
    }
    return NULL;
}

/* Cheap check: does this message carry a candidate SIG(0) RR at all? Lets
 * handle_update decide, before t_zone is known, whether to defer to the
 * SIG(0) gate below instead of the unconditional TSIG gate. */
static int sig0_present(const uint8_t *pkt, int plen) {
    sig0_rr_t tmp;
    memset(&tmp, 0, sizeof(tmp));
    return sig0_find(pkt, plen, &tmp) != NULL;
}

/* Full verification: timing window, KEY RR lookup + keytag cross-check,
 * signature verify. Requires t_zone (the UPDATE's Zone Section target) to
 * already be resolved, since trusted keys are stored per-zone. Fail closed
 * on every malformed/untrusted/unverifiable condition — returns 0. */
/* Full SIG(0) verification against already-identified key material: siglen/
 * timing-window checks on the SIG RR itself, then proto/alg/keytag
 * cross-check, then the actual signature verify. Shared by the generic
 * zone:*:KEY:* trust-anchor path (sig0_verify, below) and SRP's
 * embedded-KEY-RR path (srp_verify_registration) — the two differ only in
 * where (flags, proto, alg, pubkey) come from: a Valkey pipe-string for the
 * former, a KEY RR's raw wire rdata for the latter. flags/proto/alg must
 * already be decoded to ints and pubkey to raw bytes; no base64/pipe/wire
 * parsing happens in here. */
static int sig0_verify_with_key(const uint8_t *pkt, const uint8_t *sig_rr, const sig0_rr_t *s,
                                int flags, int proto, int alg, const uint8_t *pubkey, int publen) {
    if (s->siglen != 64) /* both supported algorithms use the raw 64-byte encoding */
        return 0;
    /* RFC 2931 §3.2: plain epoch-seconds window (unlike RRSIG's wraparound-
     * aware comparison — a transaction signature's timestamps are always
     * close to "now" by construction, no 136-year ambiguity to resolve). */
    time_t now = time(NULL);
    if (s->sig_expiration <= s->sig_inception)
        return 0;
    if ((uint32_t) now < s->sig_inception || (uint32_t) now > s->sig_expiration)
        return 0;
    if (flags < 0 || flags > 0xFFFF)
        return 0;
    if (proto != 3) /* RFC 2535 §3.1.2: the protocol octet MUST be 3 */
        return 0;
    if (alg != s->algorithm) /* the KEY's algorithm must match what the SIG claims */
        return 0;
    if ((alg == 13 && publen != 64) || (alg == 15 && publen != 32))
        return 0;
    if (alg != 13 && alg != 15) /* RSA etc: recognised by neither signer nor us */
        return 0;

    uint8_t keyrd[4 + 256];
    keyrd[0] = (uint8_t) (flags >> 8);
    keyrd[1] = (uint8_t) (flags & 0xFF);
    keyrd[2] = (uint8_t) proto;
    keyrd[3] = (uint8_t) alg;
    memcpy(keyrd + 4, pubkey, (size_t) publen);
    if (keytag(keyrd, 4 + publen) != s->key_tag)
        return 0;

    /* Covered data: the SIG rdata prefix (as received, minus the trailing
     * signature) followed by the original message up to the SIG RR, with
     * ARCOUNT patched -1 to exclude it — identical construction to
     * tsig_verify's MAC input above, just a different final digest step. */
    int msg_len = (int) (sig_rr - pkt);
    if (msg_len <= 0)
        return 0;
    uint8_t *tmp = malloc((size_t) msg_len);
    if (!tmp)
        return 0;
    memcpy(tmp, pkt, (size_t) msg_len);
    uint16_t ar = get16(tmp, 10);
    ar--;
    put16(tmp, 10, ar);

    uint8_t *data = malloc((size_t) (s->rdata_prefix_len + msg_len));
    if (!data) {
        free(tmp);
        return 0;
    }
    memcpy(data, s->rdata_prefix, (size_t) s->rdata_prefix_len);
    memcpy(data + s->rdata_prefix_len, tmp, (size_t) msg_len);
    free(tmp);

    int ok;
    if (alg == 13)
        ok = verify_ecdsa_p256(s->signature, data, s->rdata_prefix_len + msg_len, pubkey);
    else
        ok = verify_ed25519(s->signature, data, s->rdata_prefix_len + msg_len, pubkey);
    free(data);
    return ok;
}

static int sig0_verify(const uint8_t *pkt, int plen) {
    sig0_rr_t s;
    memset(&s, 0, sizeof(s));
    const uint8_t *sig_rr = sig0_find(pkt, plen, &s);
    if (!sig_rr || !t_zone)
        return 0;

    char k[768], val[512];
    zkey(k, sizeof(k), "KEY", s.signer_name);
    if (!vk_get(k, val, sizeof(val)) || !val[0])
        return 0;
    char *sp = NULL;
    char *flags_s = strtok_r(val, "|", &sp);
    char *proto_s = strtok_r(NULL, "|", &sp);
    char *alg_s = strtok_r(NULL, "|", &sp);
    char *pub_b64 = strtok_r(NULL, "|", &sp);
    if (!flags_s || !proto_s || !alg_s || !pub_b64)
        return 0;
    uint8_t pubkey[256];
    int publen = b64std_dec(pub_b64, pubkey, sizeof(pubkey));
    if (publen <= 0)
        return 0;
    return sig0_verify_with_key(pkt, sig_rr, &s, atoi(flags_s), atoi(proto_s), atoi(alg_s), pubkey,
                                publen);
}

/* ==========================================================================
 * RFC 9665 SRP (Service Registration Protocol) + RFC 9664 (Update Leases)
 *
 * A device registers its own services with a constrained, profiled RFC 2136
 * UPDATE: delete-all-then-add per name, SIG(0)-authenticated against a KEY
 * RR embedded IN the message itself (trust-on-first-use — there is no
 * pre-provisioned trust anchor the way generic SIG(0)/sig0_verify above
 * needs; establishing that trust for a name IS what SRP does), carrying an
 * EDNS Update Lease option (RFC 9664) that both signals "this is SRP" and
 * negotiates how long the registration lives. This is why srp-shaped
 * UPDATEs are routed here entirely separately from the generic RFC 2136
 * path in handle_update below, before its TSIG/SIG(0)/prerequisite gates —
 * those would reject a first-time registration outright.
 *
 * Storage (srp:<zone>:*, owned by dnsd — mdnsd may read it read-only in a
 * future add, matching its existing read-only access to zone:* and mdns:*):
 *   srp:<zone>:OWNER:<name>      "<flags>|<protocol>|<algorithm>|<hex pubkey>"
 *                                 FCFS ownership record — the key that
 *                                 authenticated this name (host or service
 *                                 instance), ttl = granted KEY-LEASE.
 *   srp:<zone>:A:<hostname>      "ttl|ip|ip|..."            (emit_addr_rrset format)
 *   srp:<zone>:AAAA:<hostname>   "ttl|ip|ip|..."
 *   srp:<zone>:SRV:<instance>    "ttl|prio|weight|port|target" (stored_rdata format)
 *   srp:<zone>:TXT:<instance>    "ttl|hex(raw rdata)"        (verbatim replay, no
 *                                 lossy re-encoding of multi-segment TXT rdata)
 *   srp:<zone>:PTR:<browse>:<instance>  "ttl"  (target is the key suffix itself;
 *                                 multiple instances at one browse name are
 *                                 multiple keys — no existing multi-value
 *                                 convention fit this shape, see CLAUDE-mdnsd.md)
 * Record TTLs (A/AAAA/SRV/TXT/PTR) track the granted LEASE; OWNER tracks the
 * granted KEY-LEASE (RFC 9665 §3.2.5.5.1: key retention outlives record
 * retention, so a returning device keeps its name even after a period of
 * being offline past the shorter record lease).
 *
 * Deliberately out of scope for this pass (documented, not silent gaps):
 *   - RFC 9665 §3.3.4 service-subtype atomicity (treating a service type and
 *     all its subtypes as one atomic unit) — subtypes are accepted as
 *     ordinary Service Discovery PTR adds/deletes, not specially correlated.
 *   - mdnsd re-announcing srp:*-registered services over link-local mDNS
 *     (explicitly marked "Optional" in CLAUDE-mdnsd.md Add 3).
 * ======================================================================= */

#define SRP_MAX_BUCKETS 16
#define SRP_MAX_RRS_PER_BUCKET 16
/* Floor on a negotiated LEASE — not RFC-mandated, a deliberate anti-churn
 * guardrail (RFC 9664 §1 leaves the server free to clamp in either
 * direction). Low enough that a short-lease registration is still testable
 * in real time (make check-srp), not just theoretically expirable. */
#define SRP_MIN_LEASE 2

typedef struct {
    uint16_t type;
    uint16_t class;
    uint32_t ttl;
    const uint8_t *rdata; /* pointer into the original pkt — never copied */
    uint16_t rdlen;
} srp_rr_t;

typedef struct {
    char name[256];
    srp_rr_t rrs[SRP_MAX_RRS_PER_BUCKET];
    int nrrs;
} srp_bucket_t;

typedef enum { SRP_HOST, SRP_SERVICE, SRP_DISCOVERY, SRP_UNKNOWN } srp_kind_t;

/* Group the Update Section's RRs by owner name (case-insensitive), preserving
 * first-seen order. Returns bucket count, or -1 on malformed input or a
 * bound exceeded — SRP has no partial application, so any structural
 * problem fails the whole message closed before any classification is even
 * attempted. */
static int srp_parse_buckets(const uint8_t *pkt, int plen, int off, int nscount,
                             srp_bucket_t *buckets, int max_buckets) {
    int nbuckets = 0;
    for (int i = 0; i < nscount; i++) {
        char nm[256];
        int a = name_from_wire(pkt, plen, off, nm, sizeof(nm));
        if (a < 0 || a + 10 > plen)
            return -1;
        uint16_t rtype = get16(pkt, a);
        uint16_t rclass = get16(pkt, a + 2);
        uint32_t rttl = get32(pkt, a + 4);
        uint16_t rdlen = get16(pkt, a + 8);
        int rdoff = a + 10;
        if (rdoff + rdlen > plen)
            return -1;
        off = rdoff + rdlen;

        srp_bucket_t *b = NULL;
        for (int j = 0; j < nbuckets; j++)
            if (strcasecmp(buckets[j].name, nm) == 0) {
                b = &buckets[j];
                break;
            }
        if (!b) {
            if (nbuckets >= max_buckets)
                return -1;
            b = &buckets[nbuckets++];
            memset(b, 0, sizeof(*b));
            safe_strcpy(b->name, nm, sizeof(b->name));
        }
        if (b->nrrs >= SRP_MAX_RRS_PER_BUCKET)
            return -1;
        srp_rr_t *rr = &b->rrs[b->nrrs++];
        rr->type = rtype;
        rr->class = rclass;
        rr->ttl = rttl;
        rr->rdata = pkt + rdoff;
        rr->rdlen = rdlen;
    }
    return nbuckets;
}

/* Classify one bucket by content shape (RFC 9665 §3.3): a Host Description
 * has a KEY and optionally A/AAAA, never SRV/PTR; a Service Description has
 * an SRV (and optionally KEY/TXT), never PTR; a Service Discovery
 * (browse) bucket has only PTR adds/deletes. Any RR type outside that set,
 * or a shape matching none of the three, is SRP_UNKNOWN (fail closed —
 * REFUSED, not "best-effort apply what we understood"). Host/Service
 * buckets must carry a "delete all RRsets from this name" pseudo-record
 * (CLASS=ANY, TYPE=ANY, RDLENGTH=0); Discovery buckets don't need one — a
 * shared browse name's PTR set is added/removed instance-by-instance, never
 * wholesale-replaced. */
static srp_kind_t srp_classify_bucket(const srp_bucket_t *b, int *has_key, int *has_addr) {
    int has_delete_all = 0, has_srv = 0, has_txt = 0, has_ptr = 0;
    *has_key = 0;
    *has_addr = 0;
    for (int i = 0; i < b->nrrs; i++) {
        const srp_rr_t *rr = &b->rrs[i];
        if (rr->class == DNS_CLASS_ANY && rr->type == DNS_TYPE_ANY && rr->rdlen == 0)
            has_delete_all = 1;
        else if (rr->class == DNS_CLASS_IN && rr->type == DNS_TYPE_KEY)
            *has_key = 1;
        else if (rr->class == DNS_CLASS_IN && rr->type == DNS_TYPE_SRV)
            has_srv = 1;
        else if (rr->class == DNS_CLASS_IN && rr->type == DNS_TYPE_TXT)
            has_txt = 1;
        else if (rr->class == DNS_CLASS_IN && (rr->type == DNS_TYPE_A || rr->type == DNS_TYPE_AAAA))
            *has_addr = 1;
        else if ((rr->class == DNS_CLASS_IN || rr->class == DNS_CLASS_NONE) &&
                 rr->type == DNS_TYPE_PTR)
            has_ptr = 1;
        else
            return SRP_UNKNOWN;
    }
    if (has_ptr && !*has_key && !has_srv && !has_txt && !*has_addr)
        return SRP_DISCOVERY;
    if (has_srv && !has_ptr && has_delete_all)
        return SRP_SERVICE;
    if (*has_key && !has_srv && !has_ptr && has_delete_all)
        return SRP_HOST;
    return SRP_UNKNOWN;
}

/* Find the first RR of `type`/`class` in a bucket, or NULL. */
static const srp_rr_t *srp_bucket_find(const srp_bucket_t *b, uint16_t type, uint16_t class) {
    for (int i = 0; i < b->nrrs; i++)
        if (b->rrs[i].type == type && b->rrs[i].class == class)
            return &b->rrs[i];
    return NULL;
}

/* Compare presented key material against a stored "flags|proto|alg|hex(pub)"
 * OWNER record. Returns 1 if they match (same owner), 0 otherwise —
 * including on any parse failure of the stored value (fail closed: a
 * corrupt OWNER record must never be treated as "no prior owner"). */
static int srp_owner_matches(const char *stored, int flags, int proto, int alg,
                             const uint8_t *pubkey, int publen) {
    char tmp[512];
    safe_strcpy(tmp, stored, sizeof(tmp));
    char *sp = NULL;
    char *flags_s = strtok_r(tmp, "|", &sp);
    char *proto_s = strtok_r(NULL, "|", &sp);
    char *alg_s = strtok_r(NULL, "|", &sp);
    char *pub_hex = strtok_r(NULL, "|", &sp);
    if (!flags_s || !proto_s || !alg_s || !pub_hex)
        return 0;
    if (atoi(flags_s) != flags || atoi(proto_s) != proto || atoi(alg_s) != alg)
        return 0;
    uint8_t stored_pub[256];
    int stored_len = hex_dec(pub_hex, stored_pub, sizeof(stored_pub));
    if (stored_len != publen)
        return 0;
    return CRYPTO_memcmp(stored_pub, pubkey, (size_t) publen) == 0;
}

static void srp_owner_write(char *out, size_t outsz, int flags, int proto, int alg,
                            const uint8_t *pubkey, int publen) {
    char hex[513];
    hex_enc(pubkey, publen, hex);
    snprintf(out, outsz, "%d|%d|%d|%s", flags, proto, alg, hex);
}

/* The SRP registration handler: validates the whole message read-only first
 * (RFC 2136 §3.8 — no partial application), then applies every write. Called
 * from handle_update once an EDNS Update Lease option (RFC 9664) has been
 * detected — see the module comment above for the full storage/scope
 * writeup. `off`/`nscount` are the Update Section's start offset and RR
 * count, already computed by handle_update's zone-section loop. */
static int srp_handle_update(const uint8_t *pkt, int plen, uint8_t *resp, const dns_hdr_t *h,
                             dns_hdr_t *rh, const edns_info_t *req_ei, int off, int nscount) {
    if (!t_zone) {
        rh->flags = htons(DNS_QR | DNS_OPCODE_UPDATE | DNS_RCODE_NOTZONE);
        return 12;
    }
    /* RFC 9665 §3.3.2: an SRP Update MUST NOT contain any prerequisites. */
    if (ntohs(h->ancount) != 0) {
        dns_log(LOG_WARNING, "[SRP] Rejected: prerequisites present (not permitted in SRP)\n");
        rh->flags = htons(DNS_QR | DNS_OPCODE_UPDATE | DNS_RCODE_REFUSED);
        return 12;
    }

    sig0_rr_t sig;
    memset(&sig, 0, sizeof(sig));
    const uint8_t *sig_rr = sig0_find(pkt, plen, &sig);
    if (!sig_rr) {
        /* SRP is device self-auth only — no TSIG fallback makes sense for a
         * "prove you own this new name" handshake. */
        rh->flags = htons(DNS_QR | DNS_OPCODE_UPDATE | DNS_RCODE_REFUSED);
        return 12;
    }

    static srp_bucket_t buckets[SRP_MAX_BUCKETS];
    int nbuckets = srp_parse_buckets(pkt, plen, off, nscount, buckets, SRP_MAX_BUCKETS);
    if (nbuckets < 0) {
        rh->flags = htons(DNS_QR | DNS_OPCODE_UPDATE | DNS_RCODE_FORMERR);
        return 12;
    }

    srp_bucket_t *host = NULL;
    srp_bucket_t *services[SRP_MAX_BUCKETS];
    int nservices = 0;
    srp_bucket_t *discovery[SRP_MAX_BUCKETS];
    int ndiscovery = 0;
    for (int i = 0; i < nbuckets; i++) {
        int has_key, has_addr;
        srp_kind_t kind = srp_classify_bucket(&buckets[i], &has_key, &has_addr);
        if (kind == SRP_HOST) {
            if (host) { /* RFC 9665 §3.3.2: exactly one Host Description Instruction */
                rh->flags = htons(DNS_QR | DNS_OPCODE_UPDATE | DNS_RCODE_FORMERR);
                return 12;
            }
            host = &buckets[i];
        } else if (kind == SRP_SERVICE) {
            services[nservices++] = &buckets[i];
        } else if (kind == SRP_DISCOVERY) {
            discovery[ndiscovery++] = &buckets[i];
        } else {
            dns_log(LOG_WARNING,
                    "[SRP] Rejected: bucket '%s' doesn't match a recognised SRP "
                    "instruction shape\n",
                    buckets[i].name);
            rh->flags = htons(DNS_QR | DNS_OPCODE_UPDATE | DNS_RCODE_FORMERR);
            return 12;
        }
    }
    if (!host) {
        rh->flags = htons(DNS_QR | DNS_OPCODE_UPDATE | DNS_RCODE_FORMERR);
        return 12;
    }

    /* Host KEY: required (RFC 9665 §3.3.3), flags MUST be all zero. */
    const srp_rr_t *hkey = srp_bucket_find(host, DNS_TYPE_KEY, DNS_CLASS_IN);
    if (!hkey || hkey->rdlen < 4) {
        rh->flags = htons(DNS_QR | DNS_OPCODE_UPDATE | DNS_RCODE_FORMERR);
        return 12;
    }
    int h_flags = (int) get16(hkey->rdata, 0);
    int h_proto = hkey->rdata[2];
    int h_alg = hkey->rdata[3];
    const uint8_t *h_pub = hkey->rdata + 4;
    int h_publen = hkey->rdlen - 4;
    if (h_flags != 0) {
        rh->flags = htons(DNS_QR | DNS_OPCODE_UPDATE | DNS_RCODE_FORMERR);
        return 12;
    }
    for (int i = 0; i < nservices; i++) {
        const srp_rr_t *srv = srp_bucket_find(services[i], DNS_TYPE_SRV, DNS_CLASS_IN);
        if (srv && srv->rdlen < 7) { /* 2+2+2 fixed fields + at least a 1-byte target name */
            rh->flags = htons(DNS_QR | DNS_OPCODE_UPDATE | DNS_RCODE_FORMERR);
            return 12;
        }
    }

    /* SIG(0), verified against the KEY embedded IN this message — the
     * trust-on-first-use moment; there is no pre-existing trust anchor. */
    if (!sig0_verify_with_key(pkt, sig_rr, &sig, h_flags, h_proto, h_alg, h_pub, h_publen)) {
        rh->flags = htons(DNS_QR | DNS_OPCODE_UPDATE | DNS_RCODE_NOTAUTH);
        return 12;
    }

    /* FCFS (RFC 9665 §3.3.3): the host name's existing owner, if any, must
     * be this same key. */
    char ownerkey[768], ownerval[512];
    skey(ownerkey, sizeof(ownerkey), "OWNER", host->name);
    if (vk_get(ownerkey, ownerval, sizeof(ownerval)) &&
        !srp_owner_matches(ownerval, h_flags, h_proto, h_alg, h_pub, h_publen)) {
        dns_log(LOG_WARNING, "[SRP] YXDOMAIN: %s already owned by a different key\n", host->name);
        rh->flags = htons(DNS_QR | DNS_OPCODE_UPDATE | DNS_RCODE_YXDOMAIN);
        return 12;
    }
    /* Each service's own KEY, if present, must equal the host key exactly
     * (RFC 9665 §3.3.3) — a mismatch is malformed, not a conflict (conflicts
     * are about *existing* registrations, checked next). Then FCFS for the
     * service instance name itself. */
    for (int i = 0; i < nservices; i++) {
        const srp_rr_t *skeyrr = srp_bucket_find(services[i], DNS_TYPE_KEY, DNS_CLASS_IN);
        if (skeyrr && (skeyrr->rdlen < 4 || (int) get16(skeyrr->rdata, 0) != h_flags ||
                       skeyrr->rdata[2] != h_proto || skeyrr->rdata[3] != h_alg ||
                       skeyrr->rdlen - 4 != h_publen ||
                       memcmp(skeyrr->rdata + 4, h_pub, (size_t) h_publen) != 0)) {
            rh->flags = htons(DNS_QR | DNS_OPCODE_UPDATE | DNS_RCODE_FORMERR);
            return 12;
        }
        char sownerkey[768], sownerval[512];
        skey(sownerkey, sizeof(sownerkey), "OWNER", services[i]->name);
        if (vk_get(sownerkey, sownerval, sizeof(sownerval)) &&
            !srp_owner_matches(sownerval, h_flags, h_proto, h_alg, h_pub, h_publen)) {
            dns_log(LOG_WARNING, "[SRP] YXDOMAIN: %s already owned by a different key\n",
                    services[i]->name);
            rh->flags = htons(DNS_QR | DNS_OPCODE_UPDATE | DNS_RCODE_YXDOMAIN);
            return 12;
        }
    }

    /* --- Validation complete (everything above was read-only). Apply. --- */

    uint32_t lease = req_ei->update_lease;
    uint32_t key_lease = req_ei->has_update_key_lease ? req_ei->update_key_lease : lease;
    if (lease < SRP_MIN_LEASE)
        lease = SRP_MIN_LEASE;
    if (lease > g_srp_max_lease)
        lease = g_srp_max_lease;
    if (key_lease < lease) /* RFC 9664 §1: LEASE MUST be <= KEY-LEASE */
        key_lease = lease;
    if (key_lease > g_srp_max_key_lease)
        key_lease = g_srp_max_key_lease;

    char ownerbuf[600];
    srp_owner_write(ownerbuf, sizeof(ownerbuf), h_flags, h_proto, h_alg, h_pub, h_publen);

    upd_t u = {0};
    /* Host: delete-then-add addresses (possibly to nothing — a host update
     * with zero A/AAAA just removes its addresses; the name itself is kept
     * for KEY-LEASE so a returning device recovers the same identity). */
    {
        char k[768];
        skey(k, sizeof(k), "A", host->name);
        if (vk_get(k, ownerval, sizeof(ownerval))) {
            vkc_batch_del(&u.b, k);
            upd_bump(&u, t_zone, 'D', host->name, ownerval);
        }
        skey(k, sizeof(k), "AAAA", host->name);
        if (vk_get(k, ownerval, sizeof(ownerval))) {
            vkc_batch_del(&u.b, k);
            upd_bump(&u, t_zone, 'D', host->name, ownerval);
        }
        char a_ips[512], aaaa_ips[512];
        int a_len = 0, aaaa_len = 0;
        for (int i = 0; i < host->nrrs; i++) {
            const srp_rr_t *rr = &host->rrs[i];
            if (rr->class != DNS_CLASS_IN)
                continue;
            if (rr->type == DNS_TYPE_A && rr->rdlen == 4) {
                char ip[32];
                snprintf(ip, sizeof(ip), "%d.%d.%d.%d", rr->rdata[0], rr->rdata[1], rr->rdata[2],
                         rr->rdata[3]);
                if (a_len == 0)
                    a_len +=
                        snprintf(a_ips + a_len, sizeof(a_ips) - (size_t) a_len, "%u|%s", lease, ip);
                else
                    a_len += snprintf(a_ips + a_len, sizeof(a_ips) - (size_t) a_len, "|%s", ip);
            } else if (rr->type == DNS_TYPE_AAAA && rr->rdlen == 16) {
                char ip[64];
                inet_ntop(AF_INET6, rr->rdata, ip, sizeof(ip));
                if (aaaa_len == 0)
                    aaaa_len += snprintf(aaaa_ips + aaaa_len, sizeof(aaaa_ips) - (size_t) aaaa_len,
                                         "%u|%s", lease, ip);
                else
                    aaaa_len += snprintf(aaaa_ips + aaaa_len, sizeof(aaaa_ips) - (size_t) aaaa_len,
                                         "|%s", ip);
            }
        }
        if (a_len > 0) {
            skey(k, sizeof(k), "A", host->name);
            vkc_batch_set(&u.b, k, a_ips, lease);
            upd_bump(&u, t_zone, 'A', host->name, a_ips);
        }
        if (aaaa_len > 0) {
            skey(k, sizeof(k), "AAAA", host->name);
            vkc_batch_set(&u.b, k, aaaa_ips, lease);
            upd_bump(&u, t_zone, 'A', host->name, aaaa_ips);
        }
        skey(k, sizeof(k), "OWNER", host->name);
        vkc_batch_set(&u.b, k, ownerbuf, key_lease);
    }

    /* Services: delete-then-add SRV/TXT, or (no SRV in the update) an
     * explicit deregistration that also frees the name immediately — unlike
     * the host, a deregistered service has no "coming back" concept, so
     * there's no reason to hold its OWNER past this update. */
    for (int i = 0; i < nservices; i++) {
        srp_bucket_t *svc = services[i];
        char k[768];
        skey(k, sizeof(k), "SRV", svc->name);
        if (vk_get(k, ownerval, sizeof(ownerval))) {
            vkc_batch_del(&u.b, k);
            upd_bump(&u, t_zone, 'D', svc->name, ownerval);
        }
        skey(k, sizeof(k), "TXT", svc->name);
        vkc_batch_del(&u.b, k); /* TXT is a companion of SRV; not independently journaled */

        const srp_rr_t *srv = srp_bucket_find(svc, DNS_TYPE_SRV, DNS_CLASS_IN);
        if (srv) {
            uint16_t prio = get16(srv->rdata, 0);
            uint16_t weight = get16(srv->rdata, 2);
            uint16_t port = get16(srv->rdata, 4);
            char target[256];
            int abs_off = (int) (srv->rdata - pkt) + 6;
            int tn = name_from_wire(pkt, plen, abs_off, target, sizeof(target));
            if (tn < 0) {
                upd_free(&u);
                rh->flags = htons(DNS_QR | DNS_OPCODE_UPDATE | DNS_RCODE_FORMERR);
                return 12;
            }
            char srvval[600];
            snprintf(srvval, sizeof(srvval), "%u|%u|%u|%u|%s", lease, prio, weight, port, target);
            skey(k, sizeof(k), "SRV", svc->name);
            vkc_batch_set(&u.b, k, srvval, lease);
            upd_bump(&u, t_zone, 'A', svc->name, srvval);

            const srp_rr_t *txt = srp_bucket_find(svc, DNS_TYPE_TXT, DNS_CLASS_IN);
            if (txt && txt->rdlen <= 400) {
                char hex[900];
                hex_enc(txt->rdata, txt->rdlen, hex);
                char txtval[950];
                snprintf(txtval, sizeof(txtval), "%u|%s", lease, hex);
                skey(k, sizeof(k), "TXT", svc->name);
                vkc_batch_set(&u.b, k, txtval, lease);
            }
            skey(k, sizeof(k), "OWNER", svc->name);
            vkc_batch_set(&u.b, k, ownerbuf, key_lease);
        } else {
            skey(k, sizeof(k), "OWNER", svc->name);
            vkc_batch_del(&u.b, k);
        }
    }

    /* Discovery: per-instance PTR add/delete under a shared browse name —
     * never wholesale-replaced, so no delete-all/re-add here, just apply
     * each RR directly. */
    for (int i = 0; i < ndiscovery; i++) {
        srp_bucket_t *disc = discovery[i];
        for (int j = 0; j < disc->nrrs; j++) {
            const srp_rr_t *rr = &disc->rrs[j];
            char target[256];
            int abs_off = (int) (rr->rdata - pkt);
            if (name_from_wire(pkt, plen, abs_off, target, sizeof(target)) < 0)
                continue;
            char k[900];
            snprintf(k, sizeof(k), "srp:%s:PTR:%s:%s", t_zone->name, disc->name, target);
            if (rr->class == DNS_CLASS_IN) {
                /* value unused — target lives in the key */
                vkc_batch_set(&u.b, k, "1", lease);
                upd_bump(&u, t_zone, 'A', disc->name, target);
            } else if (rr->class == DNS_CLASS_NONE) {
                vkc_batch_del(&u.b, k);
                upd_bump(&u, t_zone, 'D', disc->name, target);
            }
        }
    }

    int stored = upd_commit(&u, "SRP");
    upd_free(&u);
    if (!stored) {
        rh->flags = htons(DNS_QR | DNS_OPCODE_UPDATE | DNS_RCODE_SERVFAIL);
        return 12;
    }
    notify_send();

    rh->flags = htons(DNS_QR | DNS_OPCODE_UPDATE | DNS_RCODE_NOERROR);
    return edns_append_opt(resp, 12, BUF_SIZE, 0, 0, 0, req_ei, NULL, NULL, -1, NULL, -1, 0, NULL,
                           1, lease, 1, key_lease);
}

/* ==========================================================================
 * RFC 2136: sets of records
 * ======================================================================= */
static pthread_mutex_t g_upd_mutex = PTHREAD_MUTEX_INITIALIZER;

/* The types of which UPDATE changes one record of a set. */
static int upd_type_set(uint16_t t) {
    return t == DNS_TYPE_MX || t == DNS_TYPE_TXT || t == DNS_TYPE_SRV || t == DNS_TYPE_NAPTR;
}

/* Types that are passed over and not refused, as DHCP servers send them with every lease:
 * DHCID (RFC 4701), and PTR where dnsd makes them itself. */
static int upd_type_ignored(uint16_t t) {
    return t == 49 || (t == DNS_TYPE_PTR && g_ddns_auto_ptr);
}

/* For A, AAAA and CNAME, of which UPDATE keeps one: is it the record given? */
static int upd_only_one(const upd_t *u, const char *name, uint16_t type, const uint8_t *pkt,
                        int plen, int off, int len) {
    uint8_t rd[256];
    char key[768], cur[ZVAL_MAX];
    int lease = type == DNS_TYPE_A || type == DNS_TYPE_AAAA;
    if (!lease && type != DNS_TYPE_CNAME)
        return 0;
    if (lease)
        dkey(key, sizeof(key), type2str(type), name);
    else
        zkey(key, sizeof(key), "CNAME", name);
    int cl = canon_rdata(pkt, plen, off, len, type, rd, sizeof(rd));
    if (cl <= 0 || !upd_get(u, key, cur, sizeof(cur)))
        return 0;
    stored_set_t t = {0};
    stored_each(lease ? "ddns" : "zone", type, name, cur, stored_set_cb, &t);
    int n = t.n;
    stored_set_del(&t, rd, (uint16_t) cl);
    int same = n > 0 && t.n == 0 && !t.failed;
    stored_set_free(&t);
    return same;
}

/* Add one record to the set at `name`, or delete it (RFC 2136 §3.4.2). The record is at
 * `off` in the message. 0 if it is malformed. */
static int upd_set_change(upd_t *u, const char *name, uint16_t type, uint32_t ttl,
                          const uint8_t *pkt, int plen, int off, int len, int add) {
    uint8_t rd[RDATA_MAX];
    char nm[256], key[768], cur[ZVAL_MAX] = "";
    int at = off + (type == DNS_TYPE_MX ? 2 : type == DNS_TYPE_SRV ? 6 : 4), end = off + len;
    if (type == DNS_TYPE_TXT)
        at = off;
    for (int i = 0; type == DNS_TYPE_TXT ? at < end : type == DNS_TYPE_NAPTR && i < 3; i++) {
        if (at >= end || at + 1 + pkt[at] > end)
            return 0;
        at += 1 + pkt[at];
    }
    if (type != DNS_TYPE_TXT && (at >= end || name_from_wire(pkt, plen, at, nm, sizeof(nm)) != end))
        return 0; /* the name has to end where the record does */
    int cl = canon_rdata(pkt, plen, off, len, type, rd, sizeof(rd));
    if (cl <= 0)
        return 0;
    if (!u->locked) { /* until upd_free: nobody else changes the set that is read here */
        pthread_mutex_lock(&g_upd_mutex);
        u->locked = 1;
    }
    zkey(key, sizeof(key), type2str(type), name);
    stored_set_t t = {0};
    if (upd_get(u, key, cur, sizeof(cur)) && cur[0])
        stored_each("zone", type, name, cur, stored_set_cb, &t);
    int had = t.n;
    uint32_t was = t.ttl;
    if (add) {
        stored_set_add(&t, rd, (uint16_t) cl);
        t.ttl = ttl;
    } else {
        stored_set_del(&t, rd, (uint16_t) cl);
    }
    char *val = t.n && !t.failed ? stored_set_value(type, &t) : NULL;
    if (t.failed || t.n > RRSET_SIGN_MAX || (t.n && !val)) {
        dns_log(LOG_WARNING, "[UPDATE] %s %s: %d records do not fit\n", type2str(type), name, t.n);
        u->b.err = 1; /* SERVFAIL, nothing applied */
    } else if (t.n != had || (add && was != ttl)) {
        if (val)
            vkc_batch_set(&u->b, key, val, 0);
        else
            vkc_batch_del(&u->b, key);
        upd_bump(u, t_zone, 0, NULL, NULL);
        dns_log(LOG_NOTICE, "[UPDATE] %s %s: %s one, now %d\n", type2str(type), name,
                add ? "added" : "deleted", t.n);
    }
    free(val);
    stored_set_free(&t);
    return 1;
}

/* ==========================================================================
 * RFC 2136 DNS UPDATE
 * ======================================================================= */
static int handle_update(const uint8_t *pkt, int plen, uint8_t *resp, const client_addr_t *cip) {
    if (plen < 12)
        return -1;
    const dns_hdr_t *h = (const dns_hdr_t *) pkt;
    dns_hdr_t *rh = (dns_hdr_t *) resp;
    rh->id = h->id;
    rh->flags = htons(DNS_QR | DNS_OPCODE_UPDATE | DNS_RCODE_NOERROR);
    rh->qdcount = rh->ancount = rh->nscount = rh->arcount = 0;
    upd_t u = {0};
    t_vk_failed = 0;
    if (!store_ok()) {
        rh->flags = htons(DNS_QR | DNS_OPCODE_UPDATE | DNS_RCODE_SERVFAIL);
        return 12;
    }
    /* A secondary is a read-only replica: never apply a local UPDATE (it would
     * fork the zone from the master and corrupt IXFR history). RFC 2136 §6 lets
     * a secondary forward to the primary; we don't — point ACME/DDNS clients at
     * the hidden master. Hidden-master plan Gap 7. */
    if (g_zone_secondary) {
        dns_log(LOG_NOTICE, "[UPDATE] refused on secondary (zone_role=secondary) — NOTAUTH\n");
        rh->flags = htons(DNS_QR | DNS_OPCODE_UPDATE | DNS_RCODE_NOTAUTH);
        return 12;
    }
    /* Authentication (CSA-AUTH-001 — fail closed). An UPDATE is applied only
     * if it carries:
     *   - a SIG(0) — verified below once the zone is known (trusted keys are
     *     per-zone); an SRP registration is routed to its own handler first;
     *   - or a TSIG that verifies against the configured key (RFC 8945);
     *   - or nothing, from an address in config:update_unsigned_allow (empty
     *     by default).
     * Everything else is refused. Header RCODE is NOTAUTH for TSIG failures:
     * BADSIG/BADKEY/BADTIME (16-18) do not fit the 4-bit header RCODE and
     * travel in the TSIG RR's error field instead. */
    int has_sig0 = sig0_present(pkt, plen);
    int tsig_ok = 0;
    if (!has_sig0) {
        tsig_rr_t treq;
        memset(&treq, 0, sizeof(treq));
        int has_tsig = tsig_find(pkt, plen, &treq) != NULL;
        uint16_t qid = ntohs(h->id);
        if (g_tsig_secret_invalid) {
            dns_log(LOG_ERR, "[UPDATE] REFUSED — config:tsig_secret_b64 is invalid; no UPDATE "
                             "is accepted until it is fixed\n");
            rh->flags = htons(DNS_QR | DNS_OPCODE_UPDATE | DNS_RCODE_REFUSED);
            return 12;
        }
        if (has_tsig) {
            if (g_tsig_secret_len <= 0) {
                dns_log(LOG_WARNING, "[UPDATE] NOTAUTH — TSIG-signed UPDATE but no TSIG key is "
                                     "configured (config:tsig_secret_b64)\n");
                rh->flags = htons(DNS_QR | DNS_OPCODE_UPDATE | DNS_RCODE_NOTAUTH);
                return tsig_append_error_unsigned(resp, 12, BUF_SIZE, qid, &treq, TSIG_ERR_BADKEY);
            }
            int trc = tsig_verify(pkt, plen, &treq);
            if (trc != TSIG_OK) {
                char lk[128];
                char la[64];
                tsig_log_name(lk, sizeof(lk), treq.key_name);
                tsig_log_name(la, sizeof(la), treq.alg_name);
                rh->flags = htons(DNS_QR | DNS_OPCODE_UPDATE | DNS_RCODE_NOTAUTH);
                if (trc == TSIG_BADTIME) {
                    dns_log(LOG_WARNING, "[UPDATE] NOTAUTH — TSIG BADTIME (key '%s')\n", lk);
                    return tsig_append_badtime(resp, 12, BUF_SIZE, qid, &treq);
                }
                uint16_t terr = (trc == TSIG_BADKEY) ? TSIG_ERR_BADKEY : TSIG_ERR_BADSIG;
                dns_log(LOG_WARNING, "[UPDATE] NOTAUTH — TSIG %s (key '%s', alg '%s')\n",
                        terr == TSIG_ERR_BADKEY ? "BADKEY" : "BADSIG", lk, la);
                return tsig_append_error_unsigned(resp, 12, BUF_SIZE, qid, &treq, terr);
            }
            tsig_ok = 1;
        } else {
            /* Every IPv6 client currently arrives as 0.0.0.0 (CSA-NET-003):
             * never let a 0.0.0.0/0 entry turn that into "allow all IPv6". */
            /* Unknown client (family 0) is never allowed. */
            int allowed = cip && cip->family != 0 && ip_list_allowed(g_update_unsigned_allow, cip);
            if (!allowed) {
                char cs[INET6_ADDRSTRLEN] = "?";
                client_ntop(cip, cs, sizeof(cs));
                dns_log(LOG_WARNING,
                        "[UPDATE] REFUSED unsigned update from %s (no TSIG/SIG(0); "
                        "client not in config:update_unsigned_allow)\n",
                        cs);
                rh->flags = htons(DNS_QR | DNS_OPCODE_UPDATE | DNS_RCODE_REFUSED);
                return 12;
            }
        }
    }
    int off = 12;
    zone_select(NULL);
    for (int i = 0; i < ntohs(h->qdcount); i++) {
        char zn[256];
        int za = name_from_wire(pkt, plen, off, zn, sizeof(zn));
        if (za < 0)
            goto formerr;
        /* RFC 2136 §3.1: the zone section names one authoritative zone; select
         * it so all reads/writes below are scoped to it.  Reject if we are not
         * authoritative for that zone. */
        if (i == 0) {
            zone_select(zone_for_qname(zn));
            if (!t_zone || strcasecmp(t_zone->name, zn) != 0) {
                dns_log(LOG_WARNING, "[UPDATE] Rejected: zone '%s' not authoritative here\n", zn);
                rh->flags = htons(DNS_QR | DNS_OPCODE_UPDATE | DNS_RCODE_NOTZONE);
                return 12;
            }
        }
        off = za + 4;
        if (off > plen)
            goto formerr;
    }
    if (!t_zone) /* no zone section */
        goto formerr;
    /* RFC 9665 SRP: an SRP-shaped UPDATE (carries the RFC 9664 Update Lease
     * option) is a structurally different message from ordinary RFC 2136
     * UPDATE and is routed to its own handler entirely, before the generic
     * TSIG/SIG(0)/prerequisite logic below — that logic's sig0_verify()
     * looks up a *pre-provisioned* zone:*:KEY:* trust anchor, which would
     * reject a first-time SRP registration outright (establishing trust for
     * a new name via its own embedded KEY is the whole point of SRP). */
    edns_info_t srp_ei;
    edns_parse(pkt, plen, &srp_ei);
    if (srp_ei.has_update_lease) {
        if (!g_srp_enabled) {
            rh->flags = htons(DNS_QR | DNS_OPCODE_UPDATE | DNS_RCODE_REFUSED);
            return 12;
        }
        return srp_handle_update(pkt, plen, resp, h, rh, &srp_ei, off, ntohs(h->nscount));
    }
    if (has_sig0 && !sig0_verify(pkt, plen)) {
        dns_log(LOG_WARNING, "[UPDATE] SIG(0) verification failed for zone '%s'\n",
                t_zone ? t_zone->name : "?");
        /* NOTAUTH, not BADSIG(17): BADSIG needs an extended RCODE (RFC 6891
         * §6.1.3), which requires an EDNS OPT record to carry the high byte —
         * this is a bare header-only response with none. Setting BADSIG's
         * raw value here would silently corrupt the low RCODE nibble *and*
         * the adjacent CD flag bit instead of signaling anything meaningful. */
        rh->flags = htons(DNS_QR | DNS_OPCODE_UPDATE | DNS_RCODE_NOTAUTH);
        return 12;
    }
    /* RFC 2136 §2.4 prerequisites */
    for (int i = 0; i < ntohs(h->ancount); i++) {
        char nm[256];
        int a = name_from_wire(pkt, plen, off, nm, sizeof(nm));
        if (a < 0 || a + 10 > plen) /* get16(a + 8) reads a+8..a+9 */
            goto formerr;
        uint16_t rtype = get16(pkt, a), rclass = get16(pkt, a + 2);
        uint16_t rdlen = get16(pkt, a + 8);
        off = a + 10 + rdlen;
        if (off > plen)
            goto formerr;
        uint16_t prereq_fail = 0;
        if (rclass == DNS_CLASS_ANY && rtype == DNS_TYPE_ANY && rdlen == 0) {
            int pe = prereq_name_exists(nm);
            if (pe < 0)
                prereq_fail = DNS_RCODE_SERVFAIL;
            else if (!pe)
                prereq_fail = DNS_RCODE_NXDOMAIN;
        } else if (rclass == DNS_CLASS_ANY && rtype != DNS_TYPE_ANY && rdlen == 0) {
            if (!prereq_rrset_exists(nm, rtype))
                prereq_fail = DNS_RCODE_NXRRSET;
        } else if (rclass == DNS_CLASS_NONE && rtype == DNS_TYPE_ANY && rdlen == 0) {
            int pe = prereq_name_exists(nm);
            if (pe < 0)
                prereq_fail = DNS_RCODE_SERVFAIL;
            else if (pe)
                prereq_fail = DNS_RCODE_YXDOMAIN;
        } else if (rclass == DNS_CLASS_NONE && rtype != DNS_TYPE_ANY && rdlen == 0) {
            if (prereq_rrset_exists(nm, rtype))
                prereq_fail = DNS_RCODE_YXRRSET;
        }
        if (t_vk_failed) /* not a statement about the zone */
            prereq_fail = DNS_RCODE_SERVFAIL;
        /* class=IN rdata = exact RRset match — not implemented (RFC 2136 §3.2.5) */
        if (prereq_fail) {
            rh->flags = htons(DNS_QR | DNS_OPCODE_UPDATE | prereq_fail);
            {
                int o2 = (tsig_ok ? tsig_append(resp, 12, BUF_SIZE, ntohs(h->id), 0) : 12);
                return o2;
            }
        }
    }
    for (int i = 0; i < ntohs(h->nscount); i++) {
        char un[256];
        int a = name_from_wire(pkt, plen, off, un, sizeof(un));
        if (a < 0 || a + 10 > plen) /* get16(a + 8) reads a+8..a+9 */
            goto formerr;
        uint16_t ut = get16(pkt, a), uc = get16(pkt, a + 2);
        uint32_t uttl = get32(pkt, a + 4);
        uint16_t rdlen = get16(pkt, a + 8);
        off = a + 10;
        if (off + rdlen > plen)
            goto formerr;
        const uint8_t *rd = pkt + off;
        off += rdlen;
        /* discovery Gap 3: confine dynamic registrants to config:ddns_allow_suffix
         * so a shared TSIG key cannot overwrite apex/infrastructure names. Refuse
         * the whole update (don't partially apply) if any name is out of bounds. */
        if (!ddns_name_allowed(un)) {
            dns_log(LOG_WARNING, "[DDNS] REFUSED update of %s — outside ddns_allow_suffix [%s]\n",
                    un, g_ddns_allow_suffix);
            upd_free(&u);
            rh->flags = htons(DNS_QR | DNS_OPCODE_UPDATE | DNS_RCODE_REFUSED);
            return (tsig_ok ? tsig_append(resp, 12, BUF_SIZE, ntohs(h->id), 0) : 12);
        }
        char k[768];
        if (uc == DNS_CLASS_NONE && rdlen > 0 &&
            upd_only_one(&u, un, ut, pkt, plen, off - rdlen, rdlen))
            rdlen = 0; /* delete this address or CNAME: there is no other */
        if (uc == DNS_CLASS_IN && rdlen > 0) {
            if (ut == DNS_TYPE_A && rdlen == 4) {
                char ip[32];
                snprintf(ip, sizeof(ip), "%d.%d.%d.%d", rd[0], rd[1], rd[2], rd[3]);
                dkey(k, sizeof(k), "A", un);
                /* discovery Gap 3: a lease refresh re-stores the same IP — renew
                 * the TTL but skip the serial bump + journal when unchanged, so a
                 * fleet refreshing every TTL/2 doesn't churn the serial/IXFR. */
                char old[64] = "";
                int changed = !(upd_get(&u, k, old, sizeof(old)) && strcmp(old, ip) == 0);
                if (changed) {
                    vkc_batch_set(&u.b, k, ip, uttl ? uttl : DEFAULT_TTL);
                    upd_bump(&u, t_zone, 'A', un, ip);
                    /* auto-PTR: retract the previous address's PTR (if the IP moved),
                     * then publish the new one. Both bump the reverse zone. */
                    if (old[0] && strcmp(old, ip) != 0)
                        auto_ptr_apply(&u, un, old, 0, 1, 1);
                    auto_ptr_apply(&u, un, ip, uttl, 0, 1);
                } else {
                    vkc_batch_set(&u.b, k, ip,
                                  uttl ? uttl : DEFAULT_TTL); /* TTL renewal only, no bump needed */
                    auto_ptr_apply(&u, un, ip, uttl, 0, 0);   /* renew PTR lease, no churn */
                }
                dns_log(LOG_NOTICE, "[DDNS] A %s->%s%s\n", un, ip, changed ? "" : " (refresh)");
                STAT_INC(g_stat_ddns);
            } else if (ut == DNS_TYPE_AAAA && rdlen == 16) {
                char ip6[INET6_ADDRSTRLEN];
                inet_ntop(AF_INET6, rd, ip6, sizeof(ip6));
                dkey(k, sizeof(k), "AAAA", un);
                char old[INET6_ADDRSTRLEN] = "";
                int changed = !(upd_get(&u, k, old, sizeof(old)) && strcmp(old, ip6) == 0);
                if (changed) {
                    vkc_batch_set(&u.b, k, ip6, uttl ? uttl : DEFAULT_TTL);
                    upd_bump(&u, t_zone, 'A', un, ip6);
                    if (old[0] && strcmp(old, ip6) != 0)
                        auto_ptr_apply(&u, un, old, 0, 1, 1);
                    auto_ptr_apply(&u, un, ip6, uttl, 0, 1);
                } else {
                    vkc_batch_set(&u.b, k, ip6, uttl ? uttl : DEFAULT_TTL);
                    auto_ptr_apply(&u, un, ip6, uttl, 0, 0); /* renew PTR lease, no churn */
                }
                dns_log(LOG_NOTICE, "[DDNS] AAAA %s->%s%s\n", un, ip6, changed ? "" : " (refresh)");
            } else if (ut == DNS_TYPE_CNAME && rdlen >= 1) {
                char target[256];
                int consumed = name_from_wire(pkt, plen, (int) (rd - pkt), target, sizeof(target));
                if (consumed < 0)
                    goto formerr;
                char val[320], dn[ZVAL_MAX];
                zkey(k, sizeof(k), "DNAME", un);
                if (upd_get(&u, k, dn, sizeof(dn))) {
                    dns_log(LOG_NOTICE, "[UPDATE] CNAME %s ignored: it has a DNAME\n", un);
                    continue; /* RFC 6672 §5.2 */
                }
                snprintf(val, sizeof(val), "%u|%s", uttl ? uttl : DEFAULT_TTL, target);
                zkey(k, sizeof(k), "CNAME", un);
                vkc_batch_set(&u.b, k, val, 0);
                upd_bump(&u, t_zone, 0, NULL, NULL);
                dns_log(LOG_NOTICE, "[UPDATE] CNAME %s -> %s\n", un, target);
            } else if (upd_type_set(ut)) {
                if (!upd_set_change(&u, un, ut, uttl ? uttl : DEFAULT_TTL, pkt, plen,
                                    (int) (rd - pkt), rdlen, 1))
                    goto formerr;
            } else if (ut == DNS_TYPE_A || ut == DNS_TYPE_AAAA) {
                goto formerr; /* a wrong length */
            } else if (!upd_type_ignored(ut)) {
                goto refuse_type;
            }
        } else if (uc == DNS_CLASS_NONE && rdlen > 0 && upd_type_set(ut)) {
            /* RFC 2136 §2.5.4: delete one record of a set */
            if (!upd_set_change(&u, un, ut, 0, pkt, plen, (int) (rd - pkt), rdlen, 0))
                goto formerr;
        } else if ((uc == DNS_CLASS_ANY || uc == DNS_CLASS_NONE) && rdlen == 0) {
            if (ut != DNS_TYPE_A && ut != DNS_TYPE_AAAA && ut != DNS_TYPE_CNAME &&
                ut != DNS_TYPE_ANY && !upd_type_set(ut) && !upd_type_ignored(ut))
                goto refuse_type;
            /* A/AAAA deletes are journaled (op 'D') so a secondary can apply them
             * incrementally; capture the old value before removing it. */
            if (ut == DNS_TYPE_A || ut == DNS_TYPE_ANY) {
                dkey(k, sizeof(k), "A", un);
                char old[64] = "";
                int had = upd_get(&u, k, old, sizeof(old)) && old[0];
                if (had) {
                    vkc_batch_del(&u.b, k);
                    upd_bump(&u, t_zone, 'D', un, old);
                    auto_ptr_apply(&u, un, old, 0, 1, 1);
                } else {
                    vkc_batch_del(&u.b, k); /* nothing there — plain delete, no bump needed */
                }
            }
            if (ut == DNS_TYPE_AAAA || ut == DNS_TYPE_ANY) {
                dkey(k, sizeof(k), "AAAA", un);
                char old[INET6_ADDRSTRLEN] = "";
                int had = upd_get(&u, k, old, sizeof(old)) && old[0];
                if (had) {
                    vkc_batch_del(&u.b, k);
                    upd_bump(&u, t_zone, 'D', un, old);
                    auto_ptr_apply(&u, un, old, 0, 1, 1);
                } else {
                    vkc_batch_del(&u.b, k);
                }
            }
            /* Non-journaled types: collect whichever of TXT/CNAME/MX/SRV/NAPTR this
             * message deletes and DEL them all in one serial step. That leaves a
             * gap in the IXFR chain (these types are never journaled), so those
             * serials force an AXFR fallback. */
            char kt[768], kc[768], km[768], ks[768], kn[768];
            const char *other_keys[5];
            int nother = 0;
            if (ut == DNS_TYPE_TXT || ut == DNS_TYPE_ANY) {
                zkey(kt, sizeof(kt), "TXT", un);
                other_keys[nother++] = kt;
            }
            if (ut == DNS_TYPE_CNAME || ut == DNS_TYPE_ANY) {
                zkey(kc, sizeof(kc), "CNAME", un);
                other_keys[nother++] = kc;
            }
            if (ut == DNS_TYPE_MX || ut == DNS_TYPE_ANY) {
                zkey(km, sizeof(km), "MX", un);
                other_keys[nother++] = km;
            }
            if (ut == DNS_TYPE_SRV || ut == DNS_TYPE_ANY) {
                zkey(ks, sizeof(ks), "SRV", un);
                other_keys[nother++] = ks;
            }
            if (ut == DNS_TYPE_NAPTR || ut == DNS_TYPE_ANY) {
                zkey(kn, sizeof(kn), "NAPTR", un);
                other_keys[nother++] = kn;
            }
            for (int o = 0; o < nother; o++)
                vkc_batch_del(&u.b, other_keys[o]);
            if (nother)
                upd_bump(&u, t_zone, 0, NULL, NULL);
        }
    }
    int stored = upd_commit(&u, "UPDATE");
    upd_free(&u);
    if (!stored)
        rh->flags = htons(DNS_QR | DNS_OPCODE_UPDATE | DNS_RCODE_SERVFAIL);
    /* Append TSIG to response */
    {
        int off2 = (tsig_ok ? tsig_append(resp, 12, BUF_SIZE, ntohs(h->id), 0) : 12);
        return off2;
    }
refuse_type:
    /* Not "no error": the client would take the record for stored. */
    dns_log(LOG_WARNING, "[UPDATE] REFUSED: a record of a type that UPDATE does not store here\n");
    upd_free(&u);
    rh->flags = htons(DNS_QR | DNS_OPCODE_UPDATE | DNS_RCODE_REFUSED);
    return (tsig_ok ? tsig_append(resp, 12, BUF_SIZE, ntohs(h->id), 0) : 12);
formerr:
    upd_free(&u);
    rh->flags = htons(DNS_QR | DNS_OPCODE_UPDATE | DNS_RCODE_FORMERR);
    return 12;
}

/* ==========================================================================
 * RFC 1995 IXFR — Incremental Zone Transfer
 *
 * Per-zone journal stored in Valkey as a list:
 *   ixfr:<zone>:journal  — RPUSH entries of the form:
 *       "<from_serial>|<to_serial>|A|<name>|<value>"   (add)
 *       "<from_serial>|<to_serial>|D|<name>|<value>"   (delete)
 * Each entry records a single A/AAAA change and the serial transition it
 * caused (to_serial == from_serial's successor).  Capped at IXFR_JOURNAL_MAX
 * entries; older entries are dropped.  Only A/AAAA DDNS changes are journaled;
 * any other mutation bumps the serial WITHOUT a journal entry, which leaves a
 * gap in the serial chain — ixfr_journal_fetch() detects the gap and the
 * server falls back to AXFR (RFC 1995 §4), so a partial diff is never sent.
 * ======================================================================= */
#define IXFR_JOURNAL_MAX 4096

/* Build the per-zone journal key (ixfr:<zone>:journal). */
static void ixfr_journal_key(char *out, size_t cap, const char *zone) {
    snprintf(out, cap, "ixfr:%.200s:journal", (zone && zone[0]) ? zone : g_zone_name);
}

/* Append one A/AAAA change to `zone`'s IXFR journal: the change that made the
 * serial `to_serial`. Every change by any daemon is one INCR, so it leads there
 * from the serial just below, whatever dnsd last saw. Journaling the serial dnsd
 * last saw instead hid the changes of other daemons in between: a secondary was
 * sent past them. */
static void ixfr_journal_append(const char *zone, uint32_t to_serial, char op, const char *name,
                                const char *value) {
    char key[256];
    ixfr_journal_key(key, sizeof(key), zone);
    char entry[1024];
    snprintf(entry, sizeof(entry), "%u|%u|%c|%s|%s", to_serial - 1, to_serial, op, name, value);
    pthread_mutex_lock(&g_vk_mutex);
    if (valkey_ensure(&vk) >= 0) {
        vkc_reply_t r;
        vkc_cmd(&vk, &r, 3, "RPUSH", key, entry);
        /* Trim to the most-recent IXFR_JOURNAL_MAX entries. */
        if (r.type == 3 && r.integer > IXFR_JOURNAL_MAX) {
            vkc_reply_t r2;
            char ltrim_idx[32];
            snprintf(ltrim_idx, sizeof(ltrim_idx), "%d", -IXFR_JOURNAL_MAX);
            vkc_cmd(&vk, &r2, 4, "LTRIM", key, ltrim_idx, "-1");
        }
    }
    pthread_mutex_unlock(&g_vk_mutex);
}

/* Fetch the journal entries forming a CONTIGUOUS serial chain from `from_serial`
 * up to `current_serial` for `zone`.  Returns the entry count (>=1) on success,
 * with each entry strdup'd into out_entries (caller frees).  Returns -1 if no
 * such complete chain exists — a missing start serial, a gap (a non-journaled
 * mutation), or a chain that does not reach current_serial — in which case the
 * caller must fall back to AXFR so the secondary is never left inconsistent. */
static int ixfr_journal_fetch(const char *zone, uint32_t from_serial, uint32_t current_serial,
                              char **out_entries, int max_entries) {
    char key[256];
    ixfr_journal_key(key, sizeof(key), zone);
    pthread_mutex_lock(&g_vk_mutex);
    if (valkey_ensure(&vk) < 0) {
        pthread_mutex_unlock(&g_vk_mutex);
        return -1;
    }
    vkc_reply_t r;
    vkc_cmd(&vk, &r, 4, "LRANGE", key, "0", "-1");
    if (r.type != 5 || r.count <= 0) {
        pthread_mutex_unlock(&g_vk_mutex);
        return -1;
    }
    int count = r.count;
    char **all = calloc((size_t) count, sizeof(char *));
    int na = 0;
    for (int i = 0; i < count; i++) {
        vkc_reply_t er;
        if (vkc_parse(&vk, &er) < 0)
            break;
        if (er.type == 2 && all) {
            char *dup = strdup(er.str);
            if (dup)
                all[na++] = dup;
        }
    }
    pthread_mutex_unlock(&g_vk_mutex);
    if (!all)
        return -1;
    /* Walk a contiguous chain: find the entry whose from_serial == from_serial,
     * then require each subsequent entry to start where the previous one ended,
     * until we reach current_serial. Any gap aborts the chain (→ AXFR). */
    int n = 0, ok = 0, started = 0;
    uint32_t want = from_serial;
    for (int i = 0; i < na; i++) {
        uint32_t fs = 0, ts = 0;
        if (sscanf(all[i], "%u|%u|", &fs, &ts) != 2)
            continue;
        if (!started) {
            if (fs != from_serial)
                continue; /* keep scanning for the chain start */
            started = 1;
        } else if (fs != want) {
            break; /* gap in the serial chain — incomplete diff */
        }
        if (n >= max_entries)
            break; /* too many changes — ok stays 0, fall back to AXFR */
        out_entries[n++] = strdup(all[i]);
        want = ts;
        if (ts == current_serial) {
            ok = 1;
            break;
        }
    }
    for (int i = 0; i < na; i++)
        free(all[i]);
    free(all);
    if (!ok) {
        for (int j = 0; j < n; j++)
            free(out_entries[j]);
        return -1;
    }
    return n;
}

/* ==========================================================================
 * AXFR / IXFR zone transfer (RFC 5936 / 1995)
 * ======================================================================= */
typedef struct {
    int fd;
    SSL *ssl;
    client_addr_t addr;
    int ixfr;
    uint32_t ixfr_serial;
    uint16_t query_id;
    int tsig_ok;    /* signed with our key */
    char zone[256]; /* requested zone (AXFR/IXFR question name) */
} axfr_conn_t;

/* Thin wrapper kept for the AXFR call site; the matching logic lives once in
 * ip_list_allowed() (CLAUDE-forwarder.md Gap 1). */
static int axfr_ip_allowed(const client_addr_t *cip, const char *allow_list) {
    return ip_list_allowed(allow_list, cip);
}

/* Send one DNS message over TCP (2-byte length prefix) */
static int tcp_send_msg(int fd, SSL *ssl, const uint8_t *msg, int len) {
    uint8_t lb[2];
    lb[0] = len >> 8;
    lb[1] = len & 0xFF;
    if (ssl) {
        if (SSL_write(ssl, lb, 2) <= 0 || SSL_write(ssl, msg, len) <= 0)
            return -1;
    } else {
        if (send(fd, lb, 2, 0) != 2 || send(fd, msg, len, 0) != len)
            return -1;
    }
    return 0;
}

/* Collect all Valkey keys matching `pattern` into a freshly malloc'd array of
 * malloc'd strings, via a SCAN cursor loop (ADR-004) instead of a single
 * blocking KEYS — SCAN never stalls the server even over a very large
 * keyspace. Returns the count found so far, or -1 on a connection/protocol
 * error (distinct from "0 matches"); the caller (vk_list_keys) treats -1 the
 * same as 0, vk_list_keys_strict propagates the distinction. *out is left
 * NULL on error/empty; on any count > 0 the caller owns arr and every strdup'd
 * element. Keys are gathered under the lock and returned, so the (slow)
 * per-key fetch + network send that follows happens unlocked, same contract
 * as before. Result set matches KEYS' except SCAN may (per its own contract)
 * revisit a key if the scanned keyspace is mutated concurrently — every
 * existing caller already tolerated KEYS being a point-in-time snapshot that
 * could be stale by the time it acted on it. */
static int vk_keys_scan_impl(const char *pattern, char ***out) {
    *out = NULL;
    pthread_mutex_lock(&g_vk_mutex);
    if (valkey_ensure(&vk) < 0) {
        pthread_mutex_unlock(&g_vk_mutex);
        return -1;
    }
    char **arr = NULL;
    int cap = 0, n = 0, ok = 1;
    char cursor[32] = "0";
    do {
        vkc_reply_t r;
        if (vkc_cmd(&vk, &r, 6, "SCAN", cursor, "MATCH", pattern, "COUNT", "500") < 0 ||
            r.type != 5 || r.count != 2) {
            vkc_drop(&vk);
            ok = 0;
            break;
        }
        vkc_reply_t cr;
        if (vkc_parse(&vk, &cr) < 0 || cr.type != 2) {
            vkc_drop(&vk);
            ok = 0;
            break;
        }
        safe_strcpy(cursor, cr.str, sizeof(cursor));
        vkc_reply_t kr_arr;
        if (vkc_parse(&vk, &kr_arr) < 0 || kr_arr.type != 5) {
            vkc_drop(&vk);
            ok = 0;
            break;
        }
        for (int i = 0; i < kr_arr.count; i++) {
            vkc_reply_t kr;
            if (vkc_parse(&vk, &kr) < 0) {
                vkc_drop(&vk);
                ok = 0;
                break;
            }
            if (kr.type != 2)
                continue;
            if (n == cap) {
                cap = cap ? cap * 2 : 64;
                char **na = realloc(arr, (size_t) cap * sizeof(char *));
                if (!na) {
                    ok = 0;
                    break;
                }
                arr = na;
            }
            arr[n++] = strdup(kr.str);
        }
    } while (ok && strcmp(cursor, "0") != 0);
    pthread_mutex_unlock(&g_vk_mutex);
    if (!ok) {
        for (int i = 0; i < n; i++)
            free(arr[i]);
        free(arr);
        return -1;
    }
    if (n > 0)
        *out = arr;
    else
        free(arr);
    return n;
}
static int vk_list_keys(const char *pattern, char ***out) {
    int n = vk_keys_scan_impl(pattern, out);
    return n < 0 ? 0 : n;
}

/* Like vk_list_keys but distinguishes a genuinely empty match (returns 0,
 * *out=NULL) from a Valkey connection/protocol error (returns -1). The sweeper
 * needs this: treating a transient SCAN failure as "every lease vanished"
 * would falsely replay deletes for records that still exist, diverging
 * secondaries. */
static int vk_list_keys_strict(const char *pattern, char ***out) {
    return vk_keys_scan_impl(pattern, out);
}

/* Send one AXFR record message (one RR, with TSIG MAC chaining). Each message
 * must echo the request ID (RFC 5936 §2.2). */
static void axfr_emit_one(int fd, SSL *ssl, uint16_t qid, const char *name, uint16_t type,
                          uint32_t ttl, const uint8_t *rd, uint16_t rdlen, uint8_t mac[64],
                          int *maclen) {
    uint8_t mb[RDATA_MAX + 1024];
    compress_reset();
    memset(mb, 0, 12);
    dns_hdr_t *mh = (dns_hdr_t *) mb;
    mh->id = htons(qid);
    mh->flags = htons(DNS_QR | DNS_AA);
    mh->ancount = htons(1);
    int mo = append_rr(mb, 12, sizeof(mb), name, type, DNS_CLASS_IN, ttl, rd, rdlen);
    if (mo < 0) {
        dns_log(LOG_ERR, "[AXFR] %s %s does not fit in a message and is left out\n", name,
                type2str(type));
        return;
    }
    mo = tsig_xfr_sign(mb, mo, sizeof(mb), qid, mac, maclen);
    tcp_send_msg(fd, ssl, mb, mo);
}

/* ==========================================================================
 * RFC 8976 ZONEMD — whole-zone message digest (SIMPLE scheme, SHA-384).
 *
 * The digest is computed over exactly the set of RRs that an AXFR of the zone
 * transfers (SOA + static_zone + zone:<z>:* + ddns:<z>:A/AAAA/PTR + ZSK
 * DNSKEY), reusing the same per-record encoders (build_soa_rdata_serial,
 * stored_rdata, dnskey_rdata_*) so the digest can never diverge from the
 * transfer. dnsd is an online signer, so RRSIG/NSEC are not materialised into
 * the zone and are therefore (correctly) not part of the transferred set or the
 * digest. The apex ZONEMD RRset itself is excluded (RFC 8976 §3.3.2). Recomputed
 * only on serial_bump, then served + signed like any apex RRset — never per
 * query. Opt-in: config:[zone:<z>:]zonemd (default off). check-zonemd's Python
 * verifier independently recomputes the digest over the live AXFR.
 * ======================================================================= */

/* One canonical RR (RFC 4034 §6.2 form) collected for the digest. */
typedef struct {
    char owner[256]; /* lowercased owner — §6.1 cross-RRset ordering */
    uint16_t type;
    uint8_t *wire; /* canonical RR: owner|type|class|ttl|rdlen|canon_rdata */
    int wirelen;
    uint8_t *rdata; /* -> canonical rdata within wire (RRset tie-break) */
    int rdatalen;
} zmd_rr_t;

#define ZMD_MAX_RR 200000
#define ZMD_CANON_MAX (RDATA_MAX + 256)

/* Canonicalize one RR and append it to the growable collection. Returns 0 on
 * success, -1 on error (encoding failure / overflow / OOM). */
static int zmd_add(zmd_rr_t **arr, int *n, int *cap, const char *owner, uint16_t type, uint32_t ttl,
                   const uint8_t *rdata, int rdlen) {
    if (*n >= ZMD_MAX_RR)
        return -1;
    uint8_t canon[ZMD_CANON_MAX];
    int clen = canon_rdata(rdata, rdlen, 0, rdlen, type, canon, (int) sizeof(canon));
    if (clen < 0)
        return -1;
    char low[256];
    safe_strcpy(low, owner, sizeof(low));
    strlower(low);
    uint8_t ow[256];
    int owl = name_to_wire(low, ow, (int) sizeof(ow));
    if (owl < 0)
        return -1;
    int wl = owl + 10 + clen;
    uint8_t *w = malloc((size_t) wl);
    if (!w)
        return -1;
    int p = 0;
    memcpy(w, ow, (size_t) owl);
    p += owl;
    w[p++] = (uint8_t) (type >> 8);
    w[p++] = (uint8_t) (type & 0xFF);
    w[p++] = 0;
    w[p++] = DNS_CLASS_IN;
    w[p++] = (uint8_t) (ttl >> 24);
    w[p++] = (uint8_t) ((ttl >> 16) & 0xFF);
    w[p++] = (uint8_t) ((ttl >> 8) & 0xFF);
    w[p++] = (uint8_t) (ttl & 0xFF);
    w[p++] = (uint8_t) (clen >> 8);
    w[p++] = (uint8_t) (clen & 0xFF);
    memcpy(w + p, canon, (size_t) clen);
    if (*n == *cap) {
        int nc = *cap ? *cap * 2 : 256;
        zmd_rr_t *na = realloc(*arr, (size_t) nc * sizeof(zmd_rr_t));
        if (!na) {
            free(w);
            return -1;
        }
        *arr = na;
        *cap = nc;
    }
    zmd_rr_t *e = &(*arr)[*n];
    safe_strcpy(e->owner, low, sizeof(e->owner));
    e->type = type;
    e->wire = w;
    e->wirelen = wl;
    e->rdata = w + owl + 10;
    e->rdatalen = clen;
    (*n)++;
    return 0;
}

/* RFC 8976 §3.3 ordering: by canonical owner (§6.1), then type, then canonical
 * rdata as octet strings (§6.3). */
static int zmd_cmp(const void *pa, const void *pb) {
    const zmd_rr_t *a = (const zmd_rr_t *) pa;
    const zmd_rr_t *b = (const zmd_rr_t *) pb;
    int c = canon_name_cmp(a->owner, b->owner);
    if (c)
        return c;
    if (a->type != b->type)
        return a->type < b->type ? -1 : 1;
    int min = a->rdatalen < b->rdatalen ? a->rdatalen : b->rdatalen;
    c = memcmp(a->rdata, b->rdata, (size_t) min);
    if (c)
        return c;
    return a->rdatalen - b->rdatalen;
}

/* Call `fn` for every record of `zname` in Valkey: zone:*, the ddns:* leases and the
 * srp:* registrations, all with TTLs that do not change from one call to the next.
 * Transfers and ZONEMD both use it, so that the digest covers what is sent. Returns 0,
 * or -1 if Valkey failed: then records are missing. */
static int zone_each_rr(const char *zname, rr_fn_t fn, void *arg) {
    const int nt = (int) (sizeof(k_served_types) / sizeof(k_served_types[0]));
    int rc = 0;
    for (int ti = 0; ti <= nt && rc == 0; ti++) {
        /* one more than the table: service enumeration, srp:<zone>:PTR:<name>:<instance> */
        const char *ns = ti < nt ? k_served_types[ti].ns : "srp";
        const uint16_t type = ti < nt ? k_served_types[ti].type : DNS_TYPE_PTR;
        char prefix[768], pat[800];
        int pl = snprintf(prefix, sizeof(prefix), "%s:%s:%s:", ns, zname, type2str(type));
        snprintf(pat, sizeof(pat), "%s*", prefix);
        char **keys = NULL;
        int nk = vk_list_keys_strict(pat, &keys);
        if (nk < 0) {
            rc = -1;
            break;
        }
        /* ADR-004: the values of one type come from one transaction, so that a
         * concurrent UPDATE cannot make them straddle two states of the zone. */
        axfr_reply_t *replies = calloc(nk > 0 ? (size_t) nk : 1, sizeof(*replies));
        int fetched = nk == 0;
        if (replies && nk > 0) {
            pthread_mutex_lock(&g_vk_mutex);
            if (valkey_ensure(&vk) >= 0) {
                vkc_txn_t t;
                vkc_txn_begin(&t, &vk);
                for (int i = 0; i < nk; i++)
                    vkc_txn_queue(&t, 2, "GET", keys[i]);
                fetched = resp_txn_commit_compact(&t, replies, nk);
            }
            pthread_mutex_unlock(&g_vk_mutex);
        }
        if (!replies || !fetched)
            rc = -1;
        for (int i = 0; i < nk; i++) {
            char *name = keys[i] + pl; /* strip "ns:zname:TYPE:" */
            char *val = replies ? replies[i].str : NULL;
            if (rc == 0 && val && val[0]) {
                char *inst = ti == nt ? strchr(name, ':') : NULL;
                uint8_t rd[300];
                int rl;
                if (ti < nt) {
                    stored_each(ns, type, name, val, fn, arg);
                } else if (inst) {
                    *inst = 0;
                    if ((rl = name_to_wire(inst + 1, rd, sizeof(rd))) > 0)
                        fn(arg, name, type, DDNS_ZONE_TTL, rd, (uint16_t) rl);
                }
            }
            free(val);
            free(keys[i]);
        }
        free(replies);
        free(keys);
    }
    if (rc < 0)
        dns_log(LOG_WARNING, "[Zone] %s: cannot read all of it from Valkey\n", zname);
    return rc;
}

typedef struct {
    zmd_rr_t *arr;
    int n, cap, failed;
} zmd_ctx_t;
static void zmd_cb(void *arg, const char *name, uint16_t type, uint32_t ttl, const uint8_t *rd,
                   uint16_t rdlen) {
    zmd_ctx_t *c = arg;
    if (type != DNS_TYPE_ZONEMD && /* not part of its own digest (RFC 8976 §3.3.2) */
        zmd_add(&c->arr, &c->n, &c->cap, name, type, ttl, rd, rdlen) < 0)
        c->failed = 1;
}

/* Compute the SIMPLE/SHA-384 digest of zone `z` at `serial`. Returns the digest
 * length (48) on success, -1 on error. Caller sets t_zone = z. */
static int zonemd_compute(zone_entry_t *z, uint32_t serial, uint8_t *out_digest) {
    const char *zname = z ? z->name : g_zone_name;
    zmd_rr_t *arr = NULL;
    int n = 0, cap = 0;
    int rc = 0;
    /* Apex SOA — TTL matches the AXFR (soa_minimum). */
    uint8_t soa_rd[512];
    int soa_len = build_soa_rdata_serial(soa_rd, sizeof(soa_rd), serial);
    uint32_t soa_ttl = z ? z->soa_minimum : g_soa_minimum;
    if (soa_len > 0)
        zmd_add(&arr, &n, &cap, zname, DNS_TYPE_SOA, soa_ttl, soa_rd, soa_len);
    /* static_zone[] records belonging to this zone (same filter as AXFR). */
    size_t znl = strlen(zname);
    for (int i = 0; i < static_zone_sz; i++) {
        dns_rec_t *r = &static_zone[i];
        size_t rnl = strlen(r->name);
        int in_zone = (rnl == znl && strcasecmp(r->name, zname) == 0) ||
                      (rnl > znl + 1 && r->name[rnl - znl - 1] == '.' &&
                       strcasecmp(r->name + rnl - znl, zname) == 0);
        if (!in_zone)
            continue;
        uint8_t rd[256];
        uint16_t rdlen = 0;
        switch (r->type) {
            case DNS_TYPE_A:
                memcpy(rd, r->rdata_a, 4);
                rdlen = 4;
                break;
            case DNS_TYPE_AAAA: {
                struct in6_addr a6;
                if (inet_pton(AF_INET6, r->rdata_str, &a6) != 1)
                    continue;
                memcpy(rd, &a6, 16);
                rdlen = 16;
                break;
            }
            case DNS_TYPE_CNAME:
            case DNS_TYPE_NS: {
                int nn = name_to_wire(r->rdata_str, rd, sizeof(rd));
                if (nn < 0)
                    continue;
                rdlen = (uint16_t) nn;
                break;
            }
            case DNS_TYPE_MX: {
                rd[0] = r->rdata_pref >> 8;
                rd[1] = r->rdata_pref & 0xFF;
                int nn = name_to_wire(r->rdata_str, rd + 2, sizeof(rd) - 2);
                if (nn < 0)
                    continue;
                rdlen = (uint16_t) (2 + nn);
                break;
            }
            case DNS_TYPE_TXT: {
                int tl = txt_encode(r->rdata_str, rd, (int) sizeof(rd));
                if (tl < 0)
                    continue;
                rdlen = (uint16_t) tl;
                break;
            }
            default:
                continue;
        }
        zmd_add(&arr, &n, &cap, r->name, r->type, r->ttl, rd, rdlen);
    }
    zmd_ctx_t zc = {arr, n, cap, 0};
    int all = zone_each_rr(zname, zmd_cb, &zc);
    arr = zc.arr;
    n = zc.n;
    cap = zc.cap;
    if (all < 0 || zc.failed) { /* a digest of a part would be wrong */
        rc = -1;
        goto cleanup;
    }
    /* ZSK DNSKEY RRset (ECDSA + Ed25519), TTL 3600 — matches the AXFR. */
    if (z) {
        uint8_t dkrd[68];
        if (t_keys->zsk && dnskey_rdata_ecdsa(t_keys->zsk, dkrd, sizeof(dkrd)) > 0)
            zmd_add(&arr, &n, &cap, zname, DNS_TYPE_DNSKEY, 3600, dkrd, 68);
        if (t_keys->zsk_ed && dnskey_rdata_ed25519(t_keys->zsk_ed, dkrd, sizeof(dkrd)) > 0)
            zmd_add(&arr, &n, &cap, zname, DNS_TYPE_DNSKEY, 3600, dkrd, 36);
    }
    /* Sort canonically, then hash, suppressing duplicate RRs (RFC 8976 §3.3.1). */
    qsort(arr, (size_t) n, sizeof(zmd_rr_t), zmd_cmp);
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) {
        rc = -1;
        goto cleanup;
    }
    if (EVP_DigestInit_ex(ctx, EVP_sha384(), NULL) != 1) {
        EVP_MD_CTX_free(ctx);
        rc = -1;
        goto cleanup;
    }
    for (int i = 0; i < n; i++) {
        if (i > 0 && arr[i].wirelen == arr[i - 1].wirelen &&
            memcmp(arr[i].wire, arr[i - 1].wire, (size_t) arr[i].wirelen) == 0)
            continue; /* duplicate RR */
        if (EVP_DigestUpdate(ctx, arr[i].wire, (size_t) arr[i].wirelen) != 1) {
            EVP_MD_CTX_free(ctx);
            rc = -1;
            goto cleanup;
        }
    }
    unsigned int dl = 0;
    if (EVP_DigestFinal_ex(ctx, out_digest, &dl) != 1 || dl != ZONEMD_SHA384_LEN)
        rc = -1;
    else
        rc = (int) dl;
    EVP_MD_CTX_free(ctx);
cleanup:
    for (int i = 0; i < n; i++)
        free(arr[i].wire);
    free(arr);
    return rc;
}

/* Recompute + store zone `z`'s apex ZONEMD (opt-in via config:[zone:<z>:]zonemd,
 * default off). Stored as zone:<z>:ZONEMD:<apex> = ttl|hex(TLV). Called from
 * serial_bump after the new serial is committed. */
static void zonemd_update(zone_entry_t *z, uint32_t new_serial) {
    const char *zname = z ? z->name : g_zone_name;
    if (roll_cfg(zname, "zonemd", 0) == 0)
        return; /* not enabled for this zone */
    zone_entry_t *saved = t_zone;
    zone_select(z);
    uint8_t dg[ZONEMD_SHA384_LEN];
    /* no digest over a DNSKEY RRset we cannot read */
    int dlen = t_keys->bad ? -1 : zonemd_compute(z, new_serial, dg);
    zone_select(saved);
    if (dlen != ZONEMD_SHA384_LEN)
        return;
    uint8_t tlv[256];
    int tl = zonemd_build_tlv(new_serial, ZONEMD_SCHEME_SIMPLE, ZONEMD_HASH_SHA384, dg,
                              ZONEMD_SHA384_LEN, tlv, sizeof(tlv));
    if (tl < 0)
        return;
    char hex[2 * 256 + 1];
    hex_enc(tlv, tl, hex);
    uint32_t ttl = z ? z->soa_minimum : g_soa_minimum;
    char key[768], val[700];
    snprintf(key, sizeof(key), "zone:%s:ZONEMD:%s", zname, zname);
    snprintf(val, sizeof(val), "%u|%s", ttl, hex);
    vk_set(key, val, 0);
}

/* Recompute the apex ZONEMD at boot/reload only when it is missing or its
 * embedded serial no longer matches the zone's current serial. A zone whose
 * content never changes (so serial_bump never fires) still publishes an
 * up-to-date digest; an unchanged zone is left untouched so a config reload of
 * a large zone does not rehash on every keyspace notification. */
static void zonemd_seed_if_stale(zone_entry_t *z) {
    const char *zname = z ? z->name : g_zone_name;
    if ((z && z->is_view) || roll_cfg(zname, "zonemd", 0) == 0)
        return; /* not enabled for this zone */
    uint32_t cur = zone_serial_now(z);
    char key[768], val[700];
    snprintf(key, sizeof(key), "zone:%s:ZONEMD:%s", zname, zname);
    if (vk_get(key, val, sizeof(val)) && val[0]) {
        /* Stored as ttl|hex(TLV); the wire form leads with the 4-byte serial. */
        char *pipe = strchr(val, '|');
        const char *hexp = pipe ? pipe + 1 : val;
        uint8_t tlv[256];
        int tl = hex_dec(hexp, tlv, sizeof(tlv));
        uint8_t wire[128];
        int wl = (tl > 0) ? zonemd_tlv_to_wire(tlv, tl, wire, sizeof(wire)) : -1;
        if (wl >= 4) {
            uint32_t stored = ((uint32_t) wire[0] << 24) | ((uint32_t) wire[1] << 16) |
                              ((uint32_t) wire[2] << 8) | wire[3];
            if (stored == cur)
                return; /* up to date */
        }
    }
    zonemd_update(z, cur);
}

typedef struct {
    int fd;
    SSL *ssl;
    uint16_t qid;
    uint8_t *mac;
    int *maclen;
} axfr_ctx_t;
static void axfr_emit_cb(void *arg, const char *name, uint16_t type, uint32_t ttl,
                         const uint8_t *rd, uint16_t rdlen) {
    axfr_ctx_t *c = arg;
    axfr_emit_one(c->fd, c->ssl, c->qid, name, type, ttl, rd, rdlen, c->mac, c->maclen);
}

/* ==========================================================================
 * Zone transfer CLIENT — a secondary pulls AXFR from the master.
 * hidden-master plan Gap 3. AXFR over plain TCP or TLS (server-cert verified
 * against config:xfr_ca_pem, optional client cert / mTLS). The transferred
 * RRset replaces the local zone:<zone>:* store, but only after a COMPLETE
 * transfer (the closing SOA) — a partial/failed pull leaves the old data
 * intact. TSIG signing + chained-response verification is Gap 4 (next); until
 * then run the transfer over TLS (config:primary_tls=1 + config:xfr_ca_pem) so
 * the channel — and therefore the data — is authenticated.
 * ======================================================================= */
#define XFR_MAX_RECORDS 50000
#define XFR_MAX_DIFFS 8192 /* cap on incremental (IXFR) changes applied in one pull */

/* One received record, or one change of an incremental response: op 'A' = add, 'D' =
 * delete. rd is malloc'd, uncompressed, with names in lower case (canon_rdata). */
typedef struct {
    char op;
    char name[256];
    uint16_t type;
    uint32_t ttl;
    uint16_t rdlen;
    uint8_t *rd;
} xfr_rec_t;

/* Read exactly n bytes from a plain fd or an SSL conn. 0 on success, -1 else. */
static int xfr_read_full(int fd, SSL *ssl, uint8_t *buf, int n) {
    int got = 0;
    while (got < n) {
        int r = ssl ? SSL_read(ssl, buf + got, n - got)
                    : (int) recv(fd, buf + got, (size_t) (n - got), 0);
        if (r <= 0)
            return -1;
        got += r;
    }
    return 0;
}

/* Is a transferred record of this type kept? Every zone:* type that is served is, except
 * ZONEMD: it covers the DNSKEYs, which this server may not have yet, so it computes its
 * own digest too (config:zonemd). */
static int xfr_type_kept(uint16_t type) {
    for (size_t i = 0; i < sizeof(k_served_types) / sizeof(k_served_types[0]); i++)
        if (k_served_types[i].type == type && !strcmp(k_served_types[i].ns, "zone"))
            return type != DNS_TYPE_ZONEMD;
    return 0;
}
/* Is it no loss if it is not kept? This server makes these itself. */
static int xfr_type_own(uint16_t type) {
    return type == DNS_TYPE_SOA || type == DNS_TYPE_RRSIG || type == DNS_TYPE_NSEC ||
           type == DNS_TYPE_NSEC3 || type == DNS_TYPE_NSEC3PARAM || type == DNS_TYPE_DNSKEY ||
           type == DNS_TYPE_CDS || type == DNS_TYPE_CDNSKEY || type == DNS_TYPE_ZONEMD;
}

/* Take `serial` as the one `zone` is served with (see serial_take). */
static void xfr_note_serial(const char *zone, uint32_t serial, uint32_t floor) {
    zone_entry_t *z = NULL;
    pthread_mutex_lock(&g_zones_mutex);
    for (int i = 0; i < g_zone_count; i++)
        if (strcasecmp(g_zones[i].name, zone) == 0)
            z = &g_zones[i];
    pthread_mutex_unlock(&g_zones_mutex); /* a slot is never freed */
    if (z || strcasecmp(zone, g_zone_name) == 0)
        serial_take(z, serial, floor);
}

/* xfr:<zone>:serial records which serial the last transfer left complete in the
 * store. While one is being written it is "loading" if the store had no whole copy
 * before, else "partial". The SOA serial cannot tell: a zone that was never loaded
 * has one too, from its configuration. */
static int xfr_mark(const char *zone, const char *val) {
    char key[300];
    snprintf(key, sizeof(key), "xfr:%.255s:serial", zone);
    return vk_set(key, val, 0);
}

/* 1 if the store holds exactly what the master had at `serial`. A plain "<serial>" is from
 * a dnsd that dropped records (CSA-PROTO-007): loaded, but all of it is needed again. */
static int xfr_holds(const char *zone, uint32_t serial) {
    char key[300], v[32] = "", want[16];
    snprintf(key, sizeof(key), "xfr:%.255s:serial", zone);
    snprintf(want, sizeof(want), "v2:%u", serial);
    return vk_get3(key, v, sizeof(v)) == 1 && strcmp(v, want) == 0;
}

/* Does the store hold a whole copy of `zone`? 1/0, -1 if Valkey cannot tell. A
 * dnsd from before the marker left none, or "partial": then any record that a
 * transfer can have put there counts. dnsd adds others (TLSA, ZONEMD) itself. */
static int xfr_store_loaded(const char *zone) {
    char key[300], v[32] = "";
    snprintf(key, sizeof(key), "xfr:%.255s:serial", zone);
    int rc = vk_get3(key, v, sizeof(v));
    if (rc < 0)
        return -1;
    if (rc == 1 && (isdigit((unsigned char) v[0]) || strncmp(v, "v2:", 3) == 0))
        return 1;
    if (rc == 1 && strcmp(v, "loading") == 0)
        return 0;
    /* what a dnsd from before the marker kept; TLSA can be one of its own */
    static const char *const types[] = {"A", "AAAA", "NS", "CNAME", "DNAME", "MX", "TXT", "SRV"};
    char pat[300], **keys = NULL;
    int found = 0;
    int pl = snprintf(pat, sizeof(pat), "zone:%.255s:*", zone) - 1;
    int n = vk_list_keys_strict(pat, &keys);
    for (int i = 0; i < n; i++) {
        const char *type = keys[i] + pl;
        size_t tl = strcspn(type, ":");
        for (size_t t = 0; !found && t < sizeof(types) / sizeof(types[0]); t++)
            found = strlen(types[t]) == tl && strncmp(type, types[t], tl) == 0;
        free(keys[i]);
    }
    free(keys);
    return n < 0 ? -1 : found;
}

static void xfr_set_loaded(const char *zone) {
    pthread_mutex_lock(&g_zones_mutex);
    for (int i = 0; i < g_zone_count; i++)
        if (strcasecmp(g_zones[i].name, zone) == 0)
            atomic_store(&g_zones[i].xfr_loaded, 1);
    pthread_mutex_unlock(&g_zones_mutex);
}

static int xfr_is_loaded(const char *zone) {
    int l = 0;
    pthread_mutex_lock(&g_zones_mutex);
    for (int i = 0; i < g_zone_count; i++)
        if (strcasecmp(g_zones[i].name, zone) == 0)
            l = atomic_load(&g_zones[i].xfr_loaded);
    pthread_mutex_unlock(&g_zones_mutex);
    return l;
}

/* The transfer is stored: adopt the master's serial (never one of our own). */
static int xfr_commit(const char *zone, uint32_t serial) {
    char key[600], buf[16], mark[20];
    zone_serial_key(zone, key, sizeof(key));
    snprintf(buf, sizeof(buf), "%u", serial);
    snprintf(mark, sizeof(mark), "v2:%u", serial);
    if (!vk_set(key, buf, 0) || !xfr_mark(zone, mark))
        return 0;
    xfr_note_serial(zone, serial, serial);
    xfr_set_loaded(zone);
    return 1;
}

static int xfr_key_cmp(const void *a, const void *b) {
    return strcmp(*(char *const *) a, *(char *const *) b);
}

/* Records of the primary that this secondary does not have, per type. */
typedef struct {
    uint16_t type;
    int n;
} xfr_skip_t;
static void xfr_skip(xfr_skip_t *sk, uint16_t type, int n) {
    for (int i = 0; i < XFR_SKIP_TYPES; i++) {
        if (sk[i].type && sk[i].type != type)
            continue;
        sk[i].type = type;
        sk[i].n = sk[i].n + n > 0 ? sk[i].n + n : 0;
        return;
    }
}

static int xfr_rec_cmp(const void *a, const void *b) {
    const xfr_rec_t *x = a, *y = b;
    int c = strcasecmp(x->name, y->name);
    if (c)
        return c;
    if (x->type != y->type)
        return x->type < y->type ? -1 : 1;
    return 0;
}

/* Replace zone:<zone>:* with the transferred records, then adopt the master's serial.
 * Called only on a complete transfer. The new records are written before the ones that
 * are gone are deleted: queries are answered meanwhile, and a name in both copies must
 * not seem absent. Returns 0 if Valkey failed: the next pull is then a full one. */
static int xfr_apply(const char *zone, xfr_rec_t *recs, int n, uint32_t serial, xfr_skip_t *sk) {
    char pat[768];
    snprintf(pat, sizeof(pat), "zone:%.255s:*", zone);
    char **old = NULL;
    int no = vk_list_keys_strict(pat, &old);
    char **new = calloc((size_t) (n > 0 ? n : 1), sizeof(*new));
    int nn = 0;
    int ok = no >= 0 && new && xfr_mark(zone, xfr_is_loaded(zone) ? "partial" : "loading");
    if (n > 1)
        qsort(recs, (size_t) n, sizeof(*recs), xfr_rec_cmp);
    for (int i = 0, end; ok && i < n; i = end) {
        stored_set_t t = {.ttl = recs[i].ttl};
        for (end = i; end < n && xfr_rec_cmp(&recs[i], &recs[end]) == 0; end++) {
            if (recs[end].ttl < t.ttl)
                t.ttl = recs[end].ttl;
            stored_set_add(&t, recs[end].rd, recs[end].rdlen);
        }
        char key[900];
        snprintf(key, sizeof(key), "zone:%.255s:%.16s:%.255s", zone, type2str(recs[i].type),
                 recs[i].name);
        char *val = t.failed ? NULL : stored_set_value(recs[i].type, &t);
        if (t.failed) {
            ok = 0;
        } else if (!val) {
            xfr_skip(sk, recs[i].type, t.n);
        } else {
            new[nn] = strdup(key);
            ok = new[nn] && vk_set(key, val, 0);
            if (new[nn])
                nn++;
        }
        free(val);
        stored_set_free(&t);
    }
    if (ok) {
        qsort(new, (size_t) nn, sizeof(*new), xfr_key_cmp);
        for (int i = 0; i < no; i++)
            if (!bsearch(&old[i], new, (size_t) nn, sizeof(*new), xfr_key_cmp))
                vk_del(old[i]);
    }
    for (int i = 0; i < no; i++)
        free(old[i]);
    free(old);
    for (int i = 0; new && i < nn; i++)
        free(new[i]);
    free(new);
    return ok && xfr_commit(zone, serial);
}

/* Read the local SOA serial for `zone` (0 if unknown / first ever pull). */
static uint32_t xfr_get_serial(const char *zone) {
    uint32_t s = 0;
    pthread_mutex_lock(&g_zones_mutex);
    for (int i = 0; i < g_zone_count; i++)
        if (strcasecmp(g_zones[i].name, zone) == 0) {
            s = zone_serial_now(&g_zones[i]);
            break;
        }
    pthread_mutex_unlock(&g_zones_mutex);
    return s;
}

/* Apply one incremental (IXFR) change: read the RRset, add or remove the record, write
 * it back (or delete the key with the last one). 0 if Valkey failed. */
static int xfr_apply_one_diff(const char *zone, const xfr_rec_t *d, xfr_skip_t *sk) {
    char key[900], cur[ZVAL_MAX] = "";
    snprintf(key, sizeof(key), "zone:%.255s:%.16s:%.255s", zone, type2str(d->type), d->name);
    if (vk_get3(key, cur, sizeof(cur)) < 0)
        return 0;
    stored_set_t t = {.ttl = d->ttl};
    if (cur[0])
        stored_each("zone", d->type, d->name, cur, stored_set_cb, &t);
    if (d->op == 'A') {
        t.ttl = d->ttl;
        stored_set_add(&t, d->rd, d->rdlen);
    } else {
        stored_set_del(&t, d->rd, d->rdlen);
    }
    int ok = !t.failed;
    char *val = ok && t.n ? stored_set_value(d->type, &t) : NULL;
    if (val) {
        ok = vk_set(key, val, 0);
    } else if (ok) {
        if (t.n)
            xfr_skip(sk, d->type, t.n);
        if (cur[0])
            vk_del(key);
    }
    free(val);
    stored_set_free(&t);
    return ok;
}

/* Apply an ordered list of incremental changes, then adopt the master serial.
 * Returns 0 if Valkey failed: the next pull is then a full one. */
static int xfr_apply_diffs(const char *zone, const xfr_rec_t *d, int n, uint32_t serial,
                           xfr_skip_t *sk) {
    int ok = xfr_mark(zone, "partial");
    for (int i = 0; ok && i < n; i++)
        ok = xfr_apply_one_diff(zone, &d[i], sk);
    return ok && xfr_commit(zone, serial);
}

static void xfr_skip_load(const char *zone, xfr_skip_t *sk) {
    pthread_mutex_lock(&g_zones_mutex);
    for (int i = 0; i < g_zone_count; i++)
        for (int k = 0; k < XFR_SKIP_TYPES && strcasecmp(g_zones[i].name, zone) == 0; k++) {
            sk[k].type = g_zones[i].xfr_skip_type[k];
            sk[k].n = g_zones[i].xfr_skip_n[k];
        }
    pthread_mutex_unlock(&g_zones_mutex);
}

/* Keep the counts for /metrics, and say in the log what is new in them. */
static void xfr_skip_report(const char *zone, const xfr_skip_t *sk) {
    pthread_mutex_lock(&g_zones_mutex);
    for (int i = 0; i < g_zone_count; i++) {
        if (strcasecmp(g_zones[i].name, zone) != 0)
            continue;
        for (int k = 0; k < XFR_SKIP_TYPES; k++) {
            if (sk[k].n > 0 &&
                (g_zones[i].xfr_skip_n[k] != sk[k].n || g_zones[i].xfr_skip_type[k] != sk[k].type))
                dns_log(LOG_WARNING,
                        "[XFR] %s: %d %s record(s) of the primary cannot be stored here: this "
                        "server denies them\n",
                        zone, sk[k].n, type2str(sk[k].type));
            g_zones[i].xfr_skip_type[k] = sk[k].type;
            g_zones[i].xfr_skip_n[k] = sk[k].n;
        }
    }
    pthread_mutex_unlock(&g_zones_mutex);
}

/* Build a TLS client context for the transfer (server-cert verify against
 * xfr_ca_pem; present a client cert if configured). NULL on error. */
static SSL_CTX *xfr_client_ctx(void) {
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx)
        return NULL;
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    if (g_xfr_ca_pem[0]) {
        X509_STORE *store = SSL_CTX_get_cert_store(ctx);
        BIO *b = BIO_new_mem_buf(g_xfr_ca_pem, -1);
        X509 *cax;
        while ((cax = PEM_read_bio_X509(b, NULL, NULL, NULL)) != NULL) {
            X509_STORE_add_cert(store, cax);
            X509_free(cax);
        }
        BIO_free(b);
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    }
    if (g_xfr_client_cert_pem[0] && g_xfr_client_key_pem[0]) {
        BIO *cb = BIO_new_mem_buf(g_xfr_client_cert_pem, -1);
        X509 *cc = PEM_read_bio_X509(cb, NULL, NULL, NULL);
        if (cc) {
            SSL_CTX_use_certificate(ctx, cc);
            X509_free(cc);
        }
        BIO_free(cb);
        BIO *kb = BIO_new_mem_buf(g_xfr_client_key_pem, -1);
        EVP_PKEY *pk = PEM_read_bio_PrivateKey(kb, NULL, NULL, NULL);
        if (pk) {
            SSL_CTX_use_PrivateKey(ctx, pk);
            EVP_PKEY_free(pk);
        }
        BIO_free(kb);
    }
    return ctx;
}

/* Sign an outgoing AXFR query with TSIG (RFC 8945): MAC = HMAC(query || vars).
 * Returns the new length and stores the request MAC (which seeds the response
 * chain). No-op (returns off) if TSIG is not configured. */
static int xfr_tsig_sign_query(uint8_t *buf, int off, int blen, uint16_t qid, uint8_t *reqmac,
                               int *reqmac_len) {
    *reqmac_len = 0;
    if (g_tsig_secret_len <= 0)
        return off;
    uint64_t now = (uint64_t) time(NULL);
    uint8_t vars[512];
    int vl = tsig_vars_build(vars, now, TSIG_FUDGE, 0, NULL, 0);
    if (vl > 0)
        *reqmac_len = tsig_mac(NULL, 0, buf, off, vars, vl, reqmac);
    if (*reqmac_len == 0)
        return off;
    return tsig_rr_write(buf, off, blen, qid, 0, now, reqmac, *reqmac_len, NULL, 0);
}

/* The TSIG chain of one incoming transfer. */
typedef struct {
    uint8_t mac[64]; /* the last MAC seen; at first the one of our request */
    int mac_len;
    int started;      /* the first message has been verified */
    EVP_MAC_CTX *ctx; /* fed mac and every message since; NULL right after a signed one */
} xfr_tsig_t;

/* Take one message of an incoming transfer (RFC 8945 §5.3.1). The first must
 * be signed. A master may leave up to 99 in a row unsigned after that; the next
 * signature covers them all, so they are fed to the running HMAC. Only the
 * first signature covers all the TSIG variables, the others just the timers.
 * Returns 1 (and sets *was_signed), or 0 to reject the transfer. */
static int xfr_tsig_verify_msg(xfr_tsig_t *x, const uint8_t *msg, int mlen, int *was_signed) {
    tsig_rr_t t;
    memset(&t, 0, sizeof(t));
    const uint8_t *trr = tsig_find(msg, mlen, &t);
    *was_signed = trr != NULL;
    if (!trr && !x->started)
        return 0;
    if (trr && (t.error != 0 || !tsig_name_eq(t.key_name, g_tsig_key_name) ||
                strcmp(t.alg_name, TSIG_ALG_NAME) != 0)) {
        if (t.error != 0)
            dns_log(LOG_WARNING, "[XFR] the master reports TSIG error %u\n", t.error);
        return 0;
    }
    if (!x->ctx)
        x->ctx = tsig_hmac_new(x->mac, x->mac_len);
    if (!x->ctx)
        return 0;
    if (!trr)
        return EVP_MAC_update(x->ctx, msg, (size_t) mlen) == 1;
    /* The MAC covers the message as it was before the TSIG RR was added. */
    dns_hdr_t h;
    memcpy(&h, msg, sizeof(h));
    h.arcount = htons((uint16_t) (ntohs(h.arcount) - 1));
    uint64_t signed_at = ((uint64_t) t.time_high << 32) | t.time_low;
    uint8_t vars[512];
    int vl = x->started ? tsig_put_timers(vars, signed_at, t.fudge)
                        : tsig_vars_build(vars, signed_at, t.fudge, 0, NULL, 0);
    uint8_t mac[64];
    size_t ml = 0;
    int ok = vl > 0 && EVP_MAC_update(x->ctx, (const uint8_t *) &h, sizeof(h)) == 1 &&
             EVP_MAC_update(x->ctx, msg + sizeof(h), (size_t) (trr - msg) - sizeof(h)) == 1 &&
             EVP_MAC_update(x->ctx, vars, (size_t) vl) == 1 &&
             EVP_MAC_final(x->ctx, mac, &ml, sizeof(mac)) == 1 && ml == (size_t) t.mac_len &&
             CRYPTO_memcmp(mac, t.mac, ml) == 0;
    EVP_MAC_CTX_free(x->ctx);
    x->ctx = NULL;
    if (!ok)
        return 0;
    /* CSA-AUTH-002: after (never before) the MAC check, the signed time
     * must be within the fudge window — capped at TSIG_FUDGE so the master
     * cannot widen it — or a captured transfer could be replayed forever. */
    uint64_t fudge = t.fudge < TSIG_FUDGE ? t.fudge : TSIG_FUDGE;
    uint64_t now = (uint64_t) time(NULL);
    uint64_t skew = now > signed_at ? now - signed_at : signed_at - now;
    if (skew > fudge) {
        dns_log(LOG_WARNING, "[XFR] TSIG BADTIME on transfer message (skew %llus)\n",
                (unsigned long long) skew);
        return 0;
    }
    memcpy(x->mac, mac, ml);
    x->mac_len = (int) ml;
    x->started = 1;
    return 1;
}

/* Pull `zone` from the configured master via AXFR and replace the local store.
 * Returns 0 on success, -1 on any failure (store left untouched on failure). */
static int xfr_pull(const char *zone) {
    if (!g_primary_host[0])
        return -1;
    const char *base = dns_view_base(zone);
    if (base && g_tsig_secret_len <= 0) {
        dns_log(LOG_ERR, "[XFR] %s: a view is only transferred with a TSIG key\n", zone);
        return -1;
    }
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_socktype = SOCK_STREAM;
    char portstr[16];
    snprintf(portstr, sizeof(portstr), "%d", g_primary_port);
    if (getaddrinfo(g_primary_host, portstr, &hints, &res) != 0 || !res)
        return -1;
    int fd = socket(res->ai_family, SOCK_STREAM, 0);
    if (fd < 0) {
        freeaddrinfo(res);
        return -1;
    }
    struct timeval tv = {.tv_sec = 10, .tv_usec = 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    if (connect(fd, res->ai_addr, res->ai_addrlen) != 0) {
        close(fd);
        freeaddrinfo(res);
        return -1;
    }
    freeaddrinfo(res);
    SSL_CTX *cctx = NULL;
    SSL *ssl = NULL;
    if (g_primary_tls) {
        cctx = xfr_client_ctx();
        if (!cctx) {
            close(fd);
            return -1;
        }
        ssl = SSL_new(cctx);
        SSL_set_fd(ssl, fd);
        SSL_set_tlsext_host_name(ssl, g_primary_host);
        /* When a CA is pinned (so SSL_VERIFY_PEER is on) also bind the hostname,
         * so a pinned-CA transfer authenticates the primary's identity, not just
         * its chain. No-CA transfers stay integrity-protected by TSIG. */
        if (g_xfr_ca_pem[0])
            tls_verify_peer_name(ssl, g_primary_host);
        static const uint8_t alpn[] = {3, 'd', 'o', 't'};
        SSL_set_alpn_protos(ssl, alpn, sizeof(alpn));
        if (SSL_connect(ssl) <= 0 || (g_xfr_ca_pem[0] && SSL_get_verify_result(ssl) != X509_V_OK)) {
            dns_log(LOG_WARNING, "[XFR] %s: TLS handshake/verify to %s failed\n", zone,
                    g_primary_host);
            SSL_free(ssl);
            SSL_CTX_free(cctx);
            close(fd);
            return -1;
        }
    }
    /* Build + send the transfer query (id 0x5858 "XX"). Request IXFR (RFC 1995)
     * when a transfer has already loaded the zone — carrying its serial as an
     * SOA in the authority section — so the master can answer with just the
     * diff; the master may still reply with a full AXFR-style transfer, which we
     * detect below and apply as a full replace. Otherwise ask for AXFR: a diff
     * would leave a zone that was never loaded incomplete. */
    uint32_t local_serial = xfr_get_serial(zone);
    int want_ixfr = local_serial > 0 && xfr_holds(zone, local_serial);
    uint8_t q[600];
    memset(q, 0, 12);
    dns_hdr_t *qh = (dns_hdr_t *) q;
    uint16_t qid = 0x5858;
    qh->id = htons(qid);
    qh->flags = 0; /* opcode QUERY, no RD (a transfer is not a recursive query) */
    qh->qdcount = htons(1);
    int qo = name_to_wire(zone, q + 12, sizeof(q) - 12);
    if (qo < 0) {
        if (ssl) {
            SSL_free(ssl);
            SSL_CTX_free(cctx);
        }
        close(fd);
        return -1;
    }
    qo += 12;
    put16(q, qo, want_ixfr ? DNS_TYPE_IXFR : DNS_TYPE_AXFR);
    qo += 2;
    put16(q, qo, DNS_CLASS_IN);
    qo += 2;
    if (want_ixfr) {
        /* Authority section: SOA carrying our current serial (RFC 1995 §3). */
        int an = name_to_wire(zone, q + qo, (int) sizeof(q) - qo);
        if (an > 0) {
            qo += an;
            put16(q, qo, DNS_TYPE_SOA);
            qo += 2;
            put16(q, qo, DNS_CLASS_IN);
            qo += 2;
            put32(q, qo, 0); /* TTL */
            qo += 4;
            int rdlen_off = qo;
            qo += 2; /* rdlen placeholder */
            int rdstart = qo;
            int nn = name_to_wire(zone, q + qo, (int) sizeof(q) - qo); /* mname */
            qo += (nn > 0) ? nn : 0;
            nn = name_to_wire(zone, q + qo, (int) sizeof(q) - qo); /* rname */
            qo += (nn > 0) ? nn : 0;
            put32(q, qo, local_serial);
            qo += 4;
            put32(q, qo, 3600);
            qo += 4;
            put32(q, qo, 900);
            qo += 4;
            put32(q, qo, 604800);
            qo += 4;
            put32(q, qo, 300);
            qo += 4;
            put16(q, rdlen_off, (uint16_t) (qo - rdstart));
            qh->nscount = htons(1);
        }
    }
    /* TSIG-sign the request (RFC 8945, Gap 4) if a key is configured; the
     * request MAC seeds the response-chain verification below. */
    xfr_tsig_t chain;
    memset(&chain, 0, sizeof(chain));
    qo = xfr_tsig_sign_query(q, qo, sizeof(q), qid, chain.mac, &chain.mac_len);
    uint8_t lb[2] = {(uint8_t) (qo >> 8), (uint8_t) (qo & 0xFF)};
    int sok = ssl ? (SSL_write(ssl, lb, 2) == 2 && SSL_write(ssl, q, qo) == qo)
                  : (send(fd, lb, 2, 0) == 2 && send(fd, q, qo, 0) == qo);
    if (!sok) {
        if (ssl) {
            SSL_free(ssl);
            SSL_CTX_free(cctx);
        }
        close(fd);
        return -1;
    }
    /* Read the transfer stream. Both AXFR and IXFR responses open and close with
     * SOA(current); the structure is told apart by what follows the opening SOA:
     *   - a data RR  → AXFR-style full transfer (collect records, full replace);
     *   - an SOA RR  → incremental, a series of difference sequences
     *                  [ SOA(old), deletions, SOA(new), additions ].
     * SOA framing parity drives the section: counting SOAs after the opening,
     * an even count begins a deletion section (or is the closing SOA when its
     * serial equals the target), an odd count begins an addition section. */
    xfr_rec_t *recs = malloc(sizeof(xfr_rec_t) * XFR_MAX_RECORDS);
    xfr_skip_t skipped[XFR_SKIP_TYPES] = {0};
    int nrec = 0, ok = 0, overflow = 0, up_to_date = 0, outside = 0;
    int soa_count = 0;   /* total SOAs seen */
    int mode = 0;        /* 0 unknown, 1 AXFR-style full, 2 incremental */
    int in_add = 0;      /* current incremental section: 1 = additions, 0 = deletions */
    int done = 0;        /* saw the closing SOA(target) */
    uint32_t target = 0; /* serial we will converge to (first/opening SOA) */
    /* TSIG chain state (Gap 4): require verification when a key is configured. */
    int tsig = (g_tsig_secret_len > 0), tsig_fail = 0, last_signed = 0, unsigned_run = 0;
    uint8_t *msg = malloc(65536);
    if (recs && msg) {
        while (!done) {
            uint8_t mlb[2];
            if (xfr_read_full(fd, ssl, mlb, 2) != 0)
                break;
            int mlen = (mlb[0] << 8) | mlb[1];
            if (mlen < 12 || mlen > 65535 || xfr_read_full(fd, ssl, msg, mlen) != 0)
                break;
            if (tsig) {
                int was_signed = 0;
                if (!xfr_tsig_verify_msg(&chain, msg, mlen, &was_signed)) {
                    dns_log(LOG_WARNING, "[XFR] %s: TSIG verification FAILED — rejecting\n", zone);
                    tsig_fail = 1;
                    break;
                }
                last_signed = was_signed;
                unsigned_run = was_signed ? 0 : unsigned_run + 1;
                if (unsigned_run > 99) { /* RFC 8945 §5.3.1 */
                    dns_log(LOG_WARNING, "[XFR] %s: >99 unsigned messages — rejecting\n", zone);
                    tsig_fail = 1;
                    break;
                }
            }
            int qd = (int) ntohs(((dns_hdr_t *) msg)->qdcount);
            int an = (int) ntohs(((dns_hdr_t *) msg)->ancount);
            int off = 12;
            for (int i = 0; i < qd; i++) { /* skip question section */
                char tmpn[256];
                int a = name_from_wire(msg, mlen, off, tmpn, sizeof(tmpn));
                if (a < 0 || a + 4 > mlen)
                    goto stream_done;
                off = a + 4;
            }
            for (int i = 0; i < an && !done; i++) {
                char rname[256];
                int a = name_from_wire(msg, mlen, off, rname, sizeof(rname));
                if (a < 0 || a + 10 > mlen)
                    goto stream_done;
                uint16_t rtype = get16(msg, a);
                uint32_t rttl = get32(msg, a + 4);
                uint16_t rdlen = get16(msg, a + 8);
                int rdoff = a + 10;
                if (rdoff + rdlen > mlen)
                    goto stream_done;
                off = rdoff + rdlen;
                if (rtype == DNS_TYPE_SOA) {
                    uint32_t s = 0;
                    char nm[256];
                    int p = name_from_wire(msg, mlen, rdoff, nm, sizeof(nm));
                    if (p > 0)
                        p = name_from_wire(msg, mlen, p, nm, sizeof(nm));
                    if (p > 0 && p + 4 <= mlen)
                        s = get32(msg, p);
                    soa_count++;
                    if (soa_count == 1) { /* opening SOA → the target serial */
                        target = s;
                        continue;
                    }
                    /* An even-count SOA whose serial is the target is the closer. */
                    if ((soa_count % 2 == 0) && s == target) {
                        done = 1;
                        break;
                    }
                    if (mode == 0)
                        mode = 2;                  /* a 2nd SOA before any data RR → incremental */
                    in_add = (soa_count % 2 == 1); /* odd: additions, even: deletions */
                    continue;
                }
                /* Data RR. */
                if (soa_count == 1 && mode == 0)
                    mode = 1;               /* data right after the opening SOA → full AXFR */
                if (mode == 2 && nrec == 0) /* changes to what we have now */
                    xfr_skip_load(zone, skipped);
                int sign = mode == 2 && !in_add ? -1 : 1;
                if (!xfr_type_kept(rtype)) {
                    if (!xfr_type_own(rtype))
                        xfr_skip(skipped, rtype, sign);
                    continue;
                }
                /* a view's records have the names of its zone, not of the transfer */
                if (!name_in_zone(rname, base ? base : zone)) {
                    outside++;
                    continue;
                }
                if (nrec >= (mode == 2 ? XFR_MAX_DIFFS : XFR_MAX_RECORDS)) {
                    overflow = 1;
                    goto stream_done;
                }
                uint8_t rd[RDATA_MAX];
                int rl = canon_rdata(msg, mlen, rdoff, rdlen, rtype, rd, sizeof(rd));
                if (rl < 0 && rdlen <= RDATA_MAX)
                    goto stream_done; /* malformed */
                xfr_rec_t *x = &recs[nrec];
                if (rl < 0) {
                    xfr_skip(skipped, rtype, sign);
                    continue;
                }
                x->rd = malloc(rl > 0 ? (size_t) rl : 1);
                if (!x->rd)
                    goto stream_done;
                memcpy(x->rd, rd, (size_t) rl);
                x->rdlen = (uint16_t) rl;
                x->op = sign > 0 ? 'A' : 'D';
                safe_strcpy(x->name, rname, sizeof(x->name));
                x->type = rtype;
                x->ttl = rttl;
                nrec++;
            }
        }
    stream_done:;
        /* When TSIG is configured the transfer must verify and the final message
         * must be signed (RFC 8945 §5.3.1); otherwise reject (no apply). */
        int tsig_ok = (!tsig || (!tsig_fail && last_signed));
        /* A single opening SOA whose serial matches ours (no closing SOA needed)
         * is the "already up to date" reply — success, nothing to apply. */
        up_to_date = want_ixfr && !done && soa_count == 1 && target == local_serial && tsig_ok;
        if (up_to_date)
            done = 1;
        ok = up_to_date || (done && !overflow && tsig_ok);
    }
    EVP_MAC_CTX_free(chain.ctx);
    if (ssl) {
        SSL_shutdown(ssl);
        SSL_free(ssl);
        SSL_CTX_free(cctx);
    }
    close(fd);
    if (outside)
        dns_log(LOG_WARNING, "[XFR] %s: ignored %d record(s) with a name outside the zone\n", zone,
                outside);
    if (!ok) {
        dns_log(LOG_WARNING,
                "[XFR] %s: transfer from %s:%d failed (incomplete) — store unchanged\n", zone,
                g_primary_host, g_primary_port);
    } else if (up_to_date) {
        dns_log(LOG_NOTICE, "[XFR] %s: already current at serial %u (%s:%d)\n", zone, target,
                g_primary_host, g_primary_port);
    } else {
        int inc = mode == 2;
        ok = inc ? xfr_apply_diffs(zone, recs, nrec, target, skipped)
                 : xfr_apply(zone, recs, nrec, target, skipped);
        if (ok)
            xfr_skip_report(zone, skipped);
        if (ok)
            dns_log(LOG_NOTICE, "[XFR] %s: %s from %s:%d complete — %d %s, serial %u\n", zone,
                    inc ? "IXFR" : "AXFR", g_primary_host, g_primary_port, nrec,
                    inc ? "changes" : "records", target);
        else
            dns_log(LOG_ERR, "[XFR] %s: cannot store the transfer — will pull all of it again\n",
                    zone);
    }
    for (int i = 0; i < nrec; i++)
        free(recs[i].rd);
    free(recs);
    free(msg);
    return ok ? 0 : -1;
}

/* Wake the refresh thread for an immediate re-check (Gap 5, NOTIFY path).
 * RFC 1996 §4.7: a NOTIFY makes the secondary behave as if the SOA refresh
 * timer had expired, so force every zone due now — otherwise a zone with a
 * normal (long) refresh interval would ignore the NOTIFY until its timer
 * eventually elapsed, defeating the prompt-notification / IXFR re-pull. */
static void xfr_refresh_kick(void) {
    pthread_mutex_lock(&g_zones_mutex);
    for (int i = 0; i < g_zone_count; i++)
        g_zones[i].xfr_next_check = 0;
    pthread_mutex_unlock(&g_zones_mutex);
    pthread_mutex_lock(&g_xfr_mutex);
    g_xfr_wake = 1;
    pthread_cond_signal(&g_xfr_cond);
    pthread_mutex_unlock(&g_xfr_mutex);
}

/* Zone-maintenance loop for a secondary (hidden-master plan Gap 6): pull each
 * zone from the master on its SOA refresh timer (retry timer after a failure),
 * immediately on a NOTIFY (Gap 5). The first pass loads every zone at startup.
 * Records the last successful contact per zone (xfr_last_ok) so the query path
 * can SERVFAIL a zone that has gone past its SOA expire (RFC 1035 §4.3.5). */
/* CSA-DOS-006: the configured primary's addresses, resolved once at config
 * load (and again only when config:primary_host changes) so the NOTIFY path
 * never runs getaddrinfo on a query thread. */
#define PRIMARY_ADDRS_MAX 8
static client_addr_t g_primary_addrs[PRIMARY_ADDRS_MAX];
static int g_primary_naddrs = 0;
static char g_primary_resolved_for[256] = "";
static pthread_mutex_t g_primary_addr_mutex = PTHREAD_MUTEX_INITIALIZER;

static void primary_addrs_refresh(void) {
    char host[256];
    safe_strcpy(host, g_primary_host, sizeof(host));
    if (strcmp(host, g_primary_resolved_for) == 0)
        return;
    client_addr_t addrs[PRIMARY_ADDRS_MAX];
    memset(addrs, 0, sizeof(addrs));
    int n = 0;
    if (host[0]) {
        struct addrinfo hints, *res = NULL;
        memset(&hints, 0, sizeof(hints));
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_DGRAM;
        if (getaddrinfo(host, NULL, &hints, &res) == 0) {
            for (struct addrinfo *p = res; p && n < PRIMARY_ADDRS_MAX; p = p->ai_next)
                client_from_sockaddr(&addrs[n++], p->ai_addr);
            freeaddrinfo(res);
        } else {
            dns_log(LOG_WARNING,
                    "[NOTIFY] cannot resolve config:primary_host %s — NOTIFYs "
                    "will be ignored until it resolves\n",
                    host);
        }
    }
    pthread_mutex_lock(&g_primary_addr_mutex);
    memcpy(g_primary_addrs, addrs, sizeof(addrs[0]) * (size_t) n);
    g_primary_naddrs = n;
    /* an unresolvable host is retried on the next config load */
    safe_strcpy(g_primary_resolved_for, n > 0 || !host[0] ? host : "",
                sizeof(g_primary_resolved_for));
    pthread_mutex_unlock(&g_primary_addr_mutex);
}

static int addr_is_primary(const client_addr_t *c) {
    int hit = 0;
    pthread_mutex_lock(&g_primary_addr_mutex);
    for (int i = 0; i < g_primary_naddrs && !hit; i++) {
        const client_addr_t *pa = &g_primary_addrs[i];
        if (pa->family != c->family)
            continue;
        if (pa->family == AF_INET && pa->u.v4.s_addr == c->u.v4.s_addr)
            hit = 1;
        else if (pa->family == AF_INET6 && memcmp(&pa->u.v6, &c->u.v6, 16) == 0)
            hit = 1;
    }
    pthread_mutex_unlock(&g_primary_addr_mutex);
    return hit;
}

/* A zone was added (zone_table:* or a catalog): have the thread look at it now. */
static void xfr_zone_added(void) {
    pthread_mutex_lock(&g_xfr_mutex);
    g_xfr_wake = 1;
    pthread_cond_signal(&g_xfr_cond);
    pthread_mutex_unlock(&g_xfr_mutex);
}

/* Find out which zones not known to be loaded are, from an earlier run. Starts
 * their expire clock too: a secondary that can never reach its master still
 * expires them after soa_expire. Returns how many Valkey could not tell about. */
static int xfr_check_loaded(void) {
    int unknown = 0;
    for (int i = 0;; i++) {
        char name[256];
        int todo;
        pthread_mutex_lock(&g_zones_mutex);
        if (i >= g_zone_count) {
            pthread_mutex_unlock(&g_zones_mutex);
            return unknown;
        }
        zone_entry_t *z = &g_zones[i];
        safe_strcpy(name, z->name, sizeof(name));
        todo = !(z->is_view && !z->active) && !atomic_load(&z->xfr_loaded);
        if (z->xfr_last_ok == 0)
            __atomic_store_n(&z->xfr_last_ok, time(NULL), __ATOMIC_RELAXED);
        pthread_mutex_unlock(&g_zones_mutex);
        if (!todo)
            continue;
        int rc = xfr_store_loaded(name);
        if (rc > 0)
            atomic_store(&z->xfr_loaded, 1);
        else if (rc < 0)
            unknown++;
    }
}

/* How long a zone without any copy waits before it asks the master again: until
 * then it has no answers, so not the whole soa_retry. */
#define XFR_FIRST_RETRY 60

/* xfr_next_check of a zone while the refresh thread pulls it. A kick sets 0 over it, and
 * the pull that is under way must then not put the refresh timer back. */
#define XFR_PULLING ((time_t) -1)

static void *xfr_refresh_thread(void *arg) {
    (void) arg;
    time_t last_pass = 0;
    for (;;) {
        /* CSA-DOS-006: at most one pass per second. A NOTIFY flood only keeps
         * next_check at 0; the kicks that arrive meanwhile are served by the
         * next pass, so none is lost and the pull rate stays bounded. */
        if (time(NULL) - last_pass < 1)
            sleep(1);
        last_pass = time(NULL);
        if (!store_ok()) {
            sleep(5);
            continue;
        }
        int unknown = xfr_check_loaded();
        /* Snapshot zone names + timers; do the (slow) network pulls unlocked. */
        char names[MAX_ZONES][256];
        uint32_t refresh[MAX_ZONES], retry[MAX_ZONES];
        time_t due[MAX_ZONES];
        int nz = 0;
        time_t now = time(NULL);
        pthread_mutex_lock(&g_zones_mutex);
        for (int i = 0; i < g_zone_count && nz < MAX_ZONES; i++) {
            if (g_zones[i].is_view && !g_zones[i].active)
                continue; /* removed */
            safe_strcpy(names[nz], g_zones[i].name, sizeof(names[0]));
            refresh[nz] = g_zones[i].soa_refresh ? g_zones[i].soa_refresh : 3600;
            retry[nz] = g_zones[i].soa_retry ? g_zones[i].soa_retry : 900;
            due[nz] = g_zones[i].xfr_next_check;
            if (due[nz] == 0 || now >= due[nz])
                g_zones[i].xfr_next_check = XFR_PULLING;
            nz++;
        }
        pthread_mutex_unlock(&g_zones_mutex);
        for (int i = 0; i < nz; i++) {
            if (due[i] != 0 && now < due[i])
                continue; /* not yet due (0 = never checked → pull now) */
            int ok = (xfr_pull(names[i]) == 0);
            if (!ok && !xfr_is_loaded(names[i])) {
                if (retry[i] > XFR_FIRST_RETRY)
                    retry[i] = XFR_FIRST_RETRY;
                dns_log(LOG_WARNING,
                        "[XFR] %s: no copy of this zone yet — answering SERVFAIL, next attempt in "
                        "%us\n",
                        names[i], retry[i]);
            }
            time_t next = time(NULL) + (ok ? (time_t) refresh[i] : (time_t) retry[i]);
            pthread_mutex_lock(&g_zones_mutex);
            for (int j = 0; j < g_zone_count; j++)
                if (strcasecmp(g_zones[j].name, names[i]) == 0) {
                    if (g_zones[j].xfr_next_check == XFR_PULLING)
                        g_zones[j].xfr_next_check = next;
                    if (ok)
                        __atomic_store_n(&g_zones[j].xfr_last_ok, time(NULL), __ATOMIC_RELAXED);
                    break;
                }
            pthread_mutex_unlock(&g_zones_mutex);
        }
        /* Sleep until the soonest next_check (capped), or until a NOTIFY kick. */
        now = time(NULL);
        long sleep_s = unknown ? 5 : 3600;
        pthread_mutex_lock(&g_zones_mutex);
        for (int i = 0; i < g_zone_count; i++) {
            if (g_zones[i].is_view && !g_zones[i].active)
                continue;
            long d = (long) (g_zones[i].xfr_next_check - now);
            if (d < sleep_s) /* 0 = added, or kicked, during this pass */
                sleep_s = d;
        }
        pthread_mutex_unlock(&g_zones_mutex);
        if (sleep_s < 1)
            sleep_s = 1;
        struct timespec ts = {.tv_sec = now + sleep_s, .tv_nsec = 0};
        pthread_mutex_lock(&g_xfr_mutex);
        if (!g_xfr_wake)
            pthread_cond_timedwait(&g_xfr_cond, &g_xfr_mutex, &ts);
        g_xfr_wake = 0;
        pthread_mutex_unlock(&g_xfr_mutex);
    }
    return NULL;
}

static void *axfr_thread(void *arg) {
    axfr_conn_t c;
    memcpy(&c, arg, sizeof(c));
    free(arg);
    char cip[INET6_ADDRSTRLEN];
    client_ntop(&c.addr, cip, sizeof(cip));
    dns_log(LOG_NOTICE, "[%s] Transfer of %s to %s\n", c.ixfr ? "IXFR" : "AXFR", c.zone, cip);

    /* Select the requested zone; all SOA/keys/static records below are scoped
     * to t_zone.  Refuse if we are not authoritative for it. */
    zone_entry_t *view = view_entry(c.zone);
    zone_select(view ? view : zone_for_qname(c.zone));
    const char *allow = (t_zone && t_zone->axfr_allow[0]) ? t_zone->axfr_allow : g_axfr_allow;
    if (view) /* only its own list, and none is nobody; the refusal is that of any other name */
        allow = c.tsig_ok && view->axfr_allow[0] ? view->axfr_allow : NULL;
    /* a zone without its keys would go out unsigned, and one that is not loaded
     * would go out empty: the secondary keeps its copy */
    if (!t_zone || strcasecmp(t_zone->name, c.zone) != 0 || t_keys->bad || g_tsig_secret_invalid ||
        xfr_zone_state(t_zone) != XFR_ZONE_OK || !allow || !axfr_ip_allowed(&c.addr, allow)) {
        dns_log(LOG_ERR, "[AXFR] REFUSED %s for %s\n", cip, c.zone);
        /* Send REFUSED response */
        uint8_t ref[12] = {0};
        dns_hdr_t *rh = (dns_hdr_t *) ref;
        rh->id = 0;
        rh->flags = htons(DNS_QR | DNS_AA | DNS_RCODE_REFUSED);
        tcp_send_msg(c.fd, c.ssl, ref, 12);
        goto done;
    }
    const char *zname = t_zone->name;

    uint8_t soa_rd[512];
    /* ADR-004: the serial this transfer's envelope claims — compared after
     * zone_each_rr() completes so a concurrent UPDATE landing mid-
     * transfer is at least visible in the log, even though each record
     * TYPE's own fetch is already a consistent snapshot (see
     * zone_each_rr's per-type MULTI/EXEC). */
    uint32_t axfr_envelope_serial = zone_serial_now(t_zone);
    int soa_len = build_soa_rdata_serial(soa_rd, sizeof(soa_rd), axfr_envelope_serial);

    /* ── IXFR path (RFC 1995) ──
     * Response framing: SOA(current), then one difference sequence per journaled
     * change [ SOA(from), <deleted RR>, SOA(to), <added RR> ], then SOA(current).
     * The op field selects the deletion vs addition section so a 'D' entry is a
     * real delete and an 'A' a real add (the previous code emitted every change
     * as an addition inside the deletion section). */
    /* RFC 1982 serial arithmetic: a raw `<` mis-decides across the 2^32 wrap
     * (e.g. our serial wrapped to a small value while the client still holds a
     * large older one), needlessly forcing AXFR. serial_lt orders correctly. */
    if (c.ixfr && c.ixfr_serial > 0 && !(t_zone && atomic_load(&t_zone->serial_behind)) &&
        serial_lt(c.ixfr_serial, axfr_envelope_serial)) {
        char *entries[IXFR_JOURNAL_MAX];
        int ne = ixfr_journal_fetch(zname, c.ixfr_serial, axfr_envelope_serial, entries,
                                    IXFR_JOURNAL_MAX);
        for (int ei = 0; ei < ne; ei++) {
            /* Only address changes can be sent as a difference. A PTR or SRP change
             * was left out silently, and the secondary took the new serial. */
            const char *val = entries[ei];
            struct in6_addr tmp;
            for (int b = 0; val && b < 4; b++)
                val = (val = strchr(val, '|')) ? val + 1 : NULL;
            if (val && (inet_pton(AF_INET, val, &tmp) == 1 || inet_pton(AF_INET6, val, &tmp) == 1))
                continue;
            for (int k = 0; k < ne; k++)
                free(entries[k]);
            ne = 0;
        }
        if (ne > 0) {
            uint8_t mb[BUF_SIZE];
            int mo;
            uint8_t ixfr_mac[64] = {0};
            int ixfr_mac_len = 0;
            /* Opening SOA(current) — first (signed) message, echoes the question. */
            compress_reset();
            memset(mb, 0, 12);
            dns_hdr_t *mh = (dns_hdr_t *) mb;
            mh->id = htons(c.query_id);
            mh->flags = htons(DNS_QR | DNS_AA);
            mo = 12;
            int qn = name_to_wire(zname, mb + mo, (int) sizeof(mb) - mo);
            if (qn > 0) {
                mo += qn;
                put16(mb, mo, DNS_TYPE_IXFR);
                mo += 2;
                put16(mb, mo, DNS_CLASS_IN);
                mo += 2;
                mh->qdcount = htons(1);
            }
            mh->ancount = htons(1);
            if (soa_len > 0)
                mo = append_rr(mb, mo, sizeof(mb), zname, DNS_TYPE_SOA, DNS_CLASS_IN,
                               t_zone->soa_minimum, soa_rd, (uint16_t) soa_len);
            mo = tsig_xfr_sign(mb, mo, sizeof(mb), c.query_id, ixfr_mac, &ixfr_mac_len);
            tcp_send_msg(c.fd, c.ssl, mb, mo);
            /* One difference sequence per journal entry. */
            for (int ei = 0; ei < ne; ei++) {
                char *e = entries[ei];
                if (!e)
                    continue;
                uint32_t fs = 0, ts = 0;
                char op = 'A';
                char ename[256] = "";
                char eval[256] = "";
                sscanf(e, "%u|%u|%c|%255[^|]|%255[^\n]", &fs, &ts, &op, ename, eval);
                uint16_t rtype = 0;
                uint8_t rd[16];
                uint16_t rdlen = 0;
                struct in_addr a4;
                struct in6_addr a6;
                if (inet_pton(AF_INET, eval, &a4) == 1) {
                    rtype = DNS_TYPE_A;
                    memcpy(rd, &a4, 4);
                    rdlen = 4;
                } else if (inet_pton(AF_INET6, eval, &a6) == 1) {
                    rtype = DNS_TYPE_AAAA;
                    memcpy(rd, &a6, 16);
                    rdlen = 16;
                } else {
                    free(e);
                    continue;
                }
                uint8_t soa_from[512];
                uint8_t soa_to[512];
                int from_len = build_soa_rdata_serial(soa_from, sizeof(soa_from), fs);
                int to_len = build_soa_rdata_serial(soa_to, sizeof(soa_to), ts);
                /* SOA(from): begins this step's deletion section. */
                if (from_len > 0)
                    axfr_emit_one(c.fd, c.ssl, c.query_id, zname, DNS_TYPE_SOA, t_zone->soa_minimum,
                                  soa_from, (uint16_t) from_len, ixfr_mac, &ixfr_mac_len);
                if (op == 'D')
                    axfr_emit_one(c.fd, c.ssl, c.query_id, ename, rtype, DEFAULT_TTL, rd, rdlen,
                                  ixfr_mac, &ixfr_mac_len);
                /* SOA(to): begins this step's addition section. */
                if (to_len > 0)
                    axfr_emit_one(c.fd, c.ssl, c.query_id, zname, DNS_TYPE_SOA, t_zone->soa_minimum,
                                  soa_to, (uint16_t) to_len, ixfr_mac, &ixfr_mac_len);
                if (op == 'A')
                    axfr_emit_one(c.fd, c.ssl, c.query_id, ename, rtype, DEFAULT_TTL, rd, rdlen,
                                  ixfr_mac, &ixfr_mac_len);
                free(e);
            }
            /* Closing SOA(current) — final (signed) message. */
            compress_reset();
            memset(mb, 0, 12);
            mh = (dns_hdr_t *) mb;
            mh->id = htons(c.query_id);
            mh->flags = htons(DNS_QR | DNS_AA);
            mh->ancount = htons(1);
            mo = 12;
            if (soa_len > 0)
                mo = append_rr(mb, mo, sizeof(mb), zname, DNS_TYPE_SOA, DNS_CLASS_IN,
                               t_zone->soa_minimum, soa_rd, (uint16_t) soa_len);
            mo = tsig_xfr_sign(mb, mo, sizeof(mb), c.query_id, ixfr_mac, &ixfr_mac_len);
            tcp_send_msg(c.fd, c.ssl, mb, mo);
            dns_log(LOG_NOTICE, "[IXFR] Sent %d changes serial %u->%u to %s\n", ne, c.ixfr_serial,
                    axfr_envelope_serial, cip);
            STAT_INC(g_stat_axfr);
            goto done;
        }
        dns_log(LOG_NOTICE, "[IXFR] Serial %u: no difference to send, falling back to AXFR\n",
                c.ixfr_serial);
    } else if (c.ixfr && c.ixfr_serial == axfr_envelope_serial) {
        /* Already up to date — send just the current SOA */
        uint8_t mb[BUF_SIZE];
        compress_reset();
        memset(mb, 0, 12);
        dns_hdr_t *mh = (dns_hdr_t *) mb;
        mh->id = htons(c.query_id);
        mh->flags = htons(DNS_QR | DNS_AA);
        mh->ancount = htons(1);
        int mo = 12;
        int qn = name_to_wire(zname, mb + mo, (int) sizeof(mb) - mo);
        if (qn > 0) {
            put16(mb, mo + qn, DNS_TYPE_IXFR);
            put16(mb, mo + qn + 2, DNS_CLASS_IN);
            mo += qn + 4;
            mh->qdcount = htons(1);
        }
        if (soa_len > 0)
            mo = append_rr(mb, mo, sizeof(mb), zname, DNS_TYPE_SOA, DNS_CLASS_IN,
                           t_zone->soa_minimum, soa_rd, (uint16_t) soa_len);
        mo = tsig_append(mb, mo, sizeof(mb), c.query_id, 0);
        tcp_send_msg(c.fd, c.ssl, mb, mo);
        dns_log(LOG_NOTICE, "[IXFR] Already current serial %u for %s\n", axfr_envelope_serial, cip);
        goto done;
    }

    /* ── AXFR full transfer ── */
    uint8_t buf[BUF_SIZE];
    uint8_t axfr_mac[64] = {0};
    int axfr_mac_len = 0; /* TSIG chaining state (RFC 8945 §5.3.1) */
    /* First SOA */
    compress_reset();
    memset(buf, 0, 12);
    dns_hdr_t *rh = (dns_hdr_t *) buf;
    rh->id = htons(c.query_id);
    rh->flags = htons(DNS_QR | DNS_AA);
    rh->ancount = htons(1);
    int off = 12;
    /* Question section: zone name, type AXFR */
    int n = name_to_wire(zname, buf + off, sizeof(buf) - off);
    if (n > 0) {
        off += n;
        put16(buf, off, 252);
        off += 2;
        put16(buf, off, DNS_CLASS_IN);
        off += 2;
    }
    rh->qdcount = htons(1);
    if (soa_len > 0)
        off = append_rr(buf, off, sizeof(buf), zname, DNS_TYPE_SOA, DNS_CLASS_IN,
                        t_zone->soa_minimum, soa_rd, (uint16_t) soa_len);
    off = tsig_xfr_sign(buf, off, sizeof(buf), c.query_id, axfr_mac, &axfr_mac_len);
    tcp_send_msg(c.fd, c.ssl, buf, off);

    /* Send all static zone records that belong to this zone */
    size_t znl = strlen(zname);
    for (int i = 0; i < static_zone_sz; i++) {
        dns_rec_t *r = &static_zone[i];
        size_t rnl = strlen(r->name);
        int in_zone = (rnl == znl && strcasecmp(r->name, zname) == 0) ||
                      (rnl > znl + 1 && r->name[rnl - znl - 1] == '.' &&
                       strcasecmp(r->name + rnl - znl, zname) == 0);
        if (!in_zone)
            continue;
        uint8_t rd[256];
        uint16_t rdlen = 0;
        switch (r->type) {
            case DNS_TYPE_A:
                memcpy(rd, r->rdata_a, 4);
                rdlen = 4;
                break;
            case DNS_TYPE_AAAA: {
                struct in6_addr a6;
                if (inet_pton(AF_INET6, r->rdata_str, &a6) != 1)
                    continue;
                memcpy(rd, &a6, 16);
                rdlen = 16;
                break;
            }
            case DNS_TYPE_CNAME:
            case DNS_TYPE_NS: {
                int nn = name_to_wire(r->rdata_str, rd, sizeof(rd));
                if (nn < 0)
                    continue;
                rdlen = (uint16_t) nn;
                break;
            }
            case DNS_TYPE_MX: {
                rd[0] = r->rdata_pref >> 8;
                rd[1] = r->rdata_pref & 0xFF;
                int nn = name_to_wire(r->rdata_str, rd + 2, sizeof(rd) - 2);
                if (nn < 0)
                    continue;
                rdlen = (uint16_t) (2 + nn);
                break;
            }
            case DNS_TYPE_TXT: {
                int tl = txt_encode(r->rdata_str, rd, (int) sizeof(rd));
                if (tl < 0)
                    continue;
                rdlen = (uint16_t) tl;
                break;
            }
            default:
                continue;
        }
        uint8_t mb[BUF_SIZE];
        compress_reset();
        memset(mb, 0, 12);
        dns_hdr_t *mh = (dns_hdr_t *) mb;
        mh->id = htons(c.query_id);
        mh->flags = htons(DNS_QR | DNS_AA);
        mh->ancount = htons(1);
        int mo = 12;
        mo = append_rr(mb, mo, sizeof(mb), r->name, r->type, DNS_CLASS_IN, r->ttl, rd, rdlen);
        mo = tsig_xfr_sign(mb, mo, sizeof(mb), c.query_id, axfr_mac, &axfr_mac_len);
        tcp_send_msg(c.fd, c.ssl, mb, mo);
    }

    /* Send all runtime records (zone:<zone>:* + ddns:<zone>:A/AAAA) — the
     * provisioning / DDNS / discovery data that the static_zone[] loop above
     * does not cover (CLAUDE-discovery.md Gap 1). */
    axfr_ctx_t ac = {c.fd, c.ssl, c.query_id, axfr_mac, &axfr_mac_len};
    if (zone_each_rr(zname, axfr_emit_cb, &ac) < 0) {
        /* no closing SOA: the secondary must not take this for the zone */
        dns_log(LOG_ERR, "[AXFR] %s to %s broken off\n", zname, cip);
        goto done;
    }
    uint32_t now_serial = zone_serial_now(t_zone);
    if (now_serial != axfr_envelope_serial)
        dns_log(LOG_WARNING,
                "[AXFR] %s: serial changed during transfer (%u -> %u) — a secondary will "
                "reconverge via its next refresh/IXFR\n",
                zname, axfr_envelope_serial, now_serial);

    /* Send DNSKEY records */
    {
        uint8_t dkrd[68];
        EVP_PKEY *g_zsk = t_keys->zsk;
        EVP_PKEY *g_zsk_ed = t_keys->zsk_ed;
        if (g_zsk && dnskey_rdata_ecdsa(g_zsk, dkrd, sizeof(dkrd)) > 0) {
            uint8_t mb[BUF_SIZE];
            compress_reset();
            memset(mb, 0, 12);
            dns_hdr_t *mh = (dns_hdr_t *) mb;
            mh->id = htons(c.query_id);
            mh->flags = htons(DNS_QR | DNS_AA);
            mh->ancount = htons(1);
            int mo = 12;
            mo =
                append_rr(mb, mo, sizeof(mb), zname, DNS_TYPE_DNSKEY, DNS_CLASS_IN, 3600, dkrd, 68);
            mo = tsig_xfr_sign(mb, mo, sizeof(mb), c.query_id, axfr_mac, &axfr_mac_len);
            tcp_send_msg(c.fd, c.ssl, mb, mo);
        }
        if (g_zsk_ed && dnskey_rdata_ed25519(g_zsk_ed, dkrd, sizeof(dkrd)) > 0) {
            uint8_t mb[BUF_SIZE];
            compress_reset();
            memset(mb, 0, 12);
            dns_hdr_t *mh = (dns_hdr_t *) mb;
            mh->id = htons(c.query_id);
            mh->flags = htons(DNS_QR | DNS_AA);
            mh->ancount = htons(1);
            int mo = 12;
            mo =
                append_rr(mb, mo, sizeof(mb), zname, DNS_TYPE_DNSKEY, DNS_CLASS_IN, 3600, dkrd, 36);
            mo = tsig_xfr_sign(mb, mo, sizeof(mb), c.query_id, axfr_mac, &axfr_mac_len);
            tcp_send_msg(c.fd, c.ssl, mb, mo);
        }
    }

    /* Closing SOA */
    {
        uint8_t mb[BUF_SIZE];
        compress_reset();
        memset(mb, 0, 12);
        dns_hdr_t *mh = (dns_hdr_t *) mb;
        mh->id = htons(c.query_id);
        mh->flags = htons(DNS_QR | DNS_AA);
        mh->ancount = htons(1);
        int mo = 12;
        mo = append_rr(mb, mo, sizeof(mb), zname, DNS_TYPE_SOA, DNS_CLASS_IN, t_zone->soa_minimum,
                       soa_rd, (uint16_t) soa_len);
        mo = tsig_xfr_sign(mb, mo, sizeof(mb), c.query_id, axfr_mac, &axfr_mac_len);
        tcp_send_msg(c.fd, c.ssl, mb, mo);
    }
    dns_log(LOG_NOTICE, "[AXFR] Complete to %s\n", cip);
    STAT_INC(g_stat_axfr);
done:
    zone_select(NULL);
    if (c.ssl) {
        SSL_shutdown(c.ssl);
        SSL_free(c.ssl);
    }
    close(c.fd);
    return NULL;
}

/* ==========================================================================
 * DNS NOTIFY sender (RFC 1996) — TSIG-signed, retried in the background
 *
 * A zone change enqueues one job per (zone, target). A dedicated worker thread
 * (re)transmits each NOTIFY — TSIG-signed when config:tsig_secret_b64 is set, so
 * the secondary can authenticate the sender (RFC 1996 §3.6 + RFC 8945) — and
 * retries with exponential backoff until the secondary's NOTIFY response is seen
 * (matching id, QR set, opcode NOTIFY) or NOTIFY_MAX_TRIES is reached. Retrying
 * in the background means a slow/down secondary never blocks the request handler
 * that triggered the change. Re-arming an already-pending (zone,target) collapses
 * rapid changes into one in-flight NOTIFY (RFC 1996 §3.5).
 * ======================================================================= */
#define NOTIFY_MAX_TRIES 5
#define NOTIFY_BASE_RETRY_S 2
#define NOTIFY_MAX_RETRY_S 16
#define NOTIFY_QUEUE_MAX 4096

typedef struct notify_job {
    char zone[256];
    struct sockaddr_in dst;
    uint16_t id;
    /* RFC 9859: generalized NOTIFY — qtype is SOA for the ordinary RFC 1996
     * secondary-refresh NOTIFY, or CDS/CDNSKEY/CSYNC when signalling a parent
     * that one of those RRsets changed. Part of the job's identity (below) so
     * a pending SOA notify and a pending CDS notify to the same target never
     * coalesce into one. */
    uint16_t qtype;
    int tries;
    time_t next_at; /* earliest next (re)send; 0 = send on the next worker pass */
    int fd;         /* UDP socket connect()ed to dst, polled for the ACK */
    struct notify_job *next;
} notify_job_t;

static notify_job_t *g_notify_jobs = NULL;
static pthread_mutex_t g_notify_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_notify_cond = PTHREAD_COND_INITIALIZER;

/* Build a (optionally TSIG-signed) NOTIFY request for `zone`. `qtype` is SOA
 * for an ordinary RFC 1996 NOTIFY, or CDS/CDNSKEY/CSYNC for a generalized
 * parent-facing NOTIFY (RFC 9859 §3: same message format, qtype replaced).
 * Returns length or -1. The TSIG RR, when a key is configured, also bumps the
 * header arcount. */
static int notify_build_packet(const char *zone, uint16_t id, uint16_t qtype, uint8_t *pkt,
                               int cap) {
    if (cap < 12)
        return -1;
    memset(pkt, 0, 12);
    dns_hdr_t *h = (dns_hdr_t *) pkt;
    h->id = htons(id);
    h->flags = htons(DNS_OPCODE_NOTIFY | DNS_AA); /* request: QR=0, AA per §3.7 */
    h->qdcount = htons(1);
    int off = 12;
    int n = name_to_wire(zone, pkt + off, cap - off);
    if (n <= 0 || off + n + 4 > cap)
        return -1;
    off += n;
    put16(pkt, off, qtype);
    off += 2;
    put16(pkt, off, DNS_CLASS_IN);
    off += 2;
    uint8_t mac[64];
    int maclen = 0;
    off = xfr_tsig_sign_query(pkt, off, cap, id, mac, &maclen); /* no-op without a key */
    return off;
}

/* Has `fd` received this job's NOTIFY response? Drains up to a few datagrams
 * (the socket is connect()ed to the target, so only its replies arrive). */
static int notify_got_ack(int fd, uint16_t id) {
    uint8_t rsp[512];
    for (int i = 0; i < 8; i++) {
#ifdef __clang_analyzer__
        /* notify_thread calls this with g_notify_mutex held. recv with
         * MSG_DONTWAIT never blocks, but unix.BlockInCriticalSection does not
         * model the flag and fails the scan-build CI job on it; hide only
         * this call from the analyzer. */
        ssize_t r = -1;
        (void) fd;
#else
        ssize_t r = recv(fd, rsp, sizeof(rsp), MSG_DONTWAIT);
#endif
        if (r < 12)
            break;
        const dns_hdr_t *rh = (const dns_hdr_t *) rsp;
        uint16_t fl = ntohs(rh->flags);
        if (ntohs(rh->id) == id && (fl & DNS_QR) && (fl & DNS_OPCODE_MASK) == DNS_OPCODE_NOTIFY)
            return 1;
    }
    return 0;
}

static void notify_moved(void);

static void *notify_thread(void *arg) {
    (void) arg;
    pthread_mutex_lock(&g_notify_mutex);
    for (;;) {
        pthread_mutex_unlock(&g_notify_mutex);
        notify_moved();
        pthread_mutex_lock(&g_notify_mutex);
        if (!g_notify_jobs) {
            struct timespec idle = {.tv_sec = time(NULL) + 1};
            pthread_cond_timedwait(&g_notify_cond, &g_notify_mutex, &idle);
        }
        time_t now = time(NULL);
        notify_job_t **pp = &g_notify_jobs;
        while (*pp) {
            notify_job_t *j = *pp;
            if (notify_got_ack(j->fd, j->id)) {
                dns_log(LOG_NOTICE, "[NOTIFY] %s: acknowledged by %s\n", j->zone,
                        inet_ntoa(j->dst.sin_addr));
                *pp = j->next;
                close(j->fd);
                free(j);
                continue;
            }
            if (now >= j->next_at) {
                if (j->tries >= NOTIFY_MAX_TRIES) {
                    dns_log(LOG_WARNING,
                            "[NOTIFY] %s: no response from %s after %d tries — giving up\n",
                            j->zone, inet_ntoa(j->dst.sin_addr), j->tries);
                    *pp = j->next;
                    close(j->fd);
                    free(j);
                    continue;
                }
                uint8_t pkt[512];
                int len = notify_build_packet(j->zone, j->id, j->qtype, pkt, sizeof(pkt));
                if (len > 0 && send(j->fd, pkt, (size_t) len, 0) == len) {
                    int backoff = NOTIFY_BASE_RETRY_S << j->tries;
                    if (backoff > NOTIFY_MAX_RETRY_S)
                        backoff = NOTIFY_MAX_RETRY_S;
                    j->tries++;
                    j->next_at = now + backoff;
                    dns_log(LOG_NOTICE, "[NOTIFY] %s sent to %s (try %d, retry in %ds)\n", j->zone,
                            inet_ntoa(j->dst.sin_addr), j->tries, backoff);
                } else {
                    j->next_at = now + NOTIFY_BASE_RETRY_S; /* transient send error — retry soon */
                }
            }
            pp = &j->next;
        }
        if (!g_notify_jobs)
            continue; /* all acked/exhausted → back to the idle wait */
        /* Wake at the soonest retry, capped at 1s so acks are noticed promptly. */
        time_t soonest = 0;
        for (notify_job_t *j = g_notify_jobs; j; j = j->next)
            if (soonest == 0 || j->next_at < soonest)
                soonest = j->next_at;
        now = time(NULL);
        long wait_s = (long) (soonest - now);
        if (wait_s < 1)
            wait_s = 1;
        if (wait_s > 1)
            wait_s = 1;
        struct timespec ts = {.tv_sec = now + wait_s, .tv_nsec = 0};
        pthread_cond_timedwait(&g_notify_cond, &g_notify_mutex, &ts);
    }
    pthread_mutex_unlock(&g_notify_mutex); /* unreachable */
    return NULL;
}

/* Enqueue (or re-arm) a NOTIFY for `zone`/`qtype` to one target. qtype is part
 * of a job's identity (RFC 9859): a pending SOA notify to a target and a
 * pending CDS notify to the same target are distinct jobs, not one coalesced
 * notify. */
static void notify_enqueue(const char *zone, const struct sockaddr_in *dst, uint16_t qtype) {
    pthread_mutex_lock(&g_notify_mutex);
    int count = 0;
    for (notify_job_t *j = g_notify_jobs; j; j = j->next) {
        count++;
        if (strcasecmp(j->zone, zone) == 0 && j->qtype == qtype &&
            j->dst.sin_addr.s_addr == dst->sin_addr.s_addr && j->dst.sin_port == dst->sin_port) {
            /* re-arm: the zone changed again — notify afresh (§3.5). With a new id: the
             * answer to the one before, maybe already on its way, must not end this one. */
            uint16_t id = j->id;
            if (csprng_u16(&id) != 0 || id == j->id)
                id = (uint16_t) (j->id + 1);
            j->id = id;
            j->tries = 0;
            j->next_at = 0;
            pthread_cond_signal(&g_notify_cond);
            pthread_mutex_unlock(&g_notify_mutex);
            return;
        }
    }
    if (count >= NOTIFY_QUEUE_MAX) {
        pthread_mutex_unlock(&g_notify_mutex);
        dns_log(LOG_WARNING, "[NOTIFY] queue full (%d) — dropping %s\n", count, zone);
        return;
    }
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd >= 0 && connect(fd, (const struct sockaddr *) dst, sizeof(*dst)) != 0) {
        close(fd);
        fd = -1;
    }
    notify_job_t *j = (fd >= 0) ? calloc(1, sizeof(*j)) : NULL;
    if (!j) {
        if (fd >= 0)
            close(fd);
        pthread_mutex_unlock(&g_notify_mutex);
        return;
    }
    if (csprng_u16(&j->id) != 0) {
        dns_log(LOG_ERR, "[NOTIFY] CSPRNG failure — not sending NOTIFY for %s\n", zone);
        free(j);
        close(fd);
        pthread_mutex_unlock(&g_notify_mutex);
        return;
    }
    safe_strcpy(j->zone, zone, sizeof(j->zone));
    j->dst = *dst;
    j->qtype = qtype;
    j->tries = 0;
    j->next_at = 0; /* send on the next worker pass (immediately) */
    j->fd = fd;
    j->next = g_notify_jobs;
    g_notify_jobs = j;
    pthread_cond_signal(&g_notify_cond);
    pthread_mutex_unlock(&g_notify_mutex);
}

/* Queue a NOTIFY(qtype) for one zone to a comma-separated "ip[:port]" target
 * list. Ordinary secondary-refresh NOTIFY passes DNS_TYPE_SOA; the
 * generalized parent-facing case (RFC 9859) passes CDS/CDNSKEY/CSYNC. */
static void notify_zone_type(const char *zname, const char *targets_csv, uint16_t qtype) {
    if (!zname[0] || !targets_csv[0])
        return;
    char targets[1024];
    safe_strcpy(targets, targets_csv, sizeof(targets));
    char *sp23 = NULL;
    for (char *tok = strtok_r(targets, ",", &sp23); tok; tok = strtok_r(NULL, ",", &sp23)) {
        while (*tok == ' ')
            tok++;
        if (!*tok)
            continue;
        int port = 53;
        char *col = strchr(tok, ':');
        if (col) {
            *col = 0;
            port = atoi(col + 1);
        }
        struct sockaddr_in dst = {.sin_family = AF_INET, .sin_port = htons((uint16_t) port)};
        if (inet_pton(AF_INET, tok, &dst.sin_addr) != 1)
            continue;
        notify_enqueue(zname, &dst, qtype);
    }
}

/* Ordinary RFC 1996 secondary-refresh NOTIFY (qtype SOA). */
static void notify_zone(const char *zname, const char *targets_csv) {
    notify_zone_type(zname, targets_csv, DNS_TYPE_SOA);
}

/* NOTIFY every configured zone's secondaries (RFC 1996). */
static void notify_send(void) {
    if (atomic_load(&g_store_lost))
        return;
    pthread_mutex_lock(&g_zones_mutex);
    int n = g_zone_count;
    pthread_mutex_unlock(&g_zones_mutex);
    for (int i = 0; i < n; i++) {
        if (!g_zones[i].notify_targets[0] || zone_keys_bad(&g_zones[i]) ||
            (g_zones[i].is_view && !g_zones[i].active))
            continue;
        atomic_store(&g_zones[i].notify_serial, 1ULL << 32 | zone_serial_now(&g_zones[i]));
        notify_zone(g_zones[i].name, g_zones[i].notify_targets);
    }
    /* Fallback: legacy single-zone notify config if no per-zone targets set. */
    if (n == 0 && g_notify_targets[0])
        notify_zone(g_zone_name, g_notify_targets);
}

/* NOTIFY a single zone's secondaries by name (look up its configured targets). */
static void notify_one_zone(const char *zname) {
    char targets[1024] = "";
    pthread_mutex_lock(&g_zones_mutex);
    for (int i = 0; i < g_zone_count; i++)
        if (strcasecmp(g_zones[i].name, zname) == 0) {
            if (zone_keys_bad(&g_zones[i])) {
                pthread_mutex_unlock(&g_zones_mutex);
                return;
            }
            safe_strcpy(targets, g_zones[i].notify_targets, sizeof(targets));
            atomic_store(&g_zones[i].notify_serial, 1ULL << 32 | zone_serial_now(&g_zones[i]));
            break;
        }
    if (!targets[0] && strcasecmp(zname, g_legacy_zone) == 0)
        safe_strcpy(targets, g_legacy_notify, sizeof(targets)); /* legacy single-zone */
    pthread_mutex_unlock(&g_zones_mutex);
    if (targets[0])
        notify_zone(zname, targets);
}

/* NOTIFY the secondaries of every zone whose serial is not the one they were last told.
 * Whoever changed the zone (an UPDATE, apid, eppd, certd, the dashboard) and whenever,
 * also while this server was down: only the serial counts. At most once a second, so a
 * burst of changes is one NOTIFY (RFC 1996 §3.5). Runs in notify_thread. */
static void notify_moved(void) {
    static time_t last = 0;
    time_t now = time(NULL);
    if (now == last || atomic_load(&g_store_lost))
        return;
    last = now;
    pthread_mutex_lock(&g_zones_mutex);
    int n = g_zone_count;
    pthread_mutex_unlock(&g_zones_mutex);
    for (int i = 0; i < n; i++) {
        zone_entry_t *z = &g_zones[i];
        uint64_t cur = 1ULL << 32 | zone_serial_now(z);
        if (atomic_load(&z->notify_serial) == cur || zone_keys_bad(z) ||
            xfr_zone_state(z) != XFR_ZONE_OK)
            continue;
        pthread_mutex_lock(&g_zones_mutex);
        int any = z->active && (z->notify_targets[0] ||
                                (strcasecmp(z->name, g_legacy_zone) == 0 && g_legacy_notify[0]));
        pthread_mutex_unlock(&g_zones_mutex);
        if (!any)
            continue;            /* told as soon as there is a target */
        zonemd_seed_if_stale(z); /* a secondary may verify it as soon as it is told */
        notify_one_zone(z->name);
    }
}

/* RFC 9859 §3: generalized NOTIFY — signal a configured parent (registry/
 * registrar listener) that this zone's CDS, CDNSKEY, or CSYNC RRset changed,
 * using that type in place of SOA. Same RFC 1996 message format/state machine
 * (retried via the same notify_thread/notify_enqueue path); only the qtype
 * differs. A no-op when config:[zone:<z>:]parent_notify_target is unset —
 * most deployments have no parent-side NOTIFY listener to signal. */
static void notify_parent(const zone_entry_t *z, uint16_t qtype) {
    char target[256] = "";
    zone_str_cfg(z->name, "parent_notify_target", target, sizeof(target));
    if (!target[0])
        return;
    char host[256];
    safe_strcpy(host, target, sizeof(host));
    int port = 53;
    char *col = strchr(host, ':');
    if (col) {
        *col = 0;
        port = atoi(col + 1);
    }
    struct sockaddr_in dst = {.sin_family = AF_INET, .sin_port = htons((uint16_t) port)};
    if (inet_pton(AF_INET, host, &dst.sin_addr) != 1) {
        dns_log(LOG_WARNING, "[NOTIFY] %s: parent_notify_target '%s' is not a valid IPv4 address\n",
                z->name, target);
        return;
    }
    notify_enqueue(z->name, &dst, qtype);
}

/* ==========================================================================
 * DDNS lease-expiry sweeper (CLAUDE-discovery.md Gap 2)
 *
 * A ddns:<zone>:<TYPE>:<name> lease expiring in Valkey is a *silent* deletion:
 * the add path bumped the serial + journalled when the lease was created, but
 * the TTL-driven removal fires no event, so a secondary keeps serving the dead
 * name until an unrelated change advances the serial. This thread (primary
 * only) closes that hole. Each tick it lists the live ddns:* keys and diffs
 * them against the previous tick's snapshot; every lease that vanished is
 * replayed as a real deletion — serial_bump + ixfr_journal_append('D') on the
 * owning zone — and each affected zone gets one batched NOTIFY.
 *
 * Self-contained: it works off the actual keyspace, so leases written by any
 * front-end (RFC 2136 here, REST /update in apid, auto-PTR) are all covered
 * without an explicit index. An explicitly-deleted lease (which already
 * journalled its own 'D') may be replayed once more as an idempotent delete —
 * harmless: a secondary deleting an already-absent record is a no-op, and the
 * serial chain stays contiguous. Discovery leases expire rather than being
 * deleted, so that path carries no redundancy.
 * ======================================================================= */
typedef struct {
    char *key; /* full Valkey key, e.g. "ddns:dyn.example:A:host.dyn.example" */
    char *val; /* last-seen value (the journal 'D' needs it) */
} ddns_lease_t;

#define DDNS_SWEEP_MAX 100000 /* defensive cap on tracked leases per tick */

static int ddns_key_cmp(const void *a, const void *b) {
    const ddns_lease_t *la = a;
    const ddns_lease_t *lb = b;
    return strcmp(la->key, lb->key);
}

/* Parse "ddns:<zone>:<type>:<name>" into its parts (zone/type/name copied out).
 * Returns 0 on success, -1 if the key is malformed. <name> may contain dots but
 * never a colon, so the split is unambiguous. */
static int ddns_key_split(const char *key, char *zone, size_t zcap, char *type, size_t tcap,
                          char *name, size_t ncap) {
    if (strncmp(key, "ddns:", 5) != 0)
        return -1;
    const char *z = key + 5;
    const char *c1 = strchr(z, ':');
    if (!c1)
        return -1;
    const char *t = c1 + 1;
    const char *c2 = strchr(t, ':');
    if (!c2)
        return -1;
    const char *nm = c2 + 1;
    if ((size_t) (c1 - z) >= zcap || (size_t) (c2 - t) >= tcap || strlen(nm) >= ncap)
        return -1;
    memcpy(zone, z, (size_t) (c1 - z));
    zone[c1 - z] = 0;
    memcpy(type, t, (size_t) (c2 - t));
    type[c2 - t] = 0;
    safe_strcpy(name, nm, ncap);
    return 0;
}

/* Replay one vanished lease as a replicated deletion on its owning zone, and
 * return the zone name (via zname_out) so the caller can batch a NOTIFY. */
static void ddns_replay_expiry(const ddns_lease_t *l, char *zname_out, size_t zcap) {
    zname_out[0] = 0;
    char zone[256], type[16], name[256];
    if (ddns_key_split(l->key, zone, sizeof(zone), type, sizeof(type), name, sizeof(name)) != 0)
        return;
    /* Find the owning zone; snapshot its current serial, then bump unlocked. */
    zone_entry_t *z = NULL;
    pthread_mutex_lock(&g_zones_mutex);
    for (int i = 0; i < g_zone_count; i++)
        if (g_zones[i].active && strcasecmp(g_zones[i].name, zone) == 0) {
            z = &g_zones[i];
            break;
        }
    pthread_mutex_unlock(&g_zones_mutex);
    if (!z)
        return; /* zone gone (deprovisioned) — nothing to replicate */
    uint32_t next = serial_bump(z);
    ixfr_journal_append(z->name, next, 'D', name, l->val ? l->val : "");
    safe_strcpy(zname_out, z->name, zcap);
    dns_log(LOG_NOTICE, "[DDNS] lease expired: %s %s %s — serial %u->%u\n", zone, type, name,
            next - 1, next);
}

/* ==========================================================================
 * Load-balancing health checks (CLAUDE-loadbalance.md Gap 2)
 *
 * Background thread that probes (lb_probes[]) the A/AAAA addresses behind the names in
 * config:lb_health_targets and publishes an up/down table the query path
 * consults (emit_addr_rrset). Local serving policy only — it filters emission
 * and never writes the zone, so it is safe on a public secondary (CLAUDE.md
 * Gap 7) and may differ per instance.
 * ======================================================================= */

#define LB_PORT_NONE 0
#define LB_PORT_NEEDED (-1)
/* A check that passed is not repeated before min_gap seconds, whatever the interval:
 * 3GPP TS 29.274 and 29.281 allow one GTP Echo Request a minute on a path, and NTP
 * servers limit clients that ask more often than every 16 s (RFC 5905 MINPOLL). */
static const struct {
    const char *name;
    int port, min_gap;
} lb_probes[LB_PROBE_COUNT] = {
    [LB_PROBE_TCP] = {"tcp", LB_HEALTH_DEFAULT_PORT, 0},
    [LB_PROBE_SCTP] = {"sctp", LB_PORT_NEEDED, 0},
    [LB_PROBE_ICMP] = {"icmp", LB_PORT_NONE, 0},
    [LB_PROBE_DNS] = {"dns", 53, 0},
    [LB_PROBE_SIP] = {"sip", 5060, 0},
    [LB_PROBE_NTP] = {"ntp", 123, 16},
    [LB_PROBE_GTP] = {"gtp", 2123, 60},
    [LB_PROBE_PFCP] = {"pfcp", 8805, 0},
    [LB_PROBE_RADIUS] = {"radius", 1812, 0},
    [LB_PROBE_QUIC] = {"quic", 443, 0},
    [LB_PROBE_SNMP] = {"snmp", 161, 0},
    [LB_PROBE_PROMETHEUS] = {"prometheus", 9090, 0},
};
static const char *lb_proto_name(lb_probe_t p) {
    return lb_probes[p].name;
}
/* These tell how loaded a server is, and say that it is down only if the profile asks. */
static int lb_is_load(lb_probe_t p) {
    return p == LB_PROBE_SNMP || p == LB_PROBE_PROMETHEUS;
}

/* `ip` as a socket address; 0 if it is not one. */
static socklen_t lb_sockaddr(const char *ip, int port, struct sockaddr_storage *ss) {
    memset(ss, 0, sizeof(*ss));
    if (!strchr(ip, ':')) {
        struct sockaddr_in *s = (struct sockaddr_in *) ss;
        s->sin_family = AF_INET;
        s->sin_port = htons((uint16_t) port);
        return inet_pton(AF_INET, ip, &s->sin_addr) == 1 ? sizeof(*s) : 0;
    }
    struct sockaddr_in6 *s = (struct sockaddr_in6 *) ss;
    s->sin6_family = AF_INET6;
    s->sin6_port = htons((uint16_t) port);
    return inet_pton(AF_INET6, ip, &s->sin6_addr) == 1 ? sizeof(*s) : 0;
}

/* A probe socket, or -1. Failing to get one is this host's problem, not the
 * address's: say so once per protocol and family. Probe thread only. */
static int lb_probe_socket(int af, int type, int proto, lb_probe_t p) {
    static uint8_t warned[LB_PROBE_COUNT][2];
    uint8_t *w = &warned[p][af == AF_INET6];
    int fd = socket(af, type | SOCK_NONBLOCK | SOCK_CLOEXEC, proto);
    if (fd >= 0) {
        *w = 0;
        return fd;
    }
    int e = errno;
    if (!*w) {
        const char *hint = "";
        if (p == LB_PROBE_ICMP && (e == EACCES || e == EPERM))
            hint = " — net.ipv4.ping_group_range must include dnsd's group";
        else if (p == LB_PROBE_SCTP && (e == EPROTONOSUPPORT || e == ESOCKTNOSUPPORT))
            hint = " — is the sctp kernel module loaded?";
        dns_log(LOG_WARNING, "[LB] cannot run IPv%d %s checks: %s%s; those addresses stay served\n",
                af == AF_INET6 ? 6 : 4, lb_proto_name(p), strerror(e), hint);
        *w = 1;
    }
    return -1;
}

static long lb_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long) ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* The other addresses of a multihomed SCTP peer, as the association reports them. */
typedef struct {
    int n;
    struct in6_addr a[LB_MAX_ADDRS]; /* IPv4 as v4-mapped */
} lb_peers_t;

static int lb_addr6(const char *ip, struct in6_addr *out) {
    struct in_addr a4;
    if (inet_pton(AF_INET6, ip, out) == 1)
        return 1;
    if (inet_pton(AF_INET, ip, &a4) != 1)
        return 0;
    memset(out, 0, sizeof(*out));
    out->s6_addr[10] = out->s6_addr[11] = 0xff;
    memcpy(&out->s6_addr[12], &a4, 4);
    return 1;
}

static void lb_sctp_peers(int fd, lb_peers_t *peers) {
    _Alignas(struct sctp_getaddrs)
        uint8_t buf[sizeof(struct sctp_getaddrs) + LB_MAX_ADDRS * sizeof(struct sockaddr_in6)];
    memset(buf, 0, sizeof(buf));
    socklen_t len = sizeof(buf);
    if (getsockopt(fd, IPPROTO_SCTP, SCTP_GET_PEER_ADDRS, buf, &len) != 0)
        return; /* then every address gets its own probe */
    struct sctp_getaddrs hdr;
    memcpy(&hdr, buf, sizeof(hdr));
    size_t off = offsetof(struct sctp_getaddrs, addrs); /* packed sockaddrs follow */
    for (uint32_t i = 0; i < hdr.addr_num && peers->n < LB_MAX_ADDRS; i++) {
        sa_family_t fam;
        if (off + sizeof(struct sockaddr_in) > sizeof(buf))
            return;
        memcpy(&fam, buf + off, sizeof(fam));
        struct in6_addr *out = &peers->a[peers->n];
        if (fam == AF_INET) {
            struct sockaddr_in s4;
            memcpy(&s4, buf + off, sizeof(s4));
            off += sizeof(s4);
            memset(out, 0, sizeof(*out));
            out->s6_addr[10] = out->s6_addr[11] = 0xff;
            memcpy(&out->s6_addr[12], &s4.sin_addr, 4);
        } else if (fam == AF_INET6 && off + sizeof(struct sockaddr_in6) <= sizeof(buf)) {
            struct sockaddr_in6 s6;
            memcpy(&s6, buf + off, sizeof(s6));
            off += sizeof(s6);
            *out = s6.sin6_addr;
        } else {
            return;
        }
        peers->n++;
    }
}

/* Non-blocking TCP or SCTP connect probe. For SCTP, `peers` gets the addresses the
 * server announced. */
static int lb_connect_probe(const lb_health_entry_t *e, int timeout_ms, lb_peers_t *peers) {
    struct sockaddr_storage ss;
    socklen_t slen = lb_sockaddr(e->ip, e->port, &ss);
    if (!slen)
        return LB_DOWN;
    int fd = lb_probe_socket(ss.ss_family, SOCK_STREAM,
                             e->proto == LB_PROBE_SCTP ? IPPROTO_SCTP : 0, e->proto);
    if (fd < 0)
        return LB_UNKNOWN;
    int up = LB_DOWN;
    int r = connect(fd, (struct sockaddr *) &ss, slen);
    if (r == 0) {
        up = LB_UP; /* connected immediately (loopback) */
    } else if (errno == EINPROGRESS) {
        struct pollfd p = {.fd = fd, .events = POLLOUT};
        if (poll(&p, 1, timeout_ms) > 0 && (p.revents & POLLOUT)) {
            int err = 0;
            socklen_t el = sizeof(err);
            if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &el) == 0 && err == 0)
                up = LB_UP;
        }
    }
    if (up == LB_UP && e->proto == LB_PROBE_SCTP)
        lb_sctp_peers(fd, peers);
    close(fd);
    return up;
}

/* ── Checks that send a request and wait for the reply ─────────────────────── *
 * UDP has no handshake: only an answer to something the server understands shows
 * that it is there. Each check builds one request and judges what comes back. */
enum { LB_NOT_OURS = 2 }; /* not a reply to this request: keep waiting */
#define LB_REQ_MAX 1200
typedef struct {
    uint8_t req[LB_REQ_MAX];
    int len;
    const char *ip;
    int port, fd;
    const char *arg;
    const char *secret; /* radius */
} lb_req_t;

static void lb_put16(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t) (v >> 8);
    p[1] = (uint8_t) v;
}
static void lb_put32(uint8_t *p, uint32_t v) {
    lb_put16(p, v >> 16);
    lb_put16(p + 2, v);
}

/* ICMP echo. The kernel fills in the id and the checksum, and hands over only replies
 * to this socket's id. Type, code, checksum, id, sequence: the same in both families. */
static int lb_icmp_build(lb_req_t *q) {
    q->req[0] = strchr(q->ip, ':') ? ICMP6_ECHO_REQUEST : ICMP_ECHO;
    q->req[7] = 1;
    q->len = 8 + 16;
    return RAND_bytes(q->req + 8, 16) == 1;
}
static int lb_icmp_judge(const lb_req_t *q, const uint8_t *r, int n) {
    int want = q->req[0] == ICMP6_ECHO_REQUEST ? ICMP6_ECHO_REPLY : ICMP_ECHOREPLY;
    return n == q->len && r[0] == want && memcmp(r + 8, q->req + 8, 16) == 0 ? LB_UP : LB_NOT_OURS;
}

/* DNS: the SOA of the zone, which has to come back. RD is set so that a resolver can
 * be checked as well. */
static int lb_dns_build(lb_req_t *q) {
    if (RAND_bytes(q->req, 2) != 1)
        return 0;
    q->req[2] = 0x01; /* RD */
    q->req[5] = 1;    /* QDCOUNT */
    int off = name_to_wire(q->arg, q->req + 12, 256);
    if (off <= 0)
        return 0;
    off += 12;
    lb_put16(q->req + off, DNS_TYPE_SOA);
    lb_put16(q->req + off + 2, 1);
    q->len = off + 4;
    return 1;
}
static int lb_dns_judge(const lb_req_t *q, const uint8_t *r, int n) {
    if (n < 12 || memcmp(r, q->req, 2) != 0 || !(r[2] & 0x80))
        return LB_NOT_OURS;
    if (r[3] & 0x0f)
        return LB_DOWN; /* SERVFAIL, REFUSED, ...: it does not serve this zone */
    if (n < q->len || r[4] != 0 || r[5] != 1)
        return LB_NOT_OURS;
    for (int i = 12; i < q->len; i++)
        if (tolower(r[i]) != tolower(q->req[i]))
            return LB_NOT_OURS;
    /* no answer: a referral, from a server that does not have the zone */
    return r[6] || r[7] || (r[2] & 0x02) ? LB_UP : LB_DOWN;
}

/* SIP OPTIONS. Max-Forwards 0: the server itself has to answer, if only with 483. */
#define LB_SIP_ID 16 /* octets, in hex on the wire */
static int lb_sip_build(lb_req_t *q) {
    struct sockaddr_storage me;
    socklen_t ml = sizeof(me);
    char host[NI_MAXHOST], serv[NI_MAXSERV], id[2 * LB_SIP_ID + 1];
    uint8_t rnd[LB_SIP_ID];
    if (getsockname(q->fd, (struct sockaddr *) &me, &ml) != 0 ||
        getnameinfo((struct sockaddr *) &me, ml, host, sizeof(host), serv, sizeof(serv),
                    NI_NUMERICHOST | NI_NUMERICSERV) != 0 ||
        RAND_bytes(rnd, sizeof(rnd)) != 1)
        return 0;
    for (size_t i = 0; i < sizeof(rnd); i++)
        snprintf(id + 2 * i, 3, "%02x", rnd[i]);
    host[strcspn(host, "%")] = 0; /* no IPv6 scope */
    const char *o = strchr(q->ip, ':') ? "[" : "", *c = *o ? "]" : "";
    q->len = snprintf((char *) q->req, sizeof(q->req),
                      "OPTIONS sip:%s%s%s:%d SIP/2.0\r\n"
                      "Via: SIP/2.0/UDP %s%s%s:%s;rport;branch=z9hG4bK%.16s\r\n"
                      "Max-Forwards: 0\r\n"
                      "From: <sip:dnsd@%s%s%s>;tag=%.8s\r\n"
                      "To: <sip:%s%s%s:%d>\r\n"
                      "Call-ID: %s\r\n"
                      "CSeq: 1 OPTIONS\r\n"
                      "Contact: <sip:dnsd@%s%s%s:%s>\r\n"
                      "Accept: application/sdp\r\n"
                      "Content-Length: 0\r\n\r\n",
                      o, q->ip, c, q->port, o, host, c, serv, id, o, host, c, id + 16, o, q->ip, c,
                      q->port, id, o, host, c, serv);
    return q->len > 0 && q->len < (int) sizeof(q->req);
}
static int lb_sip_judge(const lb_req_t *q, const uint8_t *r, int n) {
    const uint8_t *id = memmem(q->req, (size_t) q->len, "Call-ID: ", 9);
    if (!id || n < 12 || memcmp(r, "SIP/2.0 ", 8) != 0 ||
        !memmem(r, (size_t) n, id + 9, 2 * LB_SIP_ID))
        return LB_NOT_OURS;
    if (r[8] == '1')
        return LB_NOT_OURS; /* provisional: the answer is still to come */
    return memcmp(r + 8, "503", 3) == 0 ? LB_DOWN : LB_UP;
}

/* NTP client request. The random transmit timestamp comes back as the origin. */
static int lb_ntp_build(lb_req_t *q) {
    q->req[0] = 4 << 3 | 3; /* version 4, client */
    q->len = 48;
    return RAND_bytes(q->req + 40, 8) == 1;
}
static int lb_ntp_judge(const lb_req_t *q, const uint8_t *r, int n) {
    if (n < 48 || (r[0] & 7) != 4 || memcmp(r + 24, q->req + 40, 8) != 0)
        return LB_NOT_OURS;
    if (r[1] == 0) /* kiss-o'-death: these say that it does not want us, not that it is ill */
        return memcmp(r + 12, "RATE", 4) == 0 || memcmp(r + 12, "DENY", 4) == 0 ||
                       memcmp(r + 12, "RSTR", 4) == 0
                   ? LB_UP
                   : LB_DOWN;
    return r[1] < 16 && r[0] >> 6 != 3 ? LB_UP : LB_DOWN; /* else: not synchronised */
}

/* GTP Echo Request: GTP-U (TS 29.281) on its own port, elsewhere GTPv2-C (TS 29.274) or,
 * if asked for, GTPv1-C (TS 29.060). Version 1 has one format for both planes. */
#define LB_GTPU_PORT 2152
static int lb_gtp_v1(const lb_req_t *q) {
    return q->port == LB_GTPU_PORT || q->arg[0];
}
static int lb_gtp_build(lb_req_t *q) {
    uint8_t *p = q->req;
    p[1] = 1; /* Echo Request */
    if (lb_gtp_v1(q)) {
        p[0] = 0x32; /* version 1, GTP, sequence number present; TEID 0 */
        lb_put16(p + 2, 4);
        q->len = 12;
        return RAND_bytes(p + 8, 2) == 1;
    }
    p[0] = 0x40; /* version 2, no TEID */
    lb_put16(p + 2, 9);
    p[8] = 3; /* Recovery, length 1, restart counter 0 */
    lb_put16(p + 9, 1);
    q->len = 13;
    return RAND_bytes(p + 4, 3) == 1;
}
static int lb_gtp_judge(const lb_req_t *q, const uint8_t *r, int n) {
    if (n < 8)
        return LB_NOT_OURS;
    if (lb_gtp_v1(q))
        return n >= 12 && r[0] >> 5 == 1 && r[1] == 2 && memcmp(r + 8, q->req + 8, 2) == 0
                   ? LB_UP
                   : LB_NOT_OURS;
    /* A GTPv1-C node may answer Version Not Supported, in its own version's format: it is
     * there, and that is the question. Others say nothing, hence gtp=v1. */
    if (r[1] == 3)
        return LB_UP;
    return r[0] >> 5 == 2 && r[1] == 2 && memcmp(r + 4, q->req + 4, 3) == 0 ? LB_UP : LB_NOT_OURS;
}

/* PFCP Heartbeat Request (TS 29.244). The Recovery Time Stamp must not change while
 * dnsd runs: a new one means a restart. Probe thread only. */
static int lb_pfcp_build(lb_req_t *q) {
    static uint32_t started;
    if (!started)
        started = (uint32_t) ((uint64_t) time(NULL) + 2208988800u); /* since 1900 */
    uint8_t *p = q->req;
    p[0] = 0x20; /* version 1, no SEID */
    p[1] = 1;    /* Heartbeat Request */
    lb_put16(p + 2, 12);
    lb_put16(p + 8, 96); /* Recovery Time Stamp */
    lb_put16(p + 10, 4);
    lb_put32(p + 12, started);
    q->len = 16;
    return RAND_bytes(p + 4, 3) == 1;
}
static int lb_pfcp_judge(const lb_req_t *q, const uint8_t *r, int n) {
    if (n < 8 || r[0] >> 5 != 1 || memcmp(r + 4, q->req + 4, 3) != 0)
        return LB_NOT_OURS;
    return r[1] == 2 || r[1] == 11 /* Version Not Supported */ ? LB_UP : LB_NOT_OURS;
}

/* RADIUS Status-Server (RFC 5997), signed with a Message-Authenticator. */
static int lb_radius_build(lb_req_t *q) {
    static const char nas[] = "dnsd";
    uint8_t *p = q->req;
    int off = 20;
    p[0] = 12; /* Status-Server */
    if (RAND_bytes(p + 1, 1) != 1 || RAND_bytes(p + 4, 16) != 1)
        return 0;
    p[off] = 80; /* Message-Authenticator, zero while it is computed */
    p[off + 1] = 18;
    const int mac = off + 2;
    off += 18;
    p[off] = 32; /* NAS-Identifier */
    p[off + 1] = 2 + sizeof(nas) - 1;
    memcpy(p + off + 2, nas, sizeof(nas) - 1);
    off += p[off + 1];
    lb_put16(p + 2, (uint32_t) off);
    q->len = off;
    uint8_t md[EVP_MAX_MD_SIZE];
    unsigned int ml = 0;
    if (!HMAC(EVP_md5(), q->secret, (int) strlen(q->secret), p, (size_t) off, md, &ml) || ml != 16)
        return 0;
    memcpy(p + mac, md, 16);
    return 1;
}
static int lb_radius_judge(const lb_req_t *q, const uint8_t *r, int n) {
    int len = n >= 20 ? r[2] << 8 | r[3] : 0;
    if (len < 20 || len > n || r[1] != q->req[1])
        return LB_NOT_OURS;
    /* Response Authenticator = MD5(code, id, length, request authenticator, attributes, secret) */
    uint8_t md[EVP_MAX_MD_SIZE];
    unsigned int ml = 0;
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    int ok = c && EVP_DigestInit_ex(c, EVP_md5(), NULL) == 1 && EVP_DigestUpdate(c, r, 4) == 1 &&
             EVP_DigestUpdate(c, q->req + 4, 16) == 1 &&
             EVP_DigestUpdate(c, r + 20, (size_t) len - 20) == 1 &&
             EVP_DigestUpdate(c, q->secret, strlen(q->secret)) == 1 &&
             EVP_DigestFinal_ex(c, md, &ml) == 1 && ml == 16 && CRYPTO_memcmp(md, r + 4, 16) == 0;
    EVP_MD_CTX_free(c);
    if (!ok)
        return LB_NOT_OURS;
    /* Access-Accept from an authentication port, Accounting-Response from the other */
    return r[0] == 2 || r[0] == 5 ? LB_UP : LB_DOWN;
}

/* QUIC: an Initial packet of a version nobody has. The server must offer its own in a
 * Version Negotiation packet (RFC 9000 section 6), which costs it no connection. It need
 * not look past the connection ids, but some do: the rest is laid out as in version 1. */
static int lb_quic_build(lb_req_t *q) {
    uint8_t *p = q->req;
    q->len = LB_REQ_MAX; /* smaller ones are dropped */
    if (RAND_bytes(p, q->len) != 1)
        return 0;
    p[0] = 0xc0;
    lb_put32(p + 1, 0x1a2a3a4a); /* reserved to force version negotiation */
    p[5] = 8;                    /* destination connection id */
    p[14] = 8;                   /* source connection id */
    p[23] = 0;                   /* no token */
    lb_put16(p + 24, 0x4000 | (LB_REQ_MAX - 26));
    return 1;
}
static int lb_quic_judge(const lb_req_t *q, const uint8_t *r, int n) {
    static const uint8_t none[4] = {0};
    return n >= 27 && (r[0] & 0x80) && memcmp(r + 1, none, 4) == 0 &&
                   memcmp(r + 5, q->req + 14, 9) == 0 && memcmp(r + 14, q->req + 5, 9) == 0
               ? LB_UP
               : LB_NOT_OURS;
}

static const struct {
    int (*build)(lb_req_t *q);                                  /* 0 = cannot */
    int (*judge)(const lb_req_t *q, const uint8_t *rep, int n); /* LB_UP, _DOWN, _NOT_OURS */
} lb_exchanges[LB_PROBE_COUNT] = {
    [LB_PROBE_ICMP] = {lb_icmp_build, lb_icmp_judge},
    [LB_PROBE_DNS] = {lb_dns_build, lb_dns_judge},
    [LB_PROBE_SIP] = {lb_sip_build, lb_sip_judge},
    [LB_PROBE_NTP] = {lb_ntp_build, lb_ntp_judge},
    [LB_PROBE_GTP] = {lb_gtp_build, lb_gtp_judge},
    [LB_PROBE_PFCP] = {lb_pfcp_build, lb_pfcp_judge},
    [LB_PROBE_RADIUS] = {lb_radius_build, lb_radius_judge},
    [LB_PROBE_QUIC] = {lb_quic_build, lb_quic_judge},
};

/* Send the request and wait for its reply. The same request goes out again halfway, so
 * that one lost packet is not an outage. ICMP uses an unprivileged ping socket: dnsd
 * keeps no CAP_NET_RAW. */
static int lb_exchange_probe(const lb_health_entry_t *e, const char *secret, int timeout_ms) {
    struct sockaddr_storage ss;
    socklen_t slen = lb_sockaddr(e->ip, e->port, &ss);
    if (!slen)
        return LB_DOWN;
    int proto = e->proto != LB_PROBE_ICMP  ? 0
                : ss.ss_family == AF_INET6 ? IPPROTO_ICMPV6
                                           : IPPROTO_ICMP;
    int fd = lb_probe_socket(ss.ss_family, SOCK_DGRAM, proto, e->proto);
    if (fd < 0)
        return LB_UNKNOWN;
    int up = LB_DOWN;
    if (connect(fd, (struct sockaddr *) &ss, slen) != 0)
        goto out; /* no route */
    lb_req_t q = {.ip = e->ip, .port = e->port, .fd = fd, .arg = e->arg, .secret = secret};
    if (!lb_exchanges[e->proto].build(&q)) {
        up = LB_UNKNOWN;
        goto out;
    }
    uint8_t rep[4096];
    const long start = lb_now_ms();
    int verdict = LB_NOT_OURS;
    for (int try = 0; try < 2 && verdict == LB_NOT_OURS; try++) {
        const long until = start + (try ? timeout_ms : timeout_ms / 2);
        if (send(fd, q.req, (size_t) q.len, 0) < 0)
            break;
        long left;
        while (verdict == LB_NOT_OURS && (left = until - lb_now_ms()) > 0) {
            struct pollfd p = {.fd = fd, .events = POLLIN};
            if (poll(&p, 1, (int) left) <= 0)
                continue;
            ssize_t n = recv(fd, rep, sizeof(rep), 0);
            if (n >= 0)
                verdict = lb_exchanges[e->proto].judge(&q, rep, (int) n);
            else if (errno != EAGAIN && errno != EINTR)
                break; /* an ICMP error came back: port or host unreachable */
        }
    }
    up = verdict == LB_UP ? LB_UP : LB_DOWN;
out:
    close(fd);
    return up;
}

/* Read `name`'s stored A+AAAA addresses (from its owning zone) into out[],
 * returning the count. Skips ddns:* leases — only zone:* RRsets are balanced. */
static int lb_addrs_for_name(const char *name, char out[][INET6_ADDRSTRLEN], int cap) {
    int n = 0;
    zone_entry_t *z = zone_for_qname(name);
    const char *zn = z ? z->name : g_zone_name;
    const char *types[2] = {"A", "AAAA"};
    for (int t = 0; t < 2 && n < cap; t++) {
        char key[800];
        snprintf(key, sizeof(key), "zone:%.255s:%s:%.255s", zn, types[t], name);
        char val[512];
        if (!vk_get(key, val, sizeof(val)) || !val[0])
            continue;
        char *pipe = strchr(val, '|');
        char *p = pipe ? pipe + 1 : val; /* skip the ttl| prefix */
        char *sp = NULL;
        for (char *ip = strtok_r(p, "|", &sp); ip && n < cap; ip = strtok_r(NULL, "|", &sp))
            safe_strcpy(out[n++], ip, INET6_ADDRSTRLEN);
    }
    return n;
}

/* Split "name[:port][/check[=arg]]" in place. Returns NULL, or why it is refused. */
static const char *lb_parse_target(char *tok, int *port, lb_probe_t *proto, const char **arg) {
    *proto = LB_PROBE_TCP;
    *port = 0;
    *arg = "";
    tok[strcspn(tok, " ")] = 0;
    char *slash = strchr(tok, '/');
    int known = 1;
    if (slash) {
        *slash++ = 0;
        char *eq = strchr(slash, '=');
        if (eq) {
            *eq++ = 0;
            *arg = eq;
        }
        known = 0;
        for (int p = 0; p < LB_PROBE_COUNT; p++)
            if (strcasecmp(slash, lb_probes[p].name) == 0) {
                *proto = (lb_probe_t) p;
                known = 1;
            }
    }
    /* "name:port" — a colon is unambiguous here (DNS names carry none). */
    char *colon = strrchr(tok, ':');
    if (colon) {
        *colon = 0;
        *port = atoi(colon + 1);
        if (*port <= 0 || *port > 65535)
            *port = 0;
    }
    if (!known)
        return "no such check";
    if (**arg && *proto == LB_PROBE_GTP && strcasecmp(*arg, "v1") != 0)
        return "gtp only takes =v1";
    if (lb_is_load(*proto) &&
        (!**arg || strlen(*arg) > 32 ||
         strspn(*arg, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-") !=
             strlen(*arg)))
        return "it needs the name of a profile (config:lb_probe:<name>)";
    if (**arg && *proto != LB_PROBE_DNS && *proto != LB_PROBE_GTP && !lb_is_load(*proto))
        return "this check takes no argument";
    const int def = lb_probes[*proto].port;
    if (def == LB_PORT_NONE)
        return colon ? "icmp takes no port" : NULL;
    if (!*port && def == LB_PORT_NEEDED)
        return "sctp needs a port";
    if (!*port)
        *port = def;
    return NULL;
}

static int lb_same_check(const lb_health_entry_t *a, const lb_health_entry_t *b) {
    return a->port == b->port && a->proto == b->proto && strcmp(a->ip, b->ip) == 0 &&
           strcasecmp(a->arg, b->arg) == 0;
}

/* Where the secret of this check is kept; NULL if it needs none. */
static const char *lb_secret_key(lb_probe_t proto) {
    if (proto == LB_PROBE_RADIUS)
        return "config:lb_radius_secret";
    return NULL;
}

/* Read it; 0 if there is none to use, logged once. */
static int lb_secret_load(const char *key, lb_probe_t proto, char *out, size_t sz) {
    static uint8_t warned[LB_PROBE_COUNT];
    int ok = vk_read_secret(key, out, sz, NULL) == SEC_READ_OK && out[0];
    if (!ok) {
        out[0] = 0;
        if (!warned[proto])
            dns_log(LOG_WARNING,
                    "[LB] cannot run %s checks: %s is not set or cannot be read; those addresses "
                    "stay served\n",
                    lb_proto_name(proto), key);
    }
    warned[proto] = !ok;
    return ok;
}

/* Ask for the load. The profile is read each time: an operator who corrects it sees the
 * effect at once. Without one the address stays served, with its load not known. */
static void lb_load_probe(lb_health_entry_t *e, int timeout_ms) {
    enum { SZ = 8192 };
    char key[96], *profile = calloc(3, SZ);
    e->up = LB_UNKNOWN;
    if (!profile)
        return;
    char *secret = profile + SZ, *ca = secret + SZ;
    snprintf(key, sizeof(key), "config:lb_probe:%.32s", e->arg);
    int have = vk_get(key, profile, SZ);
    if (!have) {
        snprintf(e->why, sizeof(e->why), "%s is not set or cannot be read", key);
        goto out;
    }
    snprintf(key, sizeof(key), "config:lb_probe_ca:%.32s", e->arg);
    if (!vk_get(key, ca, SZ))
        ca[0] = 0;
    snprintf(key, sizeof(key), "config:lb_probe_secret:%.32s", e->arg);
    if (vk_read_secret(key, secret, SZ, NULL) < 0) {
        snprintf(e->why, sizeof(e->why), "%s cannot be read", key);
        goto out;
    }
    lbl_target_t t = {.kind = e->proto == LB_PROBE_SNMP ? LBL_SNMP : LBL_PROMETHEUS,
                      .name = e->name,
                      .ip = e->ip,
                      .port = e->port,
                      .timeout_ms = timeout_ms,
                      .profile = profile,
                      .secret = secret,
                      .ca_pem = ca};
    lbl_result_t res;
    lbl_probe(&t, &res);
    e->load = res.load;
    e->up = res.up < 0 ? LB_UNKNOWN : res.up ? LB_UP : LB_DOWN;
    safe_strcpy(e->why, res.why, sizeof(e->why));
out:
    OPENSSL_cleanse(profile, 3 * SZ);
    free(profile);
}

/* One probe round: gather every address behind every configured target, probe
 * it, and swap in the fresh up/down table. Transitions are logged. */
static void lb_health_probe_round(void) {
    static char seen[1024]; /* the targets whose mistakes are already logged */
    char targets[1024];
    safe_strcpy(targets, g_lb_health_targets, sizeof(targets));
    const int changed = strcmp(seen, targets) != 0;
    safe_strcpy(seen, targets, sizeof(seen));
    const int timeout_ms = g_lb_health_timeout_ms > 0 ? g_lb_health_timeout_ms : 1000;
    lb_health_entry_t *next = calloc(LB_HEALTH_MAX, sizeof(lb_health_entry_t));
    if (!next)
        return;
    int nn = 0, secret_ok = 1;
    const char *secret_of = NULL; /* the key that secret was read from */
    char secret[256] = "";
    char *sp = NULL;
    for (char *tok = strtok_r(targets, ",", &sp); tok && nn < LB_HEALTH_MAX;
         tok = strtok_r(NULL, ",", &sp)) {
        while (*tok == ' ')
            tok++;
        if (!*tok)
            continue;
        int port;
        lb_probe_t proto;
        const char *arg;
        const char *bad = lb_parse_target(tok, &port, &proto, &arg);
        if (bad) {
            if (changed)
                dns_log(LOG_WARNING, "[LB] health target '%s' ignored: %s\n", tok, bad);
            continue;
        }
        if (proto == LB_PROBE_DNS && !*arg) { /* its own zone */
            zone_entry_t *z = zone_for_qname(tok);
            arg = z ? z->name : g_zone_name;
        }
        const char *skey = lb_secret_key(proto);
        if (skey && (!secret_of || strcmp(skey, secret_of) != 0)) {
            secret_ok = lb_secret_load(skey, proto, secret, sizeof(secret));
            secret_of = skey;
        }
        char addrs[LB_MAX_ADDRS][INET6_ADDRSTRLEN];
        int na = lb_addrs_for_name(tok, addrs, LB_MAX_ADDRS);
        /* A multihomed SCTP server is probed on one address, the first of the record
         * that answers; the others it announces share the result. */
        lb_peers_t peers = {0};
        for (int a = 0; a < na && nn < LB_HEALTH_MAX; a++) {
            lb_health_entry_t *e = &next[nn];
            safe_strcpy(e->name, tok, sizeof(e->name));
            safe_strcpy(e->ip, addrs[a], sizeof(e->ip));
            e->port = port;
            e->proto = proto;
            safe_strcpy(e->arg, arg, sizeof(e->arg));
            e->when = lb_now_ms();
            e->load = -1;
            int known = 0;
            for (int j = 0; j < nn && !known; j++)
                if (lb_same_check(&next[j], e)) {
                    e->up = next[j].up;
                    e->load = next[j].load;
                    safe_strcpy(e->why, next[j].why, sizeof(e->why));
                    known = 1;
                }
            struct in6_addr a6;
            if (!known && peers.n && lb_addr6(e->ip, &a6))
                for (int j = 0; j < peers.n && !known; j++)
                    if (memcmp(&peers.a[j], &a6, sizeof(a6)) == 0) {
                        e->up = LB_UP;
                        known = 1;
                    }
            /* passed not long ago (only this thread writes the table) */
            for (int j = 0; j < g_lb_health_count && !known && lb_probes[proto].min_gap; j++)
                if (lb_same_check(&g_lb_health[j], e) && g_lb_health[j].up == LB_UP &&
                    e->when - g_lb_health[j].when < lb_probes[proto].min_gap * 1000L) {
                    e->when = g_lb_health[j].when;
                    e->up = LB_UP;
                    known = 1;
                }
            if (!known) {
                if (skey && !secret_ok) {
                    e->up = LB_UNKNOWN;
                } else if (lb_is_load(proto)) {
                    lb_load_probe(e, timeout_ms);
                } else if (lb_exchanges[proto].build) {
                    e->up = lb_exchange_probe(e, secret, timeout_ms);
                } else {
                    lb_peers_t got = {0};
                    e->up = lb_connect_probe(e, timeout_ms, &got);
                    for (int j = 0; j < got.n && peers.n < LB_MAX_ADDRS; j++)
                        peers.a[peers.n++] = got.a[j];
                }
            }
            nn++;
        }
    }
    OPENSSL_cleanse(secret, sizeof(secret));
    /* Swap the table in, logging only the addresses whose state changed. */
    pthread_mutex_lock(&g_lb_health_mutex);
    for (int i = 0; i < nn; i++) {
        int prev = LB_UNKNOWN;
        const char *why = "";
        for (int j = 0; j < g_lb_health_count; j++)
            if (lb_same_check(&g_lb_health[j], &next[i]) &&
                strcmp(g_lb_health[j].name, next[i].name) == 0) {
                prev = g_lb_health[j].up;
                why = g_lb_health[j].why;
                break;
            }
        if (strcmp(why, next[i].why) != 0)
            dns_log(next[i].why[0] ? LOG_WARNING : LOG_NOTICE, "[LB] %s %s (%s=%s, port %d): %s\n",
                    next[i].name, next[i].ip, lb_proto_name(next[i].proto), next[i].arg,
                    next[i].port, next[i].why[0] ? next[i].why : "answers again");
        if (next[i].load >= 0)
            dns_log(LOG_DEBUG, "[LB] %s %s load %d%%\n", next[i].name, next[i].ip, next[i].load);
        if (prev != next[i].up)
            dns_log(LOG_NOTICE, "[LB] %s %s (%s, port %d) is %s\n", next[i].name, next[i].ip,
                    lb_proto_name(next[i].proto), next[i].port,
                    next[i].up == LB_UP     ? "UP"
                    : next[i].up == LB_DOWN ? "DOWN"
                                            : "UNKNOWN");
    }
    lb_health_entry_t *old = g_lb_health;
    g_lb_health = next;
    g_lb_health_count = nn;
    pthread_mutex_unlock(&g_lb_health_mutex);
    free(old);
}

static void *lb_health_thread(void *arg) {
    (void) arg;
    for (;;) {
        if (g_lb_health_enabled) /* without targets too: that empties the table */
            lb_health_probe_round();
        int interval = g_lb_health_interval > 0 ? g_lb_health_interval : 10;
        sleep((unsigned) interval);
    }
    return NULL;
}

static void *ddns_sweeper_thread(void *arg) {
    (void) arg;
    ddns_lease_t *prev = NULL;
    int nprev = 0;
    for (;;) {
        int interval = g_ddns_sweep_secs > 0 ? g_ddns_sweep_secs : 30;
        sleep((unsigned) interval);
        if (g_ddns_sweep_secs <= 0 || g_zone_secondary || !store_ok())
            continue; /* disabled, nothing to compare with, or a secondary owns no leases to sweep
                       */

        /* Build this tick's snapshot: every live ddns:* key + its value. A
         * Valkey error returns -1 (vs 0 for genuinely empty) — skip the tick and
         * keep the previous baseline rather than mistaking the blip for a mass
         * expiry that would replay bogus deletes. */
        char **keys = NULL;
        int nk = vk_list_keys_strict("ddns:*", &keys);
        if (nk < 0)
            continue;
        if (nk > DDNS_SWEEP_MAX) { /* implausible; don't trust this snapshot */
            for (int i = 0; i < nk; i++)
                free(keys[i]);
            free(keys);
            continue;
        }
        ddns_lease_t *cur = NULL;
        int ncur = 0;
        if (nk > 0)
            cur = calloc((size_t) nk, sizeof(ddns_lease_t));
        if (nk > 0 && !cur) { /* OOM — skip the tick, keep the baseline */
            for (int i = 0; i < nk; i++)
                free(keys[i]);
            free(keys);
            continue;
        }
        for (int i = 0; i < nk; i++) {
            char val[768] = "";
            vk_get(keys[i], val, sizeof(val)); /* best-effort; existence is what matters */
            cur[ncur].key = strdup(keys[i]);
            cur[ncur].val = strdup(val);
            if (cur[ncur].key && cur[ncur].val)
                ncur++;
        }
        if (cur)
            qsort(cur, (size_t) ncur, sizeof(ddns_lease_t), ddns_key_cmp);
        for (int i = 0; i < nk; i++)
            free(keys[i]);
        free(keys);

        /* A lease present last tick but absent now has expired. Batch one NOTIFY
         * per affected zone (dedup by name). */
        char notified[MAX_ZONES][256];
        int nnotified = 0;
        for (int i = 0; i < nprev; i++) {
            ddns_lease_t want = {.key = prev[i].key, .val = NULL};
            if (cur && bsearch(&want, cur, (size_t) ncur, sizeof(ddns_lease_t), ddns_key_cmp))
                continue; /* still present */
            char zn[256];
            ddns_replay_expiry(&prev[i], zn, sizeof(zn));
            if (!zn[0])
                continue;
            int seen = 0;
            for (int j = 0; j < nnotified; j++)
                if (strcasecmp(notified[j], zn) == 0) {
                    seen = 1;
                    break;
                }
            if (!seen && nnotified < MAX_ZONES)
                safe_strcpy(notified[nnotified++], zn, sizeof(notified[0]));
        }
        for (int j = 0; j < nnotified; j++)
            notify_one_zone(notified[j]);

        /* Adopt this tick's snapshot as the baseline for the next. */
        for (int i = 0; i < nprev; i++) {
            free(prev[i].key);
            free(prev[i].val);
        }
        free(prev);
        prev = cur;
        nprev = ncur;
    }
    return NULL;
}

/* ==========================================================================
 * RFC 9665 SRP / RFC 9664 lease-expiry sweeper
 *
 * Same silent-Valkey-TTL-expiry problem ddns_sweeper_thread solves above,
 * applied to srp:* — a LEASE-driven A/AAAA/SRV/TXT/PTR key vanishing (or a
 * KEY-LEASE-driven OWNER key vanishing) fires no event on its own. Tick-diff
 * against the previous snapshot exactly like the DDNS sweeper; the one
 * difference is OWNER keys are never journaled/notified — they are
 * primary-only FCFS bookkeeping, not zone content a secondary replicates
 * (a secondary never processes UPDATE, so it never needs to know who owns a
 * name). A vanished OWNER just silently frees the name for a new claimant.
 * ======================================================================= */
typedef struct {
    char *key;
    char *val;
} srp_lease_t;

#define SRP_SWEEP_MAX 100000

static int srp_lease_cmp(const void *a, const void *b) {
    const srp_lease_t *la = a;
    const srp_lease_t *lb = b;
    return strcmp(la->key, lb->key);
}

/* Parse "srp:<zone>:<type>:<name>" (name may itself contain colons — true
 * for a PTR key, "<browse>:<instance>" — the split only needs the first two
 * colons to separate zone/type; everything after the second belongs to
 * <name> verbatim). Returns 0 on success, -1 if malformed. */
static int srp_key_split(const char *key, char *zone, size_t zcap, char *type, size_t tcap,
                         char *name, size_t ncap) {
    if (strncmp(key, "srp:", 4) != 0)
        return -1;
    const char *z = key + 4;
    const char *c1 = strchr(z, ':');
    if (!c1)
        return -1;
    const char *t = c1 + 1;
    const char *c2 = strchr(t, ':');
    if (!c2)
        return -1;
    const char *nm = c2 + 1;
    if ((size_t) (c1 - z) >= zcap || (size_t) (c2 - t) >= tcap || strlen(nm) >= ncap)
        return -1;
    memcpy(zone, z, (size_t) (c1 - z));
    zone[c1 - z] = 0;
    memcpy(type, t, (size_t) (c2 - t));
    type[c2 - t] = 0;
    safe_strcpy(name, nm, ncap);
    return 0;
}

/* Replay one vanished srp:* key. OWNER keys are bookkeeping-only (no
 * replication); every other type is real zone content and gets the usual
 * serial_bump + ixfr_journal_append('D'). Returns the owning zone name via
 * zname_out (empty if nothing to notify — OWNER, or an unknown zone). */
static void srp_replay_expiry(const srp_lease_t *l, char *zname_out, size_t zcap) {
    zname_out[0] = 0;
    char zone[256], type[16], name[256];
    if (srp_key_split(l->key, zone, sizeof(zone), type, sizeof(type), name, sizeof(name)) != 0)
        return;
    if (strcmp(type, "OWNER") == 0) {
        dns_log(LOG_NOTICE, "[SRP] key-lease expired, name freed: %s %s\n", zone, name);
        return;
    }
    zone_entry_t *z = NULL;
    pthread_mutex_lock(&g_zones_mutex);
    for (int i = 0; i < g_zone_count; i++)
        if (g_zones[i].active && strcasecmp(g_zones[i].name, zone) == 0) {
            z = &g_zones[i];
            break;
        }
    pthread_mutex_unlock(&g_zones_mutex);
    if (!z)
        return;
    uint32_t next = serial_bump(z);
    ixfr_journal_append(z->name, next, 'D', name, l->val ? l->val : "");
    safe_strcpy(zname_out, z->name, zcap);
    dns_log(LOG_NOTICE, "[SRP] lease expired: %s %s %s — serial %u->%u\n", zone, type, name,
            next - 1, next);
}

static void *srp_sweeper_thread(void *arg) {
    (void) arg;
    srp_lease_t *prev = NULL;
    int nprev = 0;
    for (;;) {
        int interval = g_srp_sweep_secs > 0 ? g_srp_sweep_secs : 60;
        sleep((unsigned) interval);
        if (!g_srp_enabled || g_srp_sweep_secs <= 0 || g_zone_secondary || !store_ok())
            continue;

        char **keys = NULL;
        int nk = vk_list_keys_strict("srp:*", &keys);
        if (nk < 0)
            continue; /* Valkey error, not "empty" — keep the previous baseline */
        if (nk > SRP_SWEEP_MAX) {
            for (int i = 0; i < nk; i++)
                free(keys[i]);
            free(keys);
            continue;
        }
        srp_lease_t *cur = NULL;
        int ncur = 0;
        if (nk > 0)
            cur = calloc((size_t) nk, sizeof(srp_lease_t));
        if (nk > 0 && !cur) {
            for (int i = 0; i < nk; i++)
                free(keys[i]);
            free(keys);
            continue;
        }
        for (int i = 0; i < nk; i++) {
            char val[768] = "";
            vk_get(keys[i], val, sizeof(val));
            cur[ncur].key = strdup(keys[i]);
            cur[ncur].val = strdup(val);
            if (cur[ncur].key && cur[ncur].val)
                ncur++;
        }
        if (cur)
            qsort(cur, (size_t) ncur, sizeof(srp_lease_t), srp_lease_cmp);
        for (int i = 0; i < nk; i++)
            free(keys[i]);
        free(keys);

        char notified[MAX_ZONES][256];
        int nnotified = 0;
        for (int i = 0; i < nprev; i++) {
            srp_lease_t want = {.key = prev[i].key, .val = NULL};
            if (cur && bsearch(&want, cur, (size_t) ncur, sizeof(srp_lease_t), srp_lease_cmp))
                continue;
            char zn[256];
            srp_replay_expiry(&prev[i], zn, sizeof(zn));
            if (!zn[0])
                continue;
            int seen = 0;
            for (int j = 0; j < nnotified; j++)
                if (strcasecmp(notified[j], zn) == 0) {
                    seen = 1;
                    break;
                }
            if (!seen && nnotified < MAX_ZONES)
                safe_strcpy(notified[nnotified++], zn, sizeof(notified[0]));
        }
        for (int j = 0; j < nnotified; j++)
            notify_one_zone(notified[j]);

        for (int i = 0; i < nprev; i++) {
            free(prev[i].key);
            free(prev[i].val);
        }
        free(prev);
        prev = cur;
        nprev = ncur;
    }
    return NULL;
}

/* ==========================================================================
 * DNS packet dispatch (shared by UDP / DoT / DoH)
 * ======================================================================= */
static int dns_process_inner(const uint8_t *pkt, int plen, uint8_t *resp, int resp_len, int is_tcp,
                             const client_addr_t *cip) {
    if (plen < 12)
        return -1;
    const dns_hdr_t *h = (const dns_hdr_t *) pkt;
    uint16_t op = ntohs(h->flags) & DNS_OPCODE_MASK;
    if (op == DNS_OPCODE_QUERY) {
        vk_prefetch_clear();
        t_rcache_query = 1;
        int rc = build_query_resp(pkt, plen, resp, resp_len, is_tcp, cip);
        t_rcache_query = 0;
        vk_prefetch_clear(); /* PERF-003: prefetched values belong to this request only */
        return rc;
    }
    if (op == DNS_OPCODE_UPDATE)
        return handle_update(pkt, plen, resp, cip);
    if (op == DNS_OPCODE_NOTIFY) {
        /* Accept and acknowledge NOTIFY. On a secondary, a NOTIFY from the
         * configured master triggers an immediate refresh (RFC 1996 §4.7,
         * hidden-master plan Gap 5). Verify the source (RFC 1996 §3.10) so a
         * stranger can't make us re-pull on demand; the pull itself is TLS-
         * authenticated regardless. */
        dns_hdr_t *rh = (dns_hdr_t *) resp;
        rh->id = h->id;
        rh->flags = htons(DNS_QR | DNS_OPCODE_NOTIFY | DNS_RCODE_NOERROR);
        rh->qdcount = rh->ancount = rh->nscount = rh->arcount = 0;
        if (g_zone_secondary && g_primary_host[0] && cip) {
            /* CSA-DOS-006: with a TSIG key configured the NOTIFY must carry a
             * TSIG that verifies (a UDP source address alone is spoofable) —
             * same handling as UPDATE and transfers. */
            int signed_ok = 0;
            if (g_tsig_secret_invalid || g_tsig_secret_len > 0) {
                tsig_rr_t treq;
                memset(&treq, 0, sizeof(treq));
                uint16_t qid = ntohs(h->id);
                int has_tsig = tsig_find(pkt, plen, &treq) != NULL;
                int trc = (has_tsig && !g_tsig_secret_invalid) ? tsig_verify(pkt, plen, &treq)
                                                               : TSIG_BADKEY;
                if (trc != TSIG_OK) {
                    dns_log(LOG_WARNING,
                            "[NOTIFY] NOTAUTH — %s NOTIFY while a TSIG key is "
                            "configured; not refreshing\n",
                            has_tsig ? "badly signed" : "unsigned");
                    rh->flags = htons(DNS_QR | DNS_OPCODE_NOTIFY | DNS_RCODE_NOTAUTH);
                    if (!has_tsig)
                        return 12;
                    if (trc == TSIG_BADTIME)
                        return tsig_append_badtime(resp, 12, resp_len, qid, &treq);
                    return tsig_append_error_unsigned(resp, 12, resp_len, qid, &treq,
                                                      trc == TSIG_BADKEY ? TSIG_ERR_BADKEY
                                                                         : TSIG_ERR_BADSIG);
                }
                signed_ok = 1;
            }
            if (addr_is_primary(cip)) {
                dns_log(LOG_NOTICE, "[NOTIFY] from master — triggering refresh\n");
                xfr_refresh_kick();
            } else {
                dns_log(LOG_NOTICE, "[NOTIFY] ignored (source is not the configured master)\n");
            }
            if (signed_ok)
                return tsig_append(resp, 12, resp_len, ntohs(h->id), 0);
        } else {
            dns_log(LOG_NOTICE, "[NOTIFY] Received NOTIFY\n");
        }
        return 12;
    }
    dns_hdr_t *rh = (dns_hdr_t *) resp;
    rh->id = h->id;
    rh->flags = htons(DNS_QR | DNS_RCODE_NOTIMP);
    rh->qdcount = rh->ancount = rh->nscount = rh->arcount = 0;
    return 12;
}
/* A query that carries a TSIG gets a signed reply (RFC 8945 §5.3), or NOTAUTH
 * when its signature does not verify (§5.2). Standard secondaries sign the SOA
 * query that precedes a transfer and drop an unsigned reply. Returns the reply
 * length, or -2 when the query is to be handled as unsigned. */
static int tsig_query(const uint8_t *pkt, int plen, uint8_t *resp, int resp_len, int is_tcp,
                      const client_addr_t *cip) {
    const dns_hdr_t *h = (const dns_hdr_t *) pkt;
    if (plen < 12 || plen > BUF_SIZE || (g_tsig_secret_len <= 0 && !g_tsig_secret_invalid) ||
        (ntohs(h->flags) & (DNS_QR | DNS_OPCODE_MASK)) != DNS_OPCODE_QUERY || h->arcount == 0)
        return -2;
    tsig_rr_t t;
    memset(&t, 0, sizeof(t));
    const uint8_t *trr = tsig_find(pkt, plen, &t);
    if (!trr)
        return -2;
    uint16_t qid = ntohs(h->id);
    int trc = g_tsig_secret_invalid ? TSIG_BADKEY : tsig_verify(pkt, plen, &t);
    int room = tsig_rr_size(32, 0);
    if (trc == TSIG_OK && room > 0) {
        uint8_t q[BUF_SIZE];
        int ql = (int) (trr - pkt);
        memcpy(q, pkt, (size_t) ql);
        dns_hdr_t *qh = (dns_hdr_t *) q;
        qh->arcount = htons((uint16_t) (ntohs(qh->arcount) - 1));
        t_tsig_room = room;
        int rc = dns_process_inner(q, ql, resp, resp_len - room, is_tcp, cip);
        t_tsig_room = 0;
        if (rc >= 12)
            rc = tsig_append(resp, rc, resp_len, qid, 0);
        g_tsig_req_mac_len = 0;
        return rc;
    }
    char qn[256];
    int qe = ntohs(h->qdcount) == 1 ? name_from_wire(pkt, plen, 12, qn, sizeof(qn)) : -1;
    int off = qe > 0 && qe + 4 <= plen && qe + 4 <= resp_len ? qe + 4 : 12;
    memcpy(resp, pkt, (size_t) off);
    dns_hdr_t *rh = (dns_hdr_t *) resp;
    rh->flags = htons((uint16_t) (DNS_QR | (ntohs(h->flags) & DNS_RD) | DNS_RCODE_NOTAUTH));
    rh->qdcount = htons(off > 12 ? 1 : 0);
    rh->ancount = rh->nscount = rh->arcount = 0;
    if (trc == TSIG_BADTIME)
        return tsig_append_badtime(resp, off, resp_len, qid, &t);
    return tsig_append_error_unsigned(resp, off, resp_len, qid, &t,
                                      trc == TSIG_BADSIG ? TSIG_ERR_BADSIG : TSIG_ERR_BADKEY);
}

/* Releases the request's zone keys when the reply is built, so a retired key is
 * not kept alive by an idle or finished thread. */
static int dns_process(const uint8_t *pkt, int plen, uint8_t *resp, int resp_len, int is_tcp,
                       const client_addr_t *cip) {
    int rc = tsig_query(pkt, plen, resp, resp_len, is_tcp, cip);
    if (rc == -2)
        rc = dns_process_inner(pkt, plen, resp, resp_len, is_tcp, cip);
    zone_select(NULL);
    return rc;
}

/* ==========================================================================
 * DNS-over-TLS thread (RFC 7858) — handles AXFR too
 * ======================================================================= */
typedef struct {
    int fd;
    client_addr_t addr;
    /* Set by the accepting listener (CSA-PROTO-002): 1 = DoT port, 0 = plain
     * TCP on the DNS port. dot_thread used to wrap EVERY stream connection
     * in TLS as soon as a certificate was loaded, so plain TCP/53 (every
     * TC=1 retry) broke, and without a certificate the DoT port answered in
     * cleartext. The listener knows; nothing is sniffed. */
    int is_tls;
    int relay; /* a listener for relays: a PROXY header from loopback names the client */
} dot_conn_t;

#define STREAM_HANDSHAKE_SECS 5 /* TLS handshake + first query */
#define STREAM_IDLE_SECS 30     /* between queries afterwards */

static void stream_set_timeouts(int fd, int secs) {
    struct timeval tv = {.tv_sec = secs};
    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) != 0 ||
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)) != 0)
        dns_log(LOG_WARNING, "[TCP] setsockopt timeout failed: %s\n", strerror(errno));
}

static void dot_thread_body(dot_conn_t *cp);
static void *dot_thread(void *arg) {
    dot_conn_t c;
    memcpy(&c, arg, sizeof(c));
    free(arg);
    dot_thread_body(&c); /* every exit path, incl. the AXFR hand-off, returns here */
    atomic_fetch_sub(&g_tcp_conns, 1);
    return NULL;
}

/* Hand an accepted stream connection to its own thread, bounded by
 * config:tcp_max_conns (CSA-DOS-002). The fd gets the short handshake/first-
 * query timeout before the thread starts, so a client that connects and
 * sends nothing — over TLS or not — is dropped after STREAM_HANDSHAKE_SECS. */
static void stream_accept(int cfd, const client_addr_t *addr, int is_tls, int relay) {
    if (atomic_fetch_add(&g_tcp_conns, 1) >= g_tcp_max_conns) {
        atomic_fetch_sub(&g_tcp_conns, 1);
        STAT_INC(g_stat_tcp_rejected);
        close(cfd);
        return;
    }
    stream_set_timeouts(cfd, STREAM_HANDSHAKE_SECS);
    dot_conn_t *c = malloc(sizeof(dot_conn_t));
    if (!c) {
        close(cfd);
        atomic_fetch_sub(&g_tcp_conns, 1);
        return;
    }
    c->fd = cfd;
    c->addr = *addr;
    c->is_tls = is_tls;
    c->relay = relay;
    pthread_t tid;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    if (pthread_create(&tid, &attr, dot_thread, c) != 0) {
        dns_log(LOG_WARNING, "[TCP] pthread_create failed — connection dropped\n");
        free(c);
        close(cfd);
        atomic_fetch_sub(&g_tcp_conns, 1);
    }
    pthread_attr_destroy(&attr);
}

/* The SHA-256 of the public key of the certificate the client proved it holds,
 * if it chains to config:mtls_ca_pem (policy cert=). */
static int dot_client_key_hash(SSL *ssl, uint8_t hash[PROXY_ID_HASH_LEN]) {
    X509 *cert = SSL_get1_peer_certificate(ssl);
    if (!cert)
        return 0;
    int ok = 0;
    unsigned char *der = NULL;
    int len = SSL_get_verify_result(ssl) == X509_V_OK
                  ? i2d_X509_PUBKEY(X509_get_X509_PUBKEY(cert), &der)
                  : -1;
    unsigned int hl = 0;
    if (len > 0 && EVP_Digest(der, (size_t) len, hash, &hl, EVP_sha256(), NULL) == 1)
        ok = hl == PROXY_ID_HASH_LEN;
    OPENSSL_free(der);
    X509_free(cert);
    return ok;
}

static void dot_thread_body(dot_conn_t *cp) {
    dot_conn_t c = *cp;
    SSL *ssl = NULL;
    if (c.is_tls) {
        pthread_mutex_lock(&g_tls_mutex);
        SSL_CTX *ctx = g_dot_ctx;
        if (ctx)
            ssl = SSL_new(ctx);
        pthread_mutex_unlock(&g_tls_mutex); /* never held across SSL_accept */
        if (!ssl) {
            /* DoT port with no certificate loaded: refuse rather than speak
             * cleartext on a port clients expect to be private. */
            close(c.fd);
            return;
        }
        if (SSL_set_fd(ssl, c.fd) != 1 || SSL_accept(ssl) <= 0) {
            ERR_print_errors_fp(stderr);
            SSL_free(ssl);
            close(c.fd);
            return;
        }
    }
    /* CSA-AUTH-006: apid/doqd prefix a PROXY v2 header carrying the real
     * client. Honoured only on the plain listener and only from loopback; a
     * malformed header from loopback closes the connection, as does silence. */
    uint8_t ph[PROXY_V2_MAX_HDR];
    int phl = 0;
    if (!c.is_tls && c.relay && proxy_v2_resolve_stream_hdr(c.fd, &c.addr, 0, ph, &phl) != 0) {
        close(c.fd);
        return;
    }
    t_cert_ok = ssl ? dot_client_key_hash(ssl, t_cert) : 0;
    char cip[INET6_ADDRSTRLEN];
    client_ntop(&c.addr, cip, sizeof(cip));
    int first_msg = 1;
    for (;;) {
        uint8_t lb[2];
        int got = 0;
        while (got < 2) {
            int n = ssl ? SSL_read(ssl, lb + got, 2 - got) : (int) recv(c.fd, lb + got, 2 - got, 0);
            if (n <= 0)
                goto dot_done;
            got += n;
        }
        uint16_t ml = (uint16_t) ((lb[0] << 8) | lb[1]);
        if (ml < 12 || ml > BUF_SIZE)
            break;
        uint8_t pkt[BUF_SIZE];
        got = 0;
        while (got < ml) {
            int n =
                ssl ? SSL_read(ssl, pkt + got, ml - got) : (int) recv(c.fd, pkt + got, ml - got, 0);
            if (n <= 0)
                goto dot_done;
            got += n;
        }
        relay_note(ph, phl, pkt, ml);
        if (first_msg) {
            /* Past the handshake / first-query window: normal idle timeout. A
             * transfer in progress is not idle (each send gets its own
             * STREAM_IDLE_SECS budget). */
            stream_set_timeouts(c.fd, STREAM_IDLE_SECS);
            first_msg = 0;
        }
        /* Check for AXFR */
        uint16_t qtype = 0;
        char axfr_qn[256] = "";
        {
            int a = name_from_wire(pkt, ml, 12, axfr_qn, sizeof(axfr_qn));
            if (a >= 0 && a + 1 < ml)
                qtype = get16(pkt, a);
        }
        if (qtype == 252 /*AXFR*/ || qtype == 251 /*IXFR*/) {
            axfr_conn_t *ac = malloc(sizeof(axfr_conn_t));
            if (!ac) {
                if (ssl) {
                    SSL_shutdown(ssl);
                    SSL_free(ssl);
                }
                close(c.fd);
                return;
            }
            ac->fd = c.fd;
            ac->ssl = ssl;
            ac->addr = c.addr;
            safe_strcpy(ac->zone, axfr_qn, sizeof(ac->zone));
            ac->ixfr = (qtype == 251); /* flag for IXFR vs AXFR */
            /* parse requested SOA serial from authority section of IXFR request */
            ac->ixfr_serial = 0;
            if (qtype == 251 && ml > 12) {
                /* authority section starts after question; scan for SOA */
                int sc = 12;
                char sn2[256];
                sc = name_from_wire(pkt, ml, sc, sn2, sizeof(sn2));
                if (sc > 0)
                    sc += 4; /* skip qtype+qclass */
                /* skip answer section (ancount=0 for IXFR requests) */
                /* scan authority for SOA — CSA-MEM-002: stop on an unparseable
                 * question and bounds-check each RR header before reading it */
                int ns_count = (sc > 0 && ml >= 12) ? ((pkt[8] << 8) | pkt[9]) : 0;
                for (int i = 0; i < ns_count && sc > 0 && sc < ml; i++) {
                    char rn2[256];
                    int ra = name_from_wire(pkt, ml, sc, rn2, sizeof(rn2));
                    if (ra < 0 || ra + 10 > ml)
                        break;
                    uint16_t rt2 = get16(pkt, ra);
                    uint16_t rdl2 = get16(pkt, ra + 8);
                    if (rt2 == DNS_TYPE_SOA && rdl2 >= 20) {
                        /* serial is after mname+rname wire names */
                        int sp = ra + 10;
                        char mn2[256];
                        sp = name_from_wire(pkt, ml, sp, mn2, sizeof(mn2));
                        if (sp > 0) {
                            char rn3[256];
                            sp = name_from_wire(pkt, ml, sp, rn3, sizeof(rn3));
                        }
                        if (sp > 0 && sp + 4 <= ml)
                            ac->ixfr_serial = get32(pkt, sp);
                        break;
                    }
                    sc = ra + 10 + rdl2;
                }
            }
            ac->query_id = ntohs(((dns_hdr_t *) pkt)->id);
            /* CSA-AUTH-005: with a TSIG key configured a transfer must carry a
             * TSIG that verifies (key name, algorithm, MAC, time) — in addition
             * to the IP ACL axfr_thread checks. Otherwise NOTAUTH with the TSIG
             * error, exactly as for UPDATE, and the connection is closed.
             * tsig_verify also stashes a verified request MAC for signing. */
            tsig_rr_t treq;
            int trc = tsig_verify(pkt, ml, &treq);
            if (g_tsig_secret_invalid || (g_tsig_secret_len > 0 && trc != TSIG_OK)) {
                uint8_t ref[BUF_SIZE];
                int qsec = (int) (sizeof(dns_hdr_t));
                {
                    char qn2[256];
                    int qa = name_from_wire(pkt, ml, 12, qn2, sizeof(qn2));
                    if (qa > 0 && qa + 4 <= ml)
                        qsec = qa + 4;
                }
                memcpy(ref, pkt, (size_t) qsec);
                dns_hdr_t *rh = (dns_hdr_t *) ref;
                rh->flags = htons(DNS_QR | DNS_RCODE_NOTAUTH);
                rh->qdcount = htons(qsec > 12 ? 1 : 0);
                rh->ancount = rh->nscount = rh->arcount = 0;
                int rlen = qsec;
                if (!g_tsig_secret_invalid) {
                    if (trc == TSIG_BADTIME)
                        rlen = tsig_append_badtime(ref, rlen, sizeof(ref), ac->query_id, &treq);
                    else if (trc != TSIG_ABSENT)
                        rlen = tsig_append_error_unsigned(
                            ref, rlen, sizeof(ref), ac->query_id, &treq,
                            trc == TSIG_BADKEY ? TSIG_ERR_BADKEY : TSIG_ERR_BADSIG);
                }
                char cs[INET6_ADDRSTRLEN];
                dns_log(LOG_WARNING, "[AXFR] NOTAUTH %s for %s — %s\n",
                        client_ntop(&c.addr, cs, sizeof(cs)), axfr_qn,
                        g_tsig_secret_invalid ? "TSIG secret invalid"
                        : trc == TSIG_ABSENT  ? "no TSIG (a key is configured)"
                                              : "TSIG did not verify");
                tcp_send_msg(c.fd, ssl, ref, rlen);
                free(ac);
                goto dot_done;
            }
            ac->tsig_ok = g_tsig_secret_len > 0 && trc == TSIG_OK;
            axfr_thread(ac);
            return;
        }
        char qn[256] = "?";
        uint16_t qt = 0;
        {
            int a = name_from_wire(pkt, ml, 12, qn, sizeof(qn));
            if (a >= 0 && a + 1 < ml)
                qt = get16(pkt, a);
        }
        dns_log(LOG_DEBUG, "[DoT ] %s %s %s\n", cip, type2str(qt), qn);
        struct timespec _dt0, _dt1;
        clock_gettime(CLOCK_MONOTONIC, &_dt0);
        uint8_t resp[BUF_SIZE];
        int rlen = dns_process(pkt, ml, resp, sizeof(resp), 1, &c.addr);
        clock_gettime(CLOCK_MONOTONIC, &_dt1);
        long _drtt =
            (long) ((_dt1.tv_sec - _dt0.tv_sec) * 1000000L + (_dt1.tv_nsec - _dt0.tv_nsec) / 1000L);
        if (rlen < 0)
            break;
        if (rlen >= 4) {
            uint8_t _rc = get16(resp, 2) & 0xF;
            int _an = rlen >= 8 ? get16(resp, 6) : 0;
            qlog_write(cip, qn, qt, _rc, _an, _drtt, "dot");
        }
        uint8_t rlb[2];
        rlb[0] = rlen >> 8;
        rlb[1] = rlen & 0xFF;
        if (ssl) {
            SSL_write(ssl, rlb, 2);
            SSL_write(ssl, resp, rlen);
        } else {
            send(c.fd, rlb, 2, 0);
            send(c.fd, resp, rlen, 0);
        }
    }
dot_done:
    if (ssl) {
        SSL_shutdown(ssl);
        SSL_free(ssl);
    }
    close(c.fd);
    return;
}

/* pki_spki_sha256 — SHA-256 of SubjectPublicKeyInfo (for TLSA 3 1 1) */
static int pki_spki_sha256(X509 *cert, uint8_t out[32]) {
    unsigned char *spki = NULL;
    int n = i2d_X509_PUBKEY(X509_get_X509_PUBKEY(cert), &spki);
    if (n <= 0)
        return 0;
    SHA256(spki, (size_t) n, out);
    OPENSSL_free(spki);
    return 1;
}

/* ==========================================================================
 * HTTP(S) API + DoH handler
 * ======================================================================= */
/* ==========================================================================
 * Localhost-only observability endpoint (migration Step 4)
 *
 * dnsd's entire HTTP surface is now read-only /health + /metrics bound to
 * 127.0.0.1. Management writes and DoH go through the apid front (which talks
 * to Valkey and forwards DoH to dnsd's DNS port). dnsd no longer parses
 * management HTTP, terminates web TLS, or serves a first-boot config portal.
 * ======================================================================= */
static void metrics_send(int fd, int code, const char *ctype, const char *body) {
    char hdr[256];
    int hl = snprintf(hdr, sizeof(hdr),
                      "HTTP/1.0 %d %s\r\nContent-Type: %s\r\nContent-Length: %zu\r\n"
                      "Connection: close\r\n\r\n",
                      code,
                      code == 200   ? "OK"
                      : code == 404 ? "Not Found"
                                    : "Bad Request",
                      ctype, strlen(body));
    if (hl > 0) {
        ssize_t w = write(fd, hdr, hl);
        (void) w;
    }
    if (body[0]) {
        ssize_t w = write(fd, body, strlen(body));
        (void) w;
    }
}

static void handle_metrics(int fd) {
    char buf[2048];
    int n = (int) recv(fd, buf, sizeof(buf) - 1, 0);
    if (n <= 0)
        return;
    buf[n] = 0;
    char method[8], path[256];
    if (sscanf(buf, "%7s %255s", method, path) != 2) {
        metrics_send(fd, 400, "text/plain", "bad request\n");
        return;
    }
    if (strcasecmp(method, "GET") != 0) {
        metrics_send(fd, 404, "text/plain", "not found\n");
        return;
    }
    if (!strcmp(path, "/health")) {
        metrics_send(fd, 200, "text/plain", "ok\n");
        return;
    }
    if (strcmp(path, "/metrics") != 0) {
        metrics_send(fd, 404, "text/plain", "not found\n");
        return;
    }
    /* Prometheus text format (RFC-like, de-facto standard) */
    char body[HTTP_BUF];
    pthread_mutex_lock(&g_stat_mutex);
    uint64_t sq = g_stat_queries, sn = g_stat_noerror, snx = g_stat_nxdomain, sr = g_stat_refused,
             ss = g_stat_servfail, rd = g_stat_rrl_drop, rt = g_stat_rrl_tc, ax = g_stat_axfr,
             dd = g_stat_ddns, si = g_stat_signed, fw = g_stat_forwarded, ff = g_stat_forward_fail,
             lbd = g_stat_lb_down_skips, tcr = g_stat_tcp_rejected;
    pthread_mutex_unlock(&g_stat_mutex);
    snprintf(body, sizeof(body),
             "# HELP dns_queries_total Total DNS queries received\n"
             "# TYPE dns_queries_total counter\n"
             "dns_queries_total %llu\n"
             "# HELP dns_responses_total DNS responses by rcode\n"
             "# TYPE dns_responses_total counter\n"
             "dns_responses_total{rcode=\"NOERROR\"} %llu\n"
             "dns_responses_total{rcode=\"NXDOMAIN\"} %llu\n"
             "dns_responses_total{rcode=\"REFUSED\"} %llu\n"
             "dns_responses_total{rcode=\"SERVFAIL\"} %llu\n"
             "# HELP dns_rrl_total RRL actions\n"
             "# TYPE dns_rrl_total counter\n"
             "dns_rrl_total{action=\"drop\"} %llu\n"
             "dns_rrl_total{action=\"tc\"}   %llu\n"
             "# HELP dns_axfr_total AXFR transfers completed\n"
             "# TYPE dns_axfr_total counter\n"
             "dns_axfr_total %llu\n"
             "# HELP dns_ddns_total DDNS updates accepted\n"
             "# TYPE dns_ddns_total counter\n"
             "dns_ddns_total %llu\n"
             "# HELP dns_dnssec_signatures_total DNSSEC RRSIGs generated\n"
             "# TYPE dns_dnssec_signatures_total counter\n"
             "dns_dnssec_signatures_total %llu\n"
             "# HELP dns_forward_total Out-of-zone queries forwarded by outcome\n"
             "# TYPE dns_forward_total counter\n"
             "dns_forward_total{result=\"ok\"}   %llu\n"
             "dns_forward_total{result=\"fail\"} %llu\n"
             "# HELP dns_zone_serial Current SOA serial\n"
             "# TYPE dns_zone_serial gauge\n"
             "dns_zone_serial %u\n"
             "# HELP dns_rrl_enabled Whether RRL is active\n"
             "# TYPE dns_rrl_enabled gauge\n"
             "dns_rrl_enabled %d\n"
             "# HELP dns_forward_enabled Whether out-of-zone forwarding is active\n"
             "# TYPE dns_forward_enabled gauge\n"
             "dns_forward_enabled %d\n"
             "# HELP dns_lb_down_skips_total A/AAAA addresses suppressed as unhealthy\n"
             "# TYPE dns_lb_down_skips_total counter\n"
             "dns_lb_down_skips_total %llu\n"
             "# HELP dns_lb_health_enabled Whether load-balancing health checks are active\n"
             "# TYPE dns_lb_health_enabled gauge\n"
             "dns_lb_health_enabled %d\n"
             "# HELP dns_tcp_rejected_total Stream connections refused at tcp_max_conns\n"
             "# TYPE dns_tcp_rejected_total counter\n"
             "dns_tcp_rejected_total %llu\n"
             "# HELP dns_tcp_connections Open TCP/DoT connections\n"
             "# TYPE dns_tcp_connections gauge\n"
             "dns_tcp_connections %d\n",
             (unsigned long long) sq, (unsigned long long) sn, (unsigned long long) snx,
             (unsigned long long) sr, (unsigned long long) ss, (unsigned long long) rd,
             (unsigned long long) rt, (unsigned long long) ax, (unsigned long long) dd,
             (unsigned long long) si, (unsigned long long) fw, (unsigned long long) ff,
             zone_serial_now(NULL), g_rrl_enabled,
             (g_forward_enabled && g_forward_allow[0]) ? 1 : 0, (unsigned long long) lbd,
             g_lb_health_enabled ? 1 : 0, (unsigned long long) tcr, atomic_load(&g_tcp_conns));
    size_t used = strlen(body);
    int head = snprintf(body + used, sizeof(body) - used,
                        "# HELP dnssec_key_error Zones answering SERVFAIL: keys unreadable\n"
                        "# TYPE dnssec_key_error gauge\n");
    if (head > 0 && (size_t) head < sizeof(body) - used)
        used += (size_t) head;
    for (int i = 0; i < g_zone_count; i++) {
        if (!g_zones[i].active || g_zones[i].is_view)
            continue;
        int n = snprintf(body + used, sizeof(body) - used, "dnssec_key_error{zone=\"%s\"} %d\n",
                         g_zones[i].name, zone_keys_bad(&g_zones[i]));
        if (n < 0 || (size_t) n >= sizeof(body) - used)
            break;
        used += (size_t) n;
    }
    if (g_rcache) {
        uint64_t h = 0, m = 0;
        for (int i = 0; i < RCACHE_LOCKS; i++) {
            pthread_mutex_lock(&g_rcache_locks[i]);
            h += g_rcache_hits[i];
            m += g_rcache_misses[i];
            pthread_mutex_unlock(&g_rcache_locks[i]);
        }
        int n = snprintf(body + used, sizeof(body) - used,
                         "# HELP dns_record_cache_lookups_total Record cache lookups\n"
                         "# TYPE dns_record_cache_lookups_total counter\n"
                         "dns_record_cache_lookups_total{result=\"hit\"} %llu\n"
                         "dns_record_cache_lookups_total{result=\"miss\"} %llu\n"
                         "# HELP dns_record_cache_up 1 while the record cache is in use\n"
                         "# TYPE dns_record_cache_up gauge\n"
                         "dns_record_cache_up %d\n",
                         (unsigned long long) h, (unsigned long long) m, rcache_on());
        if (n > 0 && (size_t) n < sizeof(body) - used)
            used += (size_t) n;
    }
    int ln = snprintf(body + used, sizeof(body) - used,
                      "# HELP dns_store_lost 1 if Valkey no longer has this server's data\n"
                      "# TYPE dns_store_lost gauge\n"
                      "dns_store_lost %d\n",
                      atomic_load(&g_store_lost));
    if (ln > 0 && (size_t) ln < sizeof(body) - used)
        used += (size_t) ln;
    int durable = atomic_load(&g_store_durable);
    ln = snprintf(body + used, sizeof(body) - used,
                  "# HELP dns_store_durable 0 if a restart of Valkey can lose data; absent if "
                  "Valkey does not say\n"
                  "# TYPE dns_store_durable gauge\n");
    if (ln > 0 && (size_t) ln < sizeof(body) - used)
        used += (size_t) ln;
    if (durable >= 0) {
        ln = snprintf(body + used, sizeof(body) - used, "dns_store_durable %d\n", durable);
        if (ln > 0 && (size_t) ln < sizeof(body) - used)
            used += (size_t) ln;
    }
    long long cert_end = atomic_load(&g_vk_cert_end);
    if (cert_end) {
        ln = snprintf(body + used, sizeof(body) - used,
                      "# HELP dns_valkey_cert_expires_seconds Until the TLS certificate of the "
                      "primary Valkey, or its CA, expires\n"
                      "# TYPE dns_valkey_cert_expires_seconds gauge\n"
                      "dns_valkey_cert_expires_seconds %lld\n",
                      cert_end - (long long) time(NULL));
        if (ln > 0 && (size_t) ln < sizeof(body) - used)
            used += (size_t) ln;
    }
    long backup = atomic_load(&g_backup_last);
    if (backup > 0) {
        ln = snprintf(body + used, sizeof(body) - used,
                      "# HELP dns_backup_last_timestamp_seconds When the last good backup was "
                      "taken; absent if never\n"
                      "# TYPE dns_backup_last_timestamp_seconds gauge\n"
                      "dns_backup_last_timestamp_seconds %ld\n",
                      backup);
        if (ln > 0 && (size_t) ln < sizeof(body) - used)
            used += (size_t) ln;
    }
    ln = snprintf(body + used, sizeof(body) - used,
                  "# HELP dns_xfr_skipped_records Records of the primary that could not be stored\n"
                  "# TYPE dns_xfr_skipped_records gauge\n");
    if (ln > 0 && (size_t) ln < sizeof(body) - used)
        used += (size_t) ln;
    pthread_mutex_lock(&g_zones_mutex);
    for (int i = 0; i < g_zone_count; i++) {
        int waiting = atomic_load(&g_zones[i].peers_waiting);
        if (!waiting)
            continue;
        ln = snprintf(body + used, sizeof(body) - used,
                      "dns_rollover_waiting_servers{zone=\"%s\"} %d\n", g_zones[i].name, waiting);
        if (ln > 0 && (size_t) ln < sizeof(body) - used)
            used += (size_t) ln;
    }
    for (int i = 0; i < g_zone_count; i++) {
        const char *base = g_zones[i].is_view ? dns_view_base(g_zones[i].name) : NULL;
        if (!base)
            continue;
        char view[DNS_VIEW_LEN + 1];
        snprintf(view, sizeof(view), "%.*s",
                 (int) (base - g_zones[i].name - (long) strlen(DNS_VIEW_LABEL)), g_zones[i].name);
        const zone_entry_t *of = NULL;
        for (int k = 0; k < g_zone_count && g_zones[i].active && !of; k++)
            if (g_zones[k].active && strcasecmp(g_zones[k].name, base) == 0)
                of = &g_zones[k];
        /* loaded, and some client can get it: anycastd looks at this */
        int ready = of && xfr_zone_state(of) == XFR_ZONE_OK &&
                    xfr_zone_state(&g_zones[i]) == XFR_ZONE_OK && pol_live_gives_view(view);
        ln = snprintf(body + used, sizeof(body) - used,
                      "dns_view_answers_total{view=\"%s\",zone=\"%s\"} %llu\n"
                      "dns_view_ready{view=\"%s\",zone=\"%s\"} %d\n",
                      view, base, atomic_load(&g_zones[i].view_answers), view, base, ready);
        if (ln > 0 && (size_t) ln < sizeof(body) - used)
            used += (size_t) ln;
    }
    for (int i = 0; i < g_zone_count; i++) {
        pthread_mutex_lock(&g_zsk_mutex);
        uint32_t end = g_zones[i].active && g_zones[i].keys ? g_zones[i].keys->hsig_expiry : 0;
        pthread_mutex_unlock(&g_zsk_mutex);
        if (!end)
            continue;
        ln = snprintf(body + used, sizeof(body) - used,
                      "dns_ksk_sig_expires_seconds{zone=\"%s\"} %d\n", g_zones[i].name,
                      (int) (int32_t) (end - (uint32_t) time(NULL)));
        if (ln > 0 && (size_t) ln < sizeof(body) - used)
            used += (size_t) ln;
    }
    for (int i = 0; i < g_zone_count; i++) {
        if (!atomic_load(&g_zones[i].ds_waiting))
            continue;
        ln = snprintf(body + used, sizeof(body) - used,
                      "dns_ksk_rollover_waiting_for_ds{zone=\"%s\"} 1\n", g_zones[i].name);
        if (ln > 0 && (size_t) ln < sizeof(body) - used)
            used += (size_t) ln;
    }
    for (int i = 0; i < g_zone_count; i++)
        for (int k = 0; k < XFR_SKIP_TYPES; k++) {
            if (!g_zones[i].xfr_skip_n[k])
                continue;
            ln = snprintf(body + used, sizeof(body) - used,
                          "dns_xfr_skipped_records{zone=\"%s\",type=\"%s\"} %d\n", g_zones[i].name,
                          type2str(g_zones[i].xfr_skip_type[k]), g_zones[i].xfr_skip_n[k]);
            if (ln > 0 && (size_t) ln < sizeof(body) - used)
                used += (size_t) ln;
        }
    pthread_mutex_unlock(&g_zones_mutex);
    pol_live_metrics(body + used, sizeof(body) - used);
    metrics_send(fd, 200, "text/plain; version=0.0.4", body);
}

/* ==========================================================================
 * main
 * ======================================================================= */
/* Volatile flag set by SIGHUP handler; checked in the select() loop */
static volatile int g_reload_flag = 0;
static void sighup_handler(int sig) {
    (void) sig;
    g_reload_flag = 1;
}

/* ── SO_REUSEPORT UDP worker model (config:udp_workers > 1) ──────────────────
 * Each worker owns its own UDP socket on one address and port, bound with
 * SO_REUSEPORT (the kernel hashes datagrams across the group) and its own Valkey
 * connection (t_vk_conn → lock-free vk_get). This breaks the single-threaded,
 * one-packet-in-flight serialization that caps the legacy main loop: workers'
 * blocking Valkey round-trips now overlap. dns_process() is already thread-safe
 * (it runs in DoT worker threads and uses __thread request state).
 * Without a listen address list the workers serve IPv4 only, and IPv6/TCP/DoT/
 * metrics stay on the main loop; with a list each listed address has a group. */
typedef struct {
    int sock;
    int id;
    int relay; /* a PROXY header from loopback names the client */
} udp_worker_t;

/* ── UDP out-of-zone forwarding off the listener thread (CLAUDE-forwarder.md) ──
 * A forwardable UDP query is queued for a forwarder thread so the upstream
 * round-trip (up to forward_timeout_ms) never blocks a UDP worker's recv
 * queue. The forwarder replies with sendto() on the shared listener fd —
 * concurrent sendto on a UDP socket is safe. PERF-006: a fixed pool of
 * FWD_WORKERS threads drains a bounded queue; it used to be one thread
 * created per forwarded query. In-flight (queued + running) stays capped at
 * FWD_MAX_INFLIGHT, past which the query is answered SERVFAIL. */
#define FWD_WORKERS 32
typedef struct {
    int sock;                    /* listener fd to reply on */
    struct sockaddr_storage cli; /* client to reply to (v4 or v6) */
    socklen_t clen;
    client_addr_t cip; /* client identity for RRL keying (v4 or v6) */
    int plen;
    int relayed; /* came with a PROXY header */
    int token_ok;
    uint8_t token[PROXY_ID_HASH_LEN];
    uint8_t pkt[BUF_SIZE];
} fwd_work_t;

static void fwd_handle(fwd_work_t *w) {
    uint8_t resp[BUF_SIZE];
    char cipstr[INET6_ADDRSTRLEN] = "?";
    char qn[256] = "?";
    uint16_t qt = 0;
    int a = name_from_wire(w->pkt, w->plen, 12, qn, sizeof(qn));
    if (a >= 0 && a + 1 < w->plen)
        qt = get16(w->pkt, a);
    if (w->cli.ss_family == AF_INET6)
        inet_ntop(AF_INET6, &((struct sockaddr_in6 *) &w->cli)->sin6_addr, cipstr, sizeof(cipstr));
    else
        inet_ntop(AF_INET, &((struct sockaddr_in *) &w->cli)->sin_addr, cipstr, sizeof(cipstr));
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    int rlen = forward_query(w->pkt, w->plen, resp, sizeof(resp), 0);
    dnsd_policy_reset();
    t_relayed = w->relayed;
    t_token_ok = w->token_ok;
    memcpy(t_token, w->token, sizeof(t_token));
    if (rlen > 0 && pol_live_enabled()) {
        edns_info_t ei;
        edns_parse(w->pkt, w->plen, &ei);
        zone_select(NULL);
        dnsd_policy_eval(qn, qt, &w->cip, 0, &ei);
        int after = name_from_wire(w->pkt, w->plen, 12, qn, sizeof(qn));
        if (dnsd_policy_blocks(&t_pol, 0))
            rlen = 0;
        else if (pol_live_wants_answer(&t_pol))
            rlen = dnsd_policy_forwarded(resp, rlen, sizeof(resp), 0);
        if (rlen == 0 && after > 0 && after + 4 <= w->plen)
            rlen =
                dnsd_policy_reply(w->pkt, after + 4, qn, qt, resp, sizeof(resp), 0, &ei, &w->cip);
    }
    dnsd_policy_reset();
    clock_gettime(CLOCK_MONOTONIC, &t1);
    long rtt = (long) ((t1.tv_sec - t0.tv_sec) * 1000000L + (t1.tv_nsec - t0.tv_nsec) / 1000L);
    if (rlen > 0) {
        /* RRL covers forwarded responses too (Gap 3). */
        int fneg = rlen >= 8 && get16(resp, 6) == 0; /* no answers: negative class */
        int rrl_action = g_rrl_enabled ? rrl_check(&w->cip, qn, qt, fneg) : 0;
        if (rrl_action == 1) {
            dns_log(LOG_DEBUG, "[RRL] DROP fwd %s %s\n", type2str(qt), qn);
            STAT_INC(g_stat_rrl_drop);
        } else {
            if (rrl_action == 2 && rlen < 12) {
                rlen = 0; /* too short to carry a header: drop (CSA-MEM-002) */
            } else if (rrl_action == 2) {
                /* Truncate to header+question so the client retries over TCP.
                 * CSA-MEM-002: cut at the question end only if the reply really
                 * holds it — never send bytes past what upstream returned. */
                dns_log(LOG_DEBUG, "[RRL] TC fwd %s %s\n", type2str(qt), qn);
                STAT_INC(g_stat_rrl_tc);
                dns_hdr_t *rh = (dns_hdr_t *) resp;
                rh->flags = htons(ntohs(rh->flags) | DNS_TC);
                rh->ancount = rh->nscount = rh->arcount = 0;
                char tq[256];
                int qa = name_from_wire(resp, rlen, 12, tq, sizeof(tq));
                if (qa > 0 && qa + 4 <= rlen) {
                    rlen = qa + 4;
                } else {
                    rh->qdcount = 0;
                    rlen = 12;
                }
            }
            if (rlen > 0)
                sendto(w->sock, resp, (size_t) rlen, 0, (struct sockaddr *) &w->cli, w->clen);
            uint8_t rc = rlen >= 4 ? (get16(resp, 2) & 0xF) : 2;
            int an = rlen >= 8 ? get16(resp, 6) : 0;
            qlog_write(cipstr, qn, qt, rc, an, rtt, "fwd");
        }
    }
    pthread_mutex_lock(&g_fwd_mutex);
    g_fwd_inflight--;
    pthread_mutex_unlock(&g_fwd_mutex);
    free(w);
}

static fwd_work_t *g_fwd_q[FWD_MAX_INFLIGHT];
static int g_fwd_qhead = 0;
static int g_fwd_qlen = 0;
static int g_fwd_workers = 0; /* started forwarder threads */
static pthread_cond_t g_fwd_cond = PTHREAD_COND_INITIALIZER;
static pthread_once_t g_fwd_once = PTHREAD_ONCE_INIT;

static void *fwd_pool_thread(void *arg) {
    (void) arg;
    for (;;) {
        pthread_mutex_lock(&g_fwd_mutex);
        while (g_fwd_qlen == 0)
            pthread_cond_wait(&g_fwd_cond, &g_fwd_mutex);
        fwd_work_t *w = g_fwd_q[g_fwd_qhead];
        g_fwd_qhead = (g_fwd_qhead + 1) % FWD_MAX_INFLIGHT;
        g_fwd_qlen--;
        pthread_mutex_unlock(&g_fwd_mutex);
        fwd_handle(w);
    }
    return NULL;
}

/* Started on the first forwarded query (forwarding is off by default). */
static void fwd_pool_start(void) {
    for (int i = 0; i < FWD_WORKERS; i++) {
        pthread_t tid;
        if (pthread_create(&tid, NULL, fwd_pool_thread, NULL) != 0)
            break;
        pthread_detach(tid);
        g_fwd_workers++;
    }
    if (g_fwd_workers == 0)
        dns_log(LOG_ERR, "[FORWARD] could not start any forwarder thread — forwarding will "
                         "answer SERVFAIL\n");
}

/* Reply SERVFAIL directly on the listener fd (used when we can't dispatch). */
static void fwd_servfail_now(int sock, const uint8_t *pkt, int plen, const struct sockaddr *cli,
                             socklen_t clen) {
    uint8_t sf[512];
    int n = fwd_servfail(pkt, plen, sf, sizeof(sf));
    if (n > 0)
        sendto(sock, sf, (size_t) n, 0, cli, clen);
    STAT_INC(g_stat_forward_fail);
}

/* If this raw UDP query should be forwarded, dispatch it to a worker thread (or
 * answer SERVFAIL when over the in-flight cap / on failure) and return 1. Return
 * 0 when the caller should keep handling the query normally. */
static int forward_dispatch_udp(int sock, const uint8_t *pkt, int plen, const struct sockaddr *cli,
                                socklen_t clen, const client_addr_t *cip) {
    if (!forward_should(pkt, plen, cip))
        return 0;
    if (pol_live_enabled()) {
        /* a query policy blocks is answered by the ordinary path, not sent on */
        char qn[256];
        int after = name_from_wire(pkt, plen, 12, qn, sizeof(qn));
        if (after < 0 || after + 4 > plen)
            return 0;
        edns_info_t ei;
        edns_parse(pkt, plen, &ei);
        pol_client_t c;
        dnsd_policy_client(&c, cip, 0, &ei);
        pol_decision_t d;
        pol_live_eval(&c, qn, get16(pkt, after), 0, &d);
        int allowed = !d.not_ready && (d.action == POL_ALLOW || d.action == POL_FILTER);
        pol_live_release(&d);
        if (!allowed)
            return 0;
    }
    if (plen > (int) BUF_SIZE)
        return 0; /* shouldn't happen; let the normal path REFUSE it */
    pthread_once(&g_fwd_once, fwd_pool_start);
    fwd_work_t *w = malloc(sizeof(*w));
    if (!w) {
        fwd_servfail_now(sock, pkt, plen, cli, clen);
        return 1;
    }
    w->sock = sock;
    memcpy(&w->cli, cli, clen);
    w->clen = clen;
    w->cip = *cip;
    w->relayed = t_relayed;
    w->token_ok = t_token_ok;
    memcpy(w->token, t_token, sizeof(w->token));
    w->plen = plen;
    memcpy(w->pkt, pkt, (size_t) plen);
    pthread_mutex_lock(&g_fwd_mutex);
    /* in-flight counts queued + running, so the queue (same size) never overflows */
    int over = g_fwd_workers == 0 || g_fwd_inflight >= FWD_MAX_INFLIGHT;
    if (!over) {
        g_fwd_inflight++;
        g_fwd_q[(g_fwd_qhead + g_fwd_qlen) % FWD_MAX_INFLIGHT] = w;
        g_fwd_qlen++;
        pthread_cond_signal(&g_fwd_cond);
    }
    pthread_mutex_unlock(&g_fwd_mutex);
    if (over) {
        free(w);
        dns_log(LOG_WARNING, "[FORWARD] in-flight cap (%d) reached — SERVFAIL\n", FWD_MAX_INFLIGHT);
        fwd_servfail_now(sock, pkt, plen, cli, clen);
    }
    return 1;
}

/* Parse, log, resolve one UDP query. Returns response length (0 = drop).
 * Shared by the per-packet and the recvmmsg/sendmmsg worker loops. */
static int udp_serve_one(const uint8_t *pkt, int nn, const client_addr_t *ca, uint8_t *resp,
                         int resp_cap, int v6) {
    char cip[INET6_ADDRSTRLEN];
    client_ntop(ca, cip, sizeof(cip));
    char qn[256] = "?";
    uint16_t qt = 0;
    int a = name_from_wire(pkt, nn, 12, qn, sizeof(qn));
    if (a >= 0 && a + 1 < nn)
        qt = get16(pkt, a);
    dns_log(LOG_DEBUG, "[DNS%c] %s  %s %s\n", v6 ? '6' : ' ', cip, type2str(qt), qn);
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    int rlen = dns_process(pkt, nn, resp, resp_cap, 0, ca);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    long rtt = (long) ((t1.tv_sec - t0.tv_sec) * 1000000L + (t1.tv_nsec - t0.tv_nsec) / 1000L);
    if (rlen > 0) {
        uint8_t rc = rlen >= 4 ? (get16(resp, 2) & 0xF) : 2;
        int an = rlen >= 8 ? get16(resp, 6) : 0;
        qlog_write(cip, qn, qt, rc, an, rtt, v6 ? "udp6" : "udp");
    }
    return rlen;
}

/* Who a datagram is from, and where its message starts. A PROXY header is read
 * only on a listener that is for relays, and then only from loopback. -1: drop. */
static int udp_client(const uint8_t *pkt, const uint8_t **q, int *len, const struct sockaddr *src,
                      int relay, client_addr_t *ca) {
    *q = pkt;
    if (relay) {
        if (proxy_v2_resolve_dgram(q, len, src, ca, 0) < 0)
            return -1;
    } else {
        client_from_sockaddr(ca, src);
    }
    relay_note(pkt, (int) (*q - pkt), *q, *len);
    return 0;
}

/* Receive and answer one datagram. */
static void udp_serve_packet(int sock, int relay) {
    uint8_t pkt[BUF_SIZE], resp[BUF_SIZE];
    struct sockaddr_storage cli;
    socklen_t clen = sizeof(cli);
    ssize_t nr = recvfrom(sock, pkt, sizeof(pkt), 0, (struct sockaddr *) &cli, &clen);
    if (nr <= 0)
        return;
    const uint8_t *qp;
    int nn = (int) nr;
    client_addr_t ca;
    if (udp_client(pkt, &qp, &nn, (struct sockaddr *) &cli, relay, &ca) < 0)
        return;
    /* Out-of-zone forward → off-thread, so a slow upstream cannot stall this
     * socket's recv queue. */
    if (forward_dispatch_udp(sock, qp, nn, (struct sockaddr *) &cli, clen, &ca))
        return;
    int rlen = udp_serve_one(qp, nn, &ca, resp, sizeof(resp), cli.ss_family == AF_INET6);
    if (rlen > 0)
        sendto(sock, resp, (size_t) rlen, 0, (struct sockaddr *) &cli, clen);
}

static void *udp_worker_thread(void *arg) {
    udp_worker_t *w = (udp_worker_t *) arg;
    /* This worker's private Valkey connection — vk_get() now runs lock-free. */
    vkc_conn_t conn = {.fd = -1};
    t_vk_conn = &conn;

    int batch = g_udp_rx_batch;
    if (batch <= 1) {
        /* Per-packet path (default). */
        for (;;)
            udp_serve_packet(w->sock, w->relay);
    }

    /* Batched path: recvmmsg up to `batch` datagrams per syscall, reply with one
     * sendmmsg. Buffers are heap-allocated once per worker. */
    if (batch > UDP_BATCH_MAX)
        batch = UDP_BATCH_MAX;
    /* typedef avoids a `uint8_t (*p)[BUF_SIZE]` declarator, which different
     * clang-format versions render with/without a space before `(`. */
    typedef uint8_t batchbuf_t[BUF_SIZE];
    batchbuf_t *rxbuf = malloc((size_t) batch * sizeof(batchbuf_t));
    batchbuf_t *txbuf = malloc((size_t) batch * sizeof(batchbuf_t));
    struct sockaddr_storage *addrs = malloc((size_t) batch * sizeof(*addrs));
    struct mmsghdr *rxmsgs = malloc((size_t) batch * sizeof(*rxmsgs));
    struct iovec *rxiov = malloc((size_t) batch * sizeof(*rxiov));
    struct mmsghdr *txmsgs = malloc((size_t) batch * sizeof(*txmsgs));
    struct iovec *txiov = malloc((size_t) batch * sizeof(*txiov));
    if (!rxbuf || !txbuf || !addrs || !rxmsgs || !rxiov || !txmsgs || !txiov) {
        dns_log(LOG_ERR, "[UDP ] worker %d: batch alloc failed — exiting worker\n", w->id);
        free(rxbuf);
        free(txbuf);
        free(addrs);
        free(rxmsgs);
        free(rxiov);
        free(txmsgs);
        free(txiov);
        return NULL;
    }
    for (;;) {
        for (int i = 0; i < batch; i++) {
            rxiov[i].iov_base = rxbuf[i];
            rxiov[i].iov_len = BUF_SIZE;
            memset(&rxmsgs[i].msg_hdr, 0, sizeof(rxmsgs[i].msg_hdr));
            rxmsgs[i].msg_hdr.msg_name = &addrs[i];
            rxmsgs[i].msg_hdr.msg_namelen = sizeof(addrs[i]);
            rxmsgs[i].msg_hdr.msg_iov = &rxiov[i];
            rxmsgs[i].msg_hdr.msg_iovlen = 1;
        }
        int n = recvmmsg(w->sock, rxmsgs, batch, MSG_WAITFORONE, NULL);
        if (n <= 0)
            continue;
        int nt = 0;
        for (int i = 0; i < n; i++) {
            int nn = (int) rxmsgs[i].msg_len;
            if (nn <= 0)
                continue;
            const uint8_t *qp;
            client_addr_t ca;
            struct sockaddr *src = (struct sockaddr *) &addrs[i];
            socklen_t slen = rxmsgs[i].msg_hdr.msg_namelen;
            if (udp_client(rxbuf[i], &qp, &nn, src, w->relay, &ca) < 0)
                continue;
            /* Forwardable queries are dispatched off-thread (they reply
             * themselves) and excluded from this sendmmsg batch. */
            if (forward_dispatch_udp(w->sock, qp, nn, src, slen, &ca))
                continue;
            int rlen =
                udp_serve_one(qp, nn, &ca, txbuf[nt], BUF_SIZE, addrs[i].ss_family == AF_INET6);
            if (rlen <= 0)
                continue;
            txiov[nt].iov_base = txbuf[nt];
            txiov[nt].iov_len = (size_t) rlen;
            memset(&txmsgs[nt].msg_hdr, 0, sizeof(txmsgs[nt].msg_hdr));
            txmsgs[nt].msg_hdr.msg_name = &addrs[i];
            txmsgs[nt].msg_hdr.msg_namelen = rxmsgs[i].msg_hdr.msg_namelen;
            txmsgs[nt].msg_hdr.msg_iov = &txiov[nt];
            txmsgs[nt].msg_hdr.msg_iovlen = 1;
            nt++;
        }
        /* sendmmsg may send fewer than nt; loop until all are flushed. */
        int sent = 0;
        while (sent < nt) {
            int s = sendmmsg(w->sock, txmsgs + sent, nt - sent, 0);
            if (s <= 0)
                break;
            sent += s;
        }
    }
    return NULL;
}

/* ADR-003 schema-version gate. dnsd is the SEEDER: on an absent key it writes the
 * compiled version so the rest of the fleet has a contract to check against. A
 * major mismatch (or unparseable value) is fatal — the inter-daemon bus format is
 * incompatible; a minor mismatch only warns (additive change). By the time this
 * runs dnsd has already hard-required Valkey at boot, so ABSENT means "not seeded
 * yet", not "Valkey down". Returns 0 to proceed, -1 to refuse. */
static int schema_gate(void) {
    char sv[32] = "";
    vk_get("schema:version", sv, sizeof(sv));
    switch (schema_version_check(sv)) {
        case SCHEMA_OK:
            return 0;
        case SCHEMA_MINOR_DIFF: {
            /* As the seeder, dnsd raises an OLDER minor to its own: minors are
             * additive (1.1 adds zidx:*, which dnsd itself builds), so every
             * other daemon can then stop warning. A NEWER stored minor is left
             * alone — another component knows something this dnsd does not. The
             * major stays: 2 says that secrets are sealed. */
            int smaj = 0;
            int smin = 0;
            if (sscanf(sv, "%d.%d", &smaj, &smin) == 2 && smin < SCHEMA_VERSION_MINOR) {
                char nv[32];
                snprintf(nv, sizeof(nv), "%d.%d", smaj, SCHEMA_VERSION_MINOR);
                vk_set("schema:version", nv, 0);
                dns_log(LOG_INFO, "[Schema] upgraded schema:version %s -> %s (additive)\n", sv, nv);
                return 0;
            }
            dns_log(LOG_WARNING,
                    "[Schema] schema:version %s differs in minor from compiled %s — continuing\n",
                    sv, SCHEMA_VERSION_STR);
            return 0;
        }
        case SCHEMA_ABSENT:
            vk_set("schema:version", SCHEMA_VERSION_STR, 0);
            dns_log(LOG_INFO, "[Schema] seeded schema:version=%s\n", SCHEMA_VERSION_STR);
            return 0;
        default: /* SCHEMA_MAJOR_DIFF or SCHEMA_MALFORMED */
            dns_log(
                LOG_ERR,
                "[Schema] schema:version %s incompatible with compiled %s — refusing to start\n",
                sv[0] ? sv : "(unparseable)", SCHEMA_VERSION_STR);
            return -1;
    }
}

#ifndef UNIT_TEST /* tests and fuzz harnesses #include this file and supply main */
/* ── Listeners (CLAUDE-anycast.md Add 2) ─────────────────────────────────────
 * Without config:dnsd_listen / DNS_LISTEN: the wildcard sockets of before.
 * With it: config:dns_port on 127.0.0.1 only, for apid and doqd (a PROXY header
 * is accepted there and nowhere else), and config:dnsd_service_port (53) plus
 * DoT on each listed address. */
typedef enum { L_UDP, L_TCP, L_DOT, L_METRICS } listener_kind_t;

typedef struct {
    int fd;
    listener_kind_t kind;
    int relay;
} listener_t;

#define LISTENERS_MAX (3 * SVC_ADDR_MAX + 8)
#define UDP_SOCKS_MAX 64
#define DNSD_SERVICE_PORT_DEFAULT 53

static listener_t g_listeners[LISTENERS_MAX];
static int g_nlisteners = 0;
static udp_worker_t g_workers[UDP_SOCKS_MAX];
static int g_nworkers = 0;

static void listener_add(int fd, listener_kind_t kind, int relay) {
    if (g_nlisteners >= LISTENERS_MAX) { /* cannot happen: the list is bounded */
        close(fd);
        return;
    }
    g_listeners[g_nlisteners++] = (listener_t) {.fd = fd, .kind = kind, .relay = relay};
}

static void worker_add(int fd, int relay) {
    g_workers[g_nworkers] = (udp_worker_t) {.sock = fd, .id = g_nworkers, .relay = relay};
    g_nworkers++;
}

/* A socket on the wildcard address, with the options it always had. */
static int wildcard_socket(int family, int type, int port, int reuseport, int backlog) {
    const int one = 1;
    int s = socket(family, type, 0);
    if (s < 0)
        return -1;
    struct sockaddr_storage ss;
    socklen_t len;
    memset(&ss, 0, sizeof(ss));
    ss.ss_family = (sa_family_t) family;
    if (family == AF_INET6) {
        ((struct sockaddr_in6 *) &ss)->sin6_port = htons((uint16_t) port);
        len = sizeof(struct sockaddr_in6);
    } else {
        ((struct sockaddr_in *) &ss)->sin_port = htons((uint16_t) port);
        len = sizeof(struct sockaddr_in);
    }
    if (setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) < 0 ||
        (reuseport && setsockopt(s, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one)) < 0) ||
        (family == AF_INET6 && setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one)) < 0) ||
        bind(s, (struct sockaddr *) &ss, len) < 0 ||
        (type == SOCK_STREAM && listen(s, backlog) < 0)) {
        int e = errno;
        close(s);
        errno = e;
        return -1;
    }
    return s;
}

/* 0 = added, -1 = it failed and was not needed to start */
static int listen_wildcard(int family, listener_kind_t kind, int port, const char *what) {
    int fd = wildcard_socket(family, kind == L_UDP ? SOCK_DGRAM : SOCK_STREAM, port, 0, 32);
    if (fd < 0) {
        dns_log(LOG_ERR, "[Listen] %s port %d: %s\n", what, port, strerror(errno));
        return -1;
    }
    listener_add(fd, kind, 1);
    dns_log(LOG_INFO, "[Listen] %s :%d\n", what, port);
    return 0;
}

static int listeners_open_wildcard(void) {
    if (g_udp_workers <= 1) {
        if (listen_wildcard(AF_INET, L_UDP, g_dns_port, "DNS UDP") != 0)
            return -1;
    } else {
        for (int i = 0; i < g_udp_workers && i < UDP_SOCKS_MAX; i++) {
            int fd = wildcard_socket(AF_INET, SOCK_DGRAM, g_dns_port, 1, 0);
            if (fd < 0)
                break; /* keep however many bound; need at least one */
            worker_add(fd, 1);
        }
        if (g_nworkers == 0) {
            dns_log(LOG_ERR, "[Listen] DNS UDP port %d: %s\n", g_dns_port, strerror(errno));
            return -1;
        }
        dns_log(LOG_INFO, "[UDP ] %d/%d SO_REUSEPORT worker sockets bound on :%d\n", g_nworkers,
                g_udp_workers, g_dns_port);
    }
    if (listen_wildcard(AF_INET, L_DOT, g_dot_port, "DoT") != 0)
        return -1;
    /* the rest are not needed to start (a host without IPv6) */
    listen_wildcard(AF_INET, L_TCP, g_dns_port, "plain DNS TCP");
    listen_wildcard(AF_INET6, L_UDP, g_dns_port, "DNS UDP (IPv6)");
    listen_wildcard(AF_INET6, L_TCP, g_dns_port, "plain DNS TCP (IPv6)");
    listen_wildcard(AF_INET6, L_DOT, g_dot_port, "DoT (IPv6)");
    return 0;
}

static int listen_failed(const svc_addr_t *a, int port, const char *proto, const char *what) {
    int e = errno;
    char text[INET6_ADDRSTRLEN];
    dns_log(LOG_ERR, "[Listen] FATAL: cannot listen on %s port %d/%s (%s): %s\n",
            svc_addr_text(a, text), port, proto, what, strerror(e));
    return -1;
}

/* UDP and plain TCP on one address: every bind is needed. */
static int listen_dns(const svc_addr_t *a, int port, int relay) {
    const char *what = "";
    if (g_udp_workers <= 1) {
        int u = svc_bind(a, port, SOCK_DGRAM, 0, 0, &what);
        if (u < 0)
            return listen_failed(a, port, "udp", what);
        listener_add(u, L_UDP, relay);
    } else {
        /* SO_REUSEPORT would share the port with another program that sets it:
         * bind once without, so that one is noticed. */
        int probe = svc_bind(a, port, SOCK_DGRAM, 0, 0, &what);
        if (probe < 0)
            return listen_failed(a, port, "udp", what);
        close(probe);
        for (int i = 0; i < g_udp_workers; i++) {
            int u = svc_bind(a, port, SOCK_DGRAM, 0, 1, &what);
            if (u < 0)
                return listen_failed(a, port, "udp", what);
            worker_add(u, relay);
        }
    }
    int t = svc_bind(a, port, SOCK_STREAM, 32, 0, &what);
    if (t < 0)
        return listen_failed(a, port, "tcp", what);
    listener_add(t, L_TCP, relay);
    return 0;
}

static int listeners_open_list(const svc_addr_t *list, int n, int service_port) {
    char text[INET6_ADDRSTRLEN];
    for (int i = 0; i < n; i++)
        if (svc_addr_is_loopback(&list[i])) {
            dns_log(LOG_ERR,
                    "[Listen] FATAL: %s is a loopback address: 127.0.0.1 is listened on "
                    "already (port %d)\n",
                    svc_addr_text(&list[i], text), g_dns_port);
            return -1;
        }
    if (g_udp_workers > 1 && (n + 1) * g_udp_workers > UDP_SOCKS_MAX) {
        dns_log(LOG_ERR, "[Listen] FATAL: udp_workers %d on %d addresses is more than %d sockets\n",
                g_udp_workers, n + 1, UDP_SOCKS_MAX);
        return -1;
    }
    svc_addr_t lo = {.family = AF_INET};
    lo.u.v4.s_addr = htonl(INADDR_LOOPBACK);
    if (listen_dns(&lo, g_dns_port, 1) != 0)
        return -1;
    dns_log(LOG_INFO, "[Listen] 127.0.0.1 port %d: UDP and TCP, for the relays\n", g_dns_port);
    for (int i = 0; i < n; i++) {
        const char *what = "";
        if (listen_dns(&list[i], service_port, 0) != 0)
            return -1;
        int d = svc_bind(&list[i], g_dot_port, SOCK_STREAM, 32, 0, &what);
        if (d < 0)
            return listen_failed(&list[i], g_dot_port, "tcp", what);
        listener_add(d, L_DOT, 0);
        dns_log(LOG_INFO, "[Listen] %s port %d: UDP and TCP; port %d: DoT\n",
                svc_addr_text(&list[i], text), service_port, g_dot_port);
    }
    return 0;
}

/* Everything dnsd listens on, bound before the privileges are dropped. -1: do
 * not start. A list that cannot be read must not become the wildcard. */
static int listeners_open(void) {
    char list[2048] = "";
    const char *env = getenv("DNS_LISTEN");
    if (!env || !*env) {
        if (vk_get3("config:dnsd_listen", list, sizeof(list)) < 0) {
            dns_log(LOG_ERR, "[Listen] FATAL: config:dnsd_listen cannot be read\n");
            return -1;
        }
    }
    svc_addr_t addrs[SVC_ADDR_MAX];
    int n = svc_listen_load("DNS_LISTEN", "config:dnsd_listen", list, addrs, SVC_ADDR_MAX, dns_log);
    if (n < 0)
        return -1;
    if (n == 0) {
        if (listeners_open_wildcard() != 0)
            return -1;
    } else {
        char pv[16] = "";
        int port = DNSD_SERVICE_PORT_DEFAULT;
        int rc = vk_get3("config:dnsd_service_port", pv, sizeof(pv));
        if (rc == 1 && pv[0]) {
            char *end = NULL;
            long v = strtol(pv, &end, 10);
            port = (*end || v < 1 || v > 65535) ? 0 : (int) v;
        }
        if (rc < 0 || port == 0) {
            dns_log(LOG_ERR, "[Listen] FATAL: config:dnsd_service_port is not a port\n");
            return -1;
        }
        if (listeners_open_list(addrs, n, port) != 0)
            return -1;
    }
    /* Localhost-only observability listener (migration Step 4). DoH and the
     * management API are served by apid, not dnsd. */
    svc_addr_t lo = {.family = AF_INET};
    lo.u.v4.s_addr = htonl(INADDR_LOOPBACK);
    const char *what = "";
    int m = svc_bind(&lo, g_metrics_port, SOCK_STREAM, 8, 0, &what);
    if (m < 0)
        return listen_failed(&lo, g_metrics_port, "tcp", what);
    listener_add(m, L_METRICS, 0);
    return 0;
}

/* Something is waiting on one of the main loop's sockets. */
static void listener_serve(const listener_t *l) {
    if (l->kind == L_UDP) {
        udp_serve_packet(l->fd, l->relay);
        return;
    }
    struct sockaddr_storage cli;
    socklen_t clen = sizeof(cli);
    int cfd = accept(l->fd, (struct sockaddr *) &cli, &clen);
    if (cfd < 0)
        return;
    if (l->kind == L_METRICS) {
        handle_metrics(cfd);
        close(cfd);
        return;
    }
    client_addr_t ca;
    client_from_sockaddr(&ca, (struct sockaddr *) &cli);
    stream_accept(cfd, &ca, l->kind == L_DOT, l->relay);
}

int main(int argc, char **argv) {
    (void) argc;
    (void) argv;
    signal(SIGPIPE, SIG_IGN);
    signal(SIGHUP, sighup_handler); /* SIGHUP → reload config from Valkey */
    srand(time(NULL));
    SSL_library_init();
    OpenSSL_add_all_algorithms();
    SSL_load_error_strings();

    /* Phase 0: keys for sealed values, before anything reads one */
    if (sec_startup("dnsd", dns_log) != 0)
        return 1;

    /* Phase 1: Bootstrap Valkey */
    memset(&vk, 0, sizeof(vk));
    vk.fd = -1;
    boot_load();
    if (vkc_sentinel_on())
        dns_log(LOG_INFO, "[Boot] Connecting to Valkey, the primary that Sentinel names...\n");
    else
        dns_log(LOG_INFO, "[Boot] Connecting to Valkey %s:%d...\n", g_valkey_host, g_valkey_port);
    for (int btry = 0; valkey_connect(&vk) != 0; btry++) {
        if (btry >= 30) {
            dns_log(LOG_ERR, "[Boot] FATAL: Valkey unreachable at %s:%d\n", g_valkey_host,
                    g_valkey_port);
            return 1;
        }
        dns_log(LOG_WARNING,
                "[Boot] Valkey unreachable — retrying in 2s (provision connection via env or %s)\n",
                BOOT_FILE);
        sleep(2);
    }
    dns_log(LOG_INFO, "[Boot] Valkey connected.\n");
    if (store_open() != 0)
        return 1;

    /* Phase 2: Load config */
    config_load_from_valkey();

    /* Phase 2a: schema-version contract (ADR-003) — seed it (dnsd is the seeder)
     * or refuse to start on an incompatible major. */
    if (schema_gate() != 0)
        return 1;

    /* In-process record cache: allocate once here if enabled at boot. */
    if (g_rcache_ttl > 0)
        rcache_init(g_rcache_size);
    if (g_stale_size > 0)
        stale_init(g_stale_size);

    /* Phase 2b: Populate multi-zone table (primary seed + zone_table:*) */
    seed_primary_zone();
    zones_load_from_valkey();
    dns_log(LOG_INFO, "[Zones] %d zone(s) loaded\n", g_zone_count);

    /* Phase 3: DNSSEC (both algorithms) */
    dnssec_init();
    if (dnssec_startup_gate() != 0)
        return 1;

    /* Phase 3b: Provision catalog-zone (RFC 9432) members before serving, so a
     * member zone is signed and answerable from the first query. */
    catalog_scan_all();

    /* Phase 4: Load cert if already in Valkey; ACME initial issuance is handled
     * by pki_renewal_thread after DNS sockets are open (DNS-01 requires the
     * server to be listening before Let's Encrypt can validate the challenge). */
    tls_reload();

    /* (mDNS moved to the mdnsd daemon — migration Step 3.) */

    /* Phase 6: open the DNS, DoT and metrics sockets. Bound here — before the
     * sandbox / privilege drop — so privileged ports still work; the worker
     * threads are spawned post-sandbox on these pre-bound fds. */
    if (listeners_open() != 0)
        return 1;

    dns_log(LOG_INFO, "\n╔═══════════════════════════════════════════════════════════════════╗\n");
    dns_log(LOG_INFO, "║  DNS  UDP plain + RFC2136 UPDATE + NOTIFY  :%d                   ║\n",
            g_dns_port);
    dns_log(LOG_INFO, "║  TCP  plain DNS (TC retry) + AXFR          :%d                   ║\n",
            g_dns_port);
    dns_log(LOG_INFO, "║  DoT  TCP DNS-over-TLS + XoT               :%d  %s           ║\n",
            g_dot_port, g_dot_ctx ? "TLS " : "----");
    dns_log(LOG_INFO, "║  Stream connection cap (tcp_max_conns)      %-6d                     ║\n",
            g_tcp_max_conns);
    dns_log(LOG_INFO, "║  DoT client-cert (mTLS) required            %-20s       ║\n",
            (g_dot_require_client_cert && g_mtls_ca_pem[0]) ? "yes" : "no");
    dns_log(LOG_INFO, "║  Zone role                                  %-20s       ║\n",
            g_zone_secondary ? "secondary (read-only)" : "primary");
    if (g_zone_secondary && g_primary_host[0])
        dns_log(LOG_INFO, "║  Pull zones from master                     %s:%-5d%s║\n",
                g_primary_host, g_primary_port, g_primary_tls ? " (TLS)   " : "        ");
    dns_log(LOG_INFO, "║  metrics/health (localhost, read-only)     :%d                   ║\n",
            g_metrics_port);
    dns_log(LOG_INFO, "║  DoH + management API now served by apid                          ║\n");
    dns_log(LOG_INFO, "║  Valkey                                     %s:%d          ║\n",
            g_valkey_host, g_valkey_port);
    zone_entry_t *pz = zone_for_qname(g_zone_name);
    zone_keys_t *pk = zone_keys_get(pz);
    uint16_t b_zsk = pk->zsk_tag, b_zsk_ed = pk->zsk_ed_tag;
    uint16_t b_ksk = pk->ksk_tag, b_ksk_ed = pk->ksk_ed_tag;
    zone_keys_put(pk);
    dns_log(LOG_INFO, "║  Zones configured                           %-6d                 ║\n",
            g_zone_count);
    dns_log(LOG_INFO, "║  Primary zone                               %-20s       ║\n", g_zone_name);
    dns_log(LOG_INFO, "║  DNSSEC ZSK P-256   tag                     %-6u (signs records)  ║\n",
            b_zsk);
    dns_log(LOG_INFO, "║  DNSSEC ZSK Ed25519 tag                     %-6u (signs records)  ║\n",
            b_zsk_ed);
    dns_log(LOG_INFO, "║  DNSSEC KSK P-256   tag                     %-6u (signs DNSKEY)   ║\n",
            b_ksk);
    dns_log(LOG_INFO, "║  DNSSEC KSK Ed25519 tag                     %-6u (signs DNSKEY)   ║\n",
            b_ksk_ed);
    dns_log(LOG_INFO, "║  TSIG                                       %-14s  ║\n",
            g_tsig_secret_invalid ? "INVALID SECRET"
                                  : (g_tsig_secret_len ? "enabled" : "disabled"));
    dns_log(LOG_INFO, "║  Unsigned UPDATE allowed from               %-20.20s  ║\n",
            g_update_unsigned_allow[0] ? g_update_unsigned_allow : "(nobody)");
    dns_log(LOG_INFO, "║  RRL                                        %s (rate=%d/win=%ds)  ║\n",
            g_rrl_enabled ? "enabled" : "disabled", g_rrl_rate, g_rrl_window);
    dns_log(LOG_INFO, "║  Forwarding (out-of-zone)                   %s               ║\n",
            (g_forward_enabled && g_forward_allow[0]) ? "ENABLED " : "disabled");
    dns_log(LOG_INFO, "║  A/AAAA load-balancing                      %-20s       ║\n",
            g_lb_mode == LB_RR       ? "round-robin"
            : g_lb_mode == LB_RANDOM ? "random"
            : g_lb_mode == LB_LOAD   ? "least loaded"
                                     : "none");
    dns_log(LOG_INFO, "║  LB health checks                           %-20s       ║\n",
            g_lb_health_enabled ? "enabled" : "disabled");
    dns_log(LOG_INFO, "║  DNS Cookies                                enabled               ║\n");
    dns_log(LOG_INFO, "║  NSID                                       %-20s       ║\n", g_nsid);
    dns_log(LOG_INFO, "║  Authenticated denial                       %s                ║\n",
            g_dnssec_use_nsec3 ? "NSEC3" : "NSEC (plain)");
    dns_log(LOG_INFO, "╚═══════════════════════════════════════════════════════════════════╝\n\n");
    dns_log(LOG_INFO, "Local endpoints (127.0.0.1 only, read-only):\n");
    dns_log(LOG_INFO, "  GET  /health   GET /metrics  (Prometheus)\n");
    dns_log(LOG_INFO, "DoH and the management API are served by apid;\n");
    dns_log(LOG_INFO, "ACME/EST by certd; mDNS by mdnsd.\n");
    dns_log(LOG_INFO, "\n");

    /* All privileged resources are now bound. Hand the sandbox to the shared
     * libsandbox: it resolves the unprivileged account (needs the host passwd
     * db), confines the filesystem view, irreversibly drops root, and installs
     * the seccomp filter — all before serving untrusted input (CLAUDE.md
     * principle #4). Config is read HERE, before the chroot, so a chroot that
     * hides Valkey cannot silently downgrade the seccomp mode. */
    sandbox_config_t sb;
    memset(&sb, 0, sizeof(sb));
    vk_get("config:chroot_dir", sb.chroot_dir, sizeof(sb.chroot_dir));
    sandbox_env_override(sb.chroot_dir, sizeof(sb.chroot_dir), "DNS_CHROOT");
    vk_get("config:isolation_mode", sb.isolation_mode, sizeof(sb.isolation_mode));
    sandbox_env_override(sb.isolation_mode, sizeof(sb.isolation_mode), "DNS_ISOLATION");
    vk_get("config:privdrop_user", sb.privdrop_user, sizeof(sb.privdrop_user));
    sandbox_env_override(sb.privdrop_user, sizeof(sb.privdrop_user), "DNS_USER");
    vk_get("config:privdrop_group", sb.privdrop_group, sizeof(sb.privdrop_group));
    sandbox_env_override(sb.privdrop_group, sizeof(sb.privdrop_group), "DNS_GROUP");
    vk_get("config:seccomp_mode", sb.seccomp_mode, sizeof(sb.seccomp_mode));
    sandbox_env_override(sb.seccomp_mode, sizeof(sb.seccomp_mode), "DNS_SECCOMP");
    sb.seccomp_default = SANDBOX_SECCOMP_ENFORCE; /* whitelist audit-validated for dnsd */
    sb.log = dns_log;
    sb.tag = "dnsd";
    {
        /* the location databases are opened while their paths can be seen */
        char country[1024] = "";
        char asn[1024] = "";
        vk_get("config:policy_geo_country_db", country, sizeof(country));
        vk_get("config:policy_geo_asn_db", asn, sizeof(asn));
        pol_live_geo_preload(country, asn, dns_log);
    }
    sandbox_apply(&sb);
    {
        /* Loaded before any query is served; then kept current by a thread of
         * its own (under the sandbox, like the others). */
        static const char *const daemon_name = "dnsd";
        pol_live_cfg_t pc = {daemon_name, g_valkey_host, g_valkey_port, g_valkey_pass, dns_log};
        pol_live_start(&pc);
    }
    /* CSA-SBX-001: background threads start only now, under the sandbox — in
     * mountns mode unshare() moves only the calling thread, so a thread started
     * earlier would keep the original filesystem view (seccomp itself now
     * syncs onto every thread via TSYNC). */
    /* Phase 5: live-reload subscriber — applies config:*, cert:current,
     * zone_table:* edits via Valkey keyspace notifications, no restart needed
     * (migration Step 6). Also does the boot catch-up for cert:current, so it
     * subsumes the old polling cert watcher. ACME/EST live in certd. */
    {
        pthread_t ctid;
        if (pthread_create(&ctid, NULL, keyspace_watch_thread, NULL) == 0)
            pthread_detach(ctid);
        else
            dns_log(LOG_ERR, "[Reload] Failed to start keyspace watcher\n");
    }
    pthread_t stid;
    atomic_store(&g_serials_live, 1);
    if (pthread_create(&stid, NULL, store_watch_thread, NULL) == 0)
        pthread_detach(stid);
    if (g_rcache) {
        pthread_t rcid;
        if (pthread_create(&rcid, NULL, rcache_watch_thread, NULL) == 0)
            pthread_detach(rcid);
        else
            dns_log(LOG_ERR, "[rcache] off: failed to start its watcher\n");
    }

    /* Per-zone ZSK rollover engine (RFC 6781 Pre-Publish). */
    {
        pthread_t rtid;
        if (pthread_create(&rtid, NULL, rollover_thread, NULL) == 0)
            pthread_detach(rtid);
        else
            dns_log(LOG_ERR, "[Rollover] Failed to start rollover engine\n");
    }

    /* NOTIFY sender: background worker that TSIG-signs + retries master→secondary
     * NOTIFYs (RFC 1996 §3.6). Idle until a zone change enqueues a job. */
    {
        pthread_t ntid;
        if (pthread_create(&ntid, NULL, notify_thread, NULL) == 0)
            pthread_detach(ntid);
        else
            dns_log(LOG_ERR, "[NOTIFY] Failed to start NOTIFY sender thread\n");
    }

    /* Primary: DDNS lease-expiry sweeper — replays silent ddns:* expiries as
     * replicated deletions so secondaries converge (CLAUDE-discovery.md Gap 2). */
    if (!g_zone_secondary) {
        pthread_t stid;
        if (pthread_create(&stid, NULL, ddns_sweeper_thread, NULL) == 0)
            pthread_detach(stid);
        else
            dns_log(LOG_ERR, "[DDNS] Failed to start lease-expiry sweeper\n");
    }

    /* Primary: RFC 9665/9664 SRP lease-expiry sweeper — same role as the DDNS
     * sweeper above, for srp:* registrations. Idle (just sleeps) unless
     * config:srp_enabled is set. */
    if (!g_zone_secondary) {
        pthread_t srtid;
        if (pthread_create(&srtid, NULL, srp_sweeper_thread, NULL) == 0)
            pthread_detach(srtid);
        else
            dns_log(LOG_ERR, "[SRP] Failed to start lease-expiry sweeper\n");
    }

    /* Load-balancing health-check probe thread (CLAUDE-loadbalance.md Gap 2).
     * Idle (just sleeps) until config:lb_health_enabled is set. */
    {
        pthread_t htid;
        if (pthread_create(&htid, NULL, lb_health_thread, NULL) == 0)
            pthread_detach(htid);
        else
            dns_log(LOG_ERR, "[LB] Failed to start health-check thread\n");
    }

    /* Secondary: zone-maintenance thread — startup pull, then SOA refresh/retry
     * timers + NOTIFY-triggered re-pull (hidden-master plan Gap 6/5). Detached so
     * an unreachable master never blocks the server. */
    if (g_zone_secondary && g_primary_host[0]) {
        pthread_t xtid;
        xfr_check_loaded(); /* before the first query: a loaded zone must not SERVFAIL */
        if (pthread_create(&xtid, NULL, xfr_refresh_thread, NULL) == 0) {
            pthread_detach(xtid);
            atomic_store(&g_xfr_running, 1);
        } else {
            dns_log(LOG_ERR, "[XFR] Failed to start transfer-client thread\n");
        }
    }

    /* Spawn the UDP worker threads (workers>1) on the pre-bound REUSEPORT
     * sockets. Post-sandbox is fine: dnsd already pthread_create()s DoT threads
     * and reconnects to Valkey after sandboxing, so the seccomp whitelist covers
     * clone/socket/connect/recvfrom/sendto. */
    if (g_nworkers > 0) {
        int started = 0;
        for (int i = 0; i < g_nworkers; i++) {
            pthread_t wt;
            if (pthread_create(&wt, NULL, udp_worker_thread, &g_workers[i]) == 0) {
                pthread_detach(wt);
                started++;
            }
        }
        dns_log(LOG_NOTICE, "[UDP ] %d UDP worker threads\n", started);
    }

    struct pollfd fds[LISTENERS_MAX];
    for (int i = 0; i < g_nlisteners; i++) {
        fds[i].fd = g_listeners[i].fd;
        fds[i].events = POLLIN;
        fds[i].revents = 0;
    }
    for (;;) {
        int ready = poll(fds, (nfds_t) g_nlisteners, 30000);
        if (ready < 0) {
            if (errno == EINTR) {
                /* EINTR from SIGHUP — check reload flag */
                if (g_reload_flag && !atomic_load(&g_store_lost)) {
                    g_reload_flag = 0;
                    dns_log(LOG_NOTICE, "[SIGHUP] Reloading configuration from Valkey\n");
                    config_load_from_valkey();
                    tls_reload();
                    dns_log(LOG_NOTICE, "[SIGHUP] Reload complete\n");
                }
                continue;
            }
            perror("poll");
            break;
        }
        /* Also check outside EINTR (Linux delivers signal without error) */
        if (g_reload_flag && !atomic_load(&g_store_lost)) {
            g_reload_flag = 0;
            dns_log(LOG_NOTICE, "[SIGHUP] Reloading configuration from Valkey\n");
            config_load_from_valkey();
            tls_reload();
            dns_log(LOG_NOTICE, "[SIGHUP] Reload complete\n");
        }

        for (int i = 0; i < g_nlisteners; i++)
            if (fds[i].revents)
                listener_serve(&g_listeners[i]);
    }

    for (int i = 0; i < g_nlisteners; i++)
        close(g_listeners[i].fd);
    vkc_drop(&vk);
    if (g_dot_ctx)
        SSL_CTX_free(g_dot_ctx);
    for (int zi = 0; zi < g_zone_count; zi++) {
        zone_keys_put(g_zones[zi].keys);
        g_zones[zi].keys = NULL;
    }
    if (g_syslog_enabled)
        closelog();
    pthread_mutex_lock(&g_log_mutex);
    rsyslog_disconnect();
    pthread_mutex_unlock(&g_log_mutex);
    return 0;
}
#endif /* UNIT_TEST */
