# dnsd: the KSK that a rollover has replaced is revoked (RFC 5011)

`dnsd`, `dns-secret`. Anchors are function names, on top of `CLAUDE-resolver-ad.md`. **Status: built
2027-01-02** (`make check-ksk-revoke`).

A resolver that follows RFC 5011 trusts a KSK until it sees it revoked. `dnsd` only removed the old one, so
it stayed trusted for ever, and whoever got hold of it later could sign for the zone.

| Item | What | Function |
|-----:|------|----------|
| Add 1 | At the end of a KSK rollover the old KSKs are kept as revoked ones | `ksk_rollover_finish`, `revoked_prepare` |
| Add 2 | They are in DNSKEY with the REVOKE bit, and sign it | `build_query_inner`, `own_keyset`, `revoked_on` |
| Add 3 | After `ksk_revoke_hold` they are deleted | `revoked_finish` |
| Add 4 | `dns-secret copy` brings them to the secondaries | `g_members`, `zkeys_public` |

## State

    dnssec:<zone>:ksk_revoked, :ksk_ed25519_revoked    the private keys, sealed like the others
    dnssec:<zone>:ksk_revoke                           since when (epoch)

Written in the transaction that ends the rollover, so there is no moment without the old key in some form. It is **not
a phase** of the rollover: the next ZSK or KSK rollover can start meanwhile. A KSK rollover that ends before the 30 days are over
puts its old KSKs in place of the revoked ones, and says so in the log.

CDS, CDNSKEY and DS have only the new KSK, as before. The DNSKEY answer has 6 keys and 4 signatures then, and fits in
1232 octets for a short zone name; if not, clients come back over TCP.

## Guardrails

- **Do NOT** store the key tag of the revoked key: the REVOKE bit changes it. It is computed from the rdata.
- **Do NOT** let a revoked key that cannot be read stop the zone. It is left out.
- **Do NOT** publish it beside a KSK in an HSM: the HSM has signed the set without it (`revoked_on`).

## Open

- KSKs in an HSM. `tools/ksk-signer` would have to sign the set with the revoked key, with that key too.

## Acceptance

`make check-ksk-revoke`: a whole KSK rollover of `dnsd`, seen by a `resolverd` that has only the old KSKs at first: it learns the new ones,
then drops the old ones, and validates the zone all the time. `delv` with the new and the old KSKs. A restart, a
ZSK rollover meanwhile, the end, `0`, a damaged key. `make check-key-sync` has the copy to a secondary.

## Checklist

- [x] Add 1 to Add 4
- [x] in CI, release notes in the README
- [ ] KSKs in an HSM
