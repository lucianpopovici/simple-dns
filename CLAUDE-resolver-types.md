# resolverd: every record type, and wildcards in the denial cache

`resolverd` and `libdnswire`. Anchors are function names, on top of `CLAUDE-dname.md`.
**Status: built 2027-01-02** (`make check-resolver-types`).

| Item | What | Function |
|-----:|------|----------|
| Add 1 | Pass on records of every type, whole | `result_add`, `plain_rdata`, `build_dns_response` |
| Add 2 | NXDOMAIN from cached denials only if no wildcard makes the name | `agg_no_wildcard` |
| Fix 1 | Order of the records when a signature is checked | `canon_rr_cmp` |
| Fix 2 | `resolverd <name> <type>` always asked for A | `main` |

## What was wrong (measured on `9078d8e`)

| Query to `resolverd` | Was | Now |
|---|---|---|
| SRV, NAPTR, HTTPS, CAA, TLSA, SOA, DS, any type but A, AAAA, CNAME, NS, PTR, MX, TXT | NOERROR, no record | the records |
| TXT of several strings | one string with the quotes in it | as stored |
| more than 32 records | 32 of them | all |
| an answer that does not fit | a part of it, no TC | TC over UDP, SERVFAIL over TCP |
| a malformed record from upstream | an empty answer | SERVFAIL |
| NS, MX, PTR after a restart | sometimes names without their end | whole |
| `x.t` with `*.t` in a signed zone, a gap around `x.t` in the cache | NXDOMAIN | the wildcard's answer |
| an empty non-terminal in a cached NSEC gap | NXDOMAIN | no data |
| a signed set of records of different lengths | SERVFAIL (bogus), depending on their order | the records |

The last three rows need `DNSSEC_TRUST_ANCHORS`.

## Add 1: every type

An answer was kept as text and made into a record again, which needs code for each type. Now
`resolve_result_t` holds rdata in wire form. `plain_rdata()` is the only place that knows about
types: it expands compressed names in those of RFC 1035 and RFC 3597 section 4. Everything else
is copied.

- **All or nothing.** `result_add()` sets `cut` if there is no room, and the client gets
  SERVFAIL. `build_dns_response()` never sends a part of an answer.
- **UDP size:** the client's EDNS size, at least 512, at most `EDNS_MAX_UDP` (1232). Above it
  the client gets TC and no records. `apid`, `doh3d` and `doqd` ask again over TCP.
- **RRSIGs** go to clients that set DO, or ask for RRSIG or ANY (RFC 3225 section 3).
- **Mixed case** that `resolverd` uses against spoofing (0x20) is removed from the question
  before the answer is read, as names in rdata can point to it.
- **In Valkey** the format is the same, but rdata has no compressed names. Entries of older
  releases that have some, and entries that are not whole, are looked up again.

### Guardrails

- **Do NOT** add a case for a type to `build_dns_response()`. Only if a *new* type may have
  compressed names does it need a line in `plain_rdata()`, and RFC 3597 forbids that.
- **Do NOT** use `result_text()` for anything but output for people, or the target of a CNAME.

## Add 2: wildcards (RFC 8198 5.3, 5.4)

A gap shows that the name is not there. It is NXDOMAIN only if `*.<closest encloser>` is not
there either. `agg_no_wildcard()` looks for that proof in the store:

- **NSEC:** the closest encloser is the longest name that the query has in common with one end of the gap.
- **NSEC3:** the name one label up, which needs a proof of its own. An opt-out gap does not count
  for the wildcard.

Without the proof the query goes upstream. So fewer names are denied from the cache than before.

- **Do NOT** make the answer from a cached wildcard here. It is allowed (5.3), not built.

## Fix 1: order of records

RFC 4034 6.3 orders by rdata. `canon_rr_cmp()` compared the rdata length first. `dnsd` signs
with its own code and was right.

## Open

Both tried with a relay, on old and new code. Neither is changed here:

- **The time in a signature is not checked:** an answer whose RRSIG has expired is SECURE.
- **A denial is not compared with the question:** `dnssec_validate_negative()` is SECURE for
  any signed SOA and NSEC of the zone, also if the gap is around another name.

Smaller: above 48 records an answer is never SECURE, and `resolverd` does not set AD.

## Acceptance

`make check-resolver-types`: 25 types from upstream, from the cache, and after a restart; sizes;
signatures validated by dnspython; malformed records; zones signed by BIND with NSEC and NSEC3.
KATs in `check-aggressive-nsec` and `check-dns64`.

## Checklist

- [x] Add 1, Add 2, Fix 1, Fix 2
- [x] in CI, release notes in the README
- [ ] the two points in *Open*
