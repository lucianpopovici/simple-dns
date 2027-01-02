# resolverd: signature times, and denials that fit the question

`resolverd` with `DNSSEC_TRUST_ANCHORS`. Anchors are function names, on top of
`CLAUDE-resolver-types.md`. **Status: built 2027-01-02** (`make check-resolver-validate`).

| Item | What | Function |
|-----:|------|----------|
| Fix 1 | An RRSIG counts only between its inception and expiration | `sig_time_bad`, `dnssec_check_rrset` |
| Fix 2 | A denial has to deny what was asked | `denial_by_nsec`, `denial_by_nsec3` |
| Fix 3 | The early refresh of cached records is validated too | `accept_response` |

## What was wrong (each tried on the old code)

| Upstream sends | Was | Now |
|---|---|---|
| a record with an expired signature, or one that is not valid yet | SECURE | SERVFAIL, EDE 7 or 8 |
| a signed denial of another name or type | SECURE | SERVFAIL, EDE 12 |
| a CNAME without a signature, then a signed denial | SECURE | INSECURE |
| anything, when a cached record was refreshed before its end | cached, not validated | as any other answer |

## Fix 1: time

RFC 4035 5.3.1, compared with RFC 1982 arithmetic. `SIG_SKEW` allows 5 minutes of clock
difference. Only signatures by a trusted key are judged: an expired one of another zone stays INSECURE.

A record is kept for at most its original TTL, and not after the signature expires (5.3.3).

**With a wrong clock every signed zone is SERVFAIL.** The log says `check the clock`.

## Fix 2: denials

The signer has to be the zone of the SOA. For a chain in the answer, its last name counts.

- **NSEC** (RFC 4035 5.4): at the name without the type or a CNAME; or a gap around it plus the same for
  `*.<closest encloser>`; or an empty non-terminal.
- **NSEC3** (RFC 5155 8.4 to 8.7): the same with the closest encloser proof. Opt-out gives INSECURE.
- **Compact denial** (RFC 9824), which `dnsd` uses: NXNAME at the name itself.
- A DNAME or delegation above the name: the record says nothing about it (RFC 6840 4.1).

INSECURE, not bogus: DS at the apex denied by the child, and the types RRSIG and NSEC.

### Guardrails

- **Do NOT** put a response into the cache except through `accept_response()`.
- **Do NOT** compare names of NSEC as text here: `\000` and dots in labels are lost.
- **Do NOT** trust the rcode: it is not signed. NXDOMAIN and no data need different proofs.

## Open

Both tried with the new code:

- **Without signatures an answer passes.** Whoever can change answers removes the RRSIGs and
  sends what he likes: it is INSECURE, and the client gets it like any other. Anchors are hashes of
  keys, so `resolverd` does not know which zones have to be signed. It needs the zone with each
  anchor, and proofs for unsigned delegations below it (RFC 4035 5.2).
- **A wildcard's record passes for a name that exists:** the proof that there is no closer
  name (5.3.4) is not asked for.

## Acceptance

`make check-resolver-validate`: a stub that signs, for the times; and zones signed by BIND (NSEC, NSEC3,
opt-out) with wildcards, empty non-terminals, delegations, DNAME and CNAME. All true denials are
accepted, and each one is replayed for every other question with both rcodes, and mixed with others:
none of over 110,000 is accepted wrongly.

## Checklist

- [x] Fix 1, Fix 2, Fix 3
- [x] in CI, release notes in the README
- [ ] the two points in *Open*
