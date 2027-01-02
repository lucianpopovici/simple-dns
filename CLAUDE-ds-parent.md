# dnsd: the DS comes from the parent, and delegations without one are proven

`dnsd`. Anchors are function names, on top of `CLAUDE-dname.md`. **Status: built 2027-01-02**
(`make check-ds-parent`). Found while testing `CLAUDE-resolver-anchors.md`.

| Item | What | Function |
|-----:|------|----------|
| Fix 1 | The DS of a zone that is here together with its parent comes from the parent | `build_query_inner` (`ds_child`), `emit_zone_ds` |
| Fix 2 | A referral has the DS, or a signed proof that there is none | `build_query_inner` (`is_referral`, `no_ds`) |
| Fix 3 | A name above a zone that is here exists | `zone_hosted_below`, `name_types_present` |

## What was wrong (each measured, and refused by `delv` of BIND 9)

| Query | Was | Now |
|---|---|---|
| `c.p DS`, both zones here | the child's DS, signed by the child | the DS, signed by `p` |
| the same with a DS stored in `p` | the stored one was ignored | the stored one |
| `un.p DS`, a delegation without a DS | a referral without any proof | no data, with SOA and NSEC or NSEC3 |
| `www.un.p A` | NS alone | NS and the NSEC or NSEC3 of the delegation |
| `www.si.p A`, a delegation with a DS | NS alone | NS and the signed DS (RFC 4035 3.1.4) |
| `y.p A`, `x.y.p` is a zone here, no NS in `p` | no such name, or the wildcard of `p` | no data |
| `c.p DS`, the stored DS cannot be read | a referral | SERVFAIL |

## Where the DS comes from

1. `zone:<parent>:DS:<child>`, if it is stored.
2. If not, and the child is a zone here with a KSK: from that KSK, the same set as the child's CDS. In a KSK
   rollover it changes by itself.
3. If not: a signed denial. Then validators take the child for unsigned.

The parent is the closest other zone here above the name. If it is not here, the zone answers for its own DS,
as before. A view never changes a DS. An NS in the parent is not needed for any of this, **but store
one**: other servers of the parent see only what is stored, and a zone transfer has only that too.

## Guardrails

- **Do NOT** put other types than NS into the denial of a delegation. Glue at the same name is not the parent's.
- **Do NOT** deny a DS that is stored but cannot be read: validators would stop checking the child.
- **Do NOT** sign the NS of a delegation or the glue.
- In NSEC3, a delegation without a DS has no RRSIG bit (RFC 5155 7.1).

## Open

- A DS made from the child's KSK (2.) is not in transfers of the parent. Store it if the parent has servers that do
  not have the child.

## Acceptance

`make check-ds-parent`, with NSEC and with NSEC3: each answer by record and signer, then `resolverd` and `delv`, which have only
the parent's key, for zones here (with and without NS, two labels down) and delegated ones (signed, unsigned).

## Checklist

- [x] Fix 1 to Fix 3
- [x] in CI, release notes in the README
