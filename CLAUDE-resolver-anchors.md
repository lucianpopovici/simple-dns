# resolverd: zones that have to be signed

`resolverd` with anchors that name their zone. Anchors in the code are function names, on top of
`CLAUDE-resolver-validate.md`. **Status: built 2027-01-02** (`make check-resolver-anchors`).

    DNSSEC_TRUST_ANCHORS=example.com=<sha256 of the KSK's DNSKEY rdata>,example.org=<...>

| Item | What | Function |
|-----:|------|----------|
| Fix 1 | An answer without a good signature is refused in a zone with an anchor | `must_be_signed`, `zone_status` |
| Fix 2 | A wildcard's record counts only with the proof that no name is closer | `denial_of_closer` |
| Fix 3 | A signed record of another type is no answer | `answers` |
| Fix 4 | `--flush` empties all of the cache in Valkey, not 256 entries | `vk_del_all` |

An anchor without a zone works as before: it can say SECURE, but refuses nothing that is unsigned.
Fix 2 and Fix 3 count for both kinds.

## Fix 1: how it is decided

Only an answer that is not SECURE costs anything. The longest anchor above its name counts. From there, each
name on the way down is asked for its DS, until one of these ends it:

| The zone above proves | Then |
|---|---|
| there is a DS, and the child's DNSKEYs fit it | the child has to be signed, go on below it |
| a delegation without a DS, or opt-out | unsigned is right: INSECURE, and it passes |
| no such name | there is nothing below: it had to be signed |
| a DS only of algorithms or digests not supported (RSA) | INSECURE, and it passes (RFC 4035 5.2) |
| nothing: no answer, or a false one | SERVFAIL |

The results are kept for their TTL, at most an hour, in a table of 256 names.

**Keys:** the anchor can be the KSK. All DNSKEYs that it signs are then good, so a new ZSK needs no new
anchor. A ZSK as the anchor works too, but only for what it signs itself. A DS can be SHA-256 or SHA-384.
Keys: ECDSA P-256 and Ed25519.

**DS queries go to the upstream of the parent zone** if the two have different ones (`--server`).

Sets and records of any size are validated now. Before, above 32 records in a set, 48 in an answer or
800 octets in a record it could not be SECURE. An answer of more than 64 sets is refused if any anchor has
a zone, or a false record could hide behind others.

### Guardrails

- **Do NOT** look anything up in `dnskey_is_trusted()` while `t_parent` is set: it would go in circles.
- **Do NOT** take "no answer" to a DS query as "no DS". Whoever removes signatures can do that too.
- **Do NOT** skip a name on the way down: a zone can start at any label.

## Open: `dnsd` and child zones

Tried with `dnsd` as the upstream. **Neither is new, and every validator refuses these answers:**

- **Parent and child on the same `dnsd`:** it answers the query for the child's DS from the child, signed by the
  child. It has to come from the parent (RFC 4035 3.1.4.1).
- **A delegation without a DS:** the referral has no NSEC or NSEC3 that proves it (3.1.4), and a query for the DS
  gets a referral too.

Until that is fixed: **give each signed child zone its own anchor.** Then no DS is asked for (tried, all
names are SECURE). Names in an unsigned child of a `dnsd` zone that has an anchor are SERVFAIL.

Smaller: `resolverd` does not follow changes of a KSK by itself (RFC 5011) and does not set AD.

## Acceptance

`make check-resolver-anchors`: nine zones served by BIND, in NSEC, NSEC3 and opt-out, with signed, unsigned
and RSA children up to three levels deep. 30 true answers are accepted. A relay then lies in 11 ways:
signatures removed, another key, no proof, the DS denied with a proof for another name or by the child, a false record
behind 80 others, another type or class, wildcards. All are refused.

## Checklist

- [x] Fix 1 to Fix 4
- [x] in CI, release notes in the README
- [ ] `dnsd`: DS from the parent, proofs for unsigned delegations
