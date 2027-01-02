# resolverd: the AD flag, and anchors that follow the KSKs (RFC 5011)

`resolverd`. Anchors are function names, on top of `CLAUDE-resolver-anchors.md`. **Status: built
2027-01-02** (`make check-resolver-ad`).

| Item | What | Function |
|-----:|------|----------|
| Add 1 | AD in answers that are validated | `result_authentic`, `build_dns_response` |
| Add 2 | New KSKs become anchors, revoked ones stop being any | `learn_from`, `learn_worker` |
| Fix 1 | Records stored in Valkey keep how they were validated | `anchors_mark`, `cache_load_persist` |

## Add 1: AD

Set if the client set DO or AD (RFC 6840 5.8) and all of the answer is SECURE. Not set if:

- a step of a CNAME chain is unsigned, or its target could not be had;
- the answer is stale (RFC 8767), made by DNS64, or changed by the response policy;
- the answer did not fit (TC), or a DNSKEY beside it has no signature.

CD is copied from the query, but does not switch validation off.

**Fix 1.** A stored record has a mark at its end: `v<status>:<mark of the configured anchors>`. With anchors configured, a record
with another mark, or none, is looked up again. So `--flush` is not needed when the anchors change. Whoever can write to
Valkey can forge the mark, as he can forge the zones of `dnsd`.

## Add 2: RFC 5011

Only with `DNSSEC_ANCHOR_FILE`, and only for anchors with a zone. The configured anchors always count, unless
revoked.

| The zone publishes | Then |
|---|---|
| a new KSK, in a set signed by a trusted one | `pending`, for 30 days |
| it again, 30 days later | `valid`: trusted. The log has the line for `DNSSEC_TRUST_ANCHORS` |
| a good set without it, before that | forgotten; the 30 days start again |
| a trusted KSK with the REVOKE bit, signed by itself | `revoked`, for ever, also if it is configured |
| no longer a trusted KSK | nothing: it stays trusted (RFC 5011 4.2, "Missing") |

The keys are asked for at the start, and then after half of their TTL, or of what is left of the signature: at least an
hour, at most 15 days. What normal queries fetch counts too.

If all KSKs of a zone are revoked, its names are SERVFAIL. RFC 5011 5 would take the zone for unsigned. The
anchor says that it is signed, so that is for the operator to change.

### Guardrails

- **Do NOT** make the 30 days a setting. They are what an owner has to notice that a stolen key adds another one.
- **Do NOT** change the file if it could not be read: a revocation in it would be lost.
- **Do NOT** learn in the one-shot modes: they read the file only.

## Open

- `dnsd` does not set the REVOKE bit when a KSK retires. So `resolverd` goes on trusting the old one until it is out of the
  file and out of `DNSSEC_TRUST_ANCHORS`.
- CD does not switch validation off (RFC 4035 3.2.2).

## Acceptance

`make check-resolver-ad`: each case above, with a stub that signs. Time is tested by changing the dates in the file.

## Checklist

- [x] Add 1, Add 2, Fix 1
- [x] in CI, release notes in the README
