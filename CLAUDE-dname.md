# DNAME (RFC 6672)

`dnsd`, `apid`, the dashboard and `resolverd`. Anchors are against `main` @ `9078d8e`, before
the change. **Status: built 2027-01-02** (`make check-dname`).

| Item | What | Component |
|-----:|------|-----------|
| Add 1 | Redirect names below a DNAME | dnsd |
| Add 2 | Refuse what must not stand beside a DNAME, warn of hidden records | apid, dashboard, dnsd |
| Add 3 | Validate, cache and follow redirected answers | resolverd |

---

## What was wrong (measured on `9078d8e`)

| Stored | Query | Was | Now |
|---|---|---|---|
| `old DNAME new` | `www.old` A | NXDOMAIN | DNAME, CNAME, the A of `www.new` |
| `long DNAME <too long>` | `x.long` A | NXDOMAIN | YXDOMAIN and the DNAME |
| `hidden.old A` too | `hidden.old` A | that A | redirected |
| `al CNAME www.old` | `al` A | the CNAME | the whole chain |
| – | a redirected answer, `resolverd` | INSECURE | SECURE, or BOGUS if changed |
| `al CNAME t`, `t A` | `al` A, `resolverd` | the A twice, and from the cache as `al A` | right both times |

---

## Add 1: dnsd

`dname_above(name)` finds the DNAME that counts: the highest one above the name, if no
delegation is above it. It goes **from the apex down** over `name_types_present()` and ends at
the first name that does not exist, as `synth_source()` does.

`build_query_inner()` asks it before the delegation check, so that an NS stored below a DNAME
does not count. Then `answer_dname()` sends:

1. the DNAME, signed, once per answer;
2. the CNAME, **not signed** (5.3.1), with the TTL of the DNAME (3.1).

`answer_chain()` goes on at the new name: DNAME, delegation, record, CNAME, wildcard, and
again, at most 8 times and each name once. CNAMEs use the same function.

**No DNAME, no cost.** `g_dname_none` is 1 if a scan found no DNAME and no change has announced
one. It counts only while the record cache is in use, as both need the same subscription.
Measured with `dnsperf`: no difference outside the noise, for positive and negative answers.
With a DNAME in any zone, each query looks at the types of its ancestors (cached).

**If Valkey is down,** "no DNAME" stays true if it was, and if not, the DNAMEs still in the
cache are used. Denials are SERVFAIL, as before. `make check-views` and
`check-dnsd-serve-stale` cover the first case, `check-dname` the second.

### Guardrails

- **Do NOT** redirect the DNAME's own name.
- **Do NOT** sign the CNAME. A validator checks it against the DNAME.
- **Do NOT** look for a record below a DNAME first. 2.4 forbids such records, and the DNAME
  hides them (5.2).
- **Do NOT** compress the target of the DNAME (2.5).
- **Do NOT** end a chain with NXDOMAIN here: `dnsd` sends what it has, with NOERROR, and the
  resolver asks for the last name. Same as for CNAME until now.

---

## Add 2: what must not be stored

| Case | apid, dashboard | UPDATE |
|---|---|---|
| DNAME where a CNAME is, or the reverse | refused | the CNAME is ignored (5.2) |
| DNAME at a delegation, or the reverse; the apex is fine | refused | DNAME and NS are refused |
| DNAME at a `*` name (3.3) | refused | refused |

The check and the write are two steps: two writers at the same moment can still do it.

`zidx_check_dnames()` logs, at start and when a zone is added, records below a DNAME and the
cases above, whoever wrote them (a transfer, `valkey-cli`). The zone is served all the same.

---

## Add 3: resolverd

- **Validation.** An unsigned CNAME that the DNAME in the same answer gives is as good as that
  DNAME. If it is another one, the answer is bogus.
- **Denials.** An NSEC or NSEC3 whose own name is above the name asked, and has a DNAME, or an
  NS without an SOA, says nothing about that name (5.3.2, RFC 6840 4.1). Used so, the answer is
  bogus. The same in the aggressive cache (RFC 8198).
- **NSEC3 in the aggressive cache.** A gap between hashes does not show what is above a name.
  It is now used only if the parent is known to exist, without a DNAME or delegation. So
  fewer queries are answered from it.
- **Cache.** Each record keeps its owner, and names in rdata are stored uncompressed. In Valkey
  there is a fifth field: `<type>:<ttl>:<rdlen>:<rdata_hex>:<owner_hex>`. An entry without it
  that holds a CNAME or DNAME is not used.
- **Chains.** `follow_chain()` looks up only what the answer lacks, also for cached answers. The
  rcode is that of the last name (RFC 6604), and the security that of the weakest part.

### Guardrails

- **Do NOT** accept the CNAME because a DNAME is somewhere in the answer: compare the name.
- **Do NOT** judge a denial by this rule if the answer has a chain. It is for the last name then.

---

## Tests

`make check-dname` (own Valkey): answers, signatures, a view, writes, the log, and `resolverd`
behind a relay that changes the CNAME, replays a denial, removes signatures or cuts the chain.
`make check-aggressive-nsec` and `make check-dashboard-rdata` have the rest.

Not done: a comparison with another server's DNAME answers, and a zone signed by another
server behind `resolverd`.

---

## Open

- **`resolverd` answers only A, AAAA, CNAME, DNAME, NS, PTR, MX and TXT.** For SRV, NAPTR, HTTPS and the
  others the client gets NOERROR without a record (tried: SRV, NAPTR), and of a TXT only what
  fits one string. Not new.
- **The aggressive cache does not look for a wildcard** (from the code, not tried): a name in a
  gap is NXDOMAIN although `*.<parent>` may exist. RFC 8198 5.3 and 5.4 ask for that proof.
- Adding a DNAME does not warn about records that it hides until `dnsd` starts again.

## Checklist

- [x] Add 1, Add 2, Add 3
- [x] `make check-dname` in CI, release notes in the README
