#!/usr/bin/env python3
"""Which Valkey is the primary (CLAUDE-ha-dr.md Add 5). The Python side of what
vkc_connect_once in dns_wire.c does for the daemons.

DNS_VALKEY_SENTINELS          host:port,host:port,host:port; not set = Sentinel is not used
DNS_VALKEY_PRIMARY            its name there (default: dns)
DNS_VALKEY_SENTINEL_PASSWORD  if the Sentinels have one
DNS_VALKEY_TLS_CA             TLS to the Sentinels and to Valkey (valkey_tls.py)
"""
import ipaddress
import os
import threading

import valkey_tls

SENTINEL_TIMEOUT = 0.3
CONNECT_TIMEOUT = 1

_lock = threading.Lock()
_first = None  # the Sentinel that answered last
_last = None   # the last address that was a primary


class SentinelError(OSError):
    pass


def enabled():
    return bool(os.environ.get("DNS_VALKEY_SENTINELS"))


def _split(text, port):
    """host, host:port, [v6]:port or a bare IPv6 address."""
    if text.startswith("["):
        host, _, rest = text[1:].partition("]")
        if rest and not rest.startswith(":"):
            raise ValueError(text)
        p = rest[1:]
    elif text.count(":") == 1:
        host, p = text.split(":")
    else:
        host, p = text, ""
    port = int(p) if p else port
    if not host or not 0 < port < 65536:
        raise ValueError(text)
    return host, port


def _sentinels():
    try:
        out = [_split(t, 26379)
               for t in os.environ["DNS_VALKEY_SENTINELS"].replace(",", " ").split()]
    except ValueError as e:
        raise SentinelError("DNS_VALKEY_SENTINELS: not host:port: %s" % e) from None
    if not out:
        raise SentinelError("DNS_VALKEY_SENTINELS names no server")
    return out


def _ask(addr, timeout, *cmds):
    """The replies; an error reply is raised."""
    def read(f):
        line = f.readline()
        if not line.endswith(b"\r\n"):
            raise SentinelError("connection closed")
        kind, rest = line[:1], line[1:-2].decode(errors="replace")
        if kind == b"-":
            raise SentinelError(rest)
        if kind == b"$":
            n = int(rest)
            return None if n < 0 else f.read(n + 2)[:-2].decode(errors="replace")
        if kind == b"*":
            return [read(f) for _ in range(int(rest))] if int(rest) >= 0 else None
        return rest

    out = []
    with valkey_tls.connect(addr, timeout) as s, s.makefile("rb") as f:
        for cmd in cmds:
            s.sendall(b"*%d\r\n" % len(cmd) + b"".join(
                b"$%d\r\n%s\r\n" % (len(a), a) for a in (c.encode() for c in cmd)))
            out.append(read(f))
    return out


def primary(password="", user=""):
    """(address, port) of the primary, after asking it for its ROLE. If no Sentinel
    answers: the last one that this process knew, if it still is one."""
    global _first, _last
    name = os.environ.get("DNS_VALKEY_PRIMARY") or "dns"
    spw = os.environ.get("DNS_VALKEY_SENTINEL_PASSWORD")
    auth = [("AUTH", spw)] if spw else []
    at, why = None, "no Sentinel answers"
    for s in sorted(_sentinels(), key=lambda s: s != _first):
        try:
            r = _ask(s, SENTINEL_TIMEOUT, *auth,
                     ("SENTINEL", "GET-MASTER-ADDR-BY-NAME", name))[-1]
        except (OSError, ValueError):
            continue
        if not r:
            why = "Sentinel does not know a primary called %r (DNS_VALKEY_PRIMARY)" % name
            continue
        try:
            at = (str(ipaddress.ip_address(r[0])), int(r[1]))
        except ValueError:
            why = "Sentinel answers with a name, not an address: %s" % r[0]
            continue
        with _lock:
            _first = s
        break
    at = at or _last
    if not at:
        raise SentinelError(why)
    auth = [("AUTH", user, password) if user else ("AUTH", password)] if password else []
    try:
        role = _ask(at, CONNECT_TIMEOUT, *auth, ("ROLE",))[-1]
    except (OSError, ValueError) as e:
        raise SentinelError("Valkey at %s port %d: %s" % (*at, e)) from None
    if not role or role[0] != "master":
        raise SentinelError("Valkey at %s port %d is not the primary" % at)
    with _lock:
        _last = at
    return at


def servers():
    """Every Sentinel, and every Valkey that they know: [(what, address, port)], and what
    went wrong while asking."""
    name = os.environ.get("DNS_VALKEY_PRIMARY") or "dns"
    spw = os.environ.get("DNS_VALKEY_SENTINEL_PASSWORD")
    auth = [("AUTH", spw)] if spw else []
    out, bad, answers = [], [], 0
    for s in _sentinels():
        out.append(("sentinel", *s))
        try:
            m, reps = _ask(s, CONNECT_TIMEOUT, *auth, ("SENTINEL", "GET-MASTER-ADDR-BY-NAME", name),
                           ("SENTINEL", "REPLICAS", name))[-2:]
            found = [("primary", m[0], int(m[1]))] if m else []
            for r in reps:
                r = dict(zip(r[::2], r[1::2]))
                found.append(("replica", r["ip"], int(r["port"])))
        except (OSError, ValueError, KeyError, TypeError) as e:
            bad.append("sentinel %s port %d: %s" % (*s, e))
            continue
        answers += 1
        # the three may not agree for a moment: each server once
        out += [f for f in found if f[1:] not in [o[1:] for o in out]]
    if not answers:
        bad.append("no Sentinel answers: the Valkeys are not checked")
    elif not any(o[0] == "primary" for o in out):
        bad.append("Sentinel does not know a primary called %r (DNS_VALKEY_PRIMARY)" % name)
    return out, bad
