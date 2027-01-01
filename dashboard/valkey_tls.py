"""Connections to Valkey and Sentinel, with TLS if DNS_VALKEY_TLS_CA is set
(CLAUDE-valkey-tls.md Add 2). The Python side of vkc_tls() in dns_wire.c.

DNS_VALKEY_TLS_CA   file with the CA certificate(s); not set or empty = no TLS

The server's certificate must be signed by one of them and name the host that is connected
to. There is no fallback, and no switch to skip a check. Every failure is an OSError.
"""
import os
import socket
import ssl
import time

_ctx = {}


def ca_file():
    return os.environ.get("DNS_VALKEY_TLS_CA") or None


def context():
    """None without TLS. Call it at the start of a program: a wrong file shows at once."""
    f = ca_file()
    if f and f not in _ctx:
        try:
            c = ssl.create_default_context(cafile=f)
        except OSError as e:
            raise OSError("DNS_VALKEY_TLS_CA: %s: %s" % (f, e.strerror or e)) from None
        c.minimum_version = ssl.TLSVersion.TLSv1_3
        _ctx[f] = c
    return _ctx[f] if f else None


def connect(addr, timeout):
    """A connected socket to (host, port). Nothing has been sent on it yet."""
    ctx = context()
    s = socket.create_connection((addr[0], int(addr[1])), timeout)
    if not ctx:
        return s
    try:
        return ctx.wrap_socket(s, server_hostname=addr[0])
    except ssl.SSLCertVerificationError as e:
        why = "its certificate: " + e.verify_message
    except ssl.SSLError as e:
        why = "that port does not use TLS" if e.reason in (
            "WRONG_VERSION_NUMBER", "PACKET_LENGTH_TOO_LONG",
            # some builds of OpenSSL 3.5 add this one after it, and Python reads the last
            "RECORD_LAYER_FAILURE") else str(e.reason or e)
    except TimeoutError:  # a Valkey port without TLS waits for the end of a line
        why = "no answer in time; does that port use TLS?"
    except OSError as e:
        why = str(e) or "the connection was closed"
    s.close()
    raise OSError("TLS to %s port %s failed: %s" % (addr[0], addr[1], why))


def _left(cert):
    name = " ".join(v for rdn in cert.get("subject", ()) for _, v in rdn)
    return name or "(no name)", int((ssl.cert_time_to_seconds(cert["notAfter"]) - time.time()) // 86400)


def ca_days():
    """[(name, days left)] of the certificates in the CA file."""
    ctx = context()
    return [_left(c) for c in ctx.get_ca_certs()] if ctx else []


def server_days(addr, timeout):
    """(name, days left) of a server's certificate, on a new connection: an old one still
    shows the certificate that it was made with. OSError if it is refused."""
    with connect(addr, timeout) as s:
        return _left(s.getpeercert())
