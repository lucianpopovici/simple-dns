"""Seal values as secret.c does, with keys made for this run (CLAUDE-key-custody.md).
An independent implementation: tests that use it also check the format."""
import base64
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

CLASSES = ("dnssec", "tls", "acme", "auth", "token")
KEYS = {c: os.urandom(32) for c in CLASSES}
CLASS_OF = {"cert:current": "tls", "config:tls_key_pem": "tls", "config:eppd_tls_key_pem": "tls",
            "config:xfr_client_key_pem": "tls", "acme:account_key": "acme",
            "acme:star_key_pem": "acme", "config:acme_client_key_pem": "acme",
            "config:est_client_key_pem": "acme", "config:tsig_secret_b64": "auth",
            "config:ddns_secret": "auth", "config:cookie_secret": "auth",
            "config:lb_radius_secret": "auth",
            "config:policy_token_key": "token"}


def key_for(name):
    if name.startswith("config:lb_probe_secret:"):
        return KEYS["auth"]
    return KEYS["dnssec" if name.startswith("dnssec:") else CLASS_OF[name]]


def seal(name, text, kid="t1"):
    nonce = os.urandom(12)
    aad = ("enc:v1:%s:%s" % (kid, name)).encode()
    box = nonce + AESGCM(key_for(name)).encrypt(nonce, text.encode(), aad)
    return "enc:v1:%s:%s" % (kid, base64.b64encode(box).decode())


def unseal(name, value):
    _, _, kid, b64 = value.split(":")
    box = base64.b64decode(b64)
    aad = ("enc:v1:%s:%s" % (kid, name)).encode()
    return AESGCM(key_for(name)).decrypt(box[:12], box[12:], aad).decode()


def key_file(directory, *classes):
    path = os.path.join(directory, "keys-" + "-".join(classes))
    with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
        f.writelines("%s t1 %s\n" % (c, KEYS[c].hex()) for c in classes)
    return path


def broken(name, text):
    """Values that must not be usable, by what is wrong with them."""
    good = seal(name, text)
    last = "A" if good[-6] != "A" else "B"
    return {"sealed with an unknown key id": seal(name, text, kid="gone"),
            "altered": good[:-6] + last + good[-5:]}
