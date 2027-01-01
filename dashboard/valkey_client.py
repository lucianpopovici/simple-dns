"""
valkey_client.py — Minimal synchronous RESP2 client for Valkey/Redis.
No external dependencies; uses only stdlib socket.
Thread-safe via per-call connection pooling.
"""
import os
import socket
import threading
from typing import Any

_lock = threading.Lock()
_pool: list = []
_MAX_POOL = 4


class ValkeyError(Exception):
    pass


class _Conn:
    def __init__(self, host: str, port: int, password: str = ""):
        if os.environ.get("DNS_VALKEY_SENTINELS"):  # host and port are not used then
            import valkey_sentinel
            host, port = valkey_sentinel.primary(password)
        self.sock = socket.create_connection((host, port), timeout=5)
        self._buf = b""
        if password:
            self._cmd("AUTH", password)
        # Says that this client neither reads nor writes secrets on its own, so
        # that `dns-secret enable` accepts it (dns_wire.h, VKC_CLIENT_NAME).
        try:
            self._cmd("CLIENT", "SETNAME", "simple-dns.sec1:dashboard:")
        except ValkeyError as e:
            if str(e) == "Connection closed":
                raise

    def _send(self, *args):
        parts = [f"*{len(args)}\r\n".encode()]
        for a in args:
            s = str(a).encode()
            parts.append(f"${len(s)}\r\n".encode())
            parts.append(s)
            parts.append(b"\r\n")
        self.sock.sendall(b"".join(parts))

    def _read_line(self) -> bytes:
        while b"\r\n" not in self._buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise ValkeyError("Connection closed")
            self._buf += chunk
        line, self._buf = self._buf.split(b"\r\n", 1)
        return line

    def _parse(self) -> Any:
        line = self._read_line()
        t, data = chr(line[0]), line[1:].decode()
        if t == "+":
            return data
        if t == "-":
            raise ValkeyError(data)
        if t == ":":
            return int(data)
        if t == "$":
            n = int(data)
            if n == -1:
                return None
            # The payload usually arrives in the same segment as the "$n"
            # header, so take what _read_line already buffered first.
            while len(self._buf) < n + 2:
                chunk = self.sock.recv(max(4096, n + 2 - len(self._buf)))
                if not chunk:
                    raise ValkeyError("Connection closed")
                self._buf += chunk
            val, self._buf = self._buf[:n], self._buf[n + 2:]
            return val.decode(errors="replace")
        if t == "*":
            n = int(data)
            if n == -1:
                return None
            return [self._parse() for _ in range(n)]
        raise ValkeyError(f"Unknown type: {t}")

    def _cmd(self, *args) -> Any:
        self._send(*args)
        return self._parse()

    def close(self):
        try:
            self.sock.close()
        except Exception:
            pass


class ValkeyClient:
    def __init__(self, host="127.0.0.1", port=6379, password=""):
        self.host = host
        self.port = port
        self.password = password
        self._local = threading.local()

    def _get_conn(self) -> _Conn:
        conn = getattr(self._local, "conn", None)
        if conn is None:
            conn = _Conn(self.host, self.port, self.password)
            self._local.conn = conn
        return conn

    def _exec(self, *args) -> Any:
        try:
            return self._get_conn()._cmd(*args)
        except Exception:
            # Reconnect once on failure
            try:
                self._local.conn = _Conn(self.host, self.port, self.password)
                return self._local.conn._cmd(*args)
            except Exception as e:
                raise ValkeyError(str(e))

    # ── High-level API ────────────────────────────────────────────────────
    def ping(self) -> bool:
        try:
            return self._exec("PING") == "PONG"
        except Exception:
            return False

    def get(self, key: str) -> str | None:
        return self._exec("GET", key)

    def strlen(self, key: str) -> int:
        """Tells whether a value is set without fetching it."""
        return self._exec("STRLEN", key)

    def set(self, key: str, value: str, ex: int = 0) -> bool:
        if ex:
            return self._exec("SET", key, value, "EX", ex) == "OK"
        return self._exec("SET", key, value) == "OK"

    def txn(self, *cmds: tuple) -> list:
        """All of the commands, or none (MULTI/EXEC)."""
        for last in (False, True):
            try:
                conn = self._get_conn()
                conn._cmd("MULTI")
                for c in cmds:
                    conn._cmd(*c)
                out = conn._cmd("EXEC")
                if out is None:
                    raise ValkeyError("not applied")
                return out
            except (OSError, ValkeyError) as e:
                conn = getattr(self._local, "conn", None)
                if conn:
                    conn.close()
                self._local.conn = None
                # an idle connection may have been closed; anything else is final
                if last or not (isinstance(e, OSError) or str(e) == "Connection closed"):
                    raise ValkeyError(str(e))

    def delete(self, *keys: str) -> int:
        return self._exec("DEL", *keys)

    def keys(self, pattern: str = "*") -> list[str]:
        result = self._exec("KEYS", pattern)
        return result or []

    def ttl(self, key: str) -> int:
        return self._exec("TTL", key)

    def lrange(self, key: str, start=0, stop=-1) -> list[str]:
        result = self._exec("LRANGE", key, start, stop)
        return result or []

    def llen(self, key: str) -> int:
        return self._exec("LLEN", key)

    def info(self) -> dict:
        raw = self._exec("INFO", "all")
        result = {}
        if not raw:
            return result
        for line in raw.splitlines():
            if ":" in line and not line.startswith("#"):
                k, _, v = line.partition(":")
                result[k.strip()] = v.strip()
        return result

    def dbsize(self) -> int:
        return self._exec("DBSIZE")

    def scan_match(self, pattern: str) -> list[str]:
        """SCAN-based key iteration — safe for large keyspaces."""
        cursor = 0
        found = []
        while True:
            cursor, batch = self._exec("SCAN", cursor, "MATCH", pattern, "COUNT", 100)
            cursor = int(cursor)
            found.extend(batch or [])
            if cursor == 0:
                break
        return found

    def mget(self, keys: list[str]) -> list[str | None]:
        if not keys:
            return []
        return self._exec("MGET", *keys) or []
