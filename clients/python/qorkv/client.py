from __future__ import annotations

import json
import socket
import ssl
from typing import Any, Optional, Sequence


class QorkvError(RuntimeError):
    """Raised when QorKV returns a protocol/RBAC error or connection fails."""


class QorkvClient:
    """Zero-dependency Python client for QorKV over TCP or TLS 1.3 / mTLS (RESP2/3)."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 6381,
        tenant_user: Optional[str] = None,
        token: Optional[str] = None,
        use_tls: bool = False,
        ca_file: Optional[str] = None,
        client_cert: Optional[str] = None,
        client_key: Optional[str] = None,
        timeout: float = 2.0,
    ) -> None:
        self.host = host
        self.port = port
        self.tenant_user = tenant_user
        self.token = token
        self.use_tls = use_tls
        self.ca_file = ca_file
        self.client_cert = client_cert
        self.client_key = client_key
        self.timeout = timeout
        self._sock: Optional[socket.socket] = None
        self._rfile: Any = None

    def connect(self) -> "QorkvClient":
        if self._sock is not None:
            return self
        raw = socket.create_connection((self.host, self.port), timeout=self.timeout)
        raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        if self.use_tls:
            ctx = ssl.create_default_context(cafile=self.ca_file)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            if self.client_cert and self.client_key:
                ctx.load_cert_chain(certfile=self.client_cert, keyfile=self.client_key)
            sock: socket.socket = ctx.wrap_socket(raw, server_hostname=self.host)
        else:
            sock = raw
        self._sock = sock
        self._rfile = sock.makefile("rb")
        if self.token is not None:
            try:
                self.auth(self.tenant_user, self.token)
            except Exception:
                self.close()
                raise
        return self

    def auth(self, tenant_user: Optional[str], token: str) -> str:
        args = ["AUTH", tenant_user, token] if tenant_user else ["AUTH", token]
        return str(self.command(args))

    def ping(self, msg: Optional[str] = None) -> str:
        return str(self.command(["PING", msg] if msg else ["PING"]))

    def get(self, key: str) -> Optional[str]:
        val = self.command(["GET", key])
        return None if val is None else str(val)

    def set(
        self,
        key: str,
        value: str | bytes,
        ttl_seconds: Optional[int] = None,
        nx: bool = False,
    ) -> bool:
        args: list[str | bytes] = ["SET", key, value]
        if ttl_seconds is not None and ttl_seconds > 0:
            args.extend(["EX", str(ttl_seconds)])
        if nx:
            args.append("NX")
        return self.command(args) == "OK"

    def delete(self, *keys: str) -> int:
        if not keys:
            return 0
        return int(self.command(["DEL", *keys]))

    def incr(self, key: str, by: int = 1) -> int:
        return int(self.command(["INCR", key] if by == 1 else ["INCRBY", key, str(by)]))

    def epoch_bump(self, scope: str) -> int:
        return int(self.command(["QOR.EPOCH.BUMP", scope]))

    def idempotent_claim(self, key: str, value: str, ttl_seconds: int = 300) -> tuple[bool, str]:
        res = self.command(["QOR.IDEMPOTENT", key, value, str(ttl_seconds)])
        return (int(res[0]) == 1, str(res[1]))

    def save_snapshot(self) -> tuple[int, int]:
        res = self.command(["QOR.SAVE"])
        return (int(res[0]), int(res[1]))

    def audit_verify(self) -> tuple[bool, int]:
        res = self.command(["QOR.AUDIT.VERIFY"])
        return (str(res[0]) == "VALID", int(res[1]))

    def vec_set(
        self,
        index: str,
        item_id: str,
        vector: Sequence[float],
        meta: Optional[dict[str, Any]] = None,
    ) -> bool:
        args: list[str] = ["VEC.SET", index, item_id, json.dumps(list(vector))]
        if meta is not None:
            args.append(json.dumps(meta))
        return int(self.command(args)) == 1

    def vec_del(self, index: str, item_id: str) -> bool:
        return int(self.command(["VEC.DEL", index, item_id])) == 1

    def vec_search(
        self,
        index: str,
        query_vector: Sequence[float],
        top_k: int = 10,
    ) -> list[dict[str, Any]]:
        raw = str(self.command(["VEC.SEARCH", index, json.dumps(list(query_vector)), str(top_k)]))
        return json.loads(raw)

    def vec_info(self, index: str) -> tuple[int, int]:
        res = self.command(["VEC.INFO", index])
        return (int(res[0]), int(res[1]))

    def queue_push(self, queue: str, payload: str, delay_seconds: int = 0, max_retries: int = 3) -> int:
        args: list[str] = ["QOR.QUEUE.PUSH", queue, payload]
        if delay_seconds > 0:
            args.extend(["DELAY", str(delay_seconds)])
        if max_retries >= 0:
            args.extend(["RETRIES", str(max_retries)])
        return int(self.command(args))

    def queue_pop(self, queue: str, visibility_seconds: int = 30) -> dict[str, Any] | None:
        res = self.command(["QOR.QUEUE.POP", queue, str(visibility_seconds)])
        if not isinstance(res, list) or len(res) < 3:
            return None
        return {"id": int(res[0]), "payload": str(res[1]), "attempts": int(res[2])}

    def queue_ack(self, queue: str, job_id: int) -> bool:
        return int(self.command(["QOR.QUEUE.ACK", queue, str(job_id)])) == 1

    def queue_nack(self, queue: str, job_id: int) -> str:
        return str(self.command(["QOR.QUEUE.NACK", queue, str(job_id)]))

    def queue_info(self, queue: str) -> dict[str, int]:
        res = self.command(["QOR.QUEUE.INFO", queue])
        return {
            "ready": int(res[0]),
            "delayed": int(res[1]),
            "in_flight": int(res[2]),
            "dlq": int(res[3]),
        }

    def pipeline(self, commands: Sequence[Sequence[str | bytes]]) -> list[Any]:
        if not commands:
            return []
        self.connect()
        assert self._sock is not None
        payload = b"".join(self._encode(cmd) for cmd in commands)
        self._sock.sendall(payload)
        try:
            return [self._read_reply() for _ in commands]
        except Exception:
            self.close()
            raise

    def command(self, args: Sequence[str | bytes]) -> Any:
        self.connect()
        assert self._sock is not None
        self._sock.sendall(self._encode(args))
        return self._read_reply()

    def close(self) -> None:
        if self._rfile is not None:
            try:
                self._rfile.close()
            except OSError:
                pass
            self._rfile = None
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None

    def __enter__(self) -> "QorkvClient":
        return self.connect()

    def __exit__(self, *_: Any) -> None:
        self.close()

    @staticmethod
    def _encode(args: Sequence[str | bytes]) -> bytes:
        parts = [f"*{len(args)}\r\n".encode("ascii")]
        for item in args:
            raw = item if isinstance(item, bytes) else str(item).encode("utf-8")
            parts.append(f"${len(raw)}\r\n".encode("ascii"))
            parts.append(raw)
            parts.append(b"\r\n")
        return b"".join(parts)

    def _read_reply(self, allow_inline_error: bool = False) -> Any:
        line = self._rfile.readline()
        if not line:
            self.close()
            raise QorkvError("QorKV connection closed unexpectedly")
        prefix = line[:1]
        body = line[1:].rstrip(b"\r\n")
        if prefix == b"+":
            return body.decode("utf-8")
        if prefix == b"-":
            err = QorkvError(body.decode("utf-8", errors="replace"))
            if allow_inline_error:
                return err
            raise err
        if prefix == b":":
            return int(body)
        if prefix == b"$":
            length = int(body)
            if length < 0:
                return None
            data = self._rfile.read(length)
            if len(data) < length:
                self.close()
                raise QorkvError("Unexpected EOF reading bulk string")
            self._rfile.read(2)  # CRLF
            return data.decode("utf-8", errors="replace")
        if prefix == b"*":
            count = int(body)
            if count < 0:
                return None
            return [self._read_reply(allow_inline_error=True) for _ in range(count)]
        raise QorkvError(f"Unknown RESP prefix: {prefix!r}")
