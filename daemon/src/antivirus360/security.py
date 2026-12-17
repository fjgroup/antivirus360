"""Firma HMAC de las peticiones que el panel y el CLI envían al daemon."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import time
from collections import deque
from pathlib import Path
from typing import Any

DEFAULT_SECRET_FILE = Path("/etc/antivirus360/panel.secret")
MAX_SKEW = 300


class EnvelopeError(ValueError):
    """Sobre de petición ausente, expirado, manipulado o reutilizado."""


def secret_path(path: str | Path | None = None) -> Path:
    if path is not None:
        return Path(path)
    env = os.environ.get("A360_SECRET_FILE")
    return Path(env) if env else DEFAULT_SECRET_FILE


def load_secret(path: str | Path | None = None) -> str | None:
    try:
        value = secret_path(path).read_text(encoding="utf-8").strip()
    except OSError:
        return None
    return value or None


def sign_envelope(
    request: dict[str, Any],
    secret: str,
    *,
    now: float | None = None,
    nonce: str | None = None,
) -> dict[str, Any]:
    """Envuelve una petición con timestamp, nonce y firma HMAC-SHA256."""
    inner = json.dumps(request, ensure_ascii=False, separators=(",", ":"))
    ts = int(time.time() if now is None else now)
    token = nonce or secrets.token_hex(16)
    signature = hmac.new(
        secret.encode("utf-8"),
        f"{ts}.{token}.{inner}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return {"q": inner, "ts": ts, "nonce": token, "sig": signature}


class ReplayCache:
    """Nonces recientes con expiración amortizada O(1).

    ``_order`` guarda los nonces por orden de llegada para purgar solo los
    caducados del frente, sin reconstruir el diccionario en cada petición.
    """

    def __init__(self) -> None:
        self._seen: dict[str, float] = {}
        self._order: deque[tuple[float, str]] = deque()

    def remember(self, nonce: str, now: float, window: int = MAX_SKEW * 2) -> bool:
        cutoff = now - window
        while self._order and self._order[0][0] < cutoff:
            timestamp, expired = self._order.popleft()
            if self._seen.get(expired) == timestamp:
                del self._seen[expired]
        if nonce in self._seen:
            return False
        self._seen[nonce] = now
        self._order.append((now, nonce))
        return True


def open_envelope(
    raw: dict[str, Any],
    secret: str,
    replay: ReplayCache | None = None,
    *,
    now: float | None = None,
    max_skew: int = MAX_SKEW,
) -> dict[str, Any]:
    """Verifica el sobre firmado y devuelve la petición interna."""
    q = raw.get("q")
    ts = raw.get("ts")
    nonce = raw.get("nonce")
    sig = raw.get("sig")
    if (
        not isinstance(q, str)
        or not q
        or not isinstance(nonce, str)
        or not nonce
        or not isinstance(sig, str)
        or not sig
        or isinstance(ts, bool)
        or not isinstance(ts, int)
    ):
        raise EnvelopeError("sobre de petición inválido")
    current = time.time() if now is None else now
    if abs(current - float(ts)) > max_skew:
        raise EnvelopeError("petición expirada")
    expected = hmac.new(
        secret.encode("utf-8"),
        f"{ts}.{nonce}.{q}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    if not hmac.compare_digest(expected, sig):
        raise EnvelopeError("firma inválida")
    if replay is not None and not replay.remember(nonce, current):
        raise EnvelopeError("nonce reutilizado")
    try:
        inner = json.loads(q)
    except json.JSONDecodeError as exc:
        raise EnvelopeError("carga útil inválida") from exc
    if not isinstance(inner, dict):
        raise EnvelopeError("carga útil inválida")
    return inner
