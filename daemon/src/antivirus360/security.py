"""Firma HMAC con separación de privilegios para daemon, panel y sitios."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time
from collections import deque
from pathlib import Path
from typing import Any

DEFAULT_SECRET_FILE = Path("/etc/antivirus360/panel.secret")
DEFAULT_PANEL_TOKEN_FILE = Path("/etc/antivirus360/panel.token")
DEFAULT_TOKENS_DIR = Path("/etc/antivirus360/tokens")
MAX_SKEW = 300

_SITE_NAME_RE = re.compile(r"^site\d+$")
_KEY_ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
_SIG_RE = re.compile(r"^[0-9a-f]{64}$")
MAX_NONCE_LEN = 128
MAX_REPLAY_ENTRIES = 100_000


class EnvelopeError(ValueError):
    """Sobre de petición ausente, expirado, manipulado o reutilizado."""


def valid_site_name(site: str) -> bool:
    return bool(_SITE_NAME_RE.match(site))


def token_scope(key_id: str) -> str:
    """Traduce un identificador de clave al ámbito lógico del daemon."""
    if key_id in {"root", "panel", "legacy"}:
        return key_id
    if valid_site_name(key_id):
        return f"site:{key_id}"
    return ""


def secret_path(path: str | Path | None = None) -> Path:
    if path is not None:
        return Path(path)
    env = os.environ.get("A360_SECRET_FILE")
    return Path(env) if env else DEFAULT_SECRET_FILE


def load_secret(path: str | Path | None = None) -> str | None:
    target = secret_path(path)
    try:
        if target.is_symlink():
            return None
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(target, flags)
        try:
            with os.fdopen(fd, "r", encoding="utf-8") as handle:
                value = handle.read(4096).strip()
        except Exception:
            raise
    except OSError:
        return None
    return value or None


def _envelope_transcript(ts: int, nonce: str, q: str, key_id: str | None = None) -> bytes:
    if key_id:
        return f"{ts}.{nonce}.{key_id}.{q}".encode("utf-8")
    return f"{ts}.{nonce}.{q}".encode("utf-8")


def sign_envelope(
    request: dict[str, Any],
    secret: str,
    *,
    now: float | None = None,
    nonce: str | None = None,
    key_id: str | None = None,
) -> dict[str, Any]:
    """Envuelve una petición con timestamp, nonce y firma HMAC-SHA256."""
    inner = json.dumps(request, ensure_ascii=False, separators=(",", ":"))
    ts = int(time.time() if now is None else now)
    token = nonce or secrets.token_hex(16)
    signature = hmac.new(
        secret.encode("utf-8"),
        _envelope_transcript(ts, token, inner, key_id),
        hashlib.sha256,
    ).hexdigest()
    envelope: dict[str, Any] = {"q": inner, "ts": ts, "nonce": token, "sig": signature}
    if key_id:
        envelope["kid"] = key_id
    return envelope


class ReplayCache:
    """Nonces recientes con expiración amortizada O(1) y cota de memoria.

    ``_order`` guarda los nonces por orden de llegada para purgar solo los
    caducados del frente, sin reconstruir el diccionario en cada petición.
    """

    def __init__(self, max_entries: int = MAX_REPLAY_ENTRIES) -> None:
        self._max_entries = max(1, max_entries)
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
        if len(self._seen) >= self._max_entries:
            return False
        self._seen[nonce] = now
        self._order.append((now, nonce))
        return True


def _validate_envelope_fields(raw: dict[str, Any]) -> tuple[str, int, str, str, str | None]:
    q = raw.get("q")
    ts = raw.get("ts")
    nonce = raw.get("nonce")
    sig = raw.get("sig")
    has_kid = "kid" in raw and raw.get("kid") is not None
    kid = raw.get("kid") if has_kid else None
    if (
        not isinstance(q, str)
        or not q
        or not isinstance(nonce, str)
        or not nonce
        or len(nonce) > MAX_NONCE_LEN
        or not isinstance(sig, str)
        or not _SIG_RE.fullmatch(sig)
        or isinstance(ts, bool)
        or not isinstance(ts, int)
    ):
        raise EnvelopeError("sobre de petición inválido")
    if has_kid and (not isinstance(kid, str) or not kid or not _KEY_ID_RE.match(kid)):
        raise EnvelopeError("sobre de petición inválido")
    return q, ts, nonce, sig, kid


def open_envelope(
    raw: dict[str, Any],
    secret: str,
    replay: ReplayCache | None = None,
    *,
    now: float | None = None,
    max_skew: int = MAX_SKEW,
) -> dict[str, Any]:
    """Verifica el sobre firmado con un secreto único y devuelve la petición interna."""
    q, ts, nonce, sig, kid = _validate_envelope_fields(raw)
    current = time.time() if now is None else now
    if abs(current - float(ts)) > max_skew:
        raise EnvelopeError("petición expirada")
    expected = hmac.new(
        secret.encode("utf-8"),
        _envelope_transcript(ts, nonce, q, kid),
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


def open_envelope_keyring(
    raw: dict[str, Any],
    keyring: dict[str, str],
    replay: ReplayCache | None = None,
    *,
    now: float | None = None,
    max_skew: int = MAX_SKEW,
) -> tuple[dict[str, Any], str]:
    """Verifica un sobre contra el llavero (`root`, `panel`, `siteN`) y devuelve `(petición, key_id)`."""
    q, ts, nonce, sig, kid = _validate_envelope_fields(raw)
    current = time.time() if now is None else now
    if abs(current - float(ts)) > max_skew:
        raise EnvelopeError("petición expirada")
    if kid is not None:
        secret = keyring.get(kid)
        resolved_kid = kid
    else:
        secret = keyring.get("root")
        resolved_kid = "legacy"
    if not secret:
        raise EnvelopeError("firma inválida")
    expected = hmac.new(
        secret.encode("utf-8"),
        _envelope_transcript(ts, nonce, q, kid),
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
    return inner, resolved_kid


def _file_stamp(path: Path | None) -> tuple[int, int]:
    if path is None:
        return (0, 0)
    try:
        info = path.stat()
        return (info.st_mtime_ns, info.st_size)
    except OSError:
        return (0, 0)


class TokenKeyring:
    """Llavero HMAC recargado automáticamente cuando cambian secretos o tokens de sitio."""

    def __init__(
        self,
        secret_file: Path,
        panel_token_file: Path | None = None,
        tokens_dir: Path | None = None,
    ) -> None:
        self.secret_file = Path(secret_file)
        self.panel_token_file = Path(panel_token_file) if panel_token_file else None
        self.tokens_dir = Path(tokens_dir) if tokens_dir else None
        self._lock = threading.Lock()
        self._stamp: tuple[Any, ...] = ()
        self._keys: dict[str, str] = {}

    def _compute_stamp(self) -> tuple[Any, ...]:
        dir_stamp = _file_stamp(self.tokens_dir)
        token_stamps: tuple[tuple[str, int, int], ...] = ()
        if self.tokens_dir is not None and self.tokens_dir.is_dir():
            items: list[tuple[str, int, int]] = []
            try:
                for entry in sorted(self.tokens_dir.iterdir()):
                    if entry.suffix == ".token" and valid_site_name(entry.stem):
                        mtime_ns, size = _file_stamp(entry)
                        items.append((entry.stem, mtime_ns, size))
            except OSError:
                pass
            token_stamps = tuple(items)
        return (
            _file_stamp(self.secret_file),
            _file_stamp(self.panel_token_file),
            dir_stamp,
            token_stamps,
        )

    def _reload(self) -> None:
        keys: dict[str, str] = {}
        root_secret = load_secret(self.secret_file)
        if root_secret:
            keys["root"] = root_secret
        if self.panel_token_file is not None:
            panel_secret = load_secret(self.panel_token_file)
            if panel_secret:
                keys["panel"] = panel_secret
        if self.tokens_dir is not None and self.tokens_dir.is_dir():
            try:
                for entry in sorted(self.tokens_dir.iterdir()):
                    if (
                        entry.suffix != ".token"
                        or entry.is_symlink()
                        or not valid_site_name(entry.stem)
                    ):
                        continue
                    site_secret = load_secret(entry)
                    if site_secret:
                        keys[entry.stem] = site_secret
            except OSError:
                pass
        self._keys = keys

    def snapshot(self) -> dict[str, str]:
        with self._lock:
            stamp = self._compute_stamp()
            if stamp != self._stamp:
                self._reload()
                self._stamp = stamp
            return dict(self._keys)

    def has_secrets(self) -> bool:
        return bool(self.snapshot())


def issue_site_token(site: str, tokens_dir: Path | None = None) -> tuple[str, Path]:
    """Genera o rota un token HMAC exclusivo para un sitio ApisCP (`siteN`)."""
    if not valid_site_name(site):
        raise ValueError(f"nombre de sitio inválido: {site}")
    directory = Path(tokens_dir) if tokens_dir is not None else DEFAULT_TOKENS_DIR
    directory.mkdir(parents=True, exist_ok=True)
    target = directory / f"{site}.token"
    tmp = directory / f".{site}.token.tmp.{os.getpid()}.{secrets.token_hex(8)}"
    secret = secrets.token_hex(32)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(tmp, flags, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="ascii") as handle:
            handle.write(secret + "\n")
        os.chmod(tmp, 0o600)
        os.replace(tmp, target)
    except Exception:
        tmp.unlink(missing_ok=True)
        raise
    return secret, target


def revoke_site_token(site: str, tokens_dir: Path | None = None) -> bool:
    """Revoca el token HMAC de un sitio si existe."""
    if not valid_site_name(site):
        raise ValueError(f"nombre de sitio inválido: {site}")
    directory = Path(tokens_dir) if tokens_dir is not None else DEFAULT_TOKENS_DIR
    target = directory / f"{site}.token"
    if not target.exists():
        return False
    target.unlink()
    return True


def list_site_tokens(tokens_dir: Path | None = None) -> list[dict[str, Any]]:
    """Lista los tokens de sitio activos sin exponer sus secretos."""
    directory = Path(tokens_dir) if tokens_dir is not None else DEFAULT_TOKENS_DIR
    if not directory.is_dir():
        return []
    items: list[dict[str, Any]] = []
    for entry in sorted(directory.iterdir()):
        if entry.suffix != ".token" or entry.is_symlink() or not valid_site_name(entry.stem):
            continue
        value = load_secret(entry)
        if not value:
            continue
        digest = hashlib.sha256(value.encode("utf-8")).hexdigest()[:12]
        try:
            mtime = int(entry.stat().st_mtime)
        except OSError:
            mtime = 0
        items.append(
            {
                "site": entry.stem,
                "path": str(entry),
                "fingerprint": digest,
                "updated_at": mtime,
            }
        )
    return items

