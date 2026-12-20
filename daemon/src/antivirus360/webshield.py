"""WebShield Nivel B: proxy inverso con desafío JavaScript Proof-of-Work.

Es un componente *opt-in* para sitios bajo ataque L7: se coloca delante de
Apache (por ejemplo escuchando en 127.0.0.1:8081 y reenviando a 127.0.0.1:8080)
y solo interrumpe cuando una IP supera el umbral de peticiones o intenta rutas
sensibles (wp-login.php, xmlrpc.php, etc.). Un navegador resuelve un pequeño
desafío SHA-256, recibe una cookie firmada con HMAC (24 h) y continúa al
backend; los bots sin JavaScript nunca llegan a PHP-FPM ni a MariaDB.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import http.client
import ipaddress
import json
import secrets
import socket
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

COOKIE_NAME = "a360_shield"
VERIFY_PATH = "/__a360/verify"
HEALTH_PATH = "/__a360/health"
_SECURITY_HEADERS: tuple[tuple[str, str], ...] = (
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "no-referrer"),
)
DEFAULT_PROTECTED_PATHS = (
    "wp-login.php",
    "xmlrpc.php",
    "/wp-admin",
    "/administrator",
    "/phpmyadmin",
    "/.env",
    "/wp-json/wp/v2/users",
    "?s=",
)
HOP_BY_HOP = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
}


class ShieldError(ValueError):
    pass


def _b64encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _b64decode(text: str) -> bytes:
    padding = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + padding)


def _safe_redirect_target(target: str) -> str:
    """Devuelve una ruta relativa segura o ``/``.

    Rechaza esquemas/hosts, barras invertidas (los navegadores las normalizan
    a ``//host``) y caracteres de control.
    """
    if not isinstance(target, str) or not target.startswith("/") or target.startswith("//"):
        return "/"
    if "\\" in target or any(ord(char) < 0x20 or ord(char) == 0x7F for char in target):
        return "/"
    parts = urlsplit(target)
    if parts.scheme or parts.netloc:
        return "/"
    return target


@dataclass
class ShieldConfig:
    secret: str
    listen_host: str = "127.0.0.1"
    listen_port: int = 8081
    backend_host: str = "127.0.0.1"
    backend_port: int = 8080
    cookie_ttl: int = 24 * 60 * 60
    challenge_ttl: int = 300
    difficulty: int = 4
    rate_limit: int = 30
    rate_window: float = 60.0
    cookie_secure: bool = False
    trust_proxy: bool = False
    # Solo confiar en CF-Connecting-IP si el proxy frontal es explícitamente Cloudflare.
    trust_cf_header: bool = False
    # Solo se confían las cabeceras reenviadas si el par TCP está en estas redes.
    trusted_proxies: tuple[str, ...] = ("127.0.0.1", "::1")
    # Listas de reputación (FireHOL, export de CrowdSec...): IPs/CIDR, una por
    # línea. Si una IP aparece, se fuerza el desafío PoW.
    reputation_files: tuple[str, ...] = ()
    reputation_block: bool = False
    protected_paths: tuple[str, ...] = field(default_factory=lambda: DEFAULT_PROTECTED_PATHS)
    backend_timeout: float = 30.0
    client_timeout: float = 30.0
    max_connections: int = 256
    max_body_size: int = 1024 * 1024
    max_response_bytes: int = 50 * 1024 * 1024

    def validate(self) -> None:
        if not self.secret:
            raise ShieldError("WebShield necesita un secreto para firmar desafíos y cookies")
        if self.difficulty < 1 or self.difficulty > 8:
            raise ShieldError("la dificultad PoW debe estar entre 1 y 8")
        if self.cookie_ttl <= 0 or self.challenge_ttl <= 0:
            raise ShieldError("los tiempos de validez deben ser positivos")
        if self.rate_limit < 1 or self.rate_window <= 0:
            raise ShieldError("el límite de tasa debe ser positivo")
        if self.max_body_size < 1:
            raise ShieldError("el tamaño máximo del cuerpo debe ser positivo")
        if self.max_connections < 1:
            raise ShieldError("el máximo de conexiones debe ser positivo")
        if self.client_timeout <= 0 or self.backend_timeout <= 0:
            raise ShieldError("los timeouts deben ser positivos")
        if self.max_response_bytes < 1:
            raise ShieldError("el tamaño máximo de respuesta debe ser positivo")


def _mac(secret: str, message: str) -> str:
    return hmac.new(secret.encode("utf-8"), message.encode("utf-8"), hashlib.sha256).hexdigest()


def create_challenge(secret: str, *, now: float | None = None) -> str:
    """Devuelve un desafío autocontenido y firmado: base64(ts.nonce).firma."""
    ts = int(now if now is not None else time.time())
    nonce = secrets.token_hex(16)
    payload = f"{ts}.{nonce}"
    token = _b64encode(payload.encode("ascii"))
    return f"{token}.{_mac(secret, 'pow:' + payload)}"


def parse_challenge(secret: str, token: str, *, ttl: int, now: float | None = None) -> tuple[int, str]:
    if not isinstance(token, str) or token.count(".") != 1:
        raise ShieldError("desafío inválido")
    encoded, signature = token.split(".", 1)
    try:
        payload = _b64decode(encoded).decode("ascii")
    except (ValueError, UnicodeDecodeError) as exc:
        raise ShieldError("desafío inválido") from exc
    expected = _mac(secret, "pow:" + payload)
    if not hmac.compare_digest(signature, expected):
        raise ShieldError("firma del desafío inválida")
    try:
        ts_text, nonce = payload.split(".", 1)
        ts = int(ts_text)
    except ValueError as exc:
        raise ShieldError("desafío inválido") from exc
    current = now if now is not None else time.time()
    if ts > current + 30 or current - ts > ttl:
        raise ShieldError("desafío expirado")
    return ts, nonce


def verify_pow(nonce: str, solution: str, difficulty: int) -> bool:
    if not solution or len(solution) > 64:
        return False
    digest = hashlib.sha256(f"{nonce}:{solution}".encode("utf-8")).hexdigest()
    return digest.startswith("0" * difficulty)


def solve_pow(nonce: str, difficulty: int) -> str:
    """Resolución en Python (pruebas/CLI); el navegador la hace en JavaScript."""
    counter = 0
    while True:
        text = str(counter)
        if verify_pow(nonce, text, difficulty):
            return text
        counter += 1


def make_cookie(secret: str, *, ip: str, ttl: int, now: float | None = None) -> str:
    expires = int((now if now is not None else time.time()) + ttl)
    ip_tag = hashlib.sha256(ip.encode("utf-8")).hexdigest()[:16]
    signature = _mac(secret, f"ok:{expires}:{ip_tag}")
    return f"{expires}.{signature}"


def cookie_is_valid(
    secret: str, value: str, *, ip: str, now: float | None = None
) -> bool:
    if not isinstance(value, str) or value.count(".") != 1:
        return False
    expires_text, signature = value.split(".", 1)
    try:
        expires = int(expires_text)
    except ValueError:
        return False
    current = now if now is not None else time.time()
    if expires <= current:
        return False
    ip_tag = hashlib.sha256(ip.encode("utf-8")).hexdigest()[:16]
    expected = _mac(secret, f"ok:{expires}:{ip_tag}")
    return hmac.compare_digest(signature, expected)


def is_suspicious_path(target: str, protected_paths: tuple[str, ...]) -> bool:
    """Compara la ruta ya decodificada para evitar evasiones con %2e, %00, etc."""
    decoded = target
    # Decodifica varias veces para cubrir doble codificación (%252e -> %2e -> .).
    for _ in range(3):
        candidate = unquote(decoded, errors="replace")
        if candidate == decoded:
            break
        decoded = candidate
    # Normaliza separadores y quita bytes nulos/controles que el backend podría truncar.
    normalized = "".join(ch for ch in decoded.replace("\\", "/") if ch >= " " or ch == "\t")
    lowered = normalized.lower()
    return any(marker.lower() in lowered for marker in protected_paths)


class RateLimiter:
    """Ventana deslizante en memoria por IP con límite de entradas."""

    def __init__(self, limit: int, window: float, max_entries: int = 50_000) -> None:
        self.limit = limit
        self.window = window
        self.max_entries = max(1, max_entries)
        self._hits: dict[str, deque[float]] = {}
        self._lock = threading.Lock()
        self._last_sweep = 0.0

    def _sweep(self, now: float) -> None:
        cutoff = now - self.window
        stale = [ip for ip, bucket in self._hits.items() if not bucket or bucket[-1] < cutoff]
        for ip in stale:
            del self._hits[ip]

    def tracked(self) -> int:
        with self._lock:
            return len(self._hits)

    def allow(self, ip: str, *, now: float | None = None) -> bool:
        current = now if now is not None else time.time()
        with self._lock:
            if current - self._last_sweep > self.window:
                self._sweep(current)
                self._last_sweep = current
            if ip not in self._hits and len(self._hits) >= self.max_entries:
                self._sweep(current)
                if len(self._hits) >= self.max_entries:
                    oldest_ip = min(
                        self._hits,
                        key=lambda key: self._hits[key][-1] if self._hits[key] else 0.0,
                    )
                    del self._hits[oldest_ip]
            bucket = self._hits.setdefault(ip, deque())
            while bucket and current - bucket[0] > self.window:
                bucket.popleft()
            if len(bucket) >= self.limit:
                return False
            bucket.append(current)
            return True


class _ChallengeReplayCache:
    """Caché acotada de nonces PoW ya canjeados para impedir reutilización."""

    def __init__(self, max_entries: int = 50_000) -> None:
        self.max_entries = max(1, max_entries)
        self._used: dict[str, float] = {}
        self._lock = threading.Lock()

    def _sweep(self, now: float) -> None:
        expired = [nonce for nonce, exp in self._used.items() if exp <= now]
        for nonce in expired:
            del self._used[nonce]

    def claim(self, nonce: str, *, ttl: int, now: float | None = None) -> bool:
        current = now if now is not None else time.time()
        with self._lock:
            if len(self._used) >= self.max_entries:
                self._sweep(current)
                if len(self._used) >= self.max_entries:
                    oldest = min(self._used, key=lambda key: self._used[key])
                    del self._used[oldest]
            existing = self._used.get(nonce)
            if existing is not None and existing > current:
                return False
            self._used[nonce] = current + ttl + 30
            return True


def challenge_page(
    *,
    challenge: str,
    difficulty: int,
    next_target: str,
    verify_path: str = VERIFY_PATH,
    pow_nonce: str | None = None,
) -> str:
    """HTML ligero con el desafío SHA-256 resuelto en JavaScript."""
    next_attr = _html_escape(next_target)
    challenge_js = json.dumps(challenge).replace("</", "<\\/")
    nonce_js = json.dumps(pow_nonce if pow_nonce is not None else challenge).replace("</", "<\\/")
    verify_js = json.dumps(verify_path).replace("</", "<\\/")
    return f"""<!doctype html>
<html lang="es">
<head>
<meta charset="utf-8">
<meta name="robots" content="noindex,nofollow">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Comprobando el navegador…</title>
<style>
body{{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;display:flex;
align-items:center;justify-content:center;min-height:100vh;margin:0}}
.box{{max-width:28rem;padding:2rem;text-align:center}}
.spinner{{width:2.5rem;height:2.5rem;border:.25rem solid #334155;border-top-color:#38bdf8;
border-radius:50%;margin:0 auto 1rem;animation:spin 1s linear infinite}}
@keyframes spin{{to{{transform:rotate(360deg)}}}}
</style>
</head>
<body>
<div class="box">
<div class="spinner"></div>
<h1 style="font-size:1.25rem">Comprobando tu navegador</h1>
<p style="color:#94a3b8">Esta protección tarda unos instantes. Si no avanzas,
activa JavaScript y recarga la página.</p>
<form id="a360-form" method="GET" action="{_html_escape(verify_path)}" hidden>
<input type="hidden" name="next" value="{next_attr}">
<input type="hidden" name="c" id="a360-c" value="">
<input type="hidden" name="n" id="a360-n" value="">
</form>
</div>
<script>
(function () {{
  var challenge = {challenge_js};
  var powNonce = {nonce_js};
  var difficulty = {int(difficulty)};
  var prefix = "";
  for (var i = 0; i < difficulty; i++) prefix += "0";
  var K = [
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
  ];
  function rotr(x, n) {{ return (x >>> n) | (x << (32 - n)); }}
  function sha256Hex(message) {{
    var bytes = [];
    for (var i = 0; i < message.length; i++) bytes.push(message.charCodeAt(i) & 0xff);
    var bitLen = bytes.length * 8;
    bytes.push(0x80);
    while (bytes.length % 64 !== 56) bytes.push(0);
    bytes.push(0, 0, 0, 0);
    bytes.push((bitLen >>> 24) & 255, (bitLen >>> 16) & 255, (bitLen >>> 8) & 255, bitLen & 255);
    var H = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
    var w = new Array(64);
    for (var offset = 0; offset < bytes.length; offset += 64) {{
      for (i = 0; i < 16; i++) {{
        w[i] = ((bytes[offset + i * 4] << 24) | (bytes[offset + i * 4 + 1] << 16) |
                (bytes[offset + i * 4 + 2] << 8) | bytes[offset + i * 4 + 3]) >>> 0;
      }}
      for (i = 16; i < 64; i++) {{
        var s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
        var s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
      }}
      var a = H[0], b = H[1], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];
      for (i = 0; i < 64; i++) {{
        var S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        var ch = (e & f) ^ ((~e) & g);
        var t1 = (h + S1 + ch + K[i] + w[i]) >>> 0;
        var S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        var maj = (a & b) ^ (a & c) ^ (b & c);
        var t2 = (S0 + maj) >>> 0;
        h = g; g = f; f = e; e = (d + t1) >>> 0;
        d = c; c = b; b = a; a = (t1 + t2) >>> 0;
      }}
      H[0] = (H[0] + a) >>> 0; H[1] = (H[1] + b) >>> 0;
      H[2] = (H[2] + c) >>> 0; H[3] = (H[3] + d) >>> 0;
      H[4] = (H[4] + e) >>> 0; H[5] = (H[5] + f) >>> 0;
      H[6] = (H[6] + g) >>> 0; H[7] = (H[7] + h) >>> 0;
    }}
    var out = "";
    for (i = 0; i < 8; i++) out += ("00000000" + H[i].toString(16)).slice(-8);
    return out;
  }}
  function attempt(counter) {{
    var end = counter + 512;
    for (; counter < end; counter++) {{
      var sol = String(counter);
      if (sha256Hex(powNonce + ":" + sol).slice(0, difficulty) === prefix) {{
        document.getElementById("a360-c").value = challenge;
        document.getElementById("a360-n").value = sol;
        document.getElementById("a360-form").submit();
        return;
      }}
    }}
    setTimeout(function () {{ attempt(counter); }}, 0);
  }}
  attempt(0);
}})();
</script>
</body>
</html>
"""


def _html_escape(value: str) -> str:
    return (
        value.replace("&", "&amp;")
        .replace('"', "&quot;")
        .replace("'", "&#x27;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )


@dataclass(frozen=True)
class _ReputationIndex:
    count: int
    v4_hosts: frozenset[int]
    v6_hosts: frozenset[int]
    v4_cidrs: tuple[tuple[int, int, frozenset[int]], ...]
    v6_cidrs: tuple[tuple[int, int, frozenset[int]], ...]


_EMPTY_INDEX = _ReputationIndex(0, frozenset(), frozenset(), (), ())


class ReputationList:
    """Listas IP/CIDR indexadas por prefijo y recargadas cuando cambian sus archivos."""

    def __init__(self, paths: tuple[str, ...] | list[str] = ()) -> None:
        self.paths = [Path(path) for path in paths]
        self._index: _ReputationIndex = _EMPTY_INDEX
        self._stamp: tuple[tuple[str, int, int], ...] = ()
        self._lock = threading.Lock()

    def _files_stamp(self) -> tuple[tuple[str, int, int], ...]:
        stamp: list[tuple[str, int, int]] = []
        for path in self.paths:
            try:
                info = path.stat()
                stamp.append((str(path), info.st_mtime_ns, info.st_size))
            except OSError:
                stamp.append((str(path), 0, 0))
        return tuple(stamp)

    def _reload(self) -> None:
        v4_hosts: set[int] = set()
        v6_hosts: set[int] = set()
        v4_by_prefix: dict[int, set[int]] = {}
        v6_by_prefix: dict[int, set[int]] = {}
        count = 0
        for path in self.paths:
            try:
                lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                continue
            for line in lines:
                entry = line.split("#", 1)[0].strip()
                if not entry:
                    continue
                try:
                    network = ipaddress.ip_network(entry, strict=False)
                except ValueError:
                    continue
                count += 1
                addr_int = int(network.network_address)
                prefix = network.prefixlen
                if network.version == 4:
                    if prefix == 32:
                        v4_hosts.add(addr_int)
                    else:
                        shift = 32 - prefix
                        v4_by_prefix.setdefault(prefix, set()).add(addr_int >> shift)
                else:
                    if prefix == 128:
                        v6_hosts.add(addr_int)
                    else:
                        shift = 128 - prefix
                        v6_by_prefix.setdefault(prefix, set()).add(addr_int >> shift)
        self._index = _ReputationIndex(
            count=count,
            v4_hosts=frozenset(v4_hosts),
            v6_hosts=frozenset(v6_hosts),
            v4_cidrs=tuple(
                (prefix, 32 - prefix, frozenset(nets))
                for prefix, nets in sorted(v4_by_prefix.items(), reverse=True)
            ),
            v6_cidrs=tuple(
                (prefix, 128 - prefix, frozenset(nets))
                for prefix, nets in sorted(v6_by_prefix.items(), reverse=True)
            ),
        )

    def _current_index(self) -> _ReputationIndex:
        stamp = self._files_stamp()
        if stamp != self._stamp:
            with self._lock:
                stamp = self._files_stamp()
                if stamp != self._stamp:
                    self._reload()
                    self._stamp = stamp
        return self._index

    def matches(self, ip: str) -> bool:
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            return False
        index = self._current_index()
        addr_int = int(address)
        if address.version == 4:
            if addr_int in index.v4_hosts:
                return True
            return any((addr_int >> shift) in nets for _p, shift, nets in index.v4_cidrs)
        if addr_int in index.v6_hosts:
            return True
        return any((addr_int >> shift) in nets for _p, shift, nets in index.v6_cidrs)

    def __len__(self) -> int:
        return self._current_index().count


class BoundedThreadingHTTPServer(ThreadingHTTPServer):
    """ThreadingHTTPServer con un tope de conexiones concurrentes."""

    daemon_threads = True

    def __init__(self, address: tuple[str, int], handler: type[BaseHTTPRequestHandler], max_workers: int) -> None:
        super().__init__(address, handler)
        self._slots = threading.BoundedSemaphore(max_workers)

    def process_request(self, request: socket.socket, client_address: tuple[str, int]) -> None:
        if not self._slots.acquire(blocking=False):
            try:
                request.sendall(
                    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                )
            except OSError:
                pass
            finally:
                self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._slots.release()
            raise

    def process_request_thread(self, request: socket.socket, client_address: tuple[str, int]) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()


class ShieldProxy:
    """Arranca el proxy HTTP en un hilo y permite cerrarlo limpiamente."""

    def __init__(self, config: ShieldConfig) -> None:
        config.validate()
        self.config = config
        self.limiter = RateLimiter(config.rate_limit, config.rate_window)
        self.reputation = ReputationList(config.reputation_files)
        self._used_nonces = _ChallengeReplayCache()
        handler = self._make_handler()
        self.server = BoundedThreadingHTTPServer(
            (config.listen_host, config.listen_port), handler, config.max_connections
        )
        self.server.shield = self  # type: ignore[attr-defined]
        self._thread: threading.Thread | None = None

    @property
    def address(self) -> tuple[str, int]:
        host, port = self.server.server_address[:2]
        return str(host), int(port)

    def start(self) -> None:
        self._thread = threading.Thread(target=self.server.serve_forever, name="a360-shield", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=3)

    def _make_handler(self) -> type[BaseHTTPRequestHandler]:
        shield = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            server_version = "Antivirus360-Shield"

            def log_message(self, fmt: str, *args: object) -> None:  # noqa: A003
                return

            def setup(self) -> None:
                super().setup()
                try:
                    self.connection.settimeout(shield.config.client_timeout)
                except OSError:
                    pass

            def do_GET(self) -> None:  # noqa: N802
                self._handle()

            def do_HEAD(self) -> None:  # noqa: N802
                self._handle()

            def do_POST(self) -> None:  # noqa: N802
                self._handle()

            def do_PUT(self) -> None:  # noqa: N802
                self._handle()

            def do_PATCH(self) -> None:  # noqa: N802
                self._handle()

            def do_DELETE(self) -> None:  # noqa: N802
                self._handle()

            def do_OPTIONS(self) -> None:  # noqa: N802
                self._handle()

            def _trusted_proxy(self, address: str) -> bool:
                try:
                    parsed = ipaddress.ip_address(address)
                except ValueError:
                    return False
                for entry in shield.config.trusted_proxies:
                    try:
                        if parsed in ipaddress.ip_network(entry, strict=False):
                            return True
                    except ValueError:
                        continue
                return False

            @staticmethod
            def _valid_ip(raw: str) -> str | None:
                text = raw.strip()
                if not text:
                    return None
                try:
                    return str(ipaddress.ip_address(text))
                except ValueError:
                    return None

            def _client_ip(self) -> str:
                config = shield.config
                peer = self._valid_ip(str(self.client_address[0])) or str(self.client_address[0])
                if not (config.trust_proxy and self._trusted_proxy(peer)):
                    return peer
                if config.trust_cf_header:
                    cf_ip = self._valid_ip(self.headers.get("CF-Connecting-IP", ""))
                    if cf_ip:
                        return cf_ip
                xff = self.headers.get("X-Forwarded-For", "")
                if xff:
                    last_valid: str | None = None
                    # Recorre de derecha a izquierda saltando proxies confiables
                    # para ignorar cabeceras falsificadas al inicio de XFF.
                    for part in reversed(xff.split(",")):
                        candidate = self._valid_ip(part)
                        if not candidate:
                            continue
                        last_valid = candidate
                        if not self._trusted_proxy(candidate):
                            return candidate
                    if last_valid:
                        return last_valid
                real_ip = self._valid_ip(self.headers.get("X-Real-IP", ""))
                return real_ip or peer

            def _cookies(self) -> dict[str, str]:
                jar: dict[str, str] = {}
                raw = self.headers.get("Cookie", "")
                for part in raw.split(";"):
                    if "=" not in part:
                        continue
                    name, value = part.split("=", 1)
                    jar[name.strip()] = value.strip()
                return jar

            def _read_body(self) -> bytes | int | None:
                """Lee el cuerpo respetando max_body_size.

                Devuelve ``bytes`` si es válido, ``None`` si excede el límite (413)
                o ``400`` ante framing ambiguo/malformado (prevención de request smuggling).
                """
                limit = shield.config.max_body_size
                te_headers = self.headers.get_all("Transfer-Encoding") or []
                cl_headers = self.headers.get_all("Content-Length") or []
                has_te = bool(te_headers)
                has_cl = bool(cl_headers)
                if has_te and has_cl:
                    return 400
                if len(cl_headers) > 1 and len({v.strip() for v in cl_headers}) > 1:
                    return 400
                if has_te:
                    te_value = ",".join(te_headers).lower()
                    if "chunked" not in te_value or len(te_headers) > 1 or "," in te_value:
                        return 400
                    chunks: list[bytes] = []
                    total = 0
                    chunk_count = 0
                    max_chunks = 4096
                    while True:
                        chunk_count += 1
                        if chunk_count > max_chunks:
                            return 400
                        raw_line = self.rfile.readline(65536)
                        if not raw_line:
                            return 400
                        line = raw_line.strip()
                        if not line:
                            return 400
                        try:
                            size = int(line.split(b";", 1)[0], 16)
                        except ValueError:
                            return 400
                        if size < 0:
                            return 400
                        if size == 0:
                            while True:  # descarta trailers
                                trailer = self.rfile.readline(65536)
                                if trailer in (b"\r\n", b"\n", b""):
                                    break
                            break
                        total += size
                        if total > limit:
                            return None
                        data = self.rfile.read(size)
                        if len(data) != size:
                            return 400
                        chunks.append(data)
                        crlf = self.rfile.read(2)
                        if crlf != b"\r\n":
                            return 400
                    return b"".join(chunks)
                if has_cl:
                    length = cl_headers[0].strip()
                    if not length.isdigit():
                        return 400
                    size = int(length)
                    if size < 0:
                        return 400
                    if size > limit:
                        if size - limit <= 65536:
                            self.rfile.read(size)
                        return None
                    data = self.rfile.read(size)
                    if len(data) != size:
                        return 400
                    return data
                return b""

            def _respond(self, status: int, body: bytes, headers: list[tuple[str, str]] | None = None) -> None:
                self.send_response(status)
                sent_names = {name.lower() for name, _ in (headers or [])}
                for name, value in headers or []:
                    self.send_header(name, value)
                for name, value in _SECURITY_HEADERS:
                    if name.lower() not in sent_names:
                        self.send_header(name, value)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(body)
                self.wfile.flush()

            def _handle(self) -> None:
                config = shield.config
                target = self.path
                parsed = urlsplit(target)
                if parsed.path == HEALTH_PATH:
                    payload = json.dumps({"ok": True, "service": "webshield"}).encode("utf-8")
                    self._respond(
                        200,
                        payload,
                        [
                            ("Content-Type", "application/json; charset=utf-8"),
                            ("Cache-Control", "no-store"),
                        ],
                    )
                    return
                ip = self._client_ip()
                reputation = shield.reputation.matches(ip)
                if reputation and config.reputation_block:
                    self._respond(
                        403,
                        b"WebShield: IP bloqueada por reputacion.",
                        [
                            ("Content-Type", "text/plain; charset=utf-8"),
                            ("Cache-Control", "no-store"),
                        ],
                    )
                    return
                allowed = shield.limiter.allow(ip)
                if parsed.path == VERIFY_PATH:
                    if not allowed:
                        self._respond(
                            429,
                            b"WebShield: demasiadas verificaciones. Espera unos segundos.",
                            [
                                ("Content-Type", "text/plain; charset=utf-8"),
                                ("Cache-Control", "no-store"),
                                ("Retry-After", "5"),
                            ],
                        )
                        return
                    self._verify(ip, parsed.query)
                    return
                body = self._read_body()
                if body == 400:
                    self.close_connection = True
                    self._respond(
                        400,
                        b"WebShield: peticion malformada.",
                        [
                            ("Content-Type", "text/plain; charset=utf-8"),
                            ("Cache-Control", "no-store"),
                            ("Connection", "close"),
                        ],
                    )
                    return
                if body is None:
                    self.close_connection = True
                    self._respond(
                        413,
                        b"WebShield: el cuerpo de la peticion es demasiado grande.",
                        [
                            ("Content-Type", "text/plain; charset=utf-8"),
                            ("Cache-Control", "no-store"),
                            ("Connection", "close"),
                        ],
                    )
                    return
                cookies = self._cookies()
                cookie_ok = cookie_is_valid(config.secret, cookies.get(COOKIE_NAME, ""), ip=ip)
                # La cookie PoW válida no exime del límite de tasa; una IP en
                # lista de reputación siempre pasa por el desafío.
                if cookie_ok and allowed and not reputation:
                    self._proxy(target, body)
                    return
                suspicious = is_suspicious_path(target, config.protected_paths)
                if allowed and not suspicious and not reputation:
                    self._proxy(target, body)
                    return
                challenge = create_challenge(config.secret)
                _ts, pow_nonce = parse_challenge(
                    config.secret, challenge, ttl=config.challenge_ttl
                )
                page = challenge_page(
                    challenge=challenge,
                    difficulty=config.difficulty,
                    next_target=target,
                    pow_nonce=pow_nonce,
                ).encode("utf-8")
                self._respond(
                    200,
                    page,
                    [
                        ("Content-Type", "text/html; charset=utf-8"),
                        ("Cache-Control", "no-store"),
                        (
                            "Content-Security-Policy",
                            "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; form-action 'self'",
                        ),
                        ("X-A360-Shield", "challenge"),
                    ],
                )

            def _verify(self, ip: str, query: str) -> None:
                config = shield.config
                if len(query) > 4096:
                    self._respond(
                        403,
                        b"Desafio invalido o expirado. Recarga la pagina.",
                        [("Content-Type", "text/plain; charset=utf-8"), ("Cache-Control", "no-store")],
                    )
                    return
                params = parse_qs(query, keep_blank_values=True)
                token = (params.get("c") or [""])[0]
                solution = (params.get("n") or [""])[0]
                next_target = _safe_redirect_target((params.get("next") or ["/"])[0])
                try:
                    _ts, nonce = parse_challenge(config.secret, token, ttl=config.challenge_ttl)
                except ShieldError:
                    self._respond(
                        403,
                        b"Desafio invalido o expirado. Recarga la pagina.",
                        [("Content-Type", "text/plain; charset=utf-8"), ("Cache-Control", "no-store")],
                    )
                    return
                if not verify_pow(nonce, solution, config.difficulty):
                    self._respond(
                        403,
                        b"Desafio sin resolver. Recarga la pagina.",
                        [("Content-Type", "text/plain; charset=utf-8"), ("Cache-Control", "no-store")],
                    )
                    return
                if not shield._used_nonces.claim(nonce, ttl=config.challenge_ttl):
                    self._respond(
                        403,
                        b"Desafio ya utilizado. Recarga la pagina.",
                        [("Content-Type", "text/plain; charset=utf-8"), ("Cache-Control", "no-store")],
                    )
                    return
                cookie = make_cookie(config.secret, ip=ip, ttl=config.cookie_ttl)
                attrs = [
                    f"{COOKIE_NAME}={cookie}",
                    "Path=/",
                    f"Max-Age={config.cookie_ttl}",
                    "HttpOnly",
                    "SameSite=Lax",
                ]
                if config.cookie_secure:
                    attrs.append("Secure")
                self._respond(
                    303,
                    b"",
                    [
                        ("Set-Cookie", "; ".join(attrs)),
                        ("Location", next_target),
                        ("Cache-Control", "no-store"),
                    ],
                )

            def _proxy(self, target: str, body: bytes) -> None:
                config = shield.config
                connection = http.client.HTTPConnection(
                    config.backend_host, config.backend_port, timeout=config.backend_timeout
                )
                headers: dict[str, str] = {}
                for name, value in self.headers.items():
                    lower = name.lower()
                    if lower in HOP_BY_HOP or lower in {"host", "content-length"}:
                        continue
                    if lower == "cookie":
                        kept = [
                            part.strip()
                            for part in value.split(";")
                            if part.strip() and not part.strip().startswith(COOKIE_NAME + "=")
                        ]
                        if kept:
                            headers["Cookie"] = "; ".join(kept)
                        continue
                    headers[name] = value
                # Conserva el Host original para que Apache resuelva el VirtualHost
                # correcto en despliegues multi-tenant.
                headers["Host"] = self.headers.get("Host") or f"{config.backend_host}:{config.backend_port}"
                headers["X-Forwarded-For"] = self._client_ip()
                headers["X-Forwarded-Proto"] = "https" if config.cookie_secure else "http"
                if body or self.command in {"POST", "PUT", "PATCH"}:
                    headers["Content-Length"] = str(len(body))
                try:
                    connection.request(self.command, target, body=body or None, headers=headers)
                    response = connection.getresponse()
                    self._relay(response)
                except (OSError, http.client.HTTPException):
                    self._respond(
                        502,
                        b"WebShield: el servidor de origen no respondio.",
                        [("Content-Type", "text/plain; charset=utf-8"), ("Cache-Control", "no-store")],
                    )
                finally:
                    connection.close()

            def _relay(self, response: http.client.HTTPResponse) -> None:
                """Reenvía la respuesta por trozos, sin cargarla entera en RAM."""
                config = shield.config
                length_header = response.getheader("Content-Length") or ""
                expected = int(length_header) if length_header.isdigit() else None
                if expected is not None and expected > config.max_response_bytes:
                    self._respond(
                        502,
                        b"WebShield: respuesta del origen demasiado grande.",
                        [("Content-Type", "text/plain; charset=utf-8"), ("Cache-Control", "no-store")],
                    )
                    return
                self.send_response(response.status, response.reason)
                for name, value in response.getheaders():
                    lower = name.lower()
                    if lower in HOP_BY_HOP or lower in {"content-length", "transfer-encoding"}:
                        continue
                    self.send_header(name, value)
                if self.command == "HEAD":
                    if expected is not None:
                        self.send_header("Content-Length", str(expected))
                    self.end_headers()
                    return
                chunked = expected is None
                if chunked:
                    self.send_header("Transfer-Encoding", "chunked")
                else:
                    self.send_header("Content-Length", str(expected))
                self.end_headers()
                sent = 0
                while True:
                    chunk = response.read(64 * 1024)
                    if not chunk:
                        break
                    sent += len(chunk)
                    if sent > config.max_response_bytes:
                        # Ya se enviaron cabeceras: se corta la conexión para no
                        # mentir sobre el tamaño.
                        self.close_connection = True
                        break
                    if chunked:
                        self.wfile.write(f"{len(chunk):x}\r\n".encode("ascii"))
                        self.wfile.write(chunk)
                        self.wfile.write(b"\r\n")
                    else:
                        self.wfile.write(chunk)
                if chunked and not self.close_connection:
                    self.wfile.write(b"0\r\n\r\n")
                self.wfile.flush()

        return Handler


def parse_host_port(value: str, *, default_port: int) -> tuple[str, int]:
    text = value.strip()
    if not text:
        raise ShieldError("dirección vacía")
    if text.startswith("["):
        host, sep, rest = text[1:].partition("]")
        if not sep or not host:
            raise ShieldError("dirección IPv6 inválida")
        if rest.startswith(":"):
            port_text = rest[1:]
            if not port_text.isdigit():
                raise ShieldError("puerto inválido")
            port = int(port_text)
        elif rest:
            raise ShieldError("dirección IPv6 inválida")
        else:
            port = default_port
    elif ":" in text:
        host, _, port_text = text.rpartition(":")
        if not port_text.isdigit():
            raise ShieldError("puerto inválido")
        host = host or "127.0.0.1"
        port = int(port_text)
    else:
        host = text
        port = default_port
    if port < 1 or port > 65535:
        raise ShieldError("el puerto debe estar entre 1 y 65535")
    return host, port


def run_proxy(config: ShieldConfig) -> None:
    config.validate()
    proxy = ShieldProxy(config)
    host, port = proxy.address
    print(f"WebShield escuchando en http://{host}:{port} -> {config.backend_host}:{config.backend_port}", flush=True)
    try:
        proxy.server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        proxy.server.server_close()
