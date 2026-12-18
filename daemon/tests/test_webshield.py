from __future__ import annotations

import http.client
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlencode

import pytest

from antivirus360.webshield import (
    ReputationList,
    ShieldConfig,
    ShieldError,
    ShieldProxy,
    RateLimiter,
    challenge_page,
    cookie_is_valid,
    create_challenge,
    is_suspicious_path,
    make_cookie,
    parse_challenge,
    parse_host_port,
    solve_pow,
    verify_pow,
)

SECRET = "s" * 64


def test_challenge_sign_and_verify() -> None:
    token = create_challenge(SECRET, now=1000)
    ts, nonce = parse_challenge(SECRET, token, ttl=300, now=1100)
    assert ts == 1000
    assert len(nonce) == 32

    with pytest.raises(ShieldError, match="firma"):
        parse_challenge(SECRET, token + "x", ttl=300, now=1100)
    with pytest.raises(ShieldError, match="expirado"):
        parse_challenge(SECRET, token, ttl=300, now=1400)


def test_pow_solve_and_verify() -> None:
    solution = solve_pow("abc", 2)
    assert verify_pow("abc", solution, 2)
    assert not verify_pow("abc", solution + "x", 2)
    assert not verify_pow("abc", "", 2)


def test_redirect_target_rejects_unsafe_paths() -> None:
    from antivirus360.webshield import _safe_redirect_target

    assert _safe_redirect_target("/wp-admin/") == "/wp-admin/"
    assert _safe_redirect_target("/\\evil.example") == "/"
    assert _safe_redirect_target("//evil.example") == "/"
    assert _safe_redirect_target("https://evil.example") == "/"
    assert _safe_redirect_target("/ok\r\nSet-Cookie: x") == "/"


def test_rate_limiter_prunes_stale_ips() -> None:
    limiter = RateLimiter(limit=1, window=10)

    assert limiter.allow("192.0.2.1", now=0)
    assert limiter.tracked() == 1
    assert limiter.allow("192.0.2.2", now=11)
    assert limiter.tracked() == 1


def test_cookie_bound_to_ip_and_expiry() -> None:
    value = make_cookie(SECRET, ip="203.0.113.5", ttl=60, now=1000)
    assert cookie_is_valid(SECRET, value, ip="203.0.113.5", now=1050)
    assert not cookie_is_valid(SECRET, value, ip="203.0.113.6", now=1050)
    assert not cookie_is_valid(SECRET, value, ip="203.0.113.5", now=1061)
    assert not cookie_is_valid(SECRET, "basura", ip="203.0.113.5", now=1050)


def test_rate_limiter_window() -> None:
    limiter = RateLimiter(limit=2, window=10.0)
    assert limiter.allow("1.1.1.1", now=0)
    assert limiter.allow("1.1.1.1", now=1)
    assert not limiter.allow("1.1.1.1", now=2)
    assert limiter.allow("1.1.1.1", now=11)
    assert limiter.allow("2.2.2.2", now=2)


def test_suspicious_paths_and_helper() -> None:
    assert is_suspicious_path("/wp-login.php", ("wp-login.php",))
    assert is_suspicious_path("/?s=hola", ("?s=",))
    assert not is_suspicious_path("/index.php", ("wp-login.php",))
    # Evasiones con codificación URL (simple y doble) y bytes nulos.
    assert is_suspicious_path("/%77p-login.php", ("wp-login.php",))
    assert is_suspicious_path("/%2eenv", ("/.env",))
    assert is_suspicious_path("/%252eenv", ("/.env",))
    assert is_suspicious_path("/wp-login%00.php", ("wp-login.php",))
    assert not is_suspicious_path("/%69ndex.php", ("wp-login.php", "/.env"))
    assert parse_host_port("127.0.0.1:8081", default_port=80) == ("127.0.0.1", 8081)
    assert parse_host_port("localhost", default_port=80) == ("localhost", 80)
    page = challenge_page(challenge="abc", difficulty=3, next_target="/wp-login.php")
    assert "/__a360/verify" in page
    assert '"abc"' in page


def test_challenge_page_solves_the_signed_nonce() -> None:
    token = create_challenge(SECRET, now=1000)
    _ts, nonce = parse_challenge(SECRET, token, ttl=300, now=1000)
    page = challenge_page(
        challenge=token, pow_nonce=nonce, difficulty=1, next_target="/wp-login.php"
    )
    assert f'var powNonce = "{nonce}"' in page
    assert 'sha256Hex(powNonce + ":" + sol)' in page


def test_config_validation() -> None:
    with pytest.raises(ShieldError, match="secreto"):
        ShieldConfig(secret="").validate()
    with pytest.raises(ShieldError, match="dificultad"):
        ShieldConfig(secret=SECRET, difficulty=0).validate()


class _BackendHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args: object) -> None:  # noqa: A003
        return

    def _reply(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        payload = f"backend:{self.command}:{self.path}:{body.decode('utf-8', 'replace')}".encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    do_GET = do_POST = _reply


class _HostEchoHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args: object) -> None:  # noqa: A003
        return

    def do_GET(self) -> None:  # noqa: N802
        payload = (self.headers.get("Host") or "").encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


@pytest.fixture()
def stack():
    backend = ThreadingHTTPServer(("127.0.0.1", 0), _BackendHandler)
    backend_thread = threading.Thread(target=backend.serve_forever, daemon=True)
    backend_thread.start()
    config = ShieldConfig(
        secret=SECRET,
        listen_host="127.0.0.1",
        listen_port=0,
        backend_host="127.0.0.1",
        backend_port=backend.server_address[1],
        difficulty=1,
        rate_limit=100,
    )
    proxy = ShieldProxy(config)
    proxy.start()
    try:
        yield proxy
    finally:
        proxy.stop()
        backend.shutdown()
        backend.server_close()


def _request(port: int, method: str, path: str, body: bytes | None = None, headers: dict[str, str] | None = None):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    connection.request(method, path, body=body, headers=headers or {})
    response = connection.getresponse()
    payload = response.read()
    result = response.status, dict(response.getheaders()), payload
    connection.close()
    return result


def test_proxy_passes_normal_request(stack: ShieldProxy) -> None:
    port = stack.address[1]
    status, headers, body = _request(port, "GET", "/index.php?x=1")
    assert status == 200
    assert body == b"backend:GET:/index.php?x=1:"


def test_proxy_challenges_suspicious_path_and_accepts_pow(stack: ShieldProxy) -> None:
    port = stack.address[1]
    status, headers, body = _request(port, "GET", "/wp-login.php")
    assert status == 200
    assert headers.get("X-A360-Shield") == "challenge"
    html = body.decode("utf-8")
    token = re.search(r'var challenge = "([^"]+)"', html).group(1)
    next_path = re.search(r'name="next" value="([^"]+)"', html).group(1)
    assert next_path == "/wp-login.php"

    _ts, nonce = parse_challenge(SECRET, token, ttl=300)
    solution = solve_pow(nonce, 1)
    query = urlencode({"c": token, "n": solution, "next": next_path})
    status, headers, body = _request(port, "GET", f"/__a360/verify?{query}")
    assert status == 303
    assert headers.get("Location") == "/wp-login.php"
    cookie_pair = headers["Set-Cookie"].split(";", 1)[0]
    assert cookie_pair.startswith("a360_shield=")

    status, headers, body = _request(
        port, "POST", "/wp-login.php", body=b"user=admin", headers={"Cookie": cookie_pair}
    )
    assert status == 200
    assert body == b"backend:POST:/wp-login.php:user=admin"


def test_proxy_rejects_invalid_solution_and_bad_cookie(stack: ShieldProxy) -> None:
    port = stack.address[1]
    token = create_challenge(SECRET)
    # "0" podía ser una solución válida por azar (1/16 con dificultad 1), lo que
    # hacía el test intermitente. Se busca una solución garantizada inválida.
    _ts, nonce = parse_challenge(SECRET, token, ttl=300)
    bad_solution = next(
        str(i) for i in range(1000) if not verify_pow(nonce, str(i), stack.config.difficulty)
    )
    query = urlencode({"c": token, "n": bad_solution, "next": "/"})
    status, _headers, _body = _request(port, "GET", f"/__a360/verify?{query}")
    assert status == 403

    status, headers, _body = _request(
        port, "GET", "/wp-login.php", headers={"Cookie": "a360_shield=1.deadbeef"}
    )
    assert status == 200
    assert headers.get("X-A360-Shield") == "challenge"


def test_proxy_challenges_when_rate_limit_exceeded() -> None:
    backend = ThreadingHTTPServer(("127.0.0.1", 0), _BackendHandler)
    thread = threading.Thread(target=backend.serve_forever, daemon=True)
    thread.start()
    proxy = ShieldProxy(
        ShieldConfig(
            secret=SECRET,
            listen_host="127.0.0.1",
            listen_port=0,
            backend_host="127.0.0.1",
            backend_port=backend.server_address[1],
            difficulty=1,
            rate_limit=2,
            rate_window=60,
        )
    )
    proxy.start()
    try:
        port = proxy.address[1]
        assert _request(port, "GET", "/")[0] == 200
        assert _request(port, "GET", "/")[0] == 200
        status, headers, _body = _request(port, "GET", "/")
        assert status == 200
        assert headers.get("X-A360-Shield") == "challenge"
    finally:
        proxy.stop()
        backend.shutdown()
        backend.server_close()


def test_proxy_preserves_original_host() -> None:
    backend = ThreadingHTTPServer(("127.0.0.1", 0), _HostEchoHandler)
    thread = threading.Thread(target=backend.serve_forever, daemon=True)
    thread.start()
    proxy = ShieldProxy(
        ShieldConfig(
            secret=SECRET,
            listen_host="127.0.0.1",
            listen_port=0,
            backend_host="127.0.0.1",
            backend_port=backend.server_address[1],
            difficulty=1,
            rate_limit=100,
        )
    )
    proxy.start()
    try:
        port = proxy.address[1]
        status, _headers, body = _request(
            port, "GET", "/", headers={"Host": "tienda.example.com:8443"}
        )
        assert status == 200
        assert body == b"tienda.example.com:8443"
    finally:
        proxy.stop()
        backend.shutdown()
        backend.server_close()


def test_proxy_rejects_oversized_body() -> None:
    backend = ThreadingHTTPServer(("127.0.0.1", 0), _BackendHandler)
    thread = threading.Thread(target=backend.serve_forever, daemon=True)
    thread.start()
    proxy = ShieldProxy(
        ShieldConfig(
            secret=SECRET,
            listen_host="127.0.0.1",
            listen_port=0,
            backend_host="127.0.0.1",
            backend_port=backend.server_address[1],
            difficulty=1,
            rate_limit=100,
            max_body_size=8,
        )
    )
    proxy.start()
    try:
        port = proxy.address[1]
        status, _headers, _body = _request(port, "POST", "/", body=b"x" * 9)
        assert status == 413
        status, _headers, body = _request(port, "POST", "/", body=b"12345678")
        assert status == 200
        assert body == b"backend:POST:/:12345678"
    finally:
        proxy.stop()
        backend.shutdown()
        backend.server_close()


def test_proxy_rate_limits_valid_cookie() -> None:
    backend = ThreadingHTTPServer(("127.0.0.1", 0), _BackendHandler)
    thread = threading.Thread(target=backend.serve_forever, daemon=True)
    thread.start()
    proxy = ShieldProxy(
        ShieldConfig(
            secret=SECRET,
            listen_host="127.0.0.1",
            listen_port=0,
            backend_host="127.0.0.1",
            backend_port=backend.server_address[1],
            difficulty=1,
            rate_limit=1,
            rate_window=60,
        )
    )
    proxy.start()
    try:
        port = proxy.address[1]
        cookie = make_cookie(SECRET, ip="127.0.0.1", ttl=60)
        headers = {"Cookie": f"a360_shield={cookie}"}
        assert _request(port, "GET", "/", headers=headers)[0] == 200
        status, response_headers, _body = _request(port, "GET", "/", headers=headers)
        assert status == 200
        assert response_headers.get("X-A360-Shield") == "challenge"
    finally:
        proxy.stop()
        backend.shutdown()
        backend.server_close()


class _LargeHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args: object) -> None:  # noqa: A003
        return

    def do_GET(self) -> None:  # noqa: N802
        payload = b"x" * 4096
        self.send_response(200)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        try:
            self.wfile.write(payload)
        except OSError:
            pass


class _NoLengthHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, fmt: str, *args: object) -> None:  # noqa: A003
        return

    def do_GET(self) -> None:  # noqa: N802
        self.send_response(200)
        self.end_headers()
        for _ in range(10):
            self.wfile.write(b"y" * 8192)


def _start_backend(handler):
    backend = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=backend.serve_forever, daemon=True).start()
    return backend


def _start_proxy(backend, **kwargs) -> ShieldProxy:
    config = ShieldConfig(
        secret=SECRET,
        listen_host="127.0.0.1",
        listen_port=0,
        backend_host="127.0.0.1",
        backend_port=backend.server_address[1],
        difficulty=1,
        rate_limit=100,
        **kwargs,
    )
    proxy = ShieldProxy(config)
    proxy.start()
    return proxy


def test_reputation_list_reloads(tmp_path) -> None:
    path = tmp_path / "reputation.txt"
    path.write_text("# comentario\n203.0.113.0/24\n", encoding="utf-8")
    reputation = ReputationList((str(path),))

    assert reputation.matches("203.0.113.5")
    assert not reputation.matches("8.8.8.8")

    path.write_text("8.8.8.0/24\n", encoding="utf-8")
    assert not reputation.matches("203.0.113.5")
    assert reputation.matches("8.8.8.8")


def test_proxy_blocks_reputed_ip(tmp_path) -> None:
    reputation = tmp_path / "reputation.txt"
    reputation.write_text("127.0.0.1\n", encoding="utf-8")
    backend = _start_backend(_BackendHandler)
    proxy = _start_proxy(
        backend, reputation_files=(str(reputation),), reputation_block=True
    )
    try:
        status, _headers, body = _request(proxy.address[1], "GET", "/index.php")
        assert status == 403
        assert b"reputacion" in body
    finally:
        proxy.stop()
        backend.shutdown()
        backend.server_close()


def test_proxy_challenges_reputed_ip(tmp_path) -> None:
    reputation = tmp_path / "reputation.txt"
    reputation.write_text("127.0.0.1\n", encoding="utf-8")
    backend = _start_backend(_BackendHandler)
    proxy = _start_proxy(backend, reputation_files=(str(reputation),))
    try:
        status, headers, _body = _request(proxy.address[1], "GET", "/index.php")
        assert status == 200
        assert headers.get("X-A360-Shield") == "challenge"
    finally:
        proxy.stop()
        backend.shutdown()
        backend.server_close()


def test_proxy_rejects_oversized_response() -> None:
    backend = _start_backend(_LargeHandler)
    proxy = _start_proxy(backend, max_response_bytes=1024)
    try:
        status, _headers, _body = _request(proxy.address[1], "GET", "/")
        assert status == 502
    finally:
        proxy.stop()
        backend.shutdown()
        backend.server_close()


def test_proxy_streams_response_without_content_length() -> None:
    backend = _start_backend(_NoLengthHandler)
    proxy = _start_proxy(backend)
    try:
        status, _headers, body = _request(proxy.address[1], "GET", "/")
        assert status == 200
        assert len(body) == 10 * 8192
    finally:
        proxy.stop()
        backend.shutdown()
        backend.server_close()


def test_proxy_rate_limits_verify_endpoint() -> None:
    backend = _start_backend(_BackendHandler)
    proxy = ShieldProxy(
        ShieldConfig(
            secret=SECRET,
            listen_host="127.0.0.1",
            listen_port=0,
            backend_host="127.0.0.1",
            backend_port=backend.server_address[1],
            difficulty=1,
            rate_limit=1,
            rate_window=60,
        )
    )
    proxy.start()
    try:
        port = proxy.address[1]
        token = create_challenge(SECRET)
        _ts, nonce = parse_challenge(SECRET, token, ttl=300)
        sol = solve_pow(nonce, 1)
        query = urlencode({"c": token, "n": sol, "next": "/"})
        first = _request(port, "GET", f"/__a360/verify?{query}")
        assert first[0] == 303
        second = _request(port, "GET", f"/__a360/verify?{query}")
        assert second[0] == 429
    finally:
        proxy.stop()
        backend.shutdown()
        backend.server_close()


def test_proxy_ignores_spoofed_leftmost_xff_and_invalid_ip(tmp_path) -> None:
    reputation = tmp_path / "reputation.txt"
    reputation.write_text("198.51.100.77\n", encoding="utf-8")
    backend = _start_backend(_BackendHandler)
    proxy = _start_proxy(
        backend,
        trust_proxy=True,
        trusted_proxies=("127.0.0.1", "10.0.0.0/8"),
        reputation_files=(str(reputation),),
        reputation_block=True,
    )
    try:
        port = proxy.address[1]
        # El atacante envía X-Forwarded-For falso (8.8.8.8) y el proxy añade IP real + hop confiable.
        status, _headers, _body = _request(
            port,
            "GET",
            "/",
            headers={"X-Forwarded-For": "8.8.8.8, 198.51.100.77, 10.0.0.2"},
        )
        assert status == 403
        # IP limpia detrás de hop confiable no se bloquea y cabeceras basura no rompen.
        status_clean, _h, _b = _request(
            port,
            "GET",
            "/",
            headers={"X-Forwarded-For": "basura, 203.0.113.10, 10.0.0.2"},
        )
        assert status_clean == 200
    finally:
        proxy.stop()
        backend.shutdown()
        backend.server_close()


def test_reputation_list_matches_hosts_and_ipv6(tmp_path) -> None:
    path = tmp_path / "reputation.txt"
    path.write_text(
        "192.0.2.99\n198.51.100.0/24\n2001:db8:abcd::1\n2001:db8:1234::/48\n",
        encoding="utf-8",
    )
    rep = ReputationList((str(path),))
    assert len(rep) == 4
    assert rep.matches("192.0.2.99")
    assert not rep.matches("192.0.2.100")
    assert rep.matches("198.51.100.42")
    assert rep.matches("2001:db8:abcd::1")
    assert rep.matches("2001:db8:1234:ffff::5")
    assert not rep.matches("2001:db8:9999::1")
    assert not rep.matches("no-es-ip")


def test_proxy_health_endpoint_and_security_headers(stack: ShieldProxy) -> None:
    import json as json_mod

    port = stack.address[1]
    status, headers, body = _request(port, "GET", "/__a360/health")
    assert status == 200
    assert json_mod.loads(body.decode("utf-8")) == {"ok": True, "service": "webshield"}
    assert headers.get("X-Content-Type-Options") == "nosniff"
    assert headers.get("X-Frame-Options") == "DENY"
    assert headers.get("Referrer-Policy") == "no-referrer"

    c_status, c_headers, _body = _request(port, "GET", "/wp-login.php")
    assert c_status == 200
    assert c_headers.get("X-Content-Type-Options") == "nosniff"
    assert c_headers.get("X-Frame-Options") == "DENY"
    assert "default-src 'none'" in (c_headers.get("Content-Security-Policy") or "")


