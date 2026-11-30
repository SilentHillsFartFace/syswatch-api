"""Tests des sondes HTTP/TCP contre un serveur local."""

import json
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from syswatch.agent.healthchecks import (
    HealthChecker,
    check_http,
    check_json_content,
    check_tcp,
    ssl_days_left,
)
from syswatch.config import ServiceConfig


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path == "/ok":
            body, code = json.dumps({"status": "healthy", "db": {"state": "ok"}}).encode(), 200
        elif self.path == "/bad":
            body, code = json.dumps({"status": "degraded"}).encode(), 200
        elif self.path == "/text":
            body, code = b"not json", 200
        elif self.path == "/slow":
            time.sleep(1.5)
            body, code = b"{}", 200
        else:
            body, code = b"{}", 500
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture(scope="module")
def server():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_address[1]
    srv.shutdown()
    srv.server_close()


def svc(port, path, **kw):
    return ServiceConfig(name="t", type="http", url=f"http://127.0.0.1:{port}{path}", **kw)


def test_http_ok_with_json_key(server):
    res = check_http(svc(server, "/ok", json_key="status", json_expected="healthy"))
    assert res.is_healthy and res.status_code == 200
    assert res.response_time_ms is not None and res.response_time_ms >= 0
    assert res.ssl_days_left is None and res.error_msg is None


def test_http_nested_key(server):
    assert check_http(svc(server, "/ok", json_key="db.state", json_expected="ok")).is_healthy


def test_http_wrong_status(server):
    res = check_http(svc(server, "/boom"))
    assert not res.is_healthy and res.status_code == 500 and "500" in res.error_msg


def test_http_expected_status_custom(server):
    assert check_http(svc(server, "/boom", expected_status=500)).is_healthy


def test_http_json_value_mismatch(server):
    res = check_http(svc(server, "/bad", json_key="status", json_expected="healthy"))
    assert not res.is_healthy and "degraded" in res.error_msg


def test_http_not_json(server):
    res = check_http(svc(server, "/text", json_key="status"))
    assert not res.is_healthy and "JSON" in res.error_msg


def test_http_timeout(server):
    res = check_http(svc(server, "/slow", timeout_s=0.3))
    assert not res.is_healthy and "délai" in res.error_msg


def test_http_connection_refused():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    res = check_http(svc(port, "/"))
    assert not res.is_healthy and res.status_code is None and res.error_msg


def test_tcp_up_and_down(server):
    up = ServiceConfig("tcp", "tcp", f"tcp://127.0.0.1:{server}")
    assert check_tcp(up).is_healthy
    down = ServiceConfig("tcp", "tcp", "tcp://127.0.0.1:1", timeout_s=1)
    assert not check_tcp(down).is_healthy
    assert not check_tcp(ServiceConfig("tcp", "tcp", "tcp://nohostport")).is_healthy


def test_invalid_url():
    assert not check_http(ServiceConfig("x", "http", "ftp://nope")).is_healthy


def test_ssl_days_left():
    now = 1_700_000_000
    # notAfter = now + 10 jours + 1 h
    import ssl

    expiry = time.gmtime(now + 10 * 86400 + 3600)
    cert = {"notAfter": time.strftime("%b %d %H:%M:%S %Y GMT", expiry)}
    assert ssl.cert_time_to_seconds(cert["notAfter"]) > now
    assert ssl_days_left(cert, now=now) == 10
    assert ssl_days_left({}, now=now) is None
    assert ssl_days_left({"notAfter": "garbage"}, now=now) is None
    past = {"notAfter": time.strftime("%b %d %H:%M:%S %Y GMT", time.gmtime(now - 3 * 86400))}
    assert ssl_days_left(past, now=now) < 0


def test_check_json_content():
    assert check_json_content(b'{"a": 1}', "a", None) is None
    assert check_json_content(b'{"a": 1}', "b", None) is not None
    assert check_json_content(b"[]", "a", None) is not None


def test_checker_runs_in_parallel(server):
    services = tuple(
        ServiceConfig(f"s{i}", "http", f"http://127.0.0.1:{server}/slow", timeout_s=3)
        for i in range(4)
    )
    checker = HealthChecker(services)
    started = time.perf_counter()
    results = checker.run()
    elapsed = time.perf_counter() - started
    checker.close()
    assert len(results) == 4 and all(r.is_healthy for r in results)
    assert elapsed < 4 * 1.5 - 1  # nettement moins que 4 appels séquentiels
