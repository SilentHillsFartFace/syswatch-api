"""Tests d'intégration : serveur HTTP réel, authentification, tampon et envoi."""

import json
import threading
import urllib.error
import urllib.request

import pytest

from syswatch.agent.sender import MessageBuffer, Sender
from syswatch.collector.analyzer import Analyzer
from syswatch.collector.database import Database
from syswatch.collector.server import CollectorHTTPServer, IngestService
from syswatch.config import AgentConfig, Thresholds
from syswatch.protocol import (
    HOST_METRICS,
    SERVICE_HEALTH,
    ProtocolError,
    build_batch,
    make_message,
    parse_batch,
    parse_message,
)

TOKEN = "t0ken"


@pytest.fixture
def stack():
    database = Database(":memory:")
    service = IngestService(database, Analyzer(Thresholds()))
    server = CollectorHTTPServer(("127.0.0.1", 0), service, TOKEN, max_body_bytes=20_000)
    thread = threading.Thread(target=server.serve_forever, args=(0.1,), daemon=True)
    thread.start()
    yield database, f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()
    server.server_close()
    database.close()


def post(url, body, token=TOKEN, raw=False):
    data = body if raw else json.dumps(body).encode()
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url + "/ingest", data=data, method="POST", headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}")


def batch(*messages):
    return build_batch("pc1", list(messages))


def test_valid_batch_is_stored(stack):
    db, url = stack
    status, body = post(url, batch(make_message(HOST_METRICS, {"cpu_pct": 12.0})))
    assert status == 200 and body["accepted"] == 1 and body["rejected"] == 0
    assert db.query("SELECT cpu_pct FROM host_metrics")[0][0] == 12.0


def test_incident_generated_on_ingest(stack):
    db, url = stack
    post(url, batch(make_message(HOST_METRICS, {"cpu_pct": 99.0})))
    assert db.query("SELECT severity FROM system_incidents")[0][0] == "CRITICAL"


def test_bad_messages_skipped_good_ones_kept(stack):
    db, url = stack
    status, body = post(
        url, batch({"type": "nope", "data": {}}, "x", make_message(HOST_METRICS, {"cpu_pct": 1}))
    )
    assert status == 200 and body["accepted"] == 1 and body["rejected"] == 2


def test_auth_required(stack):
    _, url = stack
    assert post(url, batch(), token=None)[0] == 401
    assert post(url, batch(), token="wrong")[0] == 401


def test_invalid_json_and_envelope(stack):
    _, url = stack
    assert post(url, b"{not json", raw=True)[0] == 400
    assert post(url, {"messages": []})[0] == 400  # hostname manquant
    assert post(url, {"hostname": "h", "messages": "x"})[0] == 400


def test_body_too_large(stack):
    _, url = stack
    big = batch(*[make_message(SERVICE_HEALTH, {"service_name": "a" * 400, "is_healthy": 1})] * 100)
    assert post(url, big)[0] == 413


def test_health_and_unknown_routes(stack):
    _, url = stack
    with urllib.request.urlopen(url + "/health", timeout=5) as resp:
        assert json.loads(resp.read()) == {"status": "ok"}
    with pytest.raises(urllib.error.HTTPError) as err:
        urllib.request.urlopen(url + "/nope", timeout=5)
    assert err.value.code == 404


def agent_cfg(url, **kw):
    base = dict(hostname="pc1", collector_url=url + "/ingest", api_token=TOKEN, send_timeout_s=2,
                send_interval_s=0.1, batch_size=3, buffer_max_messages=10)  # fmt: skip
    base.update(kw)
    return AgentConfig(**base)


def test_buffer_overflow_drops_oldest():
    buf = MessageBuffer(3)
    for i in range(5):
        buf.put({"i": i})
    assert [m["i"] for m in buf.peek(10)] == [2, 3, 4] and buf.dropped == 2
    buf.ack(2)
    assert len(buf) == 1


def test_sender_delivers_in_batches(stack):
    db, url = stack
    buf = MessageBuffer(100)
    for i in range(7):
        buf.put(make_message(HOST_METRICS, {"cpu_pct": float(i)}, ts=1000 + i))
    sender = Sender(agent_cfg(url), buf)
    while len(buf):
        assert sender.flush_once() > 0
    assert [r[0] for r in db.query("SELECT cpu_pct FROM host_metrics ORDER BY timestamp")] == [
        float(i) for i in range(7)
    ]


def test_sender_keeps_data_when_collector_down_then_recovers(stack):
    db, url = stack
    buf = MessageBuffer(100)
    buf.put(make_message(HOST_METRICS, {"cpu_pct": 5.0}))
    dead = Sender(agent_cfg("http://127.0.0.1:1"), buf)
    assert dead.flush_once() == 0 and len(buf) == 1  # conservé
    assert dead.next_delay() > 0.1  # backoff
    alive = Sender(agent_cfg(url), buf)
    assert alive.flush_once() == 1 and len(buf) == 0
    assert db.query("SELECT COUNT(*) FROM host_metrics")[0][0] == 1


def test_sender_drops_batch_on_bad_token_is_not_permanent(stack):
    _, url = stack
    buf = MessageBuffer(10)
    buf.put(make_message(HOST_METRICS, {"cpu_pct": 1.0}))
    sender = Sender(agent_cfg(url, api_token="bad"), buf)
    assert sender.flush_once() == 0 and len(buf) == 1  # 401 : on garde, config à corriger


def test_sender_halves_batch_on_413(stack):
    _, url = stack
    buf = MessageBuffer(100)
    for _ in range(40):
        buf.put(make_message(SERVICE_HEALTH, {"service_name": "a" * 400, "is_healthy": 1}))
    sender = Sender(agent_cfg(url, batch_size=40), buf)
    for _ in range(10):
        sender.flush_once()
        if not len(buf):
            break
    assert len(buf) == 0


def test_protocol_validation():
    with pytest.raises(ProtocolError):
        parse_batch([])
    with pytest.raises(ProtocolError):
        parse_message({"type": HOST_METRICS, "data": "x"})
    parsed = parse_message({"type": HOST_METRICS, "data": {}, "ts": -5}, now=123)
    assert parsed.ts == 123
    with pytest.raises(ValueError):
        make_message("unknown", {})
