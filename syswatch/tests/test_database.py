"""Tests SQLite : schéma, insertion (CRUD), WAL, index, purge, SLA."""

import sqlite3

from conftest import msg
from syswatch.collector.database import Database, Incident
from syswatch.protocol import DISK_PARTITIONS, HOST_METRICS, PROCESS_METRICS, SERVICE_HEALTH

TABLES = {
    "host_metrics", "disk_partitions", "process_metrics", "service_health",
    "system_incidents", "service_sla",
}  # fmt: skip


def test_schema_and_required_columns(db):
    names = {r["name"] for r in db.query("SELECT name FROM sqlite_master WHERE type='table'")}
    assert TABLES <= names
    cols = {r["name"] for r in db.query("PRAGMA table_info(host_metrics)")}
    assert {"id", "timestamp", "hostname", "cpu_pct", "load_1m", "ram_used_mb", "ram_pct",
            "swap_pct", "disk_read_mb_s", "disk_write_mb_s"} <= cols  # fmt: skip
    cols = {r["name"] for r in db.query("PRAGMA table_info(service_health)")}
    assert {"service_name", "url", "status_code", "response_time_ms", "is_healthy",
            "ssl_days_left", "error_msg"} <= cols  # fmt: skip


def test_timestamp_indexes_exist(db):
    for table in TABLES:
        idx = [r["name"] for r in db.query(f"PRAGMA index_list({table})")]
        assert any("ts" in name or "_ts" in name for name in idx), table


def test_wal_mode_on_file_database(tmp_path):
    database = Database(tmp_path / "sub" / "t.db")
    try:
        assert database.query("PRAGMA journal_mode")[0][0] == "wal"
    finally:
        database.close()


def test_insert_host_and_read_back(db):
    host_msg = msg(
        HOST_METRICS,
        1000,
        cpu_pct=12.5,
        ram_pct=40.0,
        cpu_per_core=[1.0, 2.0],
        load_1m=None,
        junk="x",
    )
    n = db.insert_messages("pc1", [host_msg])
    assert n == 1
    row = db.query("SELECT * FROM host_metrics")[0]
    assert row["hostname"] == "pc1" and row["timestamp"] == 1000
    assert row["cpu_pct"] == 12.5 and row["load_1m"] is None
    assert row["cpu_per_core"] == "[1.0, 2.0]"


def test_insert_lists_and_services(db):
    db.insert_messages(
        "pc1",
        [
            msg(DISK_PARTITIONS, 10, items=[{"mountpoint": "C:\\", "usage_pct": 80.0},
                                            {"mountpoint": "D:\\", "usage_pct": 10.0}, "bad"]),
            msg(PROCESS_METRICS, 10, items=[{"pid": 4, "name": "x", "rss_mb": 1.5}]),
            msg(SERVICE_HEALTH, 10, service_name="api", is_healthy=True, response_time_ms=3.2),
        ],
    )  # fmt: skip
    assert db.query("SELECT COUNT(*) FROM disk_partitions")[0][0] == 2
    assert db.query("SELECT name FROM process_metrics")[0][0] == "x"
    assert db.query("SELECT is_healthy FROM service_health")[0][0] == 1


def test_sanitizes_hostile_values(db):
    db.insert_messages("pc1", [msg(HOST_METRICS, 1, cpu_pct=float("nan"), ram_pct={"a": 1})])
    row = db.query("SELECT cpu_pct, ram_pct FROM host_metrics")[0]
    assert row["cpu_pct"] is None and row["ram_pct"] is None


def test_sql_injection_is_inert(db):
    evil = "x'); DROP TABLE host_metrics;--"
    db.insert_messages(evil, [msg(HOST_METRICS, 1, cpu_pct=1.0)])
    assert db.query("SELECT hostname FROM host_metrics")[0][0] == evil


def test_incidents(db):
    inc = Incident(5, "pc1", "disk", "WARNING", "C:\\", 90.0, 85.0, "Disque plein")
    assert db.insert_incidents([inc]) == 1
    assert db.insert_incidents([]) == 0
    assert db.query("SELECT severity, resource_name FROM system_incidents")[0][:] == (
        "WARNING",
        "C:\\",
    )


def test_purge_removes_only_old_rows(db):
    db.insert_messages("h", [msg(HOST_METRICS, 100, cpu_pct=1), msg(HOST_METRICS, 5000, cpu_pct=2),
                             msg(SERVICE_HEALTH, 100, service_name="a", is_healthy=1)])  # fmt: skip
    deleted = db.purge(older_than_ts=1000)
    assert deleted["host_metrics"] == 1 and deleted["service_health"] == 1
    assert [r[0] for r in db.query("SELECT timestamp FROM host_metrics")] == [5000]


def test_sla_computation(db):
    now = 100_000
    checks = [(now - 100, 1), (now - 90, 1), (now - 80, 0), (now - 70, 1),
              (now - 10 * 3600, 0)]  # fmt: skip
    db.insert_messages("h", [msg(SERVICE_HEALTH, ts, service_name="api", is_healthy=ok)
                             for ts, ok in checks])  # fmt: skip
    db.insert_messages("h", [msg(SERVICE_HEALTH, now - 5, service_name="db", is_healthy=1)])
    assert db.compute_sla(now=now, window_hours=1) == 2
    sla = {r["service_name"]: r for r in db.query("SELECT * FROM service_sla")}
    assert sla["api"]["total_checks"] == 4 and sla["api"]["healthy_checks"] == 3
    assert sla["api"]["sla_pct"] == 75.0
    assert sla["db"]["sla_pct"] == 100.0
    # fenêtre plus large : la vieille sonde en échec est comptée
    db.compute_sla(now=now + 1, window_hours=24)
    last = db.query("SELECT sla_pct FROM service_sla WHERE service_name='api' ORDER BY id DESC")[0]
    assert last[0] == 60.0


def test_concurrent_reader_while_writing(tmp_path):
    """WAL : un lecteur indépendant (comme Grafana) n'est pas bloqué par l'écrivain."""
    path = tmp_path / "w.db"
    writer = Database(path)
    try:
        writer.insert_messages("h", [msg(HOST_METRICS, 1, cpu_pct=1.0)])
        reader = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=1)
        with writer._lock, writer._conn:  # noqa: SLF001 - transaction d'écriture ouverte
            writer._conn.execute("INSERT INTO host_metrics (timestamp, hostname) VALUES (2, 'h')")
            assert reader.execute("SELECT COUNT(*) FROM host_metrics").fetchone()[0] == 1
        reader.close()
    finally:
        writer.close()
