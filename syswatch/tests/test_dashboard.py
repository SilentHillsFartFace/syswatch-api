"""Valide dashboard.json : variables, panneaux obligatoires et SQL exécutable."""

import json
import re
import time
from pathlib import Path

import pytest

from conftest import msg
from syswatch.collector.database import Database, Incident
from syswatch.protocol import DISK_PARTITIONS, HOST_METRICS, PROCESS_METRICS, SERVICE_HEALTH

DASHBOARD = Path(__file__).resolve().parent.parent / "grafana" / "dashboard.json"


@pytest.fixture(scope="module")
def dashboard():
    return json.loads(DASHBOARD.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def populated():
    now = int(time.time())
    database = Database(":memory:")
    for i in range(20):
        ts = now - 600 + i * 30
        database.insert_messages("pc1", [
            msg(HOST_METRICS, ts, cpu_pct=10 + i, load_1m=0.5, ram_pct=40, swap_pct=1,
                disk_read_mb_s=1.0, disk_write_mb_s=2.0, disk_read_iops=10, disk_write_iops=20),
            msg(DISK_PARTITIONS, ts, items=[{"mountpoint": "C:\\", "usage_pct": 70.0},
                                            {"mountpoint": "D:\\", "usage_pct": 20.0}]),
            msg(PROCESS_METRICS, ts, items=[{"pid": 1, "name": "python", "rss_mb": 50, "cpu_pct": 2,
                                             "num_threads": 3, "open_files": 4,
                                             "source": "watched"}]),
            msg(SERVICE_HEALTH, ts, service_name="grafana", is_healthy=i % 5 != 0,
                response_time_ms=12.0, ssl_days_left=30 if i % 2 else None),
        ])  # fmt: skip
    database.compute_sla(now=now)
    database.insert_incidents(
        [Incident(now - 60, "pc1", "cpu", "WARNING", "cpu", 91.0, 90.0, "CPU")]
    )
    yield database
    database.close()


def render(sql: str) -> str:
    now = int(time.time())
    sql = sql.replace("$__from", str((now - 3600) * 1000).join(["(", ")"]))
    sql = sql.replace("$__to", str((now + 60) * 1000).join(["(", ")"]))
    sql = sql.replace("${service:singlequote}", "'grafana'")
    sql = sql.replace("${mountpoint:singlequote}", "'C:\\\\', 'D:\\\\'".replace("\\\\", "\\"))
    return sql.replace("$host", "pc1")


def all_queries(dashboard):
    for p in dashboard["panels"]:
        for t in p["targets"]:
            yield p["title"], t["rawQueryText"]
    for v in dashboard["templating"]["list"]:
        yield f"variable {v['name']}", v["query"]["rawQueryText"]


def test_required_variables(dashboard):
    names = {v["name"] for v in dashboard["templating"]["list"]}
    assert {"service", "mountpoint"} <= names


def test_autorefresh_and_identity(dashboard):
    assert dashboard["refresh"] in ("5s", "10s")
    assert dashboard["uid"] == "syswatch-api"


def test_required_panel_types(dashboard):
    types = [p["type"] for p in dashboard["panels"]]
    assert types.count("gauge") >= 3
    assert {"timeseries", "table", "state-timeline", "stat"} <= set(types)


def test_all_queries_use_expected_datasource(dashboard):
    for p in dashboard["panels"]:
        assert p["datasource"]["uid"] == "syswatch-sqlite"


def test_every_query_executes_and_is_non_empty(dashboard, populated):
    for title, sql in all_queries(dashboard):
        rendered = render(sql)
        assert "$" not in rendered, f"variable non résolue dans '{title}'"
        rows = populated.query(rendered)
        assert rows, f"requête vide : {title}"


def test_time_series_expose_time_column(dashboard, populated):
    for p in dashboard["panels"]:
        for t in p["targets"]:
            if t["queryType"] == "time series":
                rows = populated.query(render(t["rawQueryText"]))
                assert "time" in rows[0].keys(), p["title"]
                assert rows[0]["time"] > 1_000_000_000  # epoch en secondes


def test_queries_have_no_leftover_unresolved_macros(dashboard):
    pattern = re.compile(r"\$(?!__from|__to|host|\{service|\{mountpoint)\w+")
    for title, sql in all_queries(dashboard):
        assert not pattern.search(sql), title
