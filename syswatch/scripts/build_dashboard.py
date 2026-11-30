"""Génère ``grafana/dashboard.json`` (source de vérité : ce script).

Usage : ``python scripts/build_dashboard.py``

Les requêtes SQL ciblent le plugin ``frser-sqlite-datasource`` : les colonnes
``time`` sont des epoch UTC en secondes et la plage de temps Grafana est
appliquée avec ``$__from / 1000`` et ``$__to / 1000`` (millisecondes -> secondes).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

DS = {"type": "frser-sqlite-datasource", "uid": "syswatch-sqlite"}
OUTPUT = Path(__file__).resolve().parent.parent / "grafana" / "dashboard.json"

HOST = "hostname = '$host'"
RANGE = "timestamp BETWEEN $__from / 1000 AND $__to / 1000"
SERVICES = "service_name IN (${service:singlequote})"
MOUNTS = "mountpoint IN (${mountpoint:singlequote})"

GREEN, ORANGE, RED, BLUE = "green", "orange", "red", "blue"


def target(sql: str, kind: str = "time series", ref: str = "A") -> dict[str, Any]:
    """Requête plugin SQLite ; ``kind`` vaut ``time series`` ou ``table``."""
    sql = " ".join(sql.split())
    return {
        "datasource": DS,
        "refId": ref,
        "queryType": kind,
        "queryText": sql,
        "rawQueryText": sql,
        "timeColumns": ["time", "ts"],
    }


def steps(*pairs: tuple[str, float | None]) -> dict[str, Any]:
    """Seuils Grafana : (couleur, valeur de départ ; None = base)."""
    return {"mode": "absolute", "steps": [{"color": c, "value": v} for c, v in pairs]}


def panel(pid: int, title: str, ptype: str, x: int, y: int, w: int, h: int, **kw: Any) -> dict:
    """Panneau avec datasource et position."""
    base = {
        "id": pid, "title": title, "type": ptype, "datasource": DS,
        "gridPos": {"x": x, "y": y, "w": w, "h": h},
    }  # fmt: skip
    base.update(kw)
    return base


def gauge(pid: int, title: str, x: int, sql: str, warn: float, crit: float) -> dict:
    """Jauge en pourcentage avec seuils alignés sur config.yaml."""
    return panel(
        pid, title, "gauge", x, 0, 4, 5,
        targets=[target(sql, "table")],
        fieldConfig={"defaults": {
            "unit": "percent", "min": 0, "max": 100, "decimals": 1,
            "thresholds": steps((GREEN, None), (ORANGE, warn), (RED, crit)),
        }, "overrides": []},
        options={"reduceOptions": {"calcs": ["lastNotNull"], "values": False, "fields": ""},
                 "showThresholdLabels": False, "showThresholdMarkers": True},
    )  # fmt: skip


def timeseries(pid, title, x, y, w, h, sql, unit="", overrides=None, thresholds=None, part=None):
    """Graphique temporel ; ``part`` = colonne de partition (format long -> séries)."""
    custom: dict[str, Any] = {"lineWidth": 1, "fillOpacity": 10, "showPoints": "never"}
    defaults: dict[str, Any] = {"unit": unit, "custom": custom}
    if thresholds:
        defaults["thresholds"] = thresholds
        custom["thresholdsStyle"] = {"mode": "dashed"}
    return panel(
        pid, title, "timeseries", x, y, w, h,
        targets=[target(sql)],
        fieldConfig={"defaults": defaults, "overrides": overrides or []},
        options={"legend": {"displayMode": "list", "placement": "bottom"},
                 "tooltip": {"mode": "multi", "sort": "desc"}},
        transformations=(
            [{"id": "partitionByValues", "options": {"fields": [part]}}] if part else []
        ),
    )  # fmt: skip


def axis_right(field: str, label: str, unit: str, dash: bool = True) -> dict[str, Any]:
    """Surcharge : place un champ sur l'axe de droite (double axe)."""
    props: list[dict[str, Any]] = [
        {"id": "custom.axisPlacement", "value": "right"},
        {"id": "custom.axisLabel", "value": label},
        {"id": "unit", "value": unit},
    ]
    if dash:
        props.append({"id": "custom.lineStyle", "value": {"fill": "dash", "dash": [8, 8]}})
    return {"matcher": {"id": "byName", "options": field}, "properties": props}


def variable(name: str, label: str, sql: str, multi: bool) -> dict[str, Any]:
    """Variable de dashboard alimentée par une requête SQLite."""
    query = target(sql, "table", ref=name)
    query.pop("datasource")
    return {
        "name": name, "label": label, "type": "query", "datasource": DS, "query": query,
        "refresh": 2, "sort": 1, "multi": multi, "includeAll": multi, "current": {},
    }  # fmt: skip


def build() -> dict[str, Any]:
    """Assemble le dashboard complet."""
    latest_host = (
        f"SELECT {{col}} AS value FROM host_metrics WHERE {HOST} ORDER BY timestamp DESC LIMIT 1"
    )
    panels: list[dict[str, Any]] = [
        gauge(1, "CPU global", 0, latest_host.format(col="cpu_pct"), 90, 98),
        gauge(2, "RAM utilisée", 4, latest_host.format(col="ram_pct"), 90, 98),
        gauge(
            3,
            "Disque le plus rempli",
            8,
            f"SELECT MAX(usage_pct) AS value FROM disk_partitions WHERE {HOST} AND {MOUNTS} "
            f"AND timestamp = (SELECT MAX(timestamp) FROM disk_partitions WHERE {HOST})",
            85,
            95,
        ),  # fmt: skip
        panel(
            4,
            "SLA global (fenêtre 24 h)",
            "stat",
            12,
            0,
            4,
            5,
            targets=[
                target(
                    "SELECT ROUND(100.0 * SUM(healthy_checks) / SUM(total_checks), 2) AS sla "
                    f"FROM service_sla WHERE {HOST} AND {SERVICES} "
                    f"AND timestamp = (SELECT MAX(timestamp) FROM service_sla WHERE {HOST})",
                    "table",
                )
            ],
            fieldConfig={
                "defaults": {
                    "unit": "percent",
                    "decimals": 2,
                    "min": 0,
                    "max": 100,
                    "thresholds": steps((RED, None), (ORANGE, 95), (GREEN, 99)),
                },
                "overrides": [],
            },
            options={
                "reduceOptions": {"calcs": ["lastNotNull"], "values": False, "fields": ""},
                "colorMode": "background",
                "graphMode": "none",
            },
        ),  # fmt: skip
        panel(
            5,
            "Jours restants — certificats SSL",
            "stat",
            16,
            0,
            8,
            5,
            targets=[
                target(
                    "SELECT service_name, ssl_days_left AS jours FROM service_health "
                    f"WHERE id IN (SELECT MAX(id) FROM service_health WHERE {HOST} AND {SERVICES} "
                    "AND ssl_days_left IS NOT NULL GROUP BY service_name)",
                    "table",
                )
            ],
            fieldConfig={
                "defaults": {
                    "unit": "d",
                    "decimals": 0,
                    "thresholds": steps((RED, None), (ORANGE, 5), (GREEN, 15)),
                },
                "overrides": [],
            },
            options={
                "reduceOptions": {"calcs": [], "values": True, "fields": "/^jours$/"},
                "colorMode": "background",
                "graphMode": "none",
                "textMode": "value_and_name",
            },
        ),  # fmt: skip
        timeseries(
            6,
            "CPU (%) et Load Average",
            0,
            5,
            12,
            8,
            "SELECT timestamp AS time, cpu_pct, load_1m, load_5m, load_15m "
            f"FROM host_metrics WHERE {HOST} AND {RANGE} ORDER BY timestamp",
            unit="percent",
            overrides=[
                axis_right(f, "Load average", "short") for f in ("load_1m", "load_5m", "load_15m")
            ],
        ),  # fmt: skip
        timeseries(
            7,
            "I/O disque (Mo/s) et IOPS",
            12,
            5,
            12,
            8,
            "SELECT timestamp AS time, disk_read_mb_s AS lecture_mo_s, "
            "disk_write_mb_s AS ecriture_mo_s, disk_read_iops AS iops_lecture, "
            f"disk_write_iops AS iops_ecriture FROM host_metrics WHERE {HOST} AND {RANGE} "
            "ORDER BY timestamp",
            unit="MBs",
            overrides=[axis_right(f, "IOPS", "iops") for f in ("iops_lecture", "iops_ecriture")],
        ),  # fmt: skip
        timeseries(
            8,
            "Mémoire : RAM et Swap (%)",
            0,
            13,
            8,
            8,
            "SELECT timestamp AS time, ram_pct, swap_pct FROM host_metrics "
            f"WHERE {HOST} AND {RANGE} ORDER BY timestamp",
            unit="percent",
            thresholds=steps((GREEN, None), (ORANGE, 90), (RED, 98)),
        ),  # fmt: skip
        timeseries(
            9,
            "Occupation des disques (%)",
            8,
            13,
            8,
            8,
            "SELECT timestamp AS time, mountpoint, usage_pct FROM disk_partitions "
            f"WHERE {HOST} AND {MOUNTS} AND {RANGE} ORDER BY timestamp",
            unit="percent",
            thresholds=steps((GREEN, None), (ORANGE, 85), (RED, 95)),
            part="mountpoint",
        ),  # fmt: skip
        panel(
            10,
            "Partitions (dernier relevé)",
            "bargauge",
            16,
            13,
            8,
            8,
            targets=[
                target(
                    "SELECT mountpoint, usage_pct FROM disk_partitions "
                    f"WHERE {HOST} AND {MOUNTS} "
                    f"AND timestamp = (SELECT MAX(timestamp) FROM disk_partitions WHERE {HOST}) "
                    "ORDER BY usage_pct DESC",
                    "table",
                )
            ],
            fieldConfig={
                "defaults": {
                    "unit": "percent",
                    "min": 0,
                    "max": 100,
                    "thresholds": steps((GREEN, None), (ORANGE, 85), (RED, 95)),
                },
                "overrides": [],
            },
            options={
                "reduceOptions": {"calcs": [], "values": True, "fields": "/^usage_pct$/"},
                "orientation": "horizontal",
                "displayMode": "gradient",
            },
        ),  # fmt: skip
        panel(
            11,
            "Disponibilité des services (UP / DOWN)",
            "state-timeline",
            0,
            21,
            12,
            9,
            targets=[
                target(
                    "SELECT timestamp AS time, service_name, is_healthy AS etat "
                    "FROM service_health "
                    f"WHERE {HOST} AND {SERVICES} AND {RANGE} ORDER BY timestamp"
                )
            ],
            fieldConfig={
                "defaults": {
                    "custom": {"fillOpacity": 80, "lineWidth": 0},
                    "mappings": [
                        {
                            "type": "value",
                            "options": {
                                "0": {"text": "DOWN", "color": RED, "index": 0},
                                "1": {"text": "UP", "color": GREEN, "index": 1},
                            },
                        }
                    ],
                    "thresholds": steps((RED, None), (GREEN, 1)),
                },
                "overrides": [],
            },
            options={
                "showValue": "never",
                "mergeValues": True,
                "rowHeight": 0.8,
                "legend": {"showLegend": True, "placement": "bottom"},
            },
            transformations=[{"id": "partitionByValues", "options": {"fields": ["service_name"]}}],
        ),  # fmt: skip
        timeseries(
            12,
            "Temps de réponse des services (TTFB, ms)",
            12,
            21,
            12,
            9,
            "SELECT timestamp AS time, service_name, response_time_ms FROM service_health "
            f"WHERE {HOST} AND {SERVICES} AND response_time_ms IS NOT NULL AND {RANGE} "
            "ORDER BY timestamp",
            unit="ms",
            part="service_name",
        ),  # fmt: skip
        panel(
            13,
            "Top processus actifs (dernier relevé)",
            "table",
            0,
            30,
            24,
            9,
            targets=[
                target(
                    "SELECT pid AS PID, name AS Nom, status AS Etat, ROUND(cpu_pct, 1) AS 'CPU %', "
                    "ROUND(rss_mb, 1) AS 'RAM Mo', num_threads AS Threads, "
                    "open_files AS 'Fichiers ouverts', source AS Source FROM process_metrics "
                    f"WHERE {HOST} AND timestamp = "
                    f"(SELECT MAX(timestamp) FROM process_metrics WHERE {HOST}) "
                    "ORDER BY cpu_pct DESC, rss_mb DESC",
                    "table",
                )
            ],
            fieldConfig={
                "defaults": {"custom": {"align": "auto"}},
                "overrides": [
                    {
                        "matcher": {"id": "byName", "options": "CPU %"},
                        "properties": [
                            {"id": "custom.cellOptions", "value": {"type": "color-text"}},
                            {
                                "id": "thresholds",
                                "value": steps((GREEN, None), (ORANGE, 50), (RED, 80)),
                            },
                        ],
                    },
                    {
                        "matcher": {"id": "byName", "options": "RAM Mo"},
                        "properties": [{"id": "unit", "value": "decmbytes"}],
                    },
                ],
            },
            options={"showHeader": True, "sortBy": [{"displayName": "CPU %", "desc": True}]},
        ),  # fmt: skip
        panel(
            14,
            "Incidents (seuils dépassés)",
            "table",
            0,
            39,
            24,
            9,
            targets=[
                target(
                    "SELECT timestamp AS time, severity AS Severite, category AS Categorie, "
                    "resource_name AS Ressource, metric_value AS Valeur, "
                    "threshold_value AS Seuil, description AS Description "
                    f"FROM system_incidents WHERE {HOST} AND {RANGE} ORDER BY timestamp DESC "
                    "LIMIT 200",
                    "table",
                )
            ],
            fieldConfig={
                "defaults": {},
                "overrides": [
                    {
                        "matcher": {"id": "byName", "options": "Severite"},
                        "properties": [
                            {"id": "custom.cellOptions", "value": {"type": "color-background"}},
                            {
                                "id": "mappings",
                                "value": [
                                    {
                                        "type": "value",
                                        "options": {
                                            "WARNING": {"color": ORANGE, "index": 0},
                                            "CRITICAL": {"color": RED, "index": 1},
                                        },
                                    }
                                ],
                            },
                        ],
                    }
                ],
            },
            options={"showHeader": True},
        ),  # fmt: skip
    ]
    templating = [
        variable("host", "Hôte", "SELECT DISTINCT hostname FROM host_metrics ORDER BY 1", False),
        variable(
            "service",
            "Service",
            f"SELECT DISTINCT service_name FROM service_health WHERE {HOST} ORDER BY 1",
            True,
        ),  # fmt: skip
        variable(
            "mountpoint",
            "Point de montage",
            f"SELECT DISTINCT mountpoint FROM disk_partitions WHERE {HOST} ORDER BY 1",
            True,
        ),  # fmt: skip
    ]
    return {
        "uid": "syswatch-api",
        "title": "SysWatch-API — Supervision système",
        "tags": ["syswatch", "supervision"],
        "timezone": "browser",
        "schemaVersion": 39,
        "version": 1,
        "editable": True,
        "refresh": "5s",
        "time": {"from": "now-30m", "to": "now"},
        "timepicker": {"refresh_intervals": ["5s", "10s", "30s", "1m", "5m"]},
        "templating": {"list": templating},
        "annotations": {"list": []},
        "panels": panels,
    }


if __name__ == "__main__":
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(json.dumps(build(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"Dashboard écrit : {OUTPUT}")
