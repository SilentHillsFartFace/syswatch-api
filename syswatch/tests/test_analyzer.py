"""Tests des règles d'analyse : seuils, cooldown, fuite mémoire, services."""

from conftest import msg
from syswatch.collector.analyzer import Analyzer, is_leaking
from syswatch.config import Thresholds
from syswatch.protocol import DISK_PARTITIONS, HOST_METRICS, PROCESS_METRICS, SERVICE_HEALTH


def test_cpu_ram_thresholds(thresholds):
    an = Analyzer(thresholds)
    assert an.analyze("h", msg(HOST_METRICS, 0, cpu_pct=50, ram_pct=50)) == []
    out = an.analyze("h", msg(HOST_METRICS, 10, cpu_pct=91, ram_pct=99))
    got = {(i.category, i.severity) for i in out}
    assert got == {("cpu", "WARNING"), ("ram", "CRITICAL")}
    cpu = next(i for i in out if i.category == "cpu")
    assert cpu.metric_value == 91 and cpu.threshold_value == 90


def test_disk_threshold_85_per_partition(thresholds):
    an = Analyzer(thresholds)
    out = an.analyze("h", msg(DISK_PARTITIONS, 0, items=[
        {"mountpoint": "C:\\", "usage_pct": 86.0},
        {"mountpoint": "D:\\", "usage_pct": 40.0},
        {"mountpoint": "E:\\", "usage_pct": 96.0}]))  # fmt: skip
    assert {(i.resource_name, i.severity) for i in out} == {
        ("C:\\", "WARNING"),
        ("E:\\", "CRITICAL"),
    }


def test_cooldown_suppresses_repeats_but_not_escalation(thresholds):
    an = Analyzer(thresholds)
    assert len(an.analyze("h", msg(HOST_METRICS, 0, cpu_pct=92))) == 1
    assert an.analyze("h", msg(HOST_METRICS, 100, cpu_pct=93)) == []  # dans le cooldown
    assert len(an.analyze("h", msg(HOST_METRICS, 150, cpu_pct=99))) == 1  # aggravation
    assert an.analyze("h", msg(HOST_METRICS, 200, cpu_pct=92)) == []  # retour WARNING : masqué
    assert len(an.analyze("h", msg(HOST_METRICS, 600, cpu_pct=92))) == 1  # cooldown écoulé


def test_cooldown_is_per_host(thresholds):
    an = Analyzer(thresholds)
    assert len(an.analyze("a", msg(HOST_METRICS, 0, cpu_pct=95))) == 1
    assert len(an.analyze("b", msg(HOST_METRICS, 1, cpu_pct=95))) == 1


def test_ssl_expiry_thresholds(thresholds):
    an = Analyzer(thresholds)
    assert (
        an.analyze("h", msg(SERVICE_HEALTH, 0, service_name="s", is_healthy=1, ssl_days_left=40))
        == []
    )
    warn = an.analyze("h", msg(SERVICE_HEALTH, 1, service_name="w", is_healthy=1, ssl_days_left=14))
    assert warn[0].severity == "WARNING" and warn[0].category == "ssl_expiry"
    crit = an.analyze("h", msg(SERVICE_HEALTH, 2, service_name="c", is_healthy=1, ssl_days_left=3))
    assert crit[0].severity == "CRITICAL"


def test_service_down_incident(thresholds):
    an = Analyzer(thresholds)
    out = an.analyze(
        "h", msg(SERVICE_HEALTH, 0, service_name="api", is_healthy=0, error_msg="timeout")
    )
    assert out[0].category == "service_down" and "timeout" in out[0].description


def test_is_leaking_rules():
    assert is_leaking([100, 101, 102, 103, 104, 105, 106, 107, 108, 110], 5)
    assert not is_leaking([100, 101, 100, 103, 104, 105, 106, 107, 108, 110], 5)  # une baisse
    assert not is_leaking([100, 100.5, 101, 101.5, 102, 102.5, 103, 103.5, 104, 104.5], 5)  # < 5 Mo
    assert not is_leaking([100] * 9 + [200], 5)  # simple palier, pas de tendance
    assert not is_leaking([100], 5)


def proc_msg(ts, rss, pid=7, name="svc.exe"):
    return msg(PROCESS_METRICS, ts, items=[{"pid": pid, "name": name, "rss_mb": rss}])


def test_memory_leak_detected_after_10_samples():
    an = Analyzer(Thresholds(leak_samples=10, leak_min_growth_mb=5))
    results = [an.analyze("h", proc_msg(i * 5, 100 + i)) for i in range(10)]
    assert all(r == [] for r in results[:9])
    final = results[9]
    assert len(final) == 1 and final[0].category == "memory_leak"
    assert "svc.exe" in final[0].resource_name


def test_no_leak_when_memory_stable_or_pid_vanishes():
    an = Analyzer(Thresholds(leak_samples=10, leak_min_growth_mb=5))
    for i in range(30):
        assert an.analyze("h", proc_msg(i, 100.0 + (i % 2))) == []
    # un PID qui disparaît réinitialise l'historique
    an2 = Analyzer(Thresholds(leak_samples=5, leak_min_growth_mb=1))
    for i in range(4):
        an2.analyze("h", proc_msg(i, 100 + 2 * i))
    an2.analyze("h", proc_msg(4, 50, pid=99, name="other"))  # pid 7 absent
    assert an2.analyze("h", proc_msg(5, 120)) == []


def test_leak_not_repeated_immediately():
    an = Analyzer(Thresholds(leak_samples=5, leak_min_growth_mb=1, cooldown_s=300))
    hits = sum(len(an.analyze("h", proc_msg(i, 100 + 2 * i))) for i in range(12))
    assert hits == 1  # cooldown + historique vidé après alerte
