"""Tests de la collecte hôte : calcul des débits, repli Load Average, partitions."""

from collections import namedtuple

import psutil
import pytest

from syswatch.agent import host
from syswatch.agent.host import DiskCounters, HostCollector, compute_io_rates

MIB = 1024 * 1024
Usage = namedtuple("Usage", "total used free percent")


def test_io_rates_basic():
    prev = DiskCounters(0, 0, 0, 0, at=100.0)
    curr = DiskCounters(10 * MIB, 4 * MIB, 500, 200, at=105.0)
    rates = compute_io_rates(prev, curr)
    assert rates["disk_read_mb_s"] == 2.0
    assert rates["disk_write_mb_s"] == 0.8
    assert rates["disk_read_iops"] == 100.0
    assert rates["disk_write_iops"] == 40.0


def test_io_rates_first_cycle_is_none():
    rates = compute_io_rates(None, DiskCounters(1, 1, 1, 1, at=1.0))
    assert all(v is None for v in rates.values())


def test_io_rates_counter_reset_is_none_not_negative():
    prev = DiskCounters(10 * MIB, 10 * MIB, 100, 100, at=0.0)
    curr = DiskCounters(1 * MIB, 20 * MIB, 5, 300, at=5.0)  # lecture remise à zéro
    rates = compute_io_rates(prev, curr)
    assert rates["disk_read_mb_s"] is None and rates["disk_read_iops"] is None
    assert rates["disk_write_mb_s"] == 2.0


def test_io_rates_zero_elapsed():
    now = DiskCounters(1, 1, 1, 1, at=5.0)
    assert compute_io_rates(now, now)["disk_read_mb_s"] is None


def test_load_average_fallback(monkeypatch):
    def boom():
        raise OSError("unsupported")

    monkeypatch.setattr(psutil, "getloadavg", boom)
    assert host.read_load_average() == (None, None, None)


def test_collect_host_shape():
    collector = HostCollector()
    first = collector.collect_host(now=1.0)
    second = collector.collect_host(now=6.0)
    assert 0 <= second["cpu_pct"] <= 100
    assert second["ram_total_mb"] > second["ram_available_mb"] >= 0
    assert isinstance(second["cpu_per_core"], list) and second["cpu_per_core"]
    assert "disk_read_mb_s" in first  # présent, même si None au 1er cycle


def test_partitions_skip_unreadable(monkeypatch):
    class Part:
        def __init__(self, mount, fstype="ext4", opts="rw"):
            self.mountpoint, self.fstype, self.opts = mount, fstype, opts

    def fake_usage(path):
        if path == "/denied":
            raise PermissionError(path)
        return Usage(10 * 1024**3, 5 * 1024**3, 5 * 1024**3, 50.0)

    monkeypatch.setattr(
        psutil,
        "disk_partitions",
        lambda all=False: [Part("/"), Part("/denied"), Part("D:\\", "", "cdrom"), Part("/x", "")],
    )
    monkeypatch.setattr(psutil, "disk_usage", fake_usage)
    result = HostCollector.collect_partitions()
    assert [p["mountpoint"] for p in result] == ["/"]
    assert result[0]["usage_pct"] == 50.0 and result[0]["total_gb"] == pytest.approx(10.0)
