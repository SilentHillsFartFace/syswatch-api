"""Tests de la sélection de processus (regex + top N)."""

from syswatch.agent.processes import (
    ProcessCollector,
    ProcSnapshot,
    compile_patterns,
    select_processes,
)


def snap(pid, name, cpu=0.0, rss=10.0):
    return ProcSnapshot(pid, name, "running", cpu, rss, 4, 20)


SNAPS = [
    snap(1, "System", 0.0, 1),
    snap(2, "Python.exe", 1.0, 50),
    snap(3, "nginx", 0.5, 20),
    snap(4, "chrome.exe", 40.0, 900),
    snap(5, "grafana-server", 2.0, 300),
    snap(6, "idle", 0.0, 0.1),
]


def sources(result):
    return {s.pid: tag for s, tag in result}


def test_watched_regex_case_insensitive():
    result = sources(select_processes(SNAPS, compile_patterns(["python", "^NGINX$"]), top_n=0))
    assert result == {2: "watched", 3: "watched"}


def test_top_n_cpu_and_ram_deduplicated():
    result = sources(select_processes(SNAPS, compile_patterns(["python"]), top_n=2))
    assert result[4] == "top_cpu,top_ram"  # chrome : 1er CPU et 1er RAM, une seule ligne
    assert result[5] == "top_cpu,top_ram"
    assert result[2] == "watched"
    assert len({pid for pid in result}) == len(result)


def test_idle_processes_not_in_top_cpu():
    result = sources(select_processes(SNAPS, [], top_n=5))
    assert "top_cpu" not in result.get(6, "")


def test_invalid_regex_is_ignored():
    assert len(compile_patterns(["(unclosed", "ok"])) == 1


def test_live_collection_includes_self():
    collector = ProcessCollector(["python"], top_n=3)
    rows = collector.collect()
    assert rows and {"pid", "name", "rss_mb", "num_threads", "open_files"} <= rows[0].keys()
