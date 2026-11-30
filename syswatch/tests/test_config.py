"""Tests du chargement de configuration."""

from pathlib import Path

import pytest

from syswatch.config import ConfigError, load_config

PROJECT_CONFIG = Path(__file__).resolve().parent.parent / "config.yaml"


def test_project_config_is_valid(monkeypatch):
    monkeypatch.delenv("SYSWATCH_API_TOKEN", raising=False)
    cfg = load_config(PROJECT_CONFIG)
    assert cfg.agent.host_interval_s == 5
    assert cfg.collector.port == 8765
    assert cfg.thresholds.disk_pct == 85
    assert [s.name for s in cfg.agent.services] == ["grafana", "example-https"]
    assert cfg.agent.services[0].json_expected == "ok"
    assert cfg.agent.hostname  # vide dans le YAML -> nom de la machine


def test_relative_paths_resolved_against_config_dir(monkeypatch):
    monkeypatch.delenv("SYSWATCH_API_TOKEN", raising=False)
    cfg = load_config(PROJECT_CONFIG)
    assert cfg.collector.db_path == PROJECT_CONFIG.parent / "data" / "syswatch.db"


def test_env_token_overrides_file(monkeypatch):
    monkeypatch.setenv("SYSWATCH_API_TOKEN", "secret-from-env")
    cfg = load_config(PROJECT_CONFIG)
    assert cfg.agent.api_token == cfg.collector.api_token == "secret-from-env"


def test_missing_file():
    with pytest.raises(ConfigError):
        load_config("/nonexistent/config.yaml")


def test_invalid_values(tmp_path):
    bad = tmp_path / "c.yaml"
    bad.write_text("agent:\n  host_interval_s: -1\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="host_interval_s"):
        load_config(bad)


def test_unknown_service_type(tmp_path):
    bad = tmp_path / "c.yaml"
    bad.write_text("agent:\n  services:\n    - {name: a, type: ftp, url: x}\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="type"):
        load_config(bad)


def test_remote_bind_requires_real_token(tmp_path, monkeypatch):
    monkeypatch.delenv("SYSWATCH_API_TOKEN", raising=False)
    cfg_file = tmp_path / "c.yaml"
    cfg_file.write_text("collector:\n  host: 0.0.0.0\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="jeton"):
        load_config(cfg_file)
