import pytest

from webcheck_pro.platform.config import Config, ConfigError, dumps_toml, loads_toml
from webcheck_pro.platform.paths import AppPaths, ensure_dir, write_private_file


def test_defaults_and_paths(tmp_path):
    paths = AppPaths.from_home(tmp_path)
    cfg = Config.load(paths=paths, env={})
    assert cfg.database_url.startswith("sqlite:///")
    assert cfg.database_url.endswith("webcheck.db")
    assert cfg.backup_dir == paths.backup_dir
    assert cfg.http.per_host_rate > 0


def test_wcp_home_env(tmp_path, monkeypatch):
    monkeypatch.setenv("WCP_HOME", str(tmp_path / "h"))
    p = AppPaths.default()
    assert p.config_dir == (tmp_path / "h" / "config").resolve()
    p.ensure()
    assert p.data_dir.is_dir()


def test_save_and_reload_roundtrip(tmp_path):
    paths = AppPaths.from_home(tmp_path)
    cfg = Config.load(paths=paths, env={})
    cfg.http.timeout = 42.5
    cfg.privacy.approved_sources = ["nvd", "epss"]
    cfg.privacy.retention_days["crawl_pages"] = 90
    cfg.notifications.webhooks = [{"name": "soc", "url": "https://hooks.example/x", "format": "slack"}]
    cfg.connectors["nvd"] = {"page_size": 2000, "label": 'quote " and \\ backslash'}
    cfg.api.cors_origins = ["https://a.example"]
    path = cfg.save()
    assert path == paths.config_file
    again = Config.load(paths=paths, env={})
    assert again.http.timeout == 42.5
    assert again.privacy.approved_sources == ["nvd", "epss"]
    assert again.privacy.retention_days["crawl_pages"] == 90
    assert again.notifications.webhooks[0]["format"] == "slack"
    assert again.connectors["nvd"]["page_size"] == 2000
    assert again.connectors["nvd"]["label"] == 'quote " and \\ backslash'
    assert again.api.cors_origins == ["https://a.example"]


def test_env_overrides_not_persisted(tmp_path):
    paths = AppPaths.from_home(tmp_path)
    Config.load(paths=paths, env={}).save()
    env = {"WCP_DATABASE_URL": "postgresql+psycopg://u:p@db/x", "WCP__HTTP__TIMEOUT": "7",
           "WCP__PRIVACY__APPROVED_SOURCES": "a,b", "WCP__HTTP__HOST_RATES": '{"x.org": 0.5}',
           "WCP_API_PORT": "9000"}
    cfg = Config.load(paths=paths, env=env)
    assert cfg.database_url == "postgresql+psycopg://u:p@db/x"
    assert cfg.http.timeout == 7.0 and cfg.api.port == 9000
    assert cfg.privacy.approved_sources == ["a", "b"]
    assert cfg.http.host_rates == {"x.org": 0.5}
    cfg.general.log_level = "DEBUG"
    cfg.save()
    plain = Config.load(paths=paths, env={})
    assert plain.general.log_level == "DEBUG"
    assert plain.database.url == "" and plain.http.timeout == 20.0      # env values not written


def test_validation_collects_problems(tmp_path):
    paths = AppPaths.from_home(tmp_path)
    cfg = Config(paths=paths)
    cfg.http.timeout = 0
    cfg.api.port = 70000
    cfg.notifications.smtp_security = "tls"
    cfg.backups.schedule = "61 * * * *"
    with pytest.raises(ConfigError) as ei:
        cfg.validate()
    text = str(ei.value)
    assert "http.timeout" in text and "api.port" in text and "smtp_security" in text and "backups.schedule" in text
    assert len(ei.value.problems) >= 4


def test_bad_types_and_unknown_keys(tmp_path):
    paths = AppPaths.from_home(tmp_path)
    paths.ensure()
    paths.config_file.write_text('[http]\ntimeout = "soon"\n[nope]\nx = 1\n', encoding="utf-8")
    with pytest.raises(ConfigError, match="http.timeout"):
        Config.load(paths=paths, env={})
    paths.config_file.write_text('[http]\ntimeout = 3\nbogus = 1\n[nope]\nx = 1\n', encoding="utf-8")
    cfg = Config.load(paths=paths, env={})
    assert any("http.bogus" in w for w in cfg.warnings) and any("[nope]" in w for w in cfg.warnings)


def test_set_coerces_and_rejects_unknown(tmp_path):
    cfg = Config(paths=AppPaths.from_home(tmp_path))
    cfg.set("workers.concurrency", "8")
    cfg.set("security.mfa_required", "yes")
    cfg.set("privacy.retention_days", '{"jobs": 3}')
    assert cfg.workers.concurrency == 8 and cfg.security.mfa_required is True
    assert cfg.privacy.retention_days == {"jobs": 3}
    with pytest.raises(ConfigError):
        cfg.set("workers.nope", "1")
    with pytest.raises(ConfigError):
        cfg.set("workers.concurrency", "many")


def test_invalid_toml_reports_file(tmp_path):
    paths = AppPaths.from_home(tmp_path)
    paths.ensure()
    paths.config_file.write_text("[http\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="config.toml"):
        Config.load(paths=paths, env={})


def test_toml_serializer_roundtrip():
    data = {"a": {"s": "x\ny\t\"z\" é", "n": 1, "f": 1.5, "b": True, "l": [1, 2], "d": {"k": "v", "with space": 2}}}
    assert loads_toml(dumps_toml(data)) == data


def test_private_file_and_dir(tmp_path):
    d = ensure_dir(tmp_path / "x" / "y")
    f = write_private_file(d / "secret.bin", b"abc")
    assert f.read_bytes() == b"abc"
    import os
    import stat
    if os.name != "nt":
        assert stat.S_IMODE(f.stat().st_mode) == 0o600
        assert stat.S_IMODE(d.stat().st_mode) == 0o700
