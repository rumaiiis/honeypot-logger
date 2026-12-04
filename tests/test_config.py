"""Tests for honeypot configuration."""

from honeypot_logger.config import (
    HoneypotConfig,
    HTTPConfig,
    SMBConfig,
    SSHConfig,
)


class TestSSHConfig:
    def test_defaults(self):
        cfg = SSHConfig()
        assert cfg.port == 2222
        assert "OpenSSH" in cfg.banner
        assert cfg.enabled is True

    def test_max_auth(self):
        cfg = SSHConfig(max_auth_attempts=3)
        assert cfg.max_auth_attempts == 3


class TestHTTPConfig:
    def test_defaults(self):
        cfg = HTTPConfig()
        assert cfg.port == 8080
        assert "/" in cfg.fake_pages
        assert "/login" in cfg.fake_pages

    def test_status_codes(self):
        cfg = HTTPConfig()
        assert cfg.status_codes["/admin"] == 403


class TestSMBConfig:
    def test_defaults(self):
        cfg = SMBConfig()
        assert cfg.port == 4450
        assert cfg.hostname == "FILESRV01"


class TestHoneypotConfig:
    def test_all_enabled(self):
        cfg = HoneypotConfig()
        services = cfg.get_enabled_services()
        assert set(services) == {"ssh", "http", "smb"}

    def test_from_services(self):
        cfg = HoneypotConfig.from_services(["ssh", "http"])
        assert cfg.ssh.enabled is True
        assert cfg.http.enabled is True
        assert cfg.smb.enabled is False

    def test_from_services_single(self):
        cfg = HoneypotConfig.from_services(["smb"])
        assert cfg.smb.enabled is True
        assert cfg.ssh.enabled is False
