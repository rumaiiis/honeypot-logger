"""Service configuration for honeypot listeners."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional


@dataclass
class ServiceConfig:
    enabled: bool = True
    port: int = 0
    banner: str = ""
    max_connections: int = 100
    timeout_seconds: int = 30


@dataclass
class SSHConfig(ServiceConfig):
    port: int = 2222
    banner: str = "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6"
    server_key_bits: int = 2048
    max_auth_attempts: int = 6


@dataclass
class HTTPConfig(ServiceConfig):
    port: int = 8080
    banner: str = "Apache/2.4.56 (Ubuntu)"
    server_header: str = "Apache/2.4.56 (Ubuntu)"
    fake_pages: dict = field(default_factory=lambda: {
        "/": "<html><body><h1>Welcome</h1></body></html>",
        "/login": '<html><body><form method="POST"><input name="user"><input name="pass" type="password"><button>Login</button></form></body></html>',
        "/admin": "<html><body><h1>403 Forbidden</h1></body></html>",
    })
    status_codes: dict = field(default_factory=lambda: {
        "/": 200,
        "/login": 200,
        "/admin": 403,
    })


@dataclass
class SMBConfig(ServiceConfig):
    port: int = 4450
    banner: str = "Windows Server 2019 Standard"
    domain: str = "WORKGROUP"
    hostname: str = "FILESRV01"


@dataclass
class HoneypotConfig:
    ssh: SSHConfig = field(default_factory=SSHConfig)
    http: HTTPConfig = field(default_factory=HTTPConfig)
    smb: SMBConfig = field(default_factory=SMBConfig)
    db_path: Optional[str] = None
    log_file: Optional[str] = None
    log_json: bool = True

    def get_enabled_services(self) -> list[str]:
        services = []
        if self.ssh.enabled:
            services.append("ssh")
        if self.http.enabled:
            services.append("http")
        if self.smb.enabled:
            services.append("smb")
        return services

    @classmethod
    def from_services(cls, services: list[str]) -> "HoneypotConfig":
        config = cls()
        config.ssh.enabled = "ssh" in services
        config.http.enabled = "http" in services
        config.smb.enabled = "smb" in services
        return config
