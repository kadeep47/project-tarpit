"""Settings. Every key is explained in tarpit.example.toml, and a test keeps the two in step."""
import tomllib
from dataclasses import dataclass, field, fields
from pathlib import Path


@dataclass
class Config:
    upstream: str = "http://127.0.0.1:3000"
    listen_host: str = "127.0.0.1"
    listen_port: int = 8080
    dashboard_host: str = "127.0.0.1"
    dashboard_port: int = 8081
    public_url: str = "http://localhost:8080"
    data_dir: str = "data"
    enabled: bool = True

    trusted_proxies: list = field(default_factory=lambda: ["127.0.0.0/8", "::1/128"])
    allow_cidrs: list = field(default_factory=list)
    real_paths: list = field(default_factory=list)
    burst_requests: int = 100
    burst_seconds: float = 10.0
    datacenter_cidrs_file: str = ""
    ja4_header: str = ""
    bad_ja4: list = field(default_factory=list)

    maze_path: str = "/archive-index/"
    escalate_after: int = 0
    drip_min_seconds: float = 10.0
    drip_max_seconds: float = 30.0
    max_traps: int = 2000
    max_traps_per_ip: int = 20
    dump_rows: int = 200

    canary_email_domain: str = "mail.invalid"
    aws_canary_key_id: str = ""
    aws_canary_secret: str = ""
    alert_webhook: str = ""
    max_events: int = 1_000_000

    bomb: bool = False
    bomb_after_hits: int = 5
    bomb_max_per_ip: int = 2

    def __post_init__(self):
        if not (self.maze_path.startswith("/") and self.maze_path.endswith("/") and len(self.maze_path) > 2):
            raise ValueError("maze_path must look like /something/")
        if not 0 <= self.drip_min_seconds <= self.drip_max_seconds:
            raise ValueError("drip_min_seconds must not be more than drip_max_seconds")
        self.upstream = self.upstream.rstrip("/")


def load(path) -> Config:
    with open(Path(path), "rb") as f:
        raw = tomllib.load(f)
    known = {f.name: type(getattr(Config(), f.name)) for f in fields(Config)}
    for key, value in raw.items():
        if key not in known:
            raise ValueError(f"unknown setting: {key}")
        if known[key] is float and type(value) is int:
            raw[key] = float(value)
        elif type(value) is not known[key]:
            raise ValueError(f"{key} should be {known[key].__name__}")
    return Config(**raw)
