"""Configuration settings for NetSentinel."""

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime configuration loaded from environment variables."""

    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    # Capture & Replay settings
    capture_interface: str = "eth0"
    capture_bpf_filter: str = ""
    simulation_mode: bool = False
    replay_mode: bool = False
    pcap_dir: str = "pcaps"

    # Security & Public Demo Mode
    public_demo_mode: bool = False
    cors_origins: str = "http://localhost:3000,http://127.0.0.1:3000"
    api_write_key: str = ""
    rate_limit_rpm: int = 240

    # Detection thresholds
    syn_flood_threshold: int = 50
    syn_flood_window_sec: float = 5.0
    port_scan_threshold: int = 15
    port_scan_window_sec: float = 10.0
    icmp_flood_threshold: int = 100
    icmp_flood_window_sec: float = 5.0
    udp_flood_threshold: int = 150
    udp_flood_window_sec: float = 5.0
    dns_amp_min_response_bytes: int = 512
    dns_amp_ratio_threshold: float = 5.0

    # Mitigation settings
    firewall_backend: str = "auto"  # auto | iptables | pf | xdp | dry_run
    auto_block_enabled: bool = True
    auto_block_min_severity: str = "high"  # low | medium | high | critical
    auto_block_ttl_seconds: int = 300
    protected_ips: str = "127.0.0.1,::1,172.28.0.1"

    # API & Simulator
    api_host: str = "0.0.0.0"
    api_port: int = 8000
    attacker_url: str = "http://attacker:9000"
    victim_ip: str = "172.28.0.20"

    # Supabase
    supabase_url: str = ""
    supabase_service_role_key: str = ""
    supabase_anon_key: str = ""


settings = Settings()
