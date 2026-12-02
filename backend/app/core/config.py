from pathlib import Path
import secrets
from pydantic_settings import BaseSettings, SettingsConfigDict


BASE_DIR = Path(__file__).resolve().parents[2]
PROJECT_ROOT = BASE_DIR.parent


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="SENTINEL_")

    app_name: str = "SentinelIDS"
    app_version: str = "2.1.0"
    data_dir: Path = BASE_DIR / "data"
    artifacts_dir: Path = BASE_DIR / "artifacts"
    db_path: Path = BASE_DIR / "data" / "sentinel_ids.db"
    suricata_rules_path: Path = PROJECT_ROOT / "suricata" / "rules" / "custom.rules"
    suricata_eve_path: Path = BASE_DIR / "data" / "eve.json"
    cors_origins: list[str] = ["http://localhost:5173", "http://127.0.0.1:5173", "http://localhost:3000"]
    secret_key: str = "sentinelids-dev-hmac-secret-change-in-prod"
    token_ttl_seconds: int = 86400
    capture_interface: str = "eth0"

    def ensure_secret(self) -> str:
        if not self.secret_key:
            self.secret_key = secrets.token_hex(32)
        return self.secret_key


settings = Settings()
settings.data_dir.mkdir(parents=True, exist_ok=True)
settings.artifacts_dir.mkdir(parents=True, exist_ok=True)
