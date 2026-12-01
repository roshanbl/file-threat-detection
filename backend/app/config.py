from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_name: str = "PIXELGUARD"
    app_version: str = "1.0.0"
    database_path: str = "./data/pixelguard.db"
    upload_temp_dir: str = "./data/tmp_uploads"
    yara_rules_dir: str = "./yara_rules"
    max_file_size_mb: int = 25
    max_zip_uncompressed_mb: int = 100
    max_zip_ratio: float = 100.0
    max_zip_entries: int = 500
    rate_limit_per_min: int = 60
    cors_origins: str = "http://localhost:5173,http://localhost:5174,http://localhost:3000,http://127.0.0.1:5173,http://127.0.0.1:5174"
    vt_api_key: str = ""

    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    @property
    def max_file_size_bytes(self) -> int:
        return self.max_file_size_mb * 1024 * 1024

    @property
    def max_zip_uncompressed_bytes(self) -> int:
        return self.max_zip_uncompressed_mb * 1024 * 1024

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    def ensure_dirs(self) -> None:
        Path(self.database_path).parent.mkdir(parents=True, exist_ok=True)
        Path(self.upload_temp_dir).mkdir(parents=True, exist_ok=True)
        Path(self.yara_rules_dir).mkdir(parents=True, exist_ok=True)


settings = Settings()
