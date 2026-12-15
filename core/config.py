"""Typed YAML + environment configuration."""
from pathlib import Path
import os
import yaml
from pydantic import BaseModel, Field

class ApplicationConfig(BaseModel):
    name: str = "LogSentinel"
    environment: str = "development"
    debug: bool = False
    timezone: str = "UTC"

class DatabaseConfig(BaseModel):
    url: str = "sqlite:///storage/logsentinel.db"
    echo: bool = False

class WebConfig(BaseModel):
    host: str = "127.0.0.1"
    port: int = Field(8000, ge=1, le=65535)
    reload: bool = False

class CLIConfig(BaseModel):
    prompt: str = "logsentinel > "
    page_size: int = 10
    history_file: str = ".logsentinel_history"

class MonitoringConfig(BaseModel):
    enabled: bool = True
    polling_interval: float = Field(0.5, ge=.1)
    process_existing_lines: bool = False
    queue_size: int = 10000
    max_line_length: int = 65536

class DetectionConfig(BaseModel):
    rules_directory: str = "rules"
    enabled: bool = True
    default_time_window: int = 300
    correlation_enabled: bool = True

class RetentionConfig(BaseModel):
    events_days: int = 30
    alerts_days: int = 90

class SourceConfig(BaseModel):
    name: str
    type: str = "file"
    path: str
    parser: str = "generic"
    enabled: bool = True

class AppConfig(BaseModel):
    application: ApplicationConfig = ApplicationConfig()
    database: DatabaseConfig = DatabaseConfig()
    web: WebConfig = WebConfig()
    cli: CLIConfig = CLIConfig()
    monitoring: MonitoringConfig = MonitoringConfig()
    detection: DetectionConfig = DetectionConfig()
    retention: RetentionConfig = RetentionConfig()
    sources: list[SourceConfig] = []
    base_dir: Path = Path(".")

def load_config(path: str | Path = "config.yaml") -> AppConfig:
    path = Path(path).resolve()
    raw = yaml.safe_load(path.read_text()) if path.exists() else {}
    env = os.environ
    raw.setdefault("database", {})
    raw.setdefault("web", {})
    raw.setdefault("application", {})
    if env.get("LOGSENTINEL_DATABASE_URL"): raw["database"]["url"] = env["LOGSENTINEL_DATABASE_URL"]
    if env.get("LOGSENTINEL_WEB_HOST"): raw["web"]["host"] = env["LOGSENTINEL_WEB_HOST"]
    if env.get("LOGSENTINEL_WEB_PORT"): raw["web"]["port"] = int(env["LOGSENTINEL_WEB_PORT"])
    if env.get("LOGSENTINEL_DEBUG"): raw["application"]["debug"] = env["LOGSENTINEL_DEBUG"].lower() in {"1","true","yes"}
    raw["base_dir"] = path.parent
    return AppConfig.model_validate(raw)
