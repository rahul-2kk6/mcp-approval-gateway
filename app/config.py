from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""

    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    database_url: str = "postgresql+psycopg://gateway:gateway@db:5432/gateway"
    demo_db_read_url: str = ""
    demo_db_write_url: str = ""
    github_token: str = ""
    github_oauth_client_id: str = ""
    github_oauth_client_secret: str = ""
    session_secret: str = "dev-insecure-session-secret"
    base_url: str = "http://localhost:8000"
    allowed_hosts: str = ""
    policy_path: str = "app/policy/rules.yaml"


settings = Settings()
