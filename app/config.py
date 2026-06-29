from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    # GitHub
    github_token: str
    github_webhook_secret: str = ""

    # LLM
    llm_provider: str = "openai"       # openai | anthropic
    llm_model: str = "gpt-4o"
    openai_api_key: str = ""
    anthropic_api_key: str = ""

    # Database
    database_url: str = "postgresql+asyncpg://postgres:postgres@localhost:5432/github_review"

    # Temporal
    temporal_host: str = "localhost:7233"
    temporal_namespace: str = "default"
    temporal_task_queue: str = "code-review-queue"

    # Email
    gmail_username: str = ""
    gmail_app_password: str = ""
    app_email_to: str = ""

    # Pipeline limits
    max_files_per_run: int = 200
    max_file_size_kb: int = 100
    confidence_threshold: int = 75

    app_port: int = 8081


settings = Settings()
