from pydantic_settings import BaseSettings, SettingsConfigDict


class SettingsEnv(BaseSettings):
    mongodb_uri: str
    mongodb_db: str = "jinish_o_jontro"
    jwt_secret: str = "change-this-secret-in-production"
    jwt_algorithm: str = "HS256"
    jwt_expire_minutes: int = 10080
    admin_email: str = "admin@jinishojontro.local"
    admin_name: str = "Store Manager"
    admin_password: str = "ChangeMe123!"

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")


settings_env = SettingsEnv()
