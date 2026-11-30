import os
import ipaddress
import re
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

from cryptography.fernet import Fernet
from dotenv import load_dotenv

load_dotenv(Path(__file__).with_name(".env"))


@dataclass(frozen=True)
class Settings:
    db_host: str
    db_port: int
    db_user: str
    db_password: str
    db_user_database: str
    db_world_database: str
    db_billing_database: str
    db_items_database: str
    session_secret: str
    totp_encryption_key: str
    session_hours: int
    free_premium_days: int
    session_db_path: Path
    history_port: int = 10999
    history_host: str = "127.0.0.1"
    history_https: bool = False
    history_token: str = field(default="", repr=False)
    history_ca_file: str = ""


def _integer(name: str, default: int, minimum: int, maximum: int) -> int:
    try:
        value = int(os.getenv(name, str(default)))
    except ValueError as exc:
        raise ValueError(f"{name} must be an integer") from exc
    if not minimum <= value <= maximum:
        raise ValueError(f"{name} must be between {minimum} and {maximum}")
    return value


def _database(name: str, default: str) -> str:
    value = os.getenv(name, default)
    if not re.fullmatch(r"[A-Za-z0-9_]{1,128}", value):
        raise ValueError(f"{name} must contain only letters, numbers, and underscores")
    return value


def _history_settings() -> tuple[str, bool, str, str]:
    host = os.getenv("HISTORY_HOST", "127.0.0.1").strip()
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
        if not re.fullmatch(r"(?=.{1,253}$)[A-Za-z0-9]+(?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9]+(?:[A-Za-z0-9-]*[A-Za-z0-9])?)*", host):
            raise ValueError("HISTORY_HOST must be an IP address or hostname.")
    if address is not None and getattr(address, "scope_id", None):
        raise ValueError("HISTORY_HOST must not include an IPv6 scope ID.")
    https_value = os.getenv("HISTORY_HTTPS", "false").strip().lower()
    if https_value not in ("true", "false"):
        raise ValueError("HISTORY_HTTPS must be true or false.")
    https = https_value == "true"
    insecure_value = os.getenv("HISTORY_INSECURE_REMOTE", "false").strip().lower()
    if insecure_value not in ("true", "false"):
        raise ValueError("HISTORY_INSECURE_REMOTE must be true or false.")
    insecure = insecure_value == "true"
    token = os.getenv("HISTORY_TOKEN", "")
    ca_file = os.getenv("HISTORY_CA_FILE", "").strip()
    if insecure and https:
        raise ValueError("HISTORY_INSECURE_REMOTE cannot be used with HISTORY_HTTPS=true.")
    if not https and not insecure and host != "127.0.0.1":
        raise ValueError("Remote history requires HISTORY_HTTPS=true or explicit HISTORY_INSECURE_REMOTE=true.")
    if https and not re.fullmatch(r"[A-Za-z0-9_-]{32,128}", token):
        raise ValueError("HISTORY_TOKEN must be 32-128 URL-safe characters when HTTPS is enabled.")
    if not https and (token or ca_file):
        raise ValueError("HISTORY_TOKEN and HISTORY_CA_FILE require HISTORY_HTTPS=true.")
    if ca_file and not Path(ca_file).is_file():
        raise ValueError("HISTORY_CA_FILE must be an existing certificate file.")
    return host, https, token, ca_file


@lru_cache
def get_settings() -> Settings:
    host = os.getenv("DB_HOST", "").strip()
    user = os.getenv("DB_USER", "").strip()
    password = os.getenv("DB_PASSWORD", "")
    secret = os.getenv("SESSION_SECRET", "")
    totp_key = os.getenv("TOTP_ENCRYPTION_KEY", "")
    if not host or not user or not password:
        raise ValueError("DB_HOST, DB_USER and DB_PASSWORD must be configured")
    if len(secret.encode("utf-8")) < 32:
        raise ValueError("SESSION_SECRET must be at least 32 bytes")
    try:
        Fernet(totp_key.encode("ascii"))
    except (ValueError, UnicodeEncodeError) as exc:
        raise ValueError("TOTP_ENCRYPTION_KEY must be a valid Fernet key") from exc
    history_host, history_https, history_token, history_ca_file = _history_settings()
    return Settings(
        db_host=host,
        db_port=_integer("DB_PORT", 1433, 1, 65535),
        db_user=user,
        db_password=password,
        db_user_database=_database("DB_USER_DATABASE", "RF_User"),
        db_world_database=_database("DB_WORLD_DATABASE", "RF_World"),
        db_billing_database=_database("DB_BILLING_DATABASE", "BILLING"),
        db_items_database=_database("DB_ITEMS_DATABASE", "NITRO_ITEMS"),
        session_secret=secret,
        totp_encryption_key=totp_key,
        session_hours=_integer("SESSION_HOURS", 24, 1, 168),
        free_premium_days=_integer("FREE_PREMIUM_DAYS", 0, 0, 36500),
        session_db_path=(Path(__file__).parent / os.getenv("SESSION_DB_PATH", "sessions.sqlite3")).resolve(),
        history_port=_integer("HISTORY_PORT", 10999, 1, 65535),
        history_host=history_host,
        history_https=history_https,
        history_token=history_token,
        history_ca_file=history_ca_file,
    )
