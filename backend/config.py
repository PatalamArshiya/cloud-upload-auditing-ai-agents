import os
from pathlib import Path
from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parent.parent
load_dotenv(PROJECT_ROOT / ".env", override=False)


def _parse_bool(value: str, default: bool = False) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


MINIO_ENDPOINT = os.getenv("MINIO_ENDPOINT", "localhost:9000")
MINIO_PUBLIC_ENDPOINT = os.getenv("MINIO_PUBLIC_ENDPOINT", MINIO_ENDPOINT)
MINIO_ACCESS_KEY = os.getenv("MINIO_ACCESS_KEY", "admin")
MINIO_SECRET_KEY = os.getenv("MINIO_SECRET_KEY", "Admin@12345")
MINIO_BUCKET = os.getenv("MINIO_BUCKET", "upload-test-bucket")
MINIO_REGION = os.getenv("MINIO_REGION", "us-east-1")
MINIO_SECURE = _parse_bool(os.getenv("MINIO_SECURE"), default=False)

_default_cors = "http://127.0.0.1:5500,http://localhost:5500"
CORS_ORIGINS = [
    origin.strip()
    for origin in os.getenv("CORS_ORIGINS", _default_cors).split(",")
    if origin.strip()
]

V1_TEST_API_KEY = os.getenv("V1_TEST_API_KEY", "V1-DEMO-SECRET-2026")
ALLOWED_TEST_USERS = {
    user.strip()
    for user in os.getenv("ALLOWED_TEST_USERS", "user-a,demo-user").split(",")
    if user.strip()
}

SAFE_CREDENTIAL_TTL_SECONDS = int(os.getenv("SAFE_CREDENTIAL_TTL_SECONDS", "60"))
VULNERABLE_CREDENTIAL_TTL_SECONDS = int(
    os.getenv("VULNERABLE_CREDENTIAL_TTL_SECONDS", "86400")
)

MAX_FILE_SIZE_BYTES = int(os.getenv("MAX_FILE_SIZE_BYTES", "10240"))
ALLOWED_CONTENT_TYPES = {
    ctype.strip().lower()
    for ctype in os.getenv(
        "ALLOWED_CONTENT_TYPES",
        "text/plain,image/png,application/json",
    ).split(",")
    if ctype.strip()
}

CALLBACK_HMAC_SECRET = os.getenv(
    "CALLBACK_HMAC_SECRET",
    "M1-LAB-CALLBACK-SECRET-2026",
)
ENABLE_LAB_MODE_CONTROLS = _parse_bool(
    os.getenv("ENABLE_LAB_MODE_CONTROLS"),
    default=True,
)

