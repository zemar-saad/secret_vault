import os
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]

VAULT_DATA_DIR = Path(
    os.getenv("VAULT_DATA_DIR", str(PROJECT_ROOT / "vault_data"))
).resolve()

BASE_USERS_DIR = VAULT_DATA_DIR / "users"
BASE_FILES_DIR = VAULT_DATA_DIR / "files"

AUDIT_DIR = VAULT_DATA_DIR / "audit"
LOG_PATH = AUDIT_DIR / "audit.json"
HMAC_KEY_PATH = AUDIT_DIR / "hmac.key"