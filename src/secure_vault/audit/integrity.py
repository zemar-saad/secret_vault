
import os
import json
import hmac
import hashlib
import base64

from pathlib import Path
from datetime import datetime, timezone

from ..crypto.key_management import encrypt_aes_key, decrypt_aes_key


GENESIS_HMAC = "0" * 64


def generate_hmac_key():
    return os.urandom(32)


def calculate_hmac(entry, hmac_key):
    serialized_entry = json.dumps(
        entry,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False
    ).encode("utf-8")

    return hmac.new(
        hmac_key,
        serialized_entry,
        hashlib.sha256
    ).hexdigest()


def log_operation(log_path, hmac_key, user_id, action, file_id=None):
    log_path = Path(log_path)

    if log_path.exists():
        if not verify_log(log_path, hmac_key):
            raise ValueError("Journal compromis : ajout refuse.")

        entries = json.loads(log_path.read_text(encoding="utf-8"))
    else:
        entries = []

    previous_hmac = (
        entries[-1]["hmac"] if entries else GENESIS_HMAC
    )

    entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "user_id": user_id,
        "action": action,
        "file_id": file_id,
        "previous_hmac": previous_hmac
    }

    entry["hmac"] = calculate_hmac(entry, hmac_key)

    entries.append(entry)

    log_path.parent.mkdir(parents=True, exist_ok=True)

    log_path.write_text(
        json.dumps(entries, indent=4, ensure_ascii=False),
        encoding="utf-8"
    )


def verify_log(log_path, hmac_key):
    log_path = Path(log_path)

    if not log_path.exists():
        return True

    try:
        entries = json.loads(log_path.read_text(encoding="utf-8"))

        if not isinstance(entries, list):
            return False

        previous_hmac = GENESIS_HMAC

        for entry in entries:
            if not isinstance(entry, dict):
                return False

            stored_hmac = entry.get("hmac")

            if not isinstance(stored_hmac, str):
                return False

            if entry.get("previous_hmac") != previous_hmac:
                return False

            entry_data = {
                key: value
                for key, value in entry.items()
                if key != "hmac"
            }

            calculated_hmac = calculate_hmac(entry_data, hmac_key)

            if not hmac.compare_digest(stored_hmac, calculated_hmac):
                return False

            previous_hmac = stored_hmac

        return True

    except (OSError, ValueError, TypeError, KeyError):
        return False


def wrap_hmac_key_for_members(hmac_key, members_public_keys):
    encrypted_keys = {}

    for member_id, public_key in members_public_keys.items():
        encrypted_key = encrypt_aes_key(hmac_key, public_key)

        encrypted_keys[member_id] = base64.b64encode(
            encrypted_key
        ).decode("utf-8")

    return encrypted_keys


def unwrap_hmac_key_for_member(encrypted_keys, member_id, private_key):
    encrypted_key = base64.b64decode(encrypted_keys[member_id])

    return decrypt_aes_key(encrypted_key, private_key)
