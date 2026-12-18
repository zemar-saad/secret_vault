
import os
import json

from secure_vault.audit.integrity import (
    generate_hmac_key,
    log_operation,
    verify_log,
    wrap_hmac_key_for_members,
    unwrap_hmac_key_for_member,
)
from secure_vault.crypto.key_management import generate_rsa_keys


def test_hmac_key_generation():
    hmac_key = generate_hmac_key()

    assert isinstance(hmac_key, bytes)
    assert len(hmac_key) == 32


def test_integrity_log_and_tampering(tmp_path):
    log_path = tmp_path / "audit_log.json"
    hmac_key = generate_hmac_key()

    # Création du journal
    log_operation(log_path, hmac_key, "alice", "USER_REGISTERED")
    log_operation(
        log_path, hmac_key, "alice", "FILE_UPLOADED", "file_001"
    )
    log_operation(
        log_path, hmac_key, "bob", "FILE_DOWNLOADED", "file_001"
    )

    original_entries = json.loads(
        log_path.read_text(encoding="utf-8")
    )

    # Journal intact
    assert verify_log(log_path, hmac_key) is True

    # Modification d'une entrée
    tampered_entries = json.loads(json.dumps(original_entries))
    tampered_entries[0]["action"] = "FILE_DELETED"

    tampered_path = tmp_path / "tampered.json"
    tampered_path.write_text(
        json.dumps(tampered_entries), encoding="utf-8"
    )

    assert verify_log(tampered_path, hmac_key) is False

    # Suppression d'une entrée
    deleted_path = tmp_path / "deleted.json"
    deleted_path.write_text(
        json.dumps(original_entries[1:]), encoding="utf-8"
    )

    assert verify_log(deleted_path, hmac_key) is False

    # Réorganisation des entrées
    reordered_path = tmp_path / "reordered.json"
    reordered_path.write_text(
        json.dumps(list(reversed(original_entries))),
        encoding="utf-8",
    )

    assert verify_log(reordered_path, hmac_key) is False

    # Mauvaise clé HMAC
    wrong_key = os.urandom(32)

    assert verify_log(log_path, wrong_key) is False

    # Refus d'ajouter une entrée à un journal compromis
    try:
        log_operation(
            tampered_path,
            hmac_key,
            "alice",
            "FILE_UPLOADED",
            "file_002",
        )
    except ValueError:
        pass
    else:
        raise AssertionError(
            "L'ajout aurait dû être refusé sur un journal compromis."
        )


def test_hmac_key_distribution():
    hmac_key = generate_hmac_key()

    alice_private, alice_public = generate_rsa_keys()
    bob_private, bob_public = generate_rsa_keys()

    encrypted_keys = wrap_hmac_key_for_members(
        hmac_key,
        {
            "alice": alice_public,
            "bob": bob_public,
        },
    )

    alice_key = unwrap_hmac_key_for_member(
        encrypted_keys, "alice", alice_private
    )

    bob_key = unwrap_hmac_key_for_member(
        encrypted_keys, "bob", bob_private
    )

    assert alice_key == hmac_key
    assert bob_key == hmac_key
